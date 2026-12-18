#pragma once

#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include "aether/common/fault_injection.h"
#include "aether/common/status.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::common {
class Clock;
class Counter;
class Gauge;
class MetricsRegistry;
class RingBufferLogger;
}  // namespace aether::common

namespace aether::wal {

class WalManager;

// Snapshots own their entries. Each provider synchronizes with its writers,
// including writers publishing changes whose WAL precedes CHECKPOINT_BEGIN.
// During a handoff between providers, keep the old requirement visible until
// the new one is covered by this checkpoint or the change is durable. Two
// independent observations can otherwise miss even overlapping ownership.
//
// An empty table or a sentinel minimum asserts absence of work. A provider
// unable to establish its snapshot must report an error (or throw on a
// value-only interface), never substitute an empty observation.
class IDptProvider {
 public:
  virtual ~IDptProvider() = default;

  // Retain the first outstanding rec_lsn through failed or in-flight writes.
  // A concurrent redirty must survive completion of the old write generation.
  [[nodiscard]] virtual std::vector<DptEntry> SnapshotDirtyPageTable() const = 0;

  // Enforce WAL-before-data for the actual page image. The following snapshot
  // covers remaining obligations even when this call succeeds.
  [[nodiscard]] virtual Status FlushDirtyPagesUpTo(LSN target_lsn) = 0;
};

class IAttProvider {
 public:
  virtual ~IAttProvider() = default;

  // Include prepared and partially compensated transactions, their original
  // first LSNs, chain heads, undo continuations and owning prepared IDs.
  [[nodiscard]] virtual std::vector<AttEntry> SnapshotActiveTransactions() const = 0;
  [[nodiscard]] virtual LSN MinActiveFirstLsn() const = 0;

  // Historical high-watermarks survive transaction removal and restart.
  [[nodiscard]] virtual TxnId CurrentMaxTxnId() const = 0;
  [[nodiscard]] virtual uint64_t CurrentMaxCsn() const = 0;
};

class IMinLsnProvider {
 public:
  virtual ~IMinLsnProvider() = default;

  // Include immutable and flushing state until durable installation. Zero
  // and UINT64_MAX both indicate that no log history is needed here.
  [[nodiscard]] virtual LSN MinUnflushedLsn() const = 0;
};

struct CheckpointOptions final {
  uint64_t background_interval_ms{0U};
  bool flush_dirty_pages_before_snapshot{true};
  bool auto_truncate_wal{true};
  common::Clock* clock{nullptr};  // Null selects SystemClock.
  common::FaultInjector* fault_injector{nullptr};
  common::RingBufferLogger* logger{nullptr};
  common::MetricsRegistry* metrics{nullptr};
};

struct CheckpointResult final {
  LSN checkpoint_begin_lsn{kInvalidLSN};
  LSN checkpoint_end_lsn{kInvalidLSN};
  LSN safe_truncation_lsn{kInvalidLSN};
  std::size_t att_count{0U};
  std::size_t dpt_count{0U};
  std::size_t truncated_segments{0U};
};

// Use one publisher per WAL. Configure all relevant providers before allowing
// writes or checkpoint retirement. Missing providers represent absent subsystems.
// The WAL, services and providers are borrowed. Quiesce external callers before
// destruction and keep dependencies alive through the final worker join.
//
// Checkpoint reservations serialize maintenance without holding a mutex across
// provider callbacks or WAL I/O. Callers must release locks needed by providers
// before waiting here. Do not synchronously depend on a second checkpoint from
// a callback. A simulated crash ends this manager's lifetime as a publisher.
class CheckpointManager final {
 public:
  explicit CheckpointManager(WalManager* wal_manager, CheckpointOptions options = {});
  CheckpointManager(const CheckpointManager&) = delete;
  CheckpointManager& operator=(const CheckpointManager&) = delete;
  CheckpointManager(CheckpointManager&&) = delete;
  CheckpointManager& operator=(CheckpointManager&&) = delete;
  ~CheckpointManager() noexcept;

  // Replacement drains earlier uses. Null detaches DPT/ATT. Additional
  // minima are append-only, deduplicated and borrowed until teardown.
  // Reentrant changes or failed registration invalidate the retention proof
  // and disable publication until the owner reconstructs the manager.
  void SetDptProvider(IDptProvider* dpt_provider);
  void SetAttProvider(IAttProvider* att_provider);
  void AddMinLsnProvider(IMinLsnProvider* min_lsn_provider);

  // Success covers publication and requested cleanup. An error after confirmed
  // publication leaves the new recovery anchor in force. A failed master write
  // can reflect an uncertain directory barrier. Never rewind accepted history.
  [[nodiscard]] Result<CheckpointResult> CreateCheckpoint();

  // Also samples the live ATT and each extra minimum once. Returns zero when
  // no safe fence can be established. Keep both input tables stable until return.
  [[nodiscard]] LSN ComputeSafeTruncationWatermark(
      LSN checkpoint_begin_lsn, const std::vector<DptEntry>& dpt,
      const std::vector<AttEntry>& att) const;

  // Explicit startup. Zero interval disables scheduling. Stop interrupts both
  // timer and admission waits and drains admitted work. From a callback it only
  // requests shutdown, leaving the join to an external owner.
  [[nodiscard]] Status StartBackgroundFlusher();
  void StopBackgroundFlusher() noexcept;

 private:
  enum class Operation : uint8_t {
    kIdle, kExplicit, kBackground, kWatermark, kConfigure
  };
  enum class WorkerState : uint8_t {
    kStopped, kStarting, kRunning, kStopRequested, kExited, kJoining
  };

  class Admission;
  struct Attempt;

  template <typename Update>
  void Configure(Update&& update);

  [[nodiscard]] Status HealthLocked() const noexcept;
  [[nodiscard]] Status Health() const;
  void FailConfiguration(Status failure);
  void LatchCrash(const common::SimulatedCrashException& crash) const;

  [[nodiscard]] Status Reduce(Attempt& attempt, const std::vector<DptEntry>& dpt,
                              const std::vector<AttEntry>& att) const;
  [[nodiscard]] Status AppendEnd(Attempt& attempt, const CheckpointEndPayload& payload);
  [[nodiscard]] Status Capture(Attempt& attempt);
  [[nodiscard]] Status Execute(Attempt& attempt);
  [[nodiscard]] Result<CheckpointResult> RunCheckpoint(Attempt& attempt);

  void RequestStopLocked() const noexcept;
  [[nodiscard]] bool RunningLocked(uint64_t generation) const noexcept;
  [[nodiscard]] Status Schedule(uint64_t generation, uint64_t origin_ns,
                                uint64_t interval_ns, bool simulated);
  void WorkerMain(uint64_t generation, uint64_t origin_ns, uint64_t interval_ns,
                  bool simulated) noexcept;

  WalManager* const wal_;
  const CheckpointOptions options_;
  common::Clock* const clock_;
  common::Counter* completed_{nullptr};
  common::Gauge* last_lsn_{nullptr};
  common::Counter* truncated_{nullptr};

  // Only the active reservation accesses these bindings, even during growth.
  IDptProvider* dpt_provider_{nullptr};
  IAttProvider* att_provider_{nullptr};
  std::vector<IMinLsnProvider*> minima_{};

  // One synchronization domain for FIFO admission and shutdown. In particular
  // a worker cannot miss a stop while switching from its timer to the FIFO.
  mutable std::mutex checkpoint_mutex_;
  mutable std::condition_variable admission_cv_;
  mutable std::condition_variable worker_cv_;
  mutable Admission* head_{nullptr};
  mutable Admission* tail_{nullptr};
  mutable Operation active_{Operation::kIdle};
  Status configuration_failure_{};
  mutable std::optional<common::SimulatedCrashException> crash_{};

  mutable WorkerState worker_state_{WorkerState::kStopped};
  mutable bool cancel_start_{false};
  uint64_t generation_{0U};
  uint64_t joined_generation_{0U};
  std::thread::id worker_id_{};
  Status worker_failure_{};
  // Only the join owner accesses this handle while kJoining. Other callers
  // use worker_id_ and the generation counters under checkpoint_mutex_.
  std::thread worker_{};
};

}  // namespace aether::wal
