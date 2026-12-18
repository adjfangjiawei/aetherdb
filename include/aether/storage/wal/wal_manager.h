#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "aether/common/clock.h"
#include "aether/common/fault_injection.h"
#include "aether/common/fs.h"
#include "aether/common/logger.h"
#include "aether/common/metrics.h"
#include "aether/common/status.h"
#include "aether/storage/wal/group_commit.h"
#include "aether/storage/wal/wal_record.h"
#include "aether/storage/wal/wal_segment.h"

namespace aether::wal {

inline constexpr uint32_t kWalMasterMetaVersion = 1U;
inline constexpr std::size_t kWalMasterMetaWireSize = 48U;

// AETHWMET, LE32 version, four LE64 fields in declaration order, then
// LE32 CRC32C over [0,44). Native alignment is not part of the format.
// A zero checkpoint pair denotes no published checkpoint. latest_segment_seq
// is an observation at publication, not a cap on subsequent valid rollovers.
struct WalMasterMeta final {
  LSN checkpoint_begin_lsn{kInvalidLSN};
  LSN checkpoint_end_lsn{kInvalidLSN};
  LSN min_keep_lsn{kInvalidLSN};
  uint64_t latest_segment_seq{0ULL};

  [[nodiscard]] constexpr bool operator==(const WalMasterMeta&) const noexcept = default;
};

// A detached observation, not a pathname lease. max_end_lsn is exclusive:
// the raw end of the last complete FULL/LAST, or base_lsn + kWalBlockSize
// for an empty segment. Neither zero padding nor preallocation extends it.
struct WalSegmentInfo final {
  uint64_t segment_seq{0ULL};
  LSN base_lsn{kInvalidLSN};
  LSN max_end_lsn{kInvalidLSN};
  std::string path{};
  bool is_active{false};

  [[nodiscard]] bool operator==(const WalSegmentInfo&) const = default;
};

// The directory name and scalar policies are copied. Supplied services are
// borrowed through the last overlapping operation. Null fs selects the S1
// default; the segment injector falls back to that filesystem's injector.
// Explicit group_commit.metrics takes precedence over the manager registry.
struct WalOptions final {
  std::string wal_dir{};
  uint64_t segment_capacity{kDefaultWalSegmentCapacity};
  bool enable_archiving{false};
  GroupCommitOptions group_commit{};
  common::FileSystem* fs{nullptr};
  common::FaultInjector* fault_injector{nullptr};
  common::RingBufferLogger* logger{nullptr};
  common::MetricsRegistry* metrics{nullptr};
};

namespace detail {
struct WalHistory;
struct WalCursorState;
}  // namespace detail

class WalManager;

// Finite, inclusive snapshot of accepted WAL history, not MVCC visibility.
// Outstanding leases keep not-yet-consumed files in the live namespace.
// No raw manager pointer is retained. Close invalidates further traversal;
// destroying an idle cursor later simply releases its remaining resources.
class WalLogCursor final {
 public:
  WalLogCursor(const WalLogCursor&) = delete;
  WalLogCursor& operator=(const WalLogCursor&) = delete;
  WalLogCursor(WalLogCursor&&) = delete;
  WalLogCursor& operator=(WalLogCursor&&) = delete;
  ~WalLogCursor() noexcept;

  // One caller at a time. Events retain M27's file-local offsets and own
  // their records. The following observations describe the last event;
  // NextValidLsn converts its restart position to the global LSN domain.
  [[nodiscard]] WalReadEvent ReadNext();
  [[nodiscard]] uint64_t CurrentSegmentSeq() const noexcept;
  [[nodiscard]] LSN CurrentSegmentBaseLsn() const noexcept;
  [[nodiscard]] LSN NextValidLsn() const noexcept;

 private:
  friend class WalManager;
  explicit WalLogCursor(std::unique_ptr<detail::WalCursorState> state) noexcept;
  std::unique_ptr<detail::WalCursorState> state_;
};

// The owner holds the database directory lock and excludes external edits to
// this WAL namespace. Independent callers may append, flush and read. Do not
// hold a lock needed by the physical synchronizer while awaiting group commit.
// File operations may propagate a deliberate SimulatedCrashException.
//
// Open verifies all retained history. A torn final unsealed record leaves a
// readable recovery-pending manager: consume the cursor's kTornTail and pass
// its NextValidLsn() to TruncateTailAt before attempting new writes.
class WalManager final {
 public:
  [[nodiscard]] static Result<std::unique_ptr<WalManager>> Open(
      const WalOptions& options);

  WalManager(const WalManager&) = delete;
  WalManager& operator=(const WalManager&) = delete;
  WalManager(WalManager&&) = delete;
  WalManager& operator=(WalManager&&) = delete;
  // Resource-only teardown. Use Close for normal checked durability. Quiesce
  // direct callers before destruction; never turn crash unwinding into a sync.
  ~WalManager() noexcept;

  // Supply exclusive access to the record. Append success assigns its actual
  // FULL/FIRST LSN. If the subsequent barrier fails, that identity remains
  // assigned: a failed AppendAndFlush is not permission to append it again.
  [[nodiscard]] Result<LSN> AppendRecord(WalRecord* io_record);
  [[nodiscard]] Result<LSN> AppendAndFlush(WalRecord* io_record);
  [[nodiscard]] Status FlushUpTo(LSN target_lsn);
  [[nodiscard]] Status FlushAll();

  // The exact point lookup never substitutes a neighboring record. Reading
  // accepted bytes can submit a partial block, but does not imply durability.
  [[nodiscard]] Result<WalRecord> ReadRecordAt(LSN target_lsn);
  [[nodiscard]] Result<std::unique_ptr<WalLogCursor>> OpenCursor(
      LSN start_lsn = kInvalidLSN);

  // Recovery only, not an administrative rewind. An outstanding physical
  // reader of the affected generation can cause kBusy.
  [[nodiscard]] Status TruncateTailAt(LSN valid_end_lsn);

  // The caller supplies the aggregate DPT/LSM/active-transaction safe fence.
  // Only a contiguous, sealed, durable, unpinned prefix may be retired. Stop
  // at the first pin; never skip over it. Zero is an unconditional no-op.
  [[nodiscard]] Result<std::size_t> TruncatePrefix(LSN safe_watermark_lsn);

  [[nodiscard]] Status WriteMasterMeta(const WalMasterMeta& meta);
  [[nodiscard]] std::optional<WalMasterMeta> GetMasterMeta() const;
  // Owning convenience snapshot; allocation failure is not an empty history.
  [[nodiscard]] std::vector<WalSegmentInfo> ListSegments() const;

  [[nodiscard]] LSN FlushedLsn() const noexcept;
  // Advisory next minimum-record position, not a reservation. A jumbo record
  // may need a later generation. Zero denotes no writable prospective LSN.
  [[nodiscard]] LSN NextLsn() const noexcept;

  // Stop admission, establish the final healthy barrier, drain and release.
  // Ordinary closure leaves the active header unsealed for append on reopen.
  // Concurrent callers join one close outcome; no implicit tail repair.
  [[nodiscard]] Status Close();

 private:
  explicit WalManager(std::unique_ptr<detail::WalHistory> state) noexcept;
  std::unique_ptr<detail::WalHistory> state_;
};

}  // namespace aether::wal
