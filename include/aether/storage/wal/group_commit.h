#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string_view>

#include "aether/common/clock.h"
#include "aether/common/metrics.h"
#include "aether/common/status.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::wal {

// Return the highest *durable* global record fence, not just the highest
// submitted position. It must cover target_lsn and may cover newer records.
// Report ordinary failures by Status. Only a deliberate simulation crash
// should escape the callback; it unwinds the leader after releasing its batch.
using WalSyncFn = std::function<Result<LSN>(LSN target_lsn)>;

struct GroupCommitOptions final {
  uint64_t max_batch_waiters{256U};  // Includes the leader; zero means one.
  uint64_t commit_delay_us{0U};      // Collection opportunity, not an I/O timeout.
  common::Clock* clock{nullptr};     // Borrowed; null selects SystemClock.
  common::MetricsRegistry* metrics{nullptr};  // Optional, borrowed.
};

// Independently sampled, saturating lifetime counters. A registry reset does
// not affect this instance's observations or its durable watermark.
struct GroupCommitStats final {
  uint64_t total_requests{0U};
  uint64_t total_sync_batches{0U};
  uint64_t fast_path_hits{0U};
  uint64_t sync_errors{0U};
};

static_assert(std::atomic<LSN>::is_always_lock_free);
static_assert(std::atomic<bool>::is_always_lock_free);

// Caller-driven group commit. No worker thread or heap-owned request queue.
// The callback runs without the leaf queue mutex. Never wait in FlushUpTo
// holding a lock that the synchronizer needs. A recursive unsatisfied request
// from this manager's callback/clock returns kBusy instead of self-waiting.
//
// Keep the clock, registry and callback captures live through all users. Stop
// exposing the manager and quiesce calls before destruction: Shutdown drains
// admitted work but cannot own callers that have not entered the queue yet.
class GroupCommitManager final {
 public:
  explicit GroupCommitManager(WalSyncFn sync_fn, GroupCommitOptions options = {},
                              LSN initial_flushed_lsn = kInvalidLSN);
  GroupCommitManager(const GroupCommitManager&) = delete;
  GroupCommitManager& operator=(const GroupCommitManager&) = delete;
  GroupCommitManager(GroupCommitManager&&) = delete;
  GroupCommitManager& operator=(GroupCommitManager&&) = delete;
  ~GroupCommitManager() noexcept;

  // Zero and already-covered targets succeed even after admission closes.
  // An attempted generation owns its result, including a failure concurrent
  // with an independent advance. A later request can use that newer proof.
  [[nodiscard]] Status FlushUpTo(LSN target_lsn);

  [[nodiscard]] LSN FlushedLsn() const noexcept {
    return flushed_lsn_.load(std::memory_order_acquire);
  }

  // Only the WAL owner can supply an independently established durable fence.
  // Never call this for a mere write submission or an unverified file offset.
  void AdvanceFlushedLsnMonotonic(LSN durable_lsn) noexcept;

  [[nodiscard]] GroupCommitStats GetStats() const noexcept;

  // Reject new unsatisfied work, interrupt collection and cancel unselected
  // requests not covered at the stop cut. An executing callback must return
  // or unwind. Calls from inside this manager's external work request stop
  // without joining themselves; an external caller can then drain normally.
  void Shutdown();

 private:
  // The leader pointer is the sole election token. Null means idle; otherwise
  // its node's role is the phase: designated, collecting, or in flight.
  enum class Role : uint8_t {
    kLocal,
    kPending,
    kDesignated,
    kCollecting,
    kInFlight,
    kCompleted,
    kRetired,
  };

  struct CommitWaiter final {
    explicit CommitWaiter(LSN target) : target_lsn(target) {}

    // Called only by the owning caller after unlink, notification and
    // retirement. Followers materialize diagnostics outside the queue lock.
    [[nodiscard]] Status TakeResult() noexcept;

    const LSN target_lsn;
    CommitWaiter* prev{nullptr};
    CommitWaiter* next{nullptr};
    Role role{Role::kLocal};
    bool atomic_wait{false};
    std::atomic<bool> completed{false};
    std::condition_variable cv{};

    // A generation can release every participant without cloning an
    // allocating Status per follower. The leader retains the original cause.
    Status result_status{};
    ErrorCode completion_code{ErrorCode::kOk};
    LSN batch_target{kInvalidLSN};
    uint64_t batch_size{0U};
  };

  struct Batch final {
    CommitWaiter* head{nullptr};
    CommitWaiter* tail{nullptr};
    uint64_t count{0U};
    LSN target{kInvalidLSN};

    void Add(CommitWaiter& waiter) noexcept;
  };

  struct Metric final {
    Metric(common::MetricsRegistry* registry, std::string_view name,
           std::string_view help) noexcept;
    void Inc() noexcept {
      local.Inc();
      if (mirror != nullptr) {
        mirror->Inc();
      }
    }

    common::Counter local{};
    common::Counter* const mirror;
  };

  class ParticipantGuard;
  class LeaderScopeGuard;

  // Only these two operations publish durability or invoke external I/O.
  // PublishMax is lock-free; InvokeSync requires a sealed batch and no lock.
  [[nodiscard]] bool PublishMax(LSN durable_lsn) noexcept;
  [[nodiscard]] Result<LSN> InvokeSync(LSN target) const;

  // All Locked helpers require mutex_ on entry and return with it held.
  // Wait, collection and invocation release it around blocking/external work.
  void EnqueueLocked(CommitWaiter& waiter) noexcept;
  void UnlinkLocked(CommitWaiter& waiter) noexcept;
  void ElectLocked(const CommitWaiter* caller) noexcept;
  static void CompleteLocked(CommitWaiter& waiter, ErrorCode code,
                             const Batch* batch = nullptr) noexcept;
  void CoverLocked(LSN durable_lsn) noexcept;
  void HandoffLocked() noexcept;
  void FinishBatchLocked(Batch& batch, ErrorCode code, LSN durable_lsn) noexcept;
  void WaitLocked(CommitWaiter& waiter, std::unique_lock<std::mutex>& lock);
  void CollectLocked(CommitWaiter& leader, std::unique_lock<std::mutex>& lock);
  void LeadLocked(CommitWaiter& leader, std::unique_lock<std::mutex>& lock);
  void RetireLocked(CommitWaiter& waiter) noexcept;

  const uint64_t batch_limit_;
  const uint64_t delay_ns_;
  common::Clock* const clock_;

  alignas(64) std::atomic<LSN> flushed_lsn_;
  Metric requests_;
  Metric batches_;
  Metric fast_hits_;
  Metric errors_;

  alignas(64) std::mutex mutex_{};
  std::condition_variable drained_{};
  CommitWaiter* pending_head_{nullptr};
  CommitWaiter* pending_tail_{nullptr};
  uint64_t pending_count_{0U};
  uint64_t pending_descents_{0U};
  LSN pending_checked_through_{kInvalidLSN};
  CommitWaiter* leader_{nullptr};

  // Counts callers through their own retirement, including completed nodes
  // whose owners have not reacquired the mutex yet. Mutated only under mutex_;
  // atomic observation supports the exceptional shutdown wait fallback.
  std::atomic<uint64_t> participants_{0U};
  bool stopping_{false};
  LSN stop_horizon_{kInvalidLSN};

  // Destroy captures first, after drainage, with no queue mutex held.
  const WalSyncFn sync_fn_;
};

}  // namespace aether::wal
