#include "aether/storage/wal/group_commit.h"

#include <algorithm>
#include <cassert>
#include <charconv>
#include <chrono>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace aether::wal {
namespace {

constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();
constexpr uint64_t kNsPerUs = 1'000U;
constexpr uint64_t kSimulatedObservationNs = 1'000'000U;
constexpr uint64_t kMaxHostSliceNs = 60'000'000'000ULL;
using HostClock = std::chrono::steady_clock;
static_assert(HostClock::is_steady);

[[nodiscard]] constexpr uint64_t DelayNs(uint64_t us) noexcept {
  return us > kMaxU64 / kNsPerUs ? kMaxU64 : us * kNsPerUs;
}

// Linked rather than a single "current manager": A -> B -> A must detect A
// even when B is at the top. Covers all externally supplied clock/sync work.
class ExecutionFrame final {
 public:
  explicit ExecutionFrame(const GroupCommitManager& owner) noexcept
      : owner_(&owner), previous_(top_) {
    top_ = this;
  }
  ExecutionFrame(const ExecutionFrame&) = delete;
  ExecutionFrame& operator=(const ExecutionFrame&) = delete;
  ~ExecutionFrame() noexcept { top_ = previous_; }

  [[nodiscard]] static bool Contains(const GroupCommitManager& owner) noexcept {
    for (auto* frame = top_; frame != nullptr; frame = frame->previous_) {
      if (frame->owner_ == &owner) {
        return true;
      }
    }
    return false;
  }

 private:
  const GroupCommitManager* const owner_;
  const ExecutionFrame* const previous_;
  static thread_local const ExecutionFrame* top_;
};

thread_local const ExecutionFrame* ExecutionFrame::top_ = nullptr;

struct Field final {
  std::string_view name;
  uint64_t value;
};

// Cold path only, outside the queue mutex. The callback's original cause is
// retained by the leader; followers need not share its lifetime or payload.
[[nodiscard]] Status WithFences(Status status,
                                std::initializer_list<Field> fields) noexcept {
  char text[160];
  char* pos = text;
  char* const end = text + sizeof(text);
  for (const auto& field : fields) {
    if (pos != text) {
      if (pos == end) {
        return status;
      }
      *pos++ = ' ';
    }
    if (field.name.size() >= static_cast<std::size_t>(end - pos)) {
      return status;
    }
    std::memcpy(pos, field.name.data(), field.name.size());
    pos += field.name.size();
    *pos++ = '=';
    const auto result = std::to_chars(pos, end, field.value);
    if (result.ec != std::errc{}) {
      return status;
    }
    pos = result.ptr;
  }
  return std::move(status).WithContext(
      std::string_view(text, static_cast<std::size_t>(pos - text)));
}

// A collection opportunity has a single start, never a fresh delay per wake.
// The host budget is also a liveness bound when the injected clock is paused.
// Short observation slices are needed only for simulation: Clock provides no
// cancellable notification subscription and must never retain a waiter address.
class CollectionWindow final {
 public:
  explicit CollectionWindow(uint64_t delay_ns) noexcept
      : delay_ns_(delay_ns), host_start_(HostClock::now()) {}

  // Called without queue ownership. Clock observations may reenter the manager.
  void Observe(const common::Clock& clock) noexcept {
    if (!started_) {
      simulated_ = clock.IsSimulated();
      logical_start_ = clock.NowMonotonicNs();
      started_ = true;
    } else {
      const uint64_t now = clock.NowMonotonicNs();
      if (now >= logical_start_) {
        elapsed_ns_ = std::max(elapsed_ns_, now - logical_start_);
      }
      if (now == kMaxU64) {
        elapsed_ns_ = delay_ns_;
      }
    }
  }

  // Compute from the time *after* reacquiring the mutex, so contention also
  // consumes the original opportunity. Never add an unbounded caller-provided
  // interval to a signed chrono time_point.
  [[nodiscard]] std::optional<HostClock::time_point> Deadline() noexcept {
    const auto now = HostClock::now();
    if (now > host_start_) {
      const auto elapsed =
          std::chrono::duration_cast<std::chrono::nanoseconds>(now - host_start_);
      elapsed_ns_ = std::max(elapsed_ns_, static_cast<uint64_t>(elapsed.count()));
    }
    if (elapsed_ns_ >= delay_ns_ || logical_start_ == kMaxU64) {
      return std::nullopt;
    }
    const uint64_t slice = std::min(delay_ns_ - elapsed_ns_,
                                    simulated_ ? kSimulatedObservationNs : kMaxHostSliceNs);
    const auto duration = std::chrono::ceil<HostClock::duration>(
        std::chrono::nanoseconds(static_cast<int64_t>(slice)));
    const auto maximum = HostClock::time_point::max();
    if (now == maximum) {
      return std::nullopt;
    }
    return now > maximum - duration ? maximum : now + duration;
  }

 private:
  const uint64_t delay_ns_;
  const HostClock::time_point host_start_;
  uint64_t logical_start_{0U};
  uint64_t elapsed_ns_{0U};
  bool started_{false};
  bool simulated_{false};
};

}  // namespace

GroupCommitManager::Metric::Metric(common::MetricsRegistry* registry,
                                   std::string_view name,
                                   std::string_view help) noexcept
    : mirror(registry != nullptr ? registry->GetOrCreateCounter(name, help)
                                 : nullptr) {}

GroupCommitManager::GroupCommitManager(WalSyncFn sync_fn,
                                       GroupCommitOptions options,
                                       LSN initial_flushed_lsn)
    : batch_limit_(std::max<uint64_t>(1U, options.max_batch_waiters)),
      delay_ns_(DelayNs(options.commit_delay_us)),
      clock_(options.clock != nullptr ? options.clock : &common::SystemClock::Instance()),
      flushed_lsn_(initial_flushed_lsn),
      requests_(options.metrics, "wal.group_commit.total_requests",
                "WAL durability requests including zero and already durable fences"),
      batches_(options.metrics, "wal.group_commit.total_sync_batches",
               "WAL group synchronization callback attempts"),
      fast_hits_(options.metrics, "wal.group_commit.fast_path_hits",
                 "WAL durability requests satisfied before queue admission"),
      errors_(options.metrics, "wal.group_commit.sync_errors",
              "Failed WAL synchronization generations"),
      pending_checked_through_(initial_flushed_lsn),
      sync_fn_(std::move(sync_fn)) {}

GroupCommitManager::~GroupCommitManager() noexcept {
  Shutdown();
}

GroupCommitStats GroupCommitManager::GetStats() const noexcept {
  return GroupCommitStats{requests_.local.Value(), batches_.local.Value(),
                          fast_hits_.local.Value(), errors_.local.Value()};
}

bool GroupCommitManager::PublishMax(LSN durable_lsn) noexcept {
  LSN observed = FlushedLsn();
  while (observed < durable_lsn) {
    if (flushed_lsn_.compare_exchange_weak(observed, durable_lsn,
                                           std::memory_order_acq_rel,
                                           std::memory_order_acquire)) {
      return true;
    }
  }
  return false;
}

void GroupCommitManager::AdvanceFlushedLsnMonotonic(LSN durable_lsn) noexcept {
  if (!PublishMax(durable_lsn)) {
    return;
  }

  // Publication is irrevocable. Admissions recheck it under the mutex, and
  // each leader also reconciles at collection, dispatch and handoff.
  std::unique_lock lock(mutex_, std::defer_lock);
  try {
    lock.lock();
  } catch (const std::system_error&) {
    // No safe access to linked nodes without ownership. Keep the physical
    // proof visible; never undo it or notify through an unprotected pointer.
    return;
  }
  if (stopping_) {
    return;
  }
  const LSN through = FlushedLsn();
  CoverLocked(through);
  if (leader_ == nullptr) {
    ElectLocked(nullptr);
  } else if (leader_->role != Role::kInFlight && leader_->target_lsn <= through) {
    // Only the owner retires its designation. In particular it may currently
    // be outside the mutex sampling an injected clock.
    leader_->cv.notify_one();
  }
}

void GroupCommitManager::EnqueueLocked(CommitWaiter& waiter) noexcept {
  assert(waiter.role == Role::kLocal && !waiter.prev && !waiter.next);
  assert(waiter.target_lsn > pending_checked_through_);
  assert(pending_count_ < participants_.load(std::memory_order_relaxed));
  waiter.role = Role::kPending;
  waiter.prev = pending_tail_;
  if (pending_tail_ != nullptr) {
    pending_descents_ += static_cast<uint64_t>(
        pending_tail_->target_lsn > waiter.target_lsn);
    pending_tail_->next = &waiter;
  } else {
    assert(pending_head_ == nullptr && pending_count_ == 0U);
    pending_head_ = &waiter;
  }
  pending_tail_ = &waiter;
  ++pending_count_;
  assert(pending_descents_ < pending_count_);
}

void GroupCommitManager::UnlinkLocked(CommitWaiter& waiter) noexcept {
  assert(waiter.role == Role::kPending && pending_count_ != 0U);
  auto* const left = waiter.prev;
  auto* const right = waiter.next;
  // Remove the two incident edges and add only the new bridge. This is
  // equally valid for a FIFO pop and an interior overflush completion.
  if (left != nullptr) {
    assert(left->next == &waiter);
    pending_descents_ -= static_cast<uint64_t>(left->target_lsn > waiter.target_lsn);
    left->next = right;
  } else {
    assert(pending_head_ == &waiter);
    pending_head_ = right;
  }
  if (right != nullptr) {
    assert(right->prev == &waiter);
    pending_descents_ -= static_cast<uint64_t>(waiter.target_lsn > right->target_lsn);
    right->prev = left;
  } else {
    assert(pending_tail_ == &waiter);
    pending_tail_ = left;
  }
  if (left != nullptr && right != nullptr) {
    pending_descents_ += static_cast<uint64_t>(left->target_lsn > right->target_lsn);
  }
  --pending_count_;
  waiter.prev = nullptr;
  waiter.next = nullptr;
  waiter.role = Role::kLocal;
  assert((pending_count_ == 0U) == (pending_head_ == nullptr));
  assert((pending_head_ == nullptr) == (pending_tail_ == nullptr));
  assert(pending_count_ == 0U ? pending_descents_ == 0U
                              : pending_descents_ < pending_count_);
}

void GroupCommitManager::ElectLocked(const CommitWaiter* caller) noexcept {
  assert(leader_ == nullptr);
  if (stopping_ || pending_head_ == nullptr) {
    return;
  }
  auto* const next = pending_head_;
  UnlinkLocked(*next);
  leader_ = next;
  next->role = Role::kDesignated;
  if (next != caller) {
    next->cv.notify_one();
  }
}

void GroupCommitManager::CompleteLocked(CommitWaiter& waiter, ErrorCode code,
                                        const Batch* batch) noexcept {
  assert(waiter.prev == nullptr && waiter.next == nullptr);
  assert(waiter.role != Role::kPending && waiter.role != Role::kRetired);
  assert(!waiter.completed.load(std::memory_order_relaxed));
  waiter.completion_code = code;
  if (code != ErrorCode::kOk && batch != nullptr) {
    waiter.batch_target = batch->target;
    waiter.batch_size = batch->count;
  }
  waiter.role = Role::kCompleted;
  waiter.completed.store(true, std::memory_order_release);

  // These notification objects live on the recipient's stack. The recipient
  // must acquire this mutex again before retiring, even on the atomic fallback.
  // Never defer notification through a saved pointer after unlocking.
  waiter.cv.notify_one();
  if (waiter.atomic_wait) [[unlikely]] {
    waiter.completed.notify_one();
  }
}

void GroupCommitManager::CoverLocked(LSN durable_lsn) noexcept {
  // Admissions under this same mutex can only add requests above the last
  // checked cut. Repeating a cut must not rescan a disordered backlog.
  if (durable_lsn <= pending_checked_through_) {
    return;
  }
  auto* node = pending_head_;
  while (node != nullptr) {
    auto* const next = node->next;
    if (node->target_lsn <= durable_lsn) {
      UnlinkLocked(*node);
      CompleteLocked(*node, ErrorCode::kOk);
    } else if (pending_descents_ == 0U) {
      // All remaining targets are at least this first unmet fence.
      break;
    }
    node = next;
  }
  pending_checked_through_ = durable_lsn;
}

void GroupCommitManager::HandoffLocked() noexcept {
  assert(leader_ == nullptr);
  if (!stopping_) {
    CoverLocked(FlushedLsn());
    ElectLocked(nullptr);
  }
  assert(pending_head_ == nullptr || leader_ != nullptr);
}

void GroupCommitManager::Batch::Add(CommitWaiter& waiter) noexcept {
  assert(waiter.prev == nullptr && waiter.next == nullptr);
  assert(count != kMaxU64);
  assert((count == 0U && (waiter.role == Role::kDesignated ||
                          waiter.role == Role::kCollecting)) ||
         (count != 0U && waiter.role == Role::kLocal));
  waiter.role = Role::kInFlight;
  waiter.prev = tail;
  if (tail != nullptr) {
    tail->next = &waiter;
  } else {
    head = &waiter;
  }
  tail = &waiter;
  ++count;
  target = std::max(target, waiter.target_lsn);
}

void GroupCommitManager::FinishBatchLocked(Batch& batch, ErrorCode code,
                                           LSN durable_lsn) noexcept {
  assert(batch.head == leader_ && leader_ != nullptr);
  assert(leader_->role == Role::kInFlight);
  assert(batch.count >= 1U && batch.count <= batch_limit_);
  if (code == ErrorCode::kOk) {
    assert(durable_lsn >= batch.target);
    (void)PublishMax(durable_lsn);
  }
  // The count and target remain immutable for failure diagnostics. Remove
  // every reference to each node before publishing that node's outcome.
  leader_ = nullptr;
  while (batch.head != nullptr) {
    auto& member = *batch.head;
    batch.head = member.next;
    if (batch.head != nullptr) {
      batch.head->prev = nullptr;
    } else {
      batch.tail = nullptr;
    }
    member.next = nullptr;
    assert(member.prev == nullptr && member.role == Role::kInFlight);
    CompleteLocked(member, code, &batch);
  }
  // Even a failed attempt can race an independently proven higher fence.
  HandoffLocked();
}

Status GroupCommitManager::CommitWaiter::TakeResult() noexcept {
  assert(role == Role::kRetired);
  if (completion_code == ErrorCode::kOk) [[likely]] {
    return Status::Ok();
  }
  if (result_status.ok()) {
    const std::string_view message =
        completion_code == ErrorCode::kSimulatedCrash
            ? "WAL synchronization leader crashed"
            : batch_size != 0U ? "WAL synchronization generation failed"
            : completion_code == ErrorCode::kCancelled
                ? "WAL group commit stopped before dispatch"
                : "WAL group commit wait failed";
    result_status = Status(completion_code, message);
  }
  if (batch_size == 0U) {
    return WithFences(std::move(result_status), {{"requested_lsn", target_lsn}});
  }
  return WithFences(std::move(result_status),
                    {{"requested_lsn", target_lsn}, {"batch_target", batch_target},
                     {"batch_size", batch_size}});
}

// Lives inside the lifetime of both the stack waiter and the owning lock.
// In particular the leader guard runs first during callback unwinding.
class GroupCommitManager::ParticipantGuard final {
 public:
  ParticipantGuard(GroupCommitManager& owner, CommitWaiter& waiter) noexcept
      : owner_(owner), waiter_(waiter) {
    const uint64_t before = owner_.participants_.load(std::memory_order_relaxed);
    assert(before < kMaxU64 && waiter_.role == Role::kLocal);
    owner_.participants_.store(before + 1U, std::memory_order_relaxed);
  }

  ParticipantGuard(const ParticipantGuard&) = delete;
  ParticipantGuard& operator=(const ParticipantGuard&) = delete;
  ~ParticipantGuard() noexcept { owner_.RetireLocked(waiter_); }

 private:
  GroupCommitManager& owner_;
  CommitWaiter& waiter_;
};

void GroupCommitManager::RetireLocked(CommitWaiter& waiter) noexcept {
  assert(waiter.role == Role::kCompleted && leader_ != &waiter);
  assert(waiter.prev == nullptr && waiter.next == nullptr);
  const uint64_t before = participants_.load(std::memory_order_relaxed);
  assert(before != 0U);
  waiter.role = Role::kRetired;
  participants_.store(before - 1U, std::memory_order_release);
  if (stopping_ && before == 1U) {
    assert(leader_ == nullptr && pending_count_ == 0U);
    drained_.notify_all();
    participants_.notify_all();
  }
}

// The batch and lock both outlive this guard. The only intentional escape
// from external synchronization is a simulation crash. No type-erasing
// catch-all consumes it: the destructor completes followers with a fixed
// disposition while the original exception continues out of the leader.
class GroupCommitManager::LeaderScopeGuard final {
 public:
  LeaderScopeGuard(GroupCommitManager& owner, Batch& batch,
                   std::unique_lock<std::mutex>& lock) noexcept
      : owner_(owner), batch_(batch), lock_(lock) {}

  LeaderScopeGuard(const LeaderScopeGuard&) = delete;
  LeaderScopeGuard& operator=(const LeaderScopeGuard&) = delete;

  ~LeaderScopeGuard() noexcept {
    if (armed_) [[unlikely]] {
      Finish(attempted_ ? ErrorCode::kSimulatedCrash : ErrorCode::kInternalError,
             kInvalidLSN);
    }
  }

  void BeginAttempt() noexcept {
    assert(!attempted_ && !lock_.owns_lock());
    attempted_ = true;
    owner_.batches_.Inc();
  }

  void Finish(ErrorCode code, LSN durable_lsn) noexcept {
    assert(armed_);
    if (!lock_.owns_lock()) {
      lock_.lock();
    }
    if (attempted_ && code != ErrorCode::kOk) [[unlikely]] {
      owner_.errors_.Inc();
    }
    owner_.FinishBatchLocked(batch_, code, durable_lsn);
    armed_ = false;
  }

 private:
  GroupCommitManager& owner_;
  Batch& batch_;
  std::unique_lock<std::mutex>& lock_;
  bool attempted_{false};
  bool armed_{true};
};

Result<LSN> GroupCommitManager::InvokeSync(LSN target) const {
  try {
    auto result = sync_fn_(target);
    if (!result.ok()) [[unlikely]] {
      if (result.status().ok()) {
        return Status::InternalError("WAL synchronizer returned an empty failure");
      }
      return result;
    }
    // Validate the attempt independently of concurrent external advances.
    // Neither a short success nor an error may publish a partial watermark.
    if (*result < target) [[unlikely]] {
      return WithFences(Status::IoError("WAL synchronizer returned a short durable fence"),
                        {{"required_lsn", target}, {"returned_lsn", *result}});
    }
    return result;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("WAL synchronizer allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("WAL synchronizer exceeded a storage limit");
  } catch (const std::bad_function_call&) {
    return Status::InternalError("WAL synchronization callable is unavailable");
  } catch (const std::system_error&) {
    return Status::IoError("WAL synchronization service reported a system error");
  } catch (const std::logic_error&) {
    return Status::InternalError("WAL synchronization service reported a logic error");
  } catch (const std::runtime_error&) {
    return Status::InternalError("WAL synchronization service reported a runtime error");
  }
}

void GroupCommitManager::CollectLocked(CommitWaiter& leader,
                                        std::unique_lock<std::mutex>& lock) {
  assert(leader_ == &leader && leader.role == Role::kDesignated);
  if (delay_ns_ == 0U || pending_count_ >= batch_limit_ - 1U) {
    return;
  }
  leader.role = Role::kCollecting;
  CollectionWindow window(delay_ns_);
  for (;;) {
    lock.unlock();
    {
      ExecutionFrame frame(*this);
      window.Observe(*clock_);
    }
    lock.lock();

    // Check predicates after every unlocked observation, including the
    // first: a notification during sampling need not be remembered by cv.
    if (stopping_ || pending_count_ >= batch_limit_ - 1U ||
        FlushedLsn() >= leader.target_lsn) {
      return;
    }
    const auto deadline = window.Deadline();
    if (!deadline) {
      return;
    }
    try {
      leader.cv.wait_until(lock, *deadline);
    } catch (const std::system_error&) {
      // Delay is optional; a failed timer is not a failed durability proof.
      // LeadLocked rechecks both stop and coverage before dispatch.
      return;
    }
    if (stopping_ || pending_count_ >= batch_limit_ - 1U ||
        FlushedLsn() >= leader.target_lsn) {
      return;
    }
  }
}

void GroupCommitManager::LeadLocked(CommitWaiter& leader,
                                     std::unique_lock<std::mutex>& lock) {
  assert(lock.owns_lock() && leader_ == &leader && leader.role == Role::kDesignated);
  if (!stopping_) {
    const LSN observed = FlushedLsn();
    CoverLocked(observed);
    if (observed < leader.target_lsn) {
      CollectLocked(leader, lock);
    }
  }

  // Before sealing, the owner can retire without starting a physical batch.
  // Once stop wins this cut, a subsequent advance cannot change cancellation.
  const LSN through = stopping_ ? stop_horizon_ : FlushedLsn();
  if (stopping_ || leader.target_lsn <= through) {
    leader_ = nullptr;
    CompleteLocked(leader, leader.target_lsn <= through ? ErrorCode::kOk
                                                       : ErrorCode::kCancelled);
    HandoffLocked();
    return;
  }

  CoverLocked(through);
  Batch batch;
  batch.Add(leader);
  while (pending_head_ != nullptr && batch.count < batch_limit_) {
    auto& member = *pending_head_;
    UnlinkLocked(member);
    batch.Add(member);
  }

  LeaderScopeGuard guard(*this, batch, lock);
  const LSN before_dispatch = FlushedLsn();
  if (before_dispatch >= batch.target) {
    guard.Finish(ErrorCode::kOk, before_dispatch);
    return;
  }

  // Only the detached participants are pinned by this operation. Arrivals
  // during the callback enter a different FIFO and can exploit overflush.
  lock.unlock();
  LSN durable = kInvalidLSN;
  {
    ExecutionFrame frame(*this);
    guard.BeginAttempt();
    auto result = InvokeSync(batch.target);
    if (result.ok()) [[likely]] {
      durable = *result;
    } else {
      leader.result_status = std::move(result).status();
    }
  }
  guard.Finish(leader.result_status.code(), durable);
}

void GroupCommitManager::WaitLocked(CommitWaiter& waiter,
                                     std::unique_lock<std::mutex>& lock) {
  try {
    waiter.cv.wait(lock, [&] {
      return waiter.completed.load(std::memory_order_acquire) ||
             waiter.role == Role::kDesignated;
    });
    return;
  } catch (const std::system_error&) {
    // The condition variable has restored mutex ownership. A completed
    // disposition or a new leadership obligation takes precedence.
    if (waiter.completed.load(std::memory_order_acquire) ||
        waiter.role == Role::kDesignated) {
      return;
    }
  }

  if (waiter.role == Role::kPending) {
    UnlinkLocked(waiter);
    CompleteLocked(waiter, waiter.target_lsn <= FlushedLsn()
                               ? ErrorCode::kOk
                               : ErrorCode::kInternalError);
    return;
  }

  // The executing leader owns the intrusive links. Even if this caller's
  // ordinary wait failed, it cannot retire the stack node out from under it.
  assert(waiter.role == Role::kInFlight && leader_ != &waiter);
  waiter.atomic_wait = true;
  lock.unlock();
  waiter.completed.wait(false, std::memory_order_acquire);
  lock.lock();  // Join the notifier before the atomic/CV can be destroyed.
}

Status GroupCommitManager::FlushUpTo(LSN target_lsn) {
  requests_.Inc();
  if (target_lsn == kInvalidLSN || FlushedLsn() >= target_lsn) [[likely]] {
    fast_hits_.Inc();
    return Status::Ok();
  }
  if (ExecutionFrame::Contains(*this)) [[unlikely]] {
    return Status::Busy("Recursive WAL flush would wait for its own leader");
  }

  // Storage is inline in this frame. Limit setup exception handling to the
  // unpublished node and initial lock acquisition, never the callback.
  std::optional<CommitWaiter> storage;
  std::unique_lock lock(mutex_, std::defer_lock);
  try {
    storage.emplace(target_lsn);
    lock.lock();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Cannot initialize WAL group commit waiter");
  } catch (const std::system_error&) {
    return Status::InternalError("Cannot acquire WAL group commit wait resources");
  }

  if (FlushedLsn() >= target_lsn) {
    return Status::Ok();
  }
  if (stopping_) {
    lock.unlock();
    return Status::Cancelled("WAL group commit admission is closed");
  }
  if (!sync_fn_) [[unlikely]] {
    lock.unlock();
    return Status::InvalidArgument("Unsatisfied WAL fence requires a synchronizer");
  }
  if (participants_.load(std::memory_order_relaxed) == kMaxU64) [[unlikely]] {
    lock.unlock();
    return Status::OutOfRange("WAL group commit participant limit reached");
  }

  auto& waiter = *storage;
  {
    ParticipantGuard participant(*this, waiter);
    EnqueueLocked(waiter);
    if (leader_ == nullptr) {
      ElectLocked(&waiter);
    } else if (leader_->role == Role::kCollecting &&
               pending_count_ == batch_limit_ - 1U) {
      leader_->cv.notify_one();
    }

    while (!waiter.completed.load(std::memory_order_acquire)) {
      if (waiter.role == Role::kDesignated) {
        LeadLocked(waiter, lock);
      } else {
        WaitLocked(waiter, lock);
      }
    }
  }
  lock.unlock();
  return waiter.TakeResult();
}

void GroupCommitManager::Shutdown() {
  const bool self = ExecutionFrame::Contains(*this);
  std::unique_lock lock(mutex_);
  if (!stopping_) {
    stop_horizon_ = FlushedLsn();
    stopping_ = true;
    while (pending_head_ != nullptr) {
      auto& waiter = *pending_head_;
      UnlinkLocked(waiter);
      CompleteLocked(waiter, waiter.target_lsn <= stop_horizon_
                                 ? ErrorCode::kOk
                                 : ErrorCode::kCancelled);
    }
    if (leader_ != nullptr && leader_->role != Role::kInFlight) {
      leader_->cv.notify_one();
    }
  }
  if (self) {
    return;
  }

  // An empty pending FIFO is not a drain: detached callbacks and notified
  // owners still have registered stack frames. All external closers join
  // the same last-retirement transition.
  try {
    drained_.wait(lock, [&] {
      return participants_.load(std::memory_order_relaxed) == 0U;
    });
  } catch (const std::system_error&) {
    // Admission is closed, so the population can only decrease. Final
    // retirement also notifies atomic observers of this stable zero cut.
    lock.unlock();
    uint64_t active = participants_.load(std::memory_order_acquire);
    while (active != 0U) {
      participants_.wait(active, std::memory_order_acquire);
      active = participants_.load(std::memory_order_acquire);
    }
    lock.lock();
  }
  assert(pending_head_ == nullptr && pending_tail_ == nullptr &&
         pending_count_ == 0U && pending_descents_ == 0U && leader_ == nullptr);
}

}  // namespace aether::wal
