#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "aether/common/thread_pool.h"

#include <pthread.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <utility>

namespace aether::common {
namespace {

constexpr std::size_t kInitialRingPreallocCap = 4096U;
constexpr std::size_t kLinuxMaxThreadNameChars = 15U;

thread_local const ThreadPool* tl_current_thread_pool = nullptr;

// Formats "<prefix>-<worker_index>" into `out[16]` (<= 15 chars + NUL),
// truncating `prefix` first so the worker index suffix is preserved (E2).
constexpr void FormatWorkerThreadName(std::string_view prefix,
                                      std::size_t worker_index,
                                      char out[16]) noexcept {
  if (prefix.empty()) {
    prefix = "aether-wrk";
  }

  // Format decimal worker_index backwards.
  char digits[24]{};
  std::size_t digit_len = 0U;
  std::size_t v = worker_index;
  do {
    digits[digit_len++] = static_cast<char>('0' + (v % 10U));
    v /= 10U;
  } while (v > 0U && digit_len < sizeof(digits));

  // If digits alone >= 15 chars, keep trailing 15 digits.
  if (digit_len >= kLinuxMaxThreadNameChars) {
    for (std::size_t i = 0U; i < kLinuxMaxThreadNameChars; ++i) {
      out[i] = digits[kLinuxMaxThreadNameChars - 1U - i];
    }
    out[kLinuxMaxThreadNameChars] = '\0';
    return;
  }

  const std::size_t suffix_len = 1U + digit_len;  // '-' + digits
  const std::size_t max_prefix_len = kLinuxMaxThreadNameChars - suffix_len;
  const std::size_t copy_prefix_len = std::min(prefix.size(), max_prefix_len);

  std::size_t pos = 0U;
  for (std::size_t i = 0U; i < copy_prefix_len; ++i) {
    out[pos++] = prefix[i];
  }
  if (copy_prefix_len > 0U) {
    out[pos++] = '-';
  }
  for (std::size_t i = 0U; i < digit_len; ++i) {
    out[pos++] = digits[digit_len - 1U - i];
  }
  out[pos] = '\0';
}

void ApplyOsThreadName(std::string_view prefix,
                       std::size_t worker_index) noexcept {
  char name_buf[16]{};
  FormatWorkerThreadName(prefix, worker_index, name_buf);
#if defined(__linux__)
  (void)::pthread_setname_np(::pthread_self(), name_buf);
#endif
}

// =============================================================================
// Compile-Time Consteval Verification of 15-Char pthread Name Truncation (E2)
// =============================================================================
consteval bool VerifyThreadNameFormatting() noexcept {
  char buf[16]{};
  FormatWorkerThreadName("aether-wrk", 3U, buf);
  // "aether-wrk-3" -> 12 chars
  if (std::string_view(buf) != "aether-wrk-3") {
    return false;
  }

  FormatWorkerThreadName("aether-compaction-worker-long-prefix", 12U, buf);
  // Truncates prefix to 12 chars + "-12" = 15 chars ("aether-compa-12")
  const std::string_view truncated(buf);
  if (truncated.size() != 15U || truncated != "aether-compa-12") {
    return false;
  }

  FormatWorkerThreadName("", 0U, buf);
  if (std::string_view(buf) != "aether-wrk-0") {
    return false;
  }

  return true;
}

static_assert(VerifyThreadNameFormatting(),
              "Worker thread name 15-char truncation invariant failed");

}  // namespace

// =============================================================================
// detail::TaskRingBuffer Implementation
// =============================================================================

namespace detail {

TaskRingBuffer::TaskRingBuffer(std::size_t max_capacity)
    : max_capacity_(std::max<std::size_t>(1U, max_capacity)) {
  const std::size_t initial_cap =
      std::min<std::size_t>(max_capacity_, kInitialRingPreallocCap);
  slots_.resize(initial_cap);
}

Status TaskRingBuffer::GrowBuffer() noexcept {
  const std::size_t cur_cap = slots_.size();
  if (cur_cap >= max_capacity_) {
    return Status::Busy("TaskRingBuffer at max_capacity");
  }

  std::size_t next_cap = max_capacity_;
  if (cur_cap == 0U) {
    next_cap = std::min<std::size_t>(max_capacity_, 16U);
  } else if (cur_cap <= (max_capacity_ >> 1U)) {
    next_cap = cur_cap << 1U;
  }

  std::vector<UniqueTask> grown;
  try {
    grown.resize(next_cap);
  } catch (...) {
    return Status::OutOfMemory("TaskRingBuffer failed to grow backing array");
  }

  for (std::size_t i = 0U; i < count_; ++i) {
    const std::size_t idx = (head_ + i) % cur_cap;
    grown[i] = std::move(slots_[idx]);
  }

  slots_.swap(grown);
  head_ = 0U;
  tail_ = count_ % next_cap;
  return Status::Ok();
}

Status TaskRingBuffer::PushBack(UniqueTask&& task) noexcept {
  if (count_ >= max_capacity_) [[unlikely]] {
    return Status::Busy("TaskRingBuffer is full");
  }
  if (count_ == slots_.size()) {
    AETHER_RETURN_IF_ERROR(GrowBuffer());
  }
  slots_[tail_] = std::move(task);
  tail_ = (tail_ + 1U) % slots_.size();
  ++count_;
  return Status::Ok();
}

UniqueTask TaskRingBuffer::PopFront() noexcept {
  UniqueTask out = std::move(slots_[head_]);
  head_ = (head_ + 1U) % slots_.size();
  --count_;
  if (count_ == 0U) {
    head_ = 0U;
    tail_ = 0U;
  }
  return out;
}

void TaskRingBuffer::DrainTo(std::vector<UniqueTask>* out) noexcept {
  if (count_ == 0U) {
    return;
  }
  try {
    out->reserve(out->size() + count_);
    while (count_ > 0U) {
      out->push_back(PopFront());
    }
  } catch (...) {
    while (count_ > 0U) {
      UniqueTask discarded = PopFront();
      discarded.Reset();
    }
  }
}

}  // namespace detail

// =============================================================================
// BoundedTaskQueue Implementation
// =============================================================================

BoundedTaskQueue::BoundedTaskQueue(std::size_t max_capacity)
    : ring_(std::max<std::size_t>(1U, max_capacity)) {}

BoundedTaskQueue::~BoundedTaskQueue() noexcept { Close(true); }

Status BoundedTaskQueue::TryPush(UniqueTask task) noexcept {
  if (!task.valid()) [[unlikely]] {
    return Status::InvalidArgument("Cannot push empty UniqueTask");
  }
  bool wake_consumer = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_) {
      return Status::Cancelled("BoundedTaskQueue is closed");
    }
    if (ring_.full()) {
      return Status::Busy("BoundedTaskQueue is full");
    }
    AETHER_RETURN_IF_ERROR(ring_.PushBack(std::move(task)));
    wake_consumer = waiting_consumers_ > 0U;
  }
  if (wake_consumer) {
    not_empty_cv_.notify_one();
  }
  return Status::Ok();
}

Status BoundedTaskQueue::Push(UniqueTask task) {
  if (!task.valid()) [[unlikely]] {
    return Status::InvalidArgument("Cannot push empty UniqueTask");
  }
  bool wake_consumer = false;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (closed_) {
      return Status::Cancelled("BoundedTaskQueue is closed");
    }
    while (ring_.full() && !closed_) {
      ++waiting_producers_;
      not_full_cv_.wait(lock);
      --waiting_producers_;
    }
    if (closed_) {
      return Status::Cancelled("BoundedTaskQueue closed while waiting to push");
    }
    AETHER_RETURN_IF_ERROR(ring_.PushBack(std::move(task)));
    wake_consumer = waiting_consumers_ > 0U;
  }
  if (wake_consumer) {
    not_empty_cv_.notify_one();
  }
  return Status::Ok();
}

Status BoundedTaskQueue::PushWithTimeout(UniqueTask task, uint64_t timeout_us) {
  if (!task.valid()) [[unlikely]] {
    return Status::InvalidArgument("Cannot push empty UniqueTask");
  }
  bool wake_consumer = false;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (closed_) {
      return Status::Cancelled("BoundedTaskQueue is closed");
    }
    if (ring_.full()) {
      if (timeout_us == 0ULL) {
        return Status::TimedOut("BoundedTaskQueue::PushWithTimeout timed out");
      }
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::microseconds(timeout_us);
      ++waiting_producers_;
      const bool ready = not_full_cv_.wait_until(
          lock, deadline, [this]() noexcept { return !ring_.full() || closed_; });
      --waiting_producers_;
      if (closed_) {
        return Status::Cancelled("BoundedTaskQueue closed during PushWithTimeout");
      }
      if (!ready) {
        return Status::TimedOut("BoundedTaskQueue::PushWithTimeout timed out");
      }
    }
    AETHER_RETURN_IF_ERROR(ring_.PushBack(std::move(task)));
    wake_consumer = waiting_consumers_ > 0U;
  }
  if (wake_consumer) {
    not_empty_cv_.notify_one();
  }
  return Status::Ok();
}

Result<UniqueTask> BoundedTaskQueue::TryPop() noexcept {
  UniqueTask out;
  bool wake_producer = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (ring_.empty()) {
      return closed_ ? Status::Cancelled("BoundedTaskQueue is closed and empty")
                     : Status::Busy("BoundedTaskQueue is empty");
    }
    out = ring_.PopFront();
    wake_producer = waiting_producers_ > 0U;
  }
  if (wake_producer) {
    not_full_cv_.notify_one();
  }
  return out;
}

Result<UniqueTask> BoundedTaskQueue::Pop() {
  UniqueTask out;
  bool wake_producer = false;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    while (ring_.empty() && !closed_) {
      ++waiting_consumers_;
      not_empty_cv_.wait(lock);
      --waiting_consumers_;
    }
    if (ring_.empty()) {
      return Status::Cancelled("BoundedTaskQueue is closed and drained");
    }
    out = ring_.PopFront();
    wake_producer = waiting_producers_ > 0U;
  }
  if (wake_producer) {
    not_full_cv_.notify_one();
  }
  return out;
}

Result<UniqueTask> BoundedTaskQueue::PopWithTimeout(uint64_t timeout_us) {
  UniqueTask out;
  bool wake_producer = false;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (ring_.empty()) {
      if (closed_) {
        return Status::Cancelled("BoundedTaskQueue is closed and drained");
      }
      if (timeout_us == 0ULL) {
        return Status::TimedOut("BoundedTaskQueue::PopWithTimeout timed out");
      }
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::microseconds(timeout_us);
      ++waiting_consumers_;
      const bool ready = not_empty_cv_.wait_until(
          lock, deadline, [this]() noexcept { return !ring_.empty() || closed_; });
      --waiting_consumers_;
      if (ring_.empty()) {
        return closed_
                   ? Status::Cancelled("BoundedTaskQueue closed during PopWithTimeout")
                   : Status::TimedOut("BoundedTaskQueue::PopWithTimeout timed out");
      }
      (void)ready;
    }
    out = ring_.PopFront();
    wake_producer = waiting_producers_ > 0U;
  }
  if (wake_producer) {
    not_full_cv_.notify_one();
  }
  return out;
}

void BoundedTaskQueue::Close(bool clear_pending) noexcept {
  std::vector<UniqueTask> dropped;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    closed_ = true;
    if (clear_pending) {
      ring_.DrainTo(&dropped);
    }
  }
  not_empty_cv_.notify_all();
  not_full_cv_.notify_all();
  dropped.clear();  // Destroy captured closures outside mutex_
}

std::size_t BoundedTaskQueue::Size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return ring_.size();
}

bool BoundedTaskQueue::Empty() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return ring_.empty();
}

bool BoundedTaskQueue::IsClosed() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return closed_;
}

// =============================================================================
// ThreadPool Implementation
// =============================================================================

ThreadPool::ThreadPool(std::size_t num_threads,
                       std::size_t max_queue_size,
                       std::string_view thread_name_prefix)
    : ThreadPool(ThreadPoolOptions{
          num_threads, max_queue_size, std::string(thread_name_prefix)}) {}

ThreadPool::ThreadPool(const ThreadPoolOptions& options)
    : num_threads_(std::max<std::size_t>(1U, options.num_threads)),
      max_queue_size_(std::max<std::size_t>(1U, options.max_queue_size)),
      thread_name_prefix_(options.thread_name_prefix.empty()
                              ? "aether-wrk"
                              : options.thread_name_prefix),
      ring_(max_queue_size_) {
  workers_.reserve(num_threads_);
  try {
    for (std::size_t i = 0U; i < num_threads_; ++i) {
      workers_.emplace_back([this, i]() noexcept { WorkerLoop(i); });
    }
  } catch (...) {
    // Cleanly stop and join any already-spawned workers before rethrowing.
    Shutdown(false);
    throw;
  }
}

ThreadPool::~ThreadPool() noexcept { Shutdown(true); }

bool ThreadPool::BelongsToCurrentThread() const noexcept {
  return tl_current_thread_pool == this;
}

void ThreadPool::ExecuteTaskAndAccount(UniqueTask&& task) noexcept {
  bool succeeded = true;
  try {
    task();
  } catch (...) {
    succeeded = false;
  }
  // Destroy closure & captured RAII state BEFORE decrementing active_tasks_
  // so WaitForIdle() guarantees all task resources are already released.
  task.Reset();

  if (succeeded) [[likely]] {
    completed_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
  } else {
    failed_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
  }
}

void ThreadPool::WorkerLoop(std::size_t worker_index) noexcept {
  tl_current_thread_pool = this;
  ApplyOsThreadName(thread_name_prefix_, worker_index);

  for (;;) {
    UniqueTask task;
    bool notify_producer = false;

    {
      std::unique_lock<std::mutex> lock(mutex_);
      while (ring_.empty() && state_ == LifecycleState::kRunning) {
        ++waiting_workers_;
        work_cv_.wait(lock);
        --waiting_workers_;
      }

      if (state_ == LifecycleState::kStopImmediate ||
          (state_ != LifecycleState::kRunning && ring_.empty())) {
        break;
      }

      task = ring_.PopFront();
      pending_atomic_.store(ring_.size(), std::memory_order_relaxed);
      ++active_tasks_;
      active_atomic_.store(active_tasks_, std::memory_order_relaxed);
      notify_producer = waiting_producers_ > 0U;
    }

    if (notify_producer) {
      not_full_cv_.notify_one();
    }

    ExecuteTaskAndAccount(std::move(task));

    {
      std::lock_guard<std::mutex> lock(mutex_);
      --active_tasks_;
      active_atomic_.store(active_tasks_, std::memory_order_relaxed);
      if (active_tasks_ == 0U && ring_.empty() && waiting_idle_callers_ > 0U) {
        idle_cv_.notify_all();
      }
    }
  }

  tl_current_thread_pool = nullptr;
}

Status ThreadPool::TrySubmit(UniqueTask task) noexcept {
  if (!task.valid()) [[unlikely]] {
    return Status::InvalidArgument(
        "ThreadPool::TrySubmit received empty UniqueTask");
  }

  bool wake_worker = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != LifecycleState::kRunning) {
      rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
      return Status::Cancelled("ThreadPool is shutting down");
    }
    if (ring_.full()) {
      rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
      return Status::Busy("ThreadPool task queue is full");
    }
    const Status push_st = ring_.PushBack(std::move(task));
    if (!push_st.ok()) [[unlikely]] {
      rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
      return push_st;
    }
    pending_atomic_.store(ring_.size(), std::memory_order_relaxed);
    wake_worker = waiting_workers_ > 0U;
  }

  if (wake_worker) {
    work_cv_.notify_one();
  }
  return Status::Ok();
}

Status ThreadPool::Submit(UniqueTask task) {
  if (!task.valid()) [[unlikely]] {
    return Status::InvalidArgument(
        "ThreadPool::Submit received empty UniqueTask");
  }

  UniqueTask inline_assist_task;
  bool wake_worker = false;

  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (state_ != LifecycleState::kRunning) {
      rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
      return Status::Cancelled("ThreadPool is shutting down");
    }

    // Deadlock-avoidance work assist: if a worker thread of `this` pool calls
    // blocking Submit() while the queue is full, pop the oldest queued task to
    // make room for `task` and execute that popped task inline on return.
    if (ring_.full() && tl_current_thread_pool == this) {
      inline_assist_task = ring_.PopFront();
      const Status push_st = ring_.PushBack(std::move(task));
      if (!push_st.ok()) [[unlikely]] {
        // Restore popped task if push failed (should never occur since 1 slot freed).
        (void)ring_.PushBack(std::move(inline_assist_task));
        rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
        return push_st;
      }
      pending_atomic_.store(ring_.size(), std::memory_order_relaxed);
      ++active_tasks_;
      active_atomic_.store(active_tasks_, std::memory_order_relaxed);
    } else {
      while (ring_.full() && state_ == LifecycleState::kRunning) {
        ++waiting_producers_;
        not_full_cv_.wait(lock);
        --waiting_producers_;
      }

      if (state_ != LifecycleState::kRunning) {
        rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
        return Status::Cancelled("ThreadPool shut down while waiting to submit");
      }

      const Status push_st = ring_.PushBack(std::move(task));
      if (!push_st.ok()) [[unlikely]] {
        rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
        return push_st;
      }
      pending_atomic_.store(ring_.size(), std::memory_order_relaxed);
      wake_worker = waiting_workers_ > 0U;
    }
  }

  if (inline_assist_task.valid()) {
    ExecuteTaskAndAccount(std::move(inline_assist_task));
    std::lock_guard<std::mutex> lock(mutex_);
    --active_tasks_;
    active_atomic_.store(active_tasks_, std::memory_order_relaxed);
    if (active_tasks_ == 0U && ring_.empty() && waiting_idle_callers_ > 0U) {
      idle_cv_.notify_all();
    }
    return Status::Ok();
  }

  if (wake_worker) {
    work_cv_.notify_one();
  }
  return Status::Ok();
}

Status ThreadPool::SubmitWithTimeout(UniqueTask task, uint64_t timeout_us) {
  if (!task.valid()) [[unlikely]] {
    return Status::InvalidArgument(
        "ThreadPool::SubmitWithTimeout received empty UniqueTask");
  }

  bool wake_worker = false;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    if (state_ != LifecycleState::kRunning) {
      rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
      return Status::Cancelled("ThreadPool is shutting down");
    }

    if (ring_.full()) {
      if (timeout_us == 0ULL) {
        rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
        return Status::TimedOut("ThreadPool::SubmitWithTimeout timed out");
      }
      const auto deadline = std::chrono::steady_clock::now() +
                            std::chrono::microseconds(timeout_us);
      ++waiting_producers_;
      const bool has_space = not_full_cv_.wait_until(
          lock, deadline, [this]() noexcept {
            return !ring_.full() || state_ != LifecycleState::kRunning;
          });
      --waiting_producers_;

      if (state_ != LifecycleState::kRunning) {
        rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
        return Status::Cancelled(
            "ThreadPool shut down during SubmitWithTimeout");
      }
      if (!has_space) {
        rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
        return Status::TimedOut("ThreadPool::SubmitWithTimeout timed out");
      }
    }

    const Status push_st = ring_.PushBack(std::move(task));
    if (!push_st.ok()) [[unlikely]] {
      rejected_tasks_.fetch_add(1ULL, std::memory_order_relaxed);
      return push_st;
    }
    pending_atomic_.store(ring_.size(), std::memory_order_relaxed);
    wake_worker = waiting_workers_ > 0U;
  }

  if (wake_worker) {
    work_cv_.notify_one();
  }
  return Status::Ok();
}

void ThreadPool::WaitForIdle() {
  std::unique_lock<std::mutex> lock(mutex_);
  while (!ring_.empty() || active_tasks_ > 0U) {
    ++waiting_idle_callers_;
    idle_cv_.wait(lock);
    --waiting_idle_callers_;
  }
}

bool ThreadPool::WaitForIdleForUs(uint64_t timeout_us) {
  std::unique_lock<std::mutex> lock(mutex_);
  if (ring_.empty() && active_tasks_ == 0U) {
    return true;
  }
  if (timeout_us == 0ULL) {
    return false;
  }
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::microseconds(timeout_us);
  ++waiting_idle_callers_;
  const bool idle = idle_cv_.wait_until(lock, deadline, [this]() noexcept {
    return ring_.empty() && active_tasks_ == 0U;
  });
  --waiting_idle_callers_;
  return idle;
}

void ThreadPool::Shutdown(bool drain_pending) noexcept {
  std::vector<UniqueTask> dropped;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == LifecycleState::kRunning) {
      state_ = drain_pending ? LifecycleState::kDraining
                             : LifecycleState::kStopImmediate;
      lifecycle_atomic_.store(static_cast<uint8_t>(state_),
                              std::memory_order_release);
    } else if (state_ == LifecycleState::kDraining && !drain_pending) {
      state_ = LifecycleState::kStopImmediate;
      lifecycle_atomic_.store(static_cast<uint8_t>(state_),
                              std::memory_order_release);
    }

    if (!drain_pending && !ring_.empty()) {
      ring_.DrainTo(&dropped);
      pending_atomic_.store(0U, std::memory_order_relaxed);
      if (active_tasks_ == 0U && waiting_idle_callers_ > 0U) {
        idle_cv_.notify_all();
      }
    }
  }

  work_cv_.notify_all();
  not_full_cv_.notify_all();

  // Destroy dropped unstarted tasks outside mutex_ so broken promises / RAII
  // destructors cannot deadlock on ThreadPool locks.
  dropped.clear();

  const std::thread::id caller_tid = std::this_thread::get_id();
  bool skipped_self = false;
  {
    std::lock_guard<std::mutex> join_lock(join_mutex_);
    for (std::thread& worker : workers_) {
      if (!worker.joinable()) {
        continue;
      }
      if (worker.get_id() == caller_tid) [[unlikely]] {
        skipped_self = true;
        continue;
      }
      try {
        worker.join();
      } catch (...) {
      }
    }
  }

  if (!skipped_self) {
    std::lock_guard<std::mutex> lock(mutex_);
    state_ = LifecycleState::kStopped;
    lifecycle_atomic_.store(static_cast<uint8_t>(LifecycleState::kStopped),
                            std::memory_order_release);
    if (active_tasks_ == 0U && ring_.empty() && waiting_idle_callers_ > 0U) {
      idle_cv_.notify_all();
    }
  }
}

ThreadPoolStats ThreadPool::GetStats() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  ThreadPoolStats stats{};
  stats.num_threads = num_threads_;
  stats.max_queue_size = max_queue_size_;
  stats.pending_tasks = ring_.size();
  stats.active_tasks = active_tasks_;
  stats.completed_tasks = completed_tasks_.load(std::memory_order_relaxed);
  stats.failed_tasks = failed_tasks_.load(std::memory_order_relaxed);
  stats.rejected_tasks = rejected_tasks_.load(std::memory_order_relaxed);
  stats.is_shutdown = (state_ != LifecycleState::kRunning);
  return stats;
}

}  // namespace aether::common
