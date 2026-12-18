#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#include "aether/common/status.h"

namespace aether::common {

namespace detail {

template <typename F>
[[nodiscard]] constexpr bool IsNullCallable(const F& fn) noexcept {
  if constexpr (std::is_pointer_v<F> || std::is_member_pointer_v<F>) {
    return fn == nullptr;
  } else if constexpr (requires { static_cast<bool>(fn); } &&
                       (std::is_same_v<F, std::function<void()>>)) {
    return !static_cast<bool>(fn);
  } else {
    return false;
  }
}

}  // namespace detail

// Move-only cache-line-sized (64B) callable wrapper with 48-byte inline SBO.
// Supports move-only lambdas capturing std::unique_ptr, std::promise, socket
// descriptors, or PooledAlignedBuffer handles without heap indirection.
class alignas(16) UniqueTask final {
 public:
  static constexpr std::size_t kInlineStorageBytes = 48U;

  constexpr UniqueTask() noexcept = default;
  constexpr UniqueTask(std::nullptr_t) noexcept {}

  UniqueTask(const UniqueTask&) = delete;
  UniqueTask& operator=(const UniqueTask&) = delete;

  UniqueTask(UniqueTask&& other) noexcept { MoveFrom(std::move(other)); }

  UniqueTask& operator=(UniqueTask&& other) noexcept {
    if (this != &other) {
      Reset();
      MoveFrom(std::move(other));
    }
    return *this;
  }

  UniqueTask& operator=(std::nullptr_t) noexcept {
    Reset();
    return *this;
  }

  template <typename F>
    requires(!std::is_same_v<std::remove_cvref_t<F>, UniqueTask> &&
             !std::is_same_v<std::remove_cvref_t<F>, std::nullptr_t> &&
             std::is_move_constructible_v<std::decay_t<F>> &&
             std::is_invocable_r_v<void, std::decay_t<F>&>)
  UniqueTask(F&& fn) {
    using Decayed = std::decay_t<F>;
    if (detail::IsNullCallable(fn)) {
      return;
    }

    if constexpr (sizeof(Decayed) <= kInlineStorageBytes &&
                  alignof(Decayed) <= alignof(Storage) &&
                  std::is_nothrow_move_constructible_v<Decayed>) {
      ::new (static_cast<void*>(storage_.bytes)) Decayed(std::forward<F>(fn));
      ops_ = &InlineOps<Decayed>::kTable;
    } else {
      auto* heap_fn = new Decayed(std::forward<F>(fn));
      storage_.heap_ptr = heap_fn;
      ops_ = &HeapOps<Decayed>::kTable;
    }
  }

  ~UniqueTask() noexcept { Reset(); }

  [[nodiscard]] constexpr bool valid() const noexcept {
    return ops_ != nullptr;
  }
  [[nodiscard]] explicit constexpr operator bool() const noexcept {
    return ops_ != nullptr;
  }

  void operator()() {
    if (ops_ != nullptr) [[likely]] {
      ops_->invoke(&storage_);
    }
  }

  void Reset() noexcept {
    if (ops_ != nullptr) {
      const Ops* active_ops = ops_;
      ops_ = nullptr;
      active_ops->destroy(&storage_);
    }
  }

  void Swap(UniqueTask& other) noexcept {
    if (this == &other) {
      return;
    }
    UniqueTask tmp(std::move(other));
    other = std::move(*this);
    *this = std::move(tmp);
  }

 private:
  union alignas(16) Storage {
    std::byte bytes[kInlineStorageBytes];
    void* heap_ptr;
    constexpr Storage() noexcept : bytes{} {}
  };

  struct Ops final {
    void (*invoke)(Storage* storage);
    void (*move_construct)(Storage* dst, Storage* src) noexcept;
    void (*destroy)(Storage* storage) noexcept;
  };

  template <typename T>
  struct InlineOps final {
    static void Invoke(Storage* s) {
      (*std::launder(reinterpret_cast<T*>(s->bytes)))();
    }
    static void MoveConstruct(Storage* dst, Storage* src) noexcept {
      T* src_obj = std::launder(reinterpret_cast<T*>(src->bytes));
      ::new (static_cast<void*>(dst->bytes)) T(std::move(*src_obj));
      src_obj->~T();
    }
    static void Destroy(Storage* s) noexcept {
      std::launder(reinterpret_cast<T*>(s->bytes))->~T();
    }
    static constexpr Ops kTable = {&Invoke, &MoveConstruct, &Destroy};
  };

  template <typename T>
  struct HeapOps final {
    static void Invoke(Storage* s) { (*static_cast<T*>(s->heap_ptr))(); }
    static void MoveConstruct(Storage* dst, Storage* src) noexcept {
      dst->heap_ptr = src->heap_ptr;
      src->heap_ptr = nullptr;
    }
    static void Destroy(Storage* s) noexcept {
      delete static_cast<T*>(s->heap_ptr);
      s->heap_ptr = nullptr;
    }
    static constexpr Ops kTable = {&Invoke, &MoveConstruct, &Destroy};
  };

  void MoveFrom(UniqueTask&& other) noexcept {
    if (other.ops_ != nullptr) {
      const Ops* active_ops = other.ops_;
      active_ops->move_construct(&storage_, &other.storage_);
      ops_ = active_ops;
      other.ops_ = nullptr;
    }
  }

  Storage storage_{};
  const Ops* ops_{nullptr};
};

static_assert(sizeof(UniqueTask) == 64U,
              "UniqueTask must fit in a single 64-byte cache line");

namespace detail {

// Circular ring buffer of UniqueTask slots growing geometrically on demand up to
// `max_capacity` with O(1) push/pop and zero steady-state allocations.
class TaskRingBuffer final {
 public:
  explicit TaskRingBuffer(std::size_t max_capacity);

  TaskRingBuffer(const TaskRingBuffer&) = delete;
  TaskRingBuffer& operator=(const TaskRingBuffer&) = delete;
  ~TaskRingBuffer() noexcept = default;

  [[nodiscard]] Status PushBack(UniqueTask&& task) noexcept;
  [[nodiscard]] UniqueTask PopFront() noexcept;
  void DrainTo(std::vector<UniqueTask>* out) noexcept;

  [[nodiscard]] constexpr std::size_t size() const noexcept { return count_; }
  [[nodiscard]] constexpr bool empty() const noexcept { return count_ == 0U; }
  [[nodiscard]] constexpr std::size_t max_capacity() const noexcept {
    return max_capacity_;
  }
  [[nodiscard]] constexpr bool full() const noexcept {
    return count_ >= max_capacity_;
  }

 private:
  [[nodiscard]] Status GrowBuffer() noexcept;

  std::vector<UniqueTask> slots_{};
  std::size_t max_capacity_{1U};
  std::size_t head_{0U};
  std::size_t tail_{0U};
  std::size_t count_{0U};
};

}  // namespace detail

// Standalone thread-safe bounded MPMC blocking queue of UniqueTasks.
class BoundedTaskQueue final {
 public:
  explicit BoundedTaskQueue(std::size_t max_capacity = 4096U);

  BoundedTaskQueue(const BoundedTaskQueue&) = delete;
  BoundedTaskQueue& operator=(const BoundedTaskQueue&) = delete;
  ~BoundedTaskQueue() noexcept;

  [[nodiscard]] Status Push(UniqueTask task);
  [[nodiscard]] Status TryPush(UniqueTask task) noexcept;
  [[nodiscard]] Status PushWithTimeout(UniqueTask task, uint64_t timeout_us);

  [[nodiscard]] Result<UniqueTask> Pop();
  [[nodiscard]] Result<UniqueTask> TryPop() noexcept;
  [[nodiscard]] Result<UniqueTask> PopWithTimeout(uint64_t timeout_us);

  void Close(bool clear_pending = false) noexcept;

  [[nodiscard]] std::size_t Size() const noexcept;
  [[nodiscard]] std::size_t Capacity() const noexcept {
    return ring_.max_capacity();
  }
  [[nodiscard]] bool Empty() const noexcept;
  [[nodiscard]] bool IsClosed() const noexcept;

 private:
  mutable std::mutex mutex_{};
  std::condition_variable not_empty_cv_{};
  std::condition_variable not_full_cv_{};
  detail::TaskRingBuffer ring_;
  std::size_t waiting_producers_{0U};
  std::size_t waiting_consumers_{0U};
  bool closed_{false};
};

struct ThreadPoolOptions final {
  std::size_t num_threads{4U};
  std::size_t max_queue_size{4096U};
  std::string thread_name_prefix{"aether-wrk"};
};

struct ThreadPoolStats final {
  std::size_t num_threads{0U};
  std::size_t max_queue_size{0U};
  std::size_t pending_tasks{0U};
  std::size_t active_tasks{0U};
  uint64_t completed_tasks{0ULL};
  uint64_t failed_tasks{0ULL};
  uint64_t rejected_tasks{0ULL};
  bool is_shutdown{false};
};

class ThreadPool final {
 public:
  explicit ThreadPool(const ThreadPoolOptions& options = ThreadPoolOptions{});
  explicit ThreadPool(std::size_t num_threads,
                      std::size_t max_queue_size = 4096U,
                      std::string_view thread_name_prefix = "aether-wrk");

  ThreadPool(const ThreadPool&) = delete;
  ThreadPool& operator=(const ThreadPool&) = delete;
  ThreadPool(ThreadPool&&) = delete;
  ThreadPool& operator=(ThreadPool&&) = delete;

  ~ThreadPool() noexcept;

  // Submits `task`, blocking on backpressure when queue is full.
  // Returns ErrorCode::kInvalidArgument if `!task`, or ErrorCode::kCancelled
  // if the pool is shutting down or stopped.
  [[nodiscard]] Status Submit(UniqueTask task);

  // Non-blocking submission: returns ErrorCode::kBusy when queue is full.
  [[nodiscard]] Status TrySubmit(UniqueTask task) noexcept;

  // Bounded-wait submission: returns ErrorCode::kTimedOut if queue capacity
  // does not open within `timeout_us`.
  [[nodiscard]] Status SubmitWithTimeout(UniqueTask task, uint64_t timeout_us);

  // Submits a callable returning `R` and returns `Result<std::future<R>>`.
  template <typename F, typename... Args>
    requires std::is_invocable_v<std::decay_t<F>, std::decay_t<Args>...>
  [[nodiscard]] Result<
      std::future<std::invoke_result_t<std::decay_t<F>, std::decay_t<Args>...>>>
  SubmitFuture(F&& fn, Args&&... args) {
    using R = std::invoke_result_t<std::decay_t<F>, std::decay_t<Args>...>;

    if (IsShutdown()) [[unlikely]] {
      return Status::Cancelled("ThreadPool is shut down");
    }

    std::promise<R> prom;
    std::future<R> fut = prom.get_future();

    UniqueTask wrapped;
    try {
      if constexpr (sizeof...(Args) == 0U) {
        wrapped = UniqueTask(
            [p = std::move(prom),
             func = std::forward<F>(fn)]() mutable noexcept {
              try {
                if constexpr (std::is_void_v<R>) {
                  std::invoke(func);
                  p.set_value();
                } else {
                  p.set_value(std::invoke(func));
                }
              } catch (...) {
                p.set_exception(std::current_exception());
              }
            });
      } else {
        wrapped = UniqueTask(
            [p = std::move(prom),
             func = std::forward<F>(fn),
             tup = std::make_tuple(std::forward<Args>(args)...)]() mutable noexcept {
              try {
                if constexpr (std::is_void_v<R>) {
                  std::apply(std::move(func), std::move(tup));
                  p.set_value();
                } else {
                  p.set_value(std::apply(std::move(func), std::move(tup)));
                }
              } catch (...) {
                p.set_exception(std::current_exception());
              }
            });
      }
    } catch (...) {
      return Status::OutOfMemory(
          "ThreadPool::SubmitFuture failed to allocate task state");
    }

    AETHER_RETURN_IF_ERROR(Submit(std::move(wrapped)));
    return fut;
  }

  // Blocks until `pending_tasks == 0 && active_tasks == 0` (including any
  // child tasks transitively submitted by running workers).
  void WaitForIdle();
  [[nodiscard]] bool WaitForIdleForUs(uint64_t timeout_us);

  // Idempotent, thread-safe shutdown.
  // If `drain_pending == true`, executes all queued tasks before joining workers.
  // If `drain_pending == false`, drops unstarted queued tasks immediately.
  void Shutdown(bool drain_pending = true) noexcept;

  // Telemetry & State Queries
  [[nodiscard]] std::size_t NumThreads() const noexcept { return num_threads_; }
  [[nodiscard]] std::size_t MaxQueueSize() const noexcept {
    return max_queue_size_;
  }
  [[nodiscard]] std::size_t PendingTasks() const noexcept {
    return pending_atomic_.load(std::memory_order_relaxed);
  }
  [[nodiscard]] std::size_t ActiveTasks() const noexcept {
    return active_atomic_.load(std::memory_order_relaxed);
  }
  [[nodiscard]] uint64_t CompletedTasks() const noexcept {
    return completed_tasks_.load(std::memory_order_relaxed);
  }
  [[nodiscard]] uint64_t FailedTasks() const noexcept {
    return failed_tasks_.load(std::memory_order_relaxed);
  }
  [[nodiscard]] uint64_t RejectedTasks() const noexcept {
    return rejected_tasks_.load(std::memory_order_relaxed);
  }
  [[nodiscard]] bool IsShutdown() const noexcept {
    return lifecycle_atomic_.load(std::memory_order_acquire) !=
           static_cast<uint8_t>(LifecycleState::kRunning);
  }
  [[nodiscard]] bool BelongsToCurrentThread() const noexcept;
  [[nodiscard]] ThreadPoolStats GetStats() const noexcept;

 private:
  enum class LifecycleState : uint8_t {
    kRunning = 0,
    kDraining = 1,
    kStopImmediate = 2,
    kStopped = 3,
  };

  void WorkerLoop(std::size_t worker_index) noexcept;
  void ExecuteTaskAndAccount(UniqueTask&& task) noexcept;

  std::size_t num_threads_{1U};
  std::size_t max_queue_size_{1U};
  std::string thread_name_prefix_{"aether-wrk"};

  mutable std::mutex mutex_{};
  std::condition_variable work_cv_{};
  std::condition_variable not_full_cv_{};
  std::condition_variable idle_cv_{};

  detail::TaskRingBuffer ring_;
  std::size_t active_tasks_{0U};
  std::size_t waiting_workers_{0U};
  std::size_t waiting_producers_{0U};
  std::size_t waiting_idle_callers_{0U};
  LifecycleState state_{LifecycleState::kRunning};

  std::mutex join_mutex_{};
  std::vector<std::thread> workers_{};

  alignas(64) std::atomic<std::size_t> pending_atomic_{0U};
  std::atomic<std::size_t> active_atomic_{0U};
  std::atomic<uint64_t> completed_tasks_{0ULL};
  std::atomic<uint64_t> failed_tasks_{0ULL};
  std::atomic<uint64_t> rejected_tasks_{0ULL};
  std::atomic<uint8_t> lifecycle_atomic_{
      static_cast<uint8_t>(LifecycleState::kRunning)};
};

}  // namespace aether::common

namespace aether {

using common::BoundedTaskQueue;
using common::ThreadPool;
using common::ThreadPoolOptions;
using common::ThreadPoolStats;
using common::UniqueTask;

}  // namespace aether
