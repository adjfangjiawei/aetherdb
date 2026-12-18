#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <vector>

#include "aether/common/status.h"
#include "aether/common/temporal.h"

namespace aether::common {

// Abstract time provider decoupling storage, transaction timeouts, LRU-K,
// query execution, and Raft consensus from OS wall/monotonic clocks.
class Clock {
 public:
  virtual ~Clock() noexcept = default;

  [[nodiscard]] virtual uint64_t NowMonotonicNs() const noexcept = 0;

  [[nodiscard]] uint64_t NowMonotonicUs() const noexcept {
    return NowMonotonicNs() / 1'000ULL;
  }

  [[nodiscard]] uint64_t NowMonotonicMs() const noexcept {
    return NowMonotonicNs() / 1'000'000ULL;
  }

  // UTC microseconds since Unix epoch (1970-01-01T00:00:00Z); may be negative
  // for pre-1970 dates.
  [[nodiscard]] virtual int64_t NowWallTimeUs() const noexcept = 0;

  [[nodiscard]] Timestamp NowTimestamp() const noexcept {
    return Timestamp(NowWallTimeUs());
  }

  virtual void SleepForUs(uint64_t duration_us) = 0;
  void SleepForMs(uint64_t duration_ms);

  // Returns true if deadline_ns was reached normally, or false if interrupted
  // by ShutdownWaiters() on a SimulatedClock.
  virtual bool SleepUntilMonotonicNs(uint64_t deadline_ns);

  [[nodiscard]] virtual bool IsSimulated() const noexcept = 0;
};

// Production POSIX clock backed by CLOCK_MONOTONIC and CLOCK_REALTIME.
class SystemClock final : public Clock {
 public:
  SystemClock() noexcept = default;
  SystemClock(const SystemClock&) = delete;
  SystemClock& operator=(const SystemClock&) = delete;
  ~SystemClock() noexcept override = default;

  [[nodiscard]] static SystemClock& Instance() noexcept;
  [[nodiscard]] static std::shared_ptr<Clock> SharedInstance() noexcept;

  [[nodiscard]] uint64_t NowMonotonicNs() const noexcept override;
  [[nodiscard]] int64_t NowWallTimeUs() const noexcept override;

  void SleepForUs(uint64_t duration_us) override;
  bool SleepUntilMonotonicNs(uint64_t deadline_ns) override;

  [[nodiscard]] bool IsSimulated() const noexcept override { return false; }

 private:
  alignas(64) mutable std::atomic<uint64_t> last_mono_ns_{0ULL};
};

// Deterministic thread-safe virtual clock for reproducible simulations,
// NTP wall-clock skew testing, and deterministic timer callback dispatch.
class SimulatedClock final : public Clock {
 public:
  static constexpr int64_t kDefaultInitialWallUs = 1'700'000'000'000'000LL;
  static constexpr uint64_t kDefaultInitialMonoNs = 1'000'000'000ULL;

  explicit SimulatedClock(
      int64_t initial_wall_us = kDefaultInitialWallUs,
      uint64_t initial_mono_ns = kDefaultInitialMonoNs) noexcept;

  SimulatedClock(const SimulatedClock&) = delete;
  SimulatedClock& operator=(const SimulatedClock&) = delete;
  ~SimulatedClock() noexcept override;

  [[nodiscard]] uint64_t NowMonotonicNs() const noexcept override {
    return mono_ns_.load(std::memory_order_acquire);
  }

  [[nodiscard]] int64_t NowWallTimeUs() const noexcept override {
    return wall_us_.load(std::memory_order_acquire);
  }

  [[nodiscard]] bool IsSimulated() const noexcept override { return true; }

  // Deterministically advances both monotonic and wall time (preserving
  // sub-microsecond nanosecond remainders across fine-grained AdvanceNs calls),
  // waking eligible sleepers and firing expired timers in (deadline_ns, timer_id)
  // FIFO order outside the internal mutex.
  void AdvanceNs(uint64_t delta_ns);
  void AdvanceUs(uint64_t delta_us);
  void AdvanceMs(uint64_t delta_ms);

  // Advances monotonic/wall time directly to the earliest pending scheduled
  // timer or sleeping waiter deadline. Returns false if no future event exists.
  bool AdvanceToNextEvent();

  // Simulates forward or backward NTP wall-clock jumps while leaving
  // NowMonotonicNs() strictly monotonic and unaffected.
  void SetWallTimeUs(int64_t new_wall_us) noexcept;
  void AdjustWallTimeUs(int64_t delta_us) noexcept;

  void SleepForUs(uint64_t duration_us) override;
  bool SleepUntilMonotonicNs(uint64_t deadline_ns) override;

  // Releases all threads currently blocked in SleepForUs / SleepUntilMonotonicNs
  // and causes subsequent sleeps to return immediately until ResumeWaiters().
  void ShutdownWaiters() noexcept;
  void ResumeWaiters() noexcept;
  [[nodiscard]] bool IsShutdown() const noexcept;

  // Deterministic monotonic timer registration & cancellation.
  // Returns non-zero timer_id (or 0 if `cb` is empty).
  uint64_t ScheduleAtMonotonicNs(uint64_t deadline_ns,
                                 std::function<void()> cb);
  uint64_t ScheduleAfterUs(uint64_t delay_us, std::function<void()> cb);
  bool CancelScheduled(uint64_t timer_id) noexcept;

  // Observability & Diagnostics
  [[nodiscard]] std::size_t PendingTimerCount() const noexcept;
  [[nodiscard]] std::size_t SleepingThreadCount() const noexcept;
  [[nodiscard]] uint32_t SubMicrosecondRemainderNs() const noexcept;
  [[nodiscard]] std::optional<uint64_t> NextWakeupMonotonicNs() const noexcept;

 private:
  struct ScheduledTimer final {
    uint64_t deadline_ns{0ULL};
    uint64_t timer_id{0ULL};
    std::function<void()> callback{};
  };

  struct TimerMinHeapComparator final {
    [[nodiscard]] bool operator()(const ScheduledTimer& lhs,
                                  const ScheduledTimer& rhs) const noexcept {
      if (lhs.deadline_ns != rhs.deadline_ns) {
        return lhs.deadline_ns > rhs.deadline_ns;
      }
      return lhs.timer_id > rhs.timer_id;
    }
  };

  struct WaiterNode final {
    uint64_t deadline_ns{0ULL};
    WaiterNode* prev{nullptr};
    WaiterNode* next{nullptr};
  };

  void StepClockLocked(uint64_t step_ns) noexcept;
  void PruneCancelledHeapTopLocked() noexcept;
  void MaybeCompactTimerHeapLocked() noexcept;
  void LinkWaiterLocked(WaiterNode* node) noexcept;
  void UnlinkWaiterLocked(WaiterNode* node) noexcept;

  alignas(64) std::atomic<uint64_t> mono_ns_;
  alignas(64) std::atomic<int64_t> wall_us_;

  mutable std::mutex mutex_{};
  std::condition_variable cv_{};
  uint32_t sub_us_remainder_ns_{0U};
  uint64_t next_timer_id_{1ULL};
  std::vector<ScheduledTimer> timer_heap_{};
  std::unordered_set<uint64_t> active_timer_ids_{};
  WaiterNode* waiters_head_{nullptr};
  std::size_t sleeping_waiter_count_{0U};
  bool shutdown_waiters_{false};
};

// Lightweight monotonic stopwatch bound to any `Clock` implementation.
class ElapsedTimer final {
 public:
  explicit ElapsedTimer(const Clock* clock = nullptr) noexcept
      : clock_(clock != nullptr ? clock : &SystemClock::Instance()),
        start_ns_(clock_->NowMonotonicNs()) {}

  [[nodiscard]] uint64_t ElapsedNs() const noexcept {
    const uint64_t now = clock_->NowMonotonicNs();
    return (now >= start_ns_) ? (now - start_ns_) : 0ULL;
  }

  [[nodiscard]] uint64_t ElapsedUs() const noexcept {
    return ElapsedNs() / 1'000ULL;
  }

  [[nodiscard]] uint64_t ElapsedMs() const noexcept {
    return ElapsedNs() / 1'000'000ULL;
  }

  uint64_t Restart() noexcept {
    const uint64_t now = clock_->NowMonotonicNs();
    const uint64_t elapsed = (now >= start_ns_) ? (now - start_ns_) : 0ULL;
    start_ns_ = now;
    return elapsed;
  }

 private:
  const Clock* clock_;
  uint64_t start_ns_;
};

}  // namespace aether::common

namespace aether {

using common::Clock;
using common::ElapsedTimer;
using common::SimulatedClock;
using common::SystemClock;

}  // namespace aether
