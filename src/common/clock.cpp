#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "aether/common/clock.h"

#include <time.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <limits>
#include <utility>

namespace aether::common {
namespace {

constexpr uint64_t kNsPerUs = 1'000ULL;
constexpr uint64_t kNsPerMs = 1'000'000ULL;
constexpr uint64_t kNsPerSec = 1'000'000'000ULL;
constexpr uint64_t kUsPerMs = 1'000ULL;
constexpr int64_t kUsPerSecSigned = 1'000'000LL;

[[nodiscard]] constexpr uint64_t SaturatingMulU64(uint64_t a,
                                                  uint64_t b) noexcept {
  if (a == 0ULL || b == 0ULL) {
    return 0ULL;
  }
  if (a > std::numeric_limits<uint64_t>::max() / b) {
    return std::numeric_limits<uint64_t>::max();
  }
  return a * b;
}

[[nodiscard]] constexpr uint64_t SaturatingAddU64(uint64_t a,
                                                  uint64_t b) noexcept {
  if (a > std::numeric_limits<uint64_t>::max() - b) {
    return std::numeric_limits<uint64_t>::max();
  }
  return a + b;
}

[[nodiscard]] constexpr int64_t SaturatingAddWallUs(int64_t base_us,
                                                    uint64_t add_us) noexcept {
  __extension__ using Int128Local = __int128;
  const Int128Local sum =
      static_cast<Int128Local>(base_us) + static_cast<Int128Local>(add_us);
  if (sum >= static_cast<Int128Local>(std::numeric_limits<int64_t>::max())) {
    return std::numeric_limits<int64_t>::max();
  }
  return static_cast<int64_t>(sum);
}

[[nodiscard]] constexpr int64_t SaturatingSignedAdjustWallUs(
    int64_t base_us, int64_t delta_us) noexcept {
  __extension__ using Int128Local = __int128;
  const Int128Local sum =
      static_cast<Int128Local>(base_us) + static_cast<Int128Local>(delta_us);
  if (sum >= static_cast<Int128Local>(std::numeric_limits<int64_t>::max())) {
    return std::numeric_limits<int64_t>::max();
  }
  if (sum <= static_cast<Int128Local>(std::numeric_limits<int64_t>::min())) {
    return std::numeric_limits<int64_t>::min();
  }
  return static_cast<int64_t>(sum);
}

// =============================================================================
// Compile-Time Consteval Verification of Remainder & Wall-Time Arithmetic
// =============================================================================
consteval bool VerifyClockArithmeticInvariants() noexcept {
  // 1. 1000 x 1 ns steps must accumulate to exact 1 us with 0 remainder (C1)
  uint32_t rem = 0U;
  int64_t wall = -86'400'000'000LL;  // Pre-1970 negative wall time (E4)
  for (int i = 0; i < 1000; ++i) {
    const uint64_t total_sub = static_cast<uint64_t>(rem) + 1ULL;
    const uint64_t d_us = total_sub / 1000ULL;
    rem = static_cast<uint32_t>(total_sub % 1000ULL);
    wall = SaturatingAddWallUs(wall, d_us);
  }
  if (rem != 0U || wall != -86'399'999'999LL) {
    return false;
  }

  // 2. Saturating bounds
  if (SaturatingAddU64(std::numeric_limits<uint64_t>::max() - 5ULL, 10ULL) !=
      std::numeric_limits<uint64_t>::max()) {
    return false;
  }
  if (SaturatingSignedAdjustWallUs(std::numeric_limits<int64_t>::min(), -5LL) !=
      std::numeric_limits<int64_t>::min()) {
    return false;
  }
  return true;
}

static_assert(VerifyClockArithmeticInvariants(),
              "Clock compile-time remainder & saturation arithmetic check failed");

}  // namespace

// =============================================================================
// Clock Base Helpers
// =============================================================================

void Clock::SleepForMs(uint64_t duration_ms) {
  SleepForUs(SaturatingMulU64(duration_ms, kUsPerMs));
}

bool Clock::SleepUntilMonotonicNs(uint64_t deadline_ns) {
  const uint64_t now = NowMonotonicNs();
  if (deadline_ns <= now) {
    return true;
  }
  const uint64_t delta_ns = deadline_ns - now;
  const uint64_t delta_us = (delta_ns + (kNsPerUs - 1ULL)) / kNsPerUs;
  SleepForUs(delta_us);
  return true;
}

// =============================================================================
// SystemClock Implementation
// =============================================================================

SystemClock& SystemClock::Instance() noexcept {
  static SystemClock kInstance;
  return kInstance;
}

std::shared_ptr<Clock> SystemClock::SharedInstance() noexcept {
  // Aliasing constructor with empty control block: zero heap allocation,
  // zero atomic refcount contention, and safe across static teardown.
  return std::shared_ptr<Clock>(std::shared_ptr<Clock>{}, &Instance());
}

uint64_t SystemClock::NowMonotonicNs() const noexcept {
  struct timespec ts {};
  uint64_t observed = 0ULL;
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0) [[likely]] {
    observed = SaturatingAddU64(
        SaturatingMulU64(static_cast<uint64_t>(ts.tv_sec), kNsPerSec),
        static_cast<uint64_t>(ts.tv_nsec));
  }

  uint64_t prev = last_mono_ns_.load(std::memory_order_relaxed);
  while (observed > prev) {
    if (last_mono_ns_.compare_exchange_weak(
            prev,
            observed,
            std::memory_order_release,
            std::memory_order_relaxed)) {
      return observed;
    }
  }
  return prev;
}

int64_t SystemClock::NowWallTimeUs() const noexcept {
  struct timespec ts {};
  if (::clock_gettime(CLOCK_REALTIME, &ts) != 0) [[unlikely]] {
    return 0LL;
  }
  __extension__ using Int128Local = __int128;
  const Int128Local total_us =
      static_cast<Int128Local>(ts.tv_sec) *
          static_cast<Int128Local>(kUsPerSecSigned) +
      static_cast<Int128Local>(ts.tv_nsec / 1000L);
  if (total_us > static_cast<Int128Local>(std::numeric_limits<int64_t>::max()))
      [[unlikely]] {
    return std::numeric_limits<int64_t>::max();
  }
  if (total_us < static_cast<Int128Local>(std::numeric_limits<int64_t>::min()))
      [[unlikely]] {
    return std::numeric_limits<int64_t>::min();
  }
  return static_cast<int64_t>(total_us);
}

bool SystemClock::SleepUntilMonotonicNs(uint64_t deadline_ns) {
  struct timespec now_ts {};
  if (::clock_gettime(CLOCK_MONOTONIC, &now_ts) == 0 && now_ts.tv_sec >= 0) {
    const uint64_t raw_now = SaturatingAddU64(
        SaturatingMulU64(static_cast<uint64_t>(now_ts.tv_sec), kNsPerSec),
        static_cast<uint64_t>(now_ts.tv_nsec));
    if (deadline_ns <= raw_now) {
      return true;
    }
  }

  constexpr uint64_t kMaxTimeTSeconds =
      static_cast<uint64_t>(std::numeric_limits<time_t>::max());
  const uint64_t sec_part = deadline_ns / kNsPerSec;
  const uint64_t nsec_part = deadline_ns % kNsPerSec;

  if (sec_part <= kMaxTimeTSeconds) [[likely]] {
    struct timespec target {};
    target.tv_sec = static_cast<time_t>(sec_part);
    target.tv_nsec = static_cast<long>(nsec_part);

    for (;;) {
      const int rc =
          ::clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &target, nullptr);
      if (rc == 0) {
        return true;
      }
      if (rc == EINTR) {
        continue;
      }
      break;
    }
  }

  // Fallback relative nanosleep loop if TIMER_ABSTIME is unsupported or clamped.
  for (;;) {
    const uint64_t cur = NowMonotonicNs();
    if (deadline_ns <= cur) {
      return true;
    }
    const uint64_t rem_ns = deadline_ns - cur;
    const uint64_t sleep_sec = std::min<uint64_t>(rem_ns / kNsPerSec, 3600ULL);
    const uint64_t sleep_nsec =
        (sleep_sec == 3600ULL) ? 0ULL : (rem_ns % kNsPerSec);

    struct timespec req {
      static_cast<time_t>(sleep_sec), static_cast<long>(sleep_nsec)
    };
    struct timespec rem {};
    while (::nanosleep(&req, &rem) != 0 && errno == EINTR) {
      req = rem;
    }
    if (sleep_sec < 3600ULL) {
      return true;
    }
  }
}

void SystemClock::SleepForUs(uint64_t duration_us) {
  if (duration_us == 0ULL) {
    return;
  }
  const uint64_t add_ns = SaturatingMulU64(duration_us, kNsPerUs);
  const uint64_t deadline = SaturatingAddU64(NowMonotonicNs(), add_ns);
  (void)SleepUntilMonotonicNs(deadline);
}

// =============================================================================
// SimulatedClock Implementation
// =============================================================================

SimulatedClock::SimulatedClock(int64_t initial_wall_us,
                               uint64_t initial_mono_ns) noexcept
    : mono_ns_(initial_mono_ns), wall_us_(initial_wall_us) {}

SimulatedClock::~SimulatedClock() noexcept { ShutdownWaiters(); }

void SimulatedClock::StepClockLocked(uint64_t step_ns) noexcept {
  if (step_ns == 0ULL) {
    return;
  }
  const uint64_t old_mono = mono_ns_.load(std::memory_order_relaxed);
  const uint64_t new_mono = SaturatingAddU64(old_mono, step_ns);
  const uint64_t actual_step_ns = new_mono - old_mono;

  __extension__ const unsigned __int128 total_sub_ns =
      static_cast<unsigned __int128>(sub_us_remainder_ns_) +
      static_cast<unsigned __int128>(actual_step_ns);
  const auto delta_wall_us = static_cast<uint64_t>(total_sub_ns / kNsPerUs);
  sub_us_remainder_ns_ = static_cast<uint32_t>(total_sub_ns % kNsPerUs);

  if (delta_wall_us > 0ULL) {
    const int64_t old_wall = wall_us_.load(std::memory_order_relaxed);
    wall_us_.store(SaturatingAddWallUs(old_wall, delta_wall_us),
                   std::memory_order_release);
  }
  mono_ns_.store(new_mono, std::memory_order_release);
}

void SimulatedClock::PruneCancelledHeapTopLocked() noexcept {
  while (!timer_heap_.empty() &&
         active_timer_ids_.find(timer_heap_.front().timer_id) ==
             active_timer_ids_.end()) {
    std::pop_heap(timer_heap_.begin(),
                  timer_heap_.end(),
                  TimerMinHeapComparator{});
    timer_heap_.pop_back();
  }
}

void SimulatedClock::MaybeCompactTimerHeapLocked() noexcept {
  const std::size_t live = active_timer_ids_.size();
  if (timer_heap_.size() <= std::max<std::size_t>(64U, live * 2U)) {
    return;
  }
  std::erase_if(timer_heap_, [this](const ScheduledTimer& entry) {
    return active_timer_ids_.find(entry.timer_id) == active_timer_ids_.end();
  });
  std::make_heap(timer_heap_.begin(),
                 timer_heap_.end(),
                 TimerMinHeapComparator{});
}

void SimulatedClock::LinkWaiterLocked(WaiterNode* node) noexcept {
  node->prev = nullptr;
  node->next = waiters_head_;
  if (waiters_head_ != nullptr) {
    waiters_head_->prev = node;
  }
  waiters_head_ = node;
  ++sleeping_waiter_count_;
}

void SimulatedClock::UnlinkWaiterLocked(WaiterNode* node) noexcept {
  if (node->prev != nullptr) {
    node->prev->next = node->next;
  } else {
    waiters_head_ = node->next;
  }
  if (node->next != nullptr) {
    node->next->prev = node->prev;
  }
  node->prev = nullptr;
  node->next = nullptr;
  --sleeping_waiter_count_;
}

void SimulatedClock::AdvanceNs(uint64_t delta_ns) {
  std::unique_lock<std::mutex> lock(mutex_);
  const uint64_t start_mono = mono_ns_.load(std::memory_order_relaxed);
  const uint64_t target_mono = SaturatingAddU64(start_mono, delta_ns);

  for (;;) {
    PruneCancelledHeapTopLocked();
    const uint64_t cur_mono = mono_ns_.load(std::memory_order_relaxed);
    const uint64_t effective_target = std::max(cur_mono, target_mono);

    if (!timer_heap_.empty() &&
        timer_heap_.front().deadline_ns <= effective_target) {
      std::pop_heap(timer_heap_.begin(),
                    timer_heap_.end(),
                    TimerMinHeapComparator{});
      ScheduledTimer fired = std::move(timer_heap_.back());
      timer_heap_.pop_back();
      active_timer_ids_.erase(fired.timer_id);

      if (fired.deadline_ns > cur_mono) {
        StepClockLocked(fired.deadline_ns - cur_mono);
        if (sleeping_waiter_count_ > 0U) {
          cv_.notify_all();
        }
      }

      lock.unlock();
      if (fired.callback) {
        fired.callback();
      }
      lock.lock();
      continue;
    }

    if (effective_target > cur_mono) {
      StepClockLocked(effective_target - cur_mono);
    }
    if (sleeping_waiter_count_ > 0U) {
      cv_.notify_all();
    }
    break;
  }
}

void SimulatedClock::AdvanceUs(uint64_t delta_us) {
  AdvanceNs(SaturatingMulU64(delta_us, kNsPerUs));
}

void SimulatedClock::AdvanceMs(uint64_t delta_ms) {
  AdvanceNs(SaturatingMulU64(delta_ms, kNsPerMs));
}

bool SimulatedClock::AdvanceToNextEvent() {
  uint64_t delta = 0ULL;
  bool has_event = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    PruneCancelledHeapTopLocked();
    const uint64_t cur_mono = mono_ns_.load(std::memory_order_relaxed);

    uint64_t earliest = std::numeric_limits<uint64_t>::max();
    if (!timer_heap_.empty()) {
      earliest = std::min(earliest, timer_heap_.front().deadline_ns);
      has_event = true;
    }
    for (const WaiterNode* w = waiters_head_; w != nullptr; w = w->next) {
      earliest = std::min(earliest, w->deadline_ns);
      has_event = true;
    }
    if (!has_event) {
      return false;
    }
    delta = (earliest > cur_mono) ? (earliest - cur_mono) : 0ULL;
  }

  AdvanceNs(delta);
  return true;
}

void SimulatedClock::SetWallTimeUs(int64_t new_wall_us) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  sub_us_remainder_ns_ = 0U;
  wall_us_.store(new_wall_us, std::memory_order_release);
}

void SimulatedClock::AdjustWallTimeUs(int64_t delta_us) noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  const int64_t cur = wall_us_.load(std::memory_order_relaxed);
  wall_us_.store(SaturatingSignedAdjustWallUs(cur, delta_us),
                 std::memory_order_release);
}

bool SimulatedClock::SleepUntilMonotonicNs(uint64_t deadline_ns) {
  if (NowMonotonicNs() >= deadline_ns) {
    return true;
  }

  std::unique_lock<std::mutex> lock(mutex_);
  if (mono_ns_.load(std::memory_order_relaxed) >= deadline_ns) {
    return true;
  }
  if (shutdown_waiters_) {
    return false;
  }

  WaiterNode waiter{deadline_ns, nullptr, nullptr};
  LinkWaiterLocked(&waiter);

  struct ScopedUnlink final {
    SimulatedClock* self;
    WaiterNode* node;
    ~ScopedUnlink() noexcept { self->UnlinkWaiterLocked(node); }
  } guard{this, &waiter};

  cv_.wait(lock, [this, deadline_ns]() noexcept {
    return shutdown_waiters_ ||
           mono_ns_.load(std::memory_order_relaxed) >= deadline_ns;
  });

  return mono_ns_.load(std::memory_order_relaxed) >= deadline_ns;
}

void SimulatedClock::SleepForUs(uint64_t duration_us) {
  if (duration_us == 0ULL) {
    return;
  }
  const uint64_t add_ns = SaturatingMulU64(duration_us, kNsPerUs);
  const uint64_t deadline = SaturatingAddU64(NowMonotonicNs(), add_ns);
  (void)SleepUntilMonotonicNs(deadline);
}

void SimulatedClock::ShutdownWaiters() noexcept {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    shutdown_waiters_ = true;
  }
  cv_.notify_all();
}

void SimulatedClock::ResumeWaiters() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  shutdown_waiters_ = false;
}

bool SimulatedClock::IsShutdown() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return shutdown_waiters_;
}

uint64_t SimulatedClock::ScheduleAtMonotonicNs(uint64_t deadline_ns,
                                               std::function<void()> cb) {
  if (!cb) {
    return 0ULL;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  const uint64_t id = next_timer_id_++;
  active_timer_ids_.insert(id);
  timer_heap_.push_back(ScheduledTimer{deadline_ns, id, std::move(cb)});
  std::push_heap(timer_heap_.begin(),
                 timer_heap_.end(),
                 TimerMinHeapComparator{});
  return id;
}

uint64_t SimulatedClock::ScheduleAfterUs(uint64_t delay_us,
                                         std::function<void()> cb) {
  const uint64_t now = NowMonotonicNs();
  const uint64_t deadline =
      SaturatingAddU64(now, SaturatingMulU64(delay_us, kNsPerUs));
  return ScheduleAtMonotonicNs(deadline, std::move(cb));
}

bool SimulatedClock::CancelScheduled(uint64_t timer_id) noexcept {
  if (timer_id == 0ULL) {
    return false;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (active_timer_ids_.erase(timer_id) == 0U) {
    return false;
  }
  PruneCancelledHeapTopLocked();
  MaybeCompactTimerHeapLocked();
  return true;
}

std::size_t SimulatedClock::PendingTimerCount() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return active_timer_ids_.size();
}

std::size_t SimulatedClock::SleepingThreadCount() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return sleeping_waiter_count_;
}

uint32_t SimulatedClock::SubMicrosecondRemainderNs() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return sub_us_remainder_ns_;
}

std::optional<uint64_t> SimulatedClock::NextWakeupMonotonicNs() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  uint64_t earliest = std::numeric_limits<uint64_t>::max();
  bool found = false;

  for (const ScheduledTimer& t : timer_heap_) {
    if (active_timer_ids_.find(t.timer_id) != active_timer_ids_.end()) {
      earliest = std::min(earliest, t.deadline_ns);
      found = true;
    }
  }
  for (const WaiterNode* w = waiters_head_; w != nullptr; w = w->next) {
    earliest = std::min(earliest, w->deadline_ns);
    found = true;
  }

  return found ? std::optional<uint64_t>{earliest} : std::nullopt;
}

}  // namespace aether::common
