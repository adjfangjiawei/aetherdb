#pragma once

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "aether/common/clock.h"
#include "aether/common/status.h"

namespace aether::common {

// Metric values are observations, not synchronization fences for database data.
// Cache-line isolation protects adjacent metrics, not writers to the same metric.
class alignas(64) Counter final {
 public:
  constexpr Counter() noexcept = default;
  Counter(const Counter&) = delete;
  Counter& operator=(const Counter&) = delete;
  Counter(Counter&&) = delete;
  Counter& operator=(Counter&&) = delete;

  void Inc() noexcept { Add(1U); }

  // Monotone between resets, including at the end of the unsigned range.
  void Add(uint64_t delta) noexcept {
    if (delta == 0U) {
      return;
    }
    constexpr uint64_t limit = std::numeric_limits<uint64_t>::max();
    uint64_t observed = value_.load(std::memory_order_relaxed);
    while (observed != limit) {
      const uint64_t next = delta > limit - observed ? limit : observed + delta;
      if (value_.compare_exchange_weak(observed, next, std::memory_order_relaxed)) {
        return;
      }
    }
  }

  [[nodiscard]] uint64_t Value() const noexcept {
    return value_.load(std::memory_order_relaxed);
  }

  void Reset() noexcept { value_.store(0U, std::memory_order_relaxed); }

 private:
  std::atomic<uint64_t> value_{0U};
};

class alignas(64) Gauge final {
 public:
  constexpr Gauge() noexcept = default;
  Gauge(const Gauge&) = delete;
  Gauge& operator=(const Gauge&) = delete;
  Gauge(Gauge&&) = delete;
  Gauge& operator=(Gauge&&) = delete;

  void Set(int64_t value) noexcept {
    value_.store(value, std::memory_order_relaxed);
  }

  void Inc() noexcept { Add(1); }
  void Dec() noexcept { Sub(1); }

  // C++20 integral atomic RMWs have defined two's-complement arithmetic.
  // In particular, Sub never forms the signed negation of INT64_MIN.
  void Add(int64_t delta) noexcept {
    value_.fetch_add(delta, std::memory_order_relaxed);
  }

  void Sub(int64_t delta) noexcept {
    value_.fetch_sub(delta, std::memory_order_relaxed);
  }

  [[nodiscard]] int64_t Value() const noexcept {
    return value_.load(std::memory_order_relaxed);
  }

 private:
  std::atomic<int64_t> value_{0};
};

static_assert(alignof(Counter) == 64U && sizeof(Counter) == 64U);
static_assert(alignof(Gauge) == 64U && sizeof(Gauge) == 64U);
static_assert(std::atomic<uint64_t>::is_always_lock_free);
static_assert(std::atomic<int64_t>::is_always_lock_free);

// Detached value: neither the distribution nor the summary borrows storage.
// Copies are independent and moves leave the source in the empty state.
class HistogramSnapshot final {
 public:
  uint64_t count{0U};
  uint64_t min{0U};
  uint64_t max{0U};
  double mean{0.0};

  HistogramSnapshot() noexcept = default;
  HistogramSnapshot(const HistogramSnapshot&) = default;
  HistogramSnapshot& operator=(const HistogramSnapshot& other);
  HistogramSnapshot(HistogramSnapshot&& other) noexcept;
  HistogramSnapshot& operator=(HistogramSnapshot&& other) noexcept;
  ~HistogramSnapshot() noexcept = default;

  void Swap(HistogramSnapshot& other) noexcept;

  // q is a percentage. Interior ranks use the highest equivalent bucket
  // value, clipped to the observed range. NaN selects the minimum.
  [[nodiscard]] uint64_t Percentile(double q) const noexcept;
  [[nodiscard]] uint64_t p50() const noexcept { return Percentile(50.0); }
  [[nodiscard]] uint64_t p90() const noexcept { return Percentile(90.0); }
  [[nodiscard]] uint64_t p95() const noexcept { return Percentile(95.0); }
  [[nodiscard]] uint64_t p99() const noexcept { return Percentile(99.0); }
  [[nodiscard]] uint64_t p999() const noexcept { return Percentile(99.9); }

 private:
  friend class HdrHistogram;

  std::vector<uint64_t> cumulative_{};
  uint64_t max_trackable_value_{0U};
};

// Values 0..127 are exact. Thereafter each doubling uses 64 more bins.
// Recording is allocation-free and lock-free. Snapshot and Reset serialize
// only with other observers of this histogram; writers continue in a temporary
// bank while the old bank drains. Destroy only after all users have stopped.
class alignas(64) HdrHistogram final {
 public:
  static constexpr unsigned kSubBucketBits = 6U;
  static constexpr std::size_t kSubBucketCount = std::size_t{1} << kSubBucketBits;
  static constexpr std::size_t kMaxBucketCount =
      kSubBucketCount * (std::numeric_limits<uint64_t>::digits - kSubBucketBits + 1U);
  static constexpr uint64_t kDefaultMaxTrackableValue = 3'600'000'000ULL;

  // A zero maximum is normalized to one. The capacity never grows or shrinks.
  explicit HdrHistogram(uint64_t max_trackable_value = kDefaultMaxTrackableValue);
  HdrHistogram(const HdrHistogram&) = delete;
  HdrHistogram& operator=(const HdrHistogram&) = delete;
  HdrHistogram(HdrHistogram&&) = delete;
  HdrHistogram& operator=(HdrHistogram&&) = delete;
  ~HdrHistogram() noexcept = default;

  [[nodiscard]] uint64_t MaxTrackableValue() const noexcept {
    return max_trackable_value_;
  }
  [[nodiscard]] std::size_t BucketCount() const noexcept { return bucket_count_; }

  // Clamp before updating *all* statistics. Once the interval count reaches
  // UINT64_MAX, no further sample is admitted until the next reset.
  void Record(uint64_t value) noexcept;

  // Captures allocate a detached CDF and a temporary bank. Use a single
  // snapshot for several percentiles from the same observation boundary.
  [[nodiscard]] Result<HistogramSnapshot> TrySnapshot() const noexcept;
  [[nodiscard]] HistogramSnapshot Snapshot() const;
  [[nodiscard]] uint64_t Percentile(double q) const;
  [[nodiscard]] uint64_t p50() const { return Percentile(50.0); }
  [[nodiscard]] uint64_t p90() const { return Percentile(90.0); }
  [[nodiscard]] uint64_t p95() const { return Percentile(95.0); }
  [[nodiscard]] uint64_t p99() const { return Percentile(99.0); }
  [[nodiscard]] uint64_t p999() const { return Percentile(99.9); }

  // Nonallocating. Concurrent resets may wait for a bounded reset workspace.
  void Reset() noexcept;

 private:
  using Bucket = std::atomic<uint64_t>;

  struct alignas(64) RecordingBank final {
    explicit RecordingBank(Bucket* storage) noexcept : buckets(storage) {}

    void Observe(std::size_t index, uint64_t value) noexcept;
    void MergeFrom(const RecordingBank& retired, std::size_t size) noexcept;
    void Clear(std::size_t size) noexcept;
    void AddSum(uint64_t low, uint64_t high) noexcept;

    Bucket* const buckets;
    Bucket sum_low{0U};
    Bucket sum_high{0U};
    Bucket minimum{std::numeric_limits<uint64_t>::max()};
    Bucket maximum{0U};
  };

  [[nodiscard]] static constexpr std::size_t BucketIndex(uint64_t value) noexcept {
    constexpr uint64_t exact_mask = (uint64_t{2} << kSubBucketBits) - 1U;
    const unsigned shift = static_cast<unsigned>(std::bit_width(value | exact_mask)) -
                           (kSubBucketBits + 1U);
    return (static_cast<std::size_t>(shift) << kSubBucketBits) +
           static_cast<std::size_t>(value >> shift);
  }

  // Caller holds cold_guard_. A null destination discards the old interval.
  // Transfer always restores the resident route before returning, even if
  // checking the frozen distribution discovers inconsistent statistics.
  [[nodiscard]] bool Transfer(RecordingBank& scratch,
                              HistogramSnapshot* destination) const noexcept;
  [[nodiscard]] bool CaptureFrozen(HistogramSnapshot& destination) const noexcept;

  const uint64_t max_trackable_value_;
  const std::size_t bucket_count_;
  std::unique_ptr<Bucket[]> resident_storage_;
  mutable RecordingBank* transient_{nullptr};
  mutable std::atomic_flag cold_guard_ = ATOMIC_FLAG_INIT;

  // Gate bits: resident pins [0,31), transient pins [31,62), interval
  // selector [62], active bank [63]. Only atomic RMWs modify the gate.
  alignas(64) mutable std::atomic<uint64_t> gate_{0U};
  mutable std::atomic<uint64_t> total_count_[2]{};
  mutable RecordingBank resident_;
};

static_assert(alignof(HdrHistogram) == 64U);
static_assert(HdrHistogram::kMaxBucketCount == 3776U);
static_assert(HdrHistogram::kMaxBucketCount * sizeof(std::atomic<uint64_t>) <
              32U * 1024U);

// The histogram and optional injected clock are borrowed for the whole scope.
// A null histogram disables timing. A scope spanning a reset is attributed
// to the interval active at destruction, including during stack unwinding.
class ScopedLatencyTimer final {
 public:
  explicit ScopedLatencyTimer(HdrHistogram* histogram,
                              const Clock* clock = nullptr) noexcept;
  explicit ScopedLatencyTimer(HdrHistogram& histogram,
                              const Clock* clock = nullptr) noexcept
      : ScopedLatencyTimer(&histogram, clock) {}
  ScopedLatencyTimer(HdrHistogram* histogram, const Clock& clock) noexcept
      : ScopedLatencyTimer(histogram, &clock) {}
  ScopedLatencyTimer(HdrHistogram& histogram, const Clock& clock) noexcept
      : ScopedLatencyTimer(&histogram, &clock) {}

  ScopedLatencyTimer(const ScopedLatencyTimer&) = delete;
  ScopedLatencyTimer& operator=(const ScopedLatencyTimer&) = delete;
  ScopedLatencyTimer(ScopedLatencyTimer&&) = delete;
  ScopedLatencyTimer& operator=(ScopedLatencyTimer&&) = delete;
  ~ScopedLatencyTimer() noexcept;

 private:
  HdrHistogram* histogram_;
  std::optional<ElapsedTimer> elapsed_{};
};

// An append-only, per-engine directory. Cache the returned pointers on hot
// paths. They survive registration and ResetAll, but not registry destruction.
// Stop users (including timers and reporters) before destroying the registry.
// Use bounded-cardinality names: no registered metric is silently evicted.
class MetricsRegistry final {
 public:
  MetricsRegistry() noexcept = default;
  MetricsRegistry(const MetricsRegistry&) = delete;
  MetricsRegistry& operator=(const MetricsRegistry&) = delete;
  MetricsRegistry(MetricsRegistry&&) = delete;
  MetricsRegistry& operator=(MetricsRegistry&&) = delete;
  ~MetricsRegistry() noexcept;

  [[nodiscard]] static MetricsRegistry& Global() noexcept;

  // First publication owns the UTF-8 name, help and configuration. Retrieval
  // never changes them. A name cannot be shared by different metric types.
  [[nodiscard]] Result<Counter*> TryGetOrCreateCounter(
      std::string_view name, std::string_view help = "") noexcept;
  [[nodiscard]] Result<Gauge*> TryGetOrCreateGauge(
      std::string_view name, std::string_view help = "") noexcept;
  [[nodiscard]] Result<HdrHistogram*> TryGetOrCreateHistogram(
      std::string_view name, std::string_view help = "",
      uint64_t max_value = HdrHistogram::kDefaultMaxTrackableValue) noexcept;

  // Convenience forms return nullptr on failure; checked forms retain the cause.
  [[nodiscard]] Counter* GetOrCreateCounter(
      std::string_view name, std::string_view help = "") noexcept;
  [[nodiscard]] Gauge* GetOrCreateGauge(
      std::string_view name, std::string_view help = "") noexcept;
  [[nodiscard]] HdrHistogram* GetOrCreateHistogram(
      std::string_view name, std::string_view help = "",
      uint64_t max_value = HdrHistogram::kDefaultMaxTrackableValue) noexcept;

  // Membership is captured once, then each metric is observed independently.
  // Exports never write to a stream. The allocating convenience forms throw
  // on failure rather than returning a partial or fabricated empty report.
  [[nodiscard]] Result<std::string> TryExportJson() const noexcept;
  [[nodiscard]] Result<std::string> TryExportText() const noexcept;
  [[nodiscard]] std::string ExportJson() const;
  [[nodiscard]] std::string ExportText() const;

  // Stable membership cut, individual metric reset boundaries, no allocation.
  void ResetAll() noexcept;

 private:
  struct Directory;
  enum class ReportFormat : uint8_t { kJson, kText };

  template <typename T, typename... Args>
  [[nodiscard]] Result<T*> Register(std::string_view name, std::string_view help,
                                    Args... args) noexcept;
  [[nodiscard]] Result<std::string> TryExport(ReportFormat format) const noexcept;

  std::atomic<Directory*> directory_{nullptr};
};

}  // namespace aether::common

namespace aether {

using common::Counter;
using common::Gauge;
using common::HdrHistogram;
using common::HistogramSnapshot;
using common::MetricsRegistry;
using common::ScopedLatencyTimer;

}  // namespace aether
