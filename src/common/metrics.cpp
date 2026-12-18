#include "aether/common/metrics.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <compare>
#include <functional>
#include <map>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <span>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <type_traits>
#include <utility>
#include <variant>

namespace aether::common {
namespace {

constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();
constexpr uint64_t kLow32 = (uint64_t{1} << 32U) - 1U;

constexpr uint64_t BucketUpperBound(std::size_t index) noexcept {
  constexpr std::size_t width = HdrHistogram::kSubBucketCount;
  if (index < 2U * width) {
    return index;
  }
  const auto shift = (index >> HdrHistogram::kSubBucketBits) - 1U;
  const uint64_t significand = width + (index & (width - 1U));
  return (significand << shift) | ((uint64_t{1} << shift) - 1U);
}

static_assert(BucketUpperBound(HdrHistogram::kMaxBucketCount - 1U) == kMaxU64);
static_assert(std::numeric_limits<double>::is_iec559 &&
              std::numeric_limits<double>::digits == 53 &&
              sizeof(double) == sizeof(uint64_t));

// Two-word products are used only on the observation path, never as atomics.
struct WideValue final {
  uint64_t high;
  uint64_t low;

  constexpr auto operator<=>(const WideValue&) const noexcept = default;
};

constexpr WideValue MultiplyWide(uint64_t lhs, uint64_t rhs) noexcept {
  const uint64_t a = lhs >> 32U;
  const uint64_t b = lhs & kLow32;
  const uint64_t c = rhs >> 32U;
  const uint64_t d = rhs & kLow32;
  const uint64_t bd = b * d;
  const uint64_t ad = a * d;
  const uint64_t bc = b * c;
  const uint64_t middle = (bd >> 32U) + (ad & kLow32) + (bc & kLow32);
  return {a * c + (ad >> 32U) + (bc >> 32U) + (middle >> 32U),
          (middle << 32U) | (bd & kLow32)};
}

// Only used with 0 < numerator <= denominator <= 1000.
constexpr uint64_t RationalRank(uint64_t count, uint64_t numerator,
                                uint64_t denominator) noexcept {
  const uint64_t remainder = (count % denominator) * numerator;
  return (count / denominator) * numerator +
         (remainder + denominator - 1U) / denominator;
}

// For 0 < q < 100, write binary64 q as m / 2^s. The product count*m
// occupies at most 117 bits. Subtract BEFORE shifting, so exact integer
// boundaries and subnormal percentages need no floating-point rounding.
uint64_t BinaryRank(uint64_t count, double q) noexcept {
  const uint64_t bits = std::bit_cast<uint64_t>(q);
  const unsigned exponent = static_cast<unsigned>((bits >> 52U) & 0x7ffU);
  const unsigned shift = 1075U - exponent;
  if (shift >= 117U) {
    return 1U;
  }

  constexpr uint64_t implicit = uint64_t{1} << 52U;
  const uint64_t mantissa = (bits & (implicit - 1U)) | implicit;
  WideValue product = MultiplyWide(count, mantissa);
  if (product.low == 0U) {
    --product.high;
  }
  --product.low;

  // ceil(count*q/100) = 1 + floor(((count*m - 1) >> s) / 100).
  // Here 46 <= shift <= 116, and the shifted high word is less than 100.
  if (shift >= 64U) {
    return 1U + (product.high >> (shift - 64U)) / 100U;
  }
  const uint64_t high = product.high >> shift;
  const uint64_t low = (product.low >> shift) | (product.high << (64U - shift));
  if (high == 0U) {
    return 1U + low / 100U;
  }
  const uint64_t upper = (high << 32U) | (low >> 32U);
  const uint64_t lower = ((upper % 100U) << 32U) | (low & kLow32);
  return 1U + ((upper / 100U) << 32U) + lower / 100U;
}

uint64_t NearestRank(uint64_t count, double q) noexcept {
  // In particular, 99.9 as binary64 is slightly greater than 999/10.
  // The public named percentiles have their exact decimal interpretation.
  if (q == 50.0) {
    return RationalRank(count, 1U, 2U);
  }
  if (q == 90.0) {
    return RationalRank(count, 9U, 10U);
  }
  if (q == 95.0) {
    return RationalRank(count, 19U, 20U);
  }
  if (q == 99.0) {
    return RationalRank(count, 99U, 100U);
  }
  if (q == 99.9) {
    return RationalRank(count, 999U, 1000U);
  }
  return BinaryRank(count, q);
}

template <typename T>
T UnwrapObservation(Result<T>&& result) {
  if (result.ok()) {
    return std::move(result).value();
  }
  const Status& failure = result.status();
  if (failure.IsOutOfMemory()) {
    throw std::bad_alloc();
  }
  if (failure.IsOutOfRange()) {
    throw std::length_error(failure.ToString());
  }
  throw std::runtime_error(failure.ToString());
}

}  // namespace

HistogramSnapshot& HistogramSnapshot::operator=(const HistogramSnapshot& other) {
  if (this != &other) {
    HistogramSnapshot copy(other);
    Swap(copy);
  }
  return *this;
}

HistogramSnapshot::HistogramSnapshot(HistogramSnapshot&& other) noexcept {
  Swap(other);
}

HistogramSnapshot& HistogramSnapshot::operator=(HistogramSnapshot&& other) noexcept {
  if (this != &other) {
    HistogramSnapshot moved(std::move(other));
    Swap(moved);
  }
  return *this;
}

void HistogramSnapshot::Swap(HistogramSnapshot& other) noexcept {
  std::swap(count, other.count);
  std::swap(min, other.min);
  std::swap(max, other.max);
  std::swap(mean, other.mean);
  cumulative_.swap(other.cumulative_);
  std::swap(max_trackable_value_, other.max_trackable_value_);
}

uint64_t HistogramSnapshot::Percentile(double q) const noexcept {
  if (count == 0U || cumulative_.empty() || min > max ||
      max > max_trackable_value_ || cumulative_.back() == 0U) {
    return 0U;
  }
  if (std::isnan(q) || q <= 0.0 || min == max) {
    return min;
  }
  if (q >= 100.0) {
    return max;
  }
  const uint64_t population = cumulative_.back();
  const uint64_t rank = std::clamp(NearestRank(population, q), uint64_t{1}, population);
  const auto it = std::lower_bound(cumulative_.begin(), cumulative_.end(), rank);
  if (it == cumulative_.end()) [[unlikely]] {
    return max;
  }
  const auto index = static_cast<std::size_t>(it - cumulative_.begin());
  return std::clamp(BucketUpperBound(index), min, max);
}

namespace {

using AtomicWord = std::atomic<uint64_t>;

constexpr uint64_t kResidentPin = 1U;
constexpr uint64_t kTransientPin = uint64_t{1} << 31U;
constexpr uint64_t kResidentPins = kTransientPin - 1U;
constexpr uint64_t kTransientPins = kResidentPins << 31U;
constexpr uint64_t kIntervalBit = uint64_t{1} << 62U;
constexpr uint64_t kTransientBit = uint64_t{1} << 63U;
static_assert((kResidentPins | kTransientPins | kIntervalBit | kTransientBit) == kMaxU64);

bool ReserveObservation(AtomicWord& count) noexcept {
  uint64_t current = count.load(std::memory_order_relaxed);
  while (current != kMaxU64) {
    if (count.compare_exchange_weak(current, current + 1U, std::memory_order_relaxed)) {
      return true;
    }
  }
  return false;
}

template <typename Improves>
void UpdateExtreme(AtomicWord& extreme, uint64_t candidate, Improves improves) noexcept {
  uint64_t observed = extreme.load(std::memory_order_relaxed);
  while (improves(candidate, observed)) {
    if (extreme.compare_exchange_weak(observed, candidate, std::memory_order_relaxed)) {
      return;
    }
  }
}

// Observer-only guard. No recording thread waits, notifies, or takes this guard.
class ColdGuard final {
 public:
  explicit ColdGuard(std::atomic_flag& busy) noexcept : busy_(busy) {
    while (busy_.test_and_set(std::memory_order_acquire)) {
      busy_.wait(true, std::memory_order_relaxed);
    }
  }

  ColdGuard(const ColdGuard&) = delete;
  ColdGuard& operator=(const ColdGuard&) = delete;

  ~ColdGuard() noexcept {
    busy_.clear(std::memory_order_release);
    busy_.notify_one();
  }

 private:
  std::atomic_flag& busy_;
};

// No new pin can join the retired population. Do not put a notification on
// every Record: poll briefly, then let a preempted writer run to completion.
void DrainRetired(const AtomicWord& gate, uint64_t retired_mask) noexcept {
  constexpr unsigned kSpinLimit = 64U;
  for (unsigned spin = 0U; spin < kSpinLimit; ++spin) {
    if ((gate.load(std::memory_order_acquire) & retired_mask) == 0U) {
      return;
    }
  }
  do {
    std::this_thread::yield();
  } while ((gate.load(std::memory_order_acquire) & retired_mask) != 0U);
}

// Only Reset needs guaranteed, nonallocating scratch. The four arrays are
// shared across all registries, never placed on a recording or worker stack.
// Each lease has its own short-lived RecordingBank aggregate on the observer.
struct alignas(64) ResetWorkspace final {
  std::array<AtomicWord, HdrHistogram::kMaxBucketCount> buckets{};
};

constexpr unsigned kWorkspaceCount = 4U;
constinit std::array<ResetWorkspace, kWorkspaceCount> reset_workspaces{};
alignas(64) constinit std::atomic<unsigned> available_workspaces{
    (1U << kWorkspaceCount) - 1U};

class ResetLease final {
 public:
  ResetLease() noexcept {
    unsigned mask = available_workspaces.load(std::memory_order_relaxed);
    for (;;) {
      if (mask == 0U) {
        available_workspaces.wait(0U, std::memory_order_relaxed);
        mask = available_workspaces.load(std::memory_order_relaxed);
        continue;
      }
      const unsigned bit = mask & (0U - mask);
      if (available_workspaces.compare_exchange_weak(
              mask, mask ^ bit, std::memory_order_acquire, std::memory_order_relaxed)) {
        bit_ = bit;
        return;
      }
    }
  }

  ResetLease(const ResetLease&) = delete;
  ResetLease& operator=(const ResetLease&) = delete;

  [[nodiscard]] AtomicWord* Buckets() const noexcept {
    return reset_workspaces[std::countr_zero(bit_)].buckets.data();
  }

  ~ResetLease() noexcept {
    available_workspaces.fetch_or(bit_, std::memory_order_release);
    available_workspaces.notify_one();
  }

 private:
  unsigned bit_{0U};
};

}  // namespace

void HdrHistogram::RecordingBank::AddSum(uint64_t low, uint64_t high) noexcept {
  // Every low-word addition has a unique predecessor, including when merging
  // a retired bank concurrently with new recordings in the resident bank.
  if (low != 0U) {
    const uint64_t previous = sum_low.fetch_add(low, std::memory_order_relaxed);
    high += static_cast<uint64_t>(previous > kMaxU64 - low);
  }
  if (high != 0U) {
    sum_high.fetch_add(high, std::memory_order_relaxed);
  }
}

void HdrHistogram::RecordingBank::Observe(std::size_t index, uint64_t value) noexcept {
  buckets[index].fetch_add(1U, std::memory_order_relaxed);
  AddSum(value, 0U);
  UpdateExtreme(minimum, value, std::less<uint64_t>{});
  UpdateExtreme(maximum, value, std::greater<uint64_t>{});
}

void HdrHistogram::RecordingBank::MergeFrom(const RecordingBank& retired,
                                            std::size_t size) noexcept {
  const uint64_t low = retired.minimum.load(std::memory_order_relaxed);
  const uint64_t high = retired.maximum.load(std::memory_order_relaxed);
  if (low > high) {
    return;
  }
  for (std::size_t i = 0U; i < size; ++i) {
    const uint64_t frequency = retired.buckets[i].load(std::memory_order_relaxed);
    if (frequency != 0U) {
      buckets[i].fetch_add(frequency, std::memory_order_relaxed);
    }
  }
  AddSum(retired.sum_low.load(std::memory_order_relaxed),
         retired.sum_high.load(std::memory_order_relaxed));
  UpdateExtreme(minimum, low, std::less<uint64_t>{});
  UpdateExtreme(maximum, high, std::greater<uint64_t>{});
}

void HdrHistogram::RecordingBank::Clear(std::size_t size) noexcept {
  for (std::size_t i = 0U; i < size; ++i) {
    buckets[i].store(0U, std::memory_order_relaxed);
  }
  sum_low.store(0U, std::memory_order_relaxed);
  sum_high.store(0U, std::memory_order_relaxed);
  minimum.store(kMaxU64, std::memory_order_relaxed);
  maximum.store(0U, std::memory_order_relaxed);
}

HdrHistogram::HdrHistogram(uint64_t max_trackable_value)
    : max_trackable_value_(std::max(uint64_t{1}, max_trackable_value)),
      bucket_count_(BucketIndex(max_trackable_value_) + 1U),
      resident_storage_(std::make_unique<Bucket[]>(bucket_count_)),
      resident_(resident_storage_.get()) {}

void HdrHistogram::Record(uint64_t value) noexcept {
  const uint64_t clamped = std::min(value, max_trackable_value_);
  const std::size_t index = BucketIndex(clamped);
  uint64_t route = gate_.load(std::memory_order_relaxed);
  uint64_t pin;
  for (;;) {
    const bool diverted = (route & kTransientBit) != 0U;
    pin = diverted ? kTransientPin : kResidentPin;
    const uint64_t mask = diverted ? kTransientPins : kResidentPins;
    if ((route & mask) == mask) [[unlikely]] {
      // Even beyond the host thread limit, never carry into another field.
      route = gate_.load(std::memory_order_relaxed);
      continue;
    }
    if (gate_.compare_exchange_weak(route, route + pin, std::memory_order_acquire,
                                    std::memory_order_relaxed)) {
      break;
    }
  }

  // The CAS selects and pins the CURRENT lifetime in one operation. Even if
  // the selector cycled while we were descheduled, no old pointer was read.
  const unsigned interval = (route & kIntervalBit) != 0U ? 1U : 0U;
  if (ReserveObservation(total_count_[interval])) [[likely]] {
    RecordingBank& bank = (route & kTransientBit) != 0U ? *transient_ : resident_;
    bank.Observe(index, clamped);
  }
  gate_.fetch_sub(pin, std::memory_order_release);
}

bool HdrHistogram::CaptureFrozen(HistogramSnapshot& snapshot) const noexcept {
  // Redirected writers still use the logical interval count. Derive the
  // observation population solely from the frozen resident distribution.
  uint64_t count = 0U;
  std::size_t first = bucket_count_;
  std::size_t used = 0U;
  for (std::size_t i = 0U; i < bucket_count_; ++i) {
    const uint64_t frequency = resident_.buckets[i].load(std::memory_order_relaxed);
    if (frequency != 0U) {
      if (frequency > kMaxU64 - count) [[unlikely]] {
        return false;
      }
      first = std::min(first, i);
      used = i + 1U;
      count += frequency;
    }
    snapshot.cumulative_[i] = count;
  }
  // Only shrink the logical length of the preallocated CDF, not its capacity.
  snapshot.cumulative_.resize(used);
  const uint64_t minimum = resident_.minimum.load(std::memory_order_relaxed);
  const uint64_t maximum = resident_.maximum.load(std::memory_order_relaxed);
  const WideValue sum{resident_.sum_high.load(std::memory_order_relaxed),
                      resident_.sum_low.load(std::memory_order_relaxed)};
  if (count == 0U) {
    return minimum == kMaxU64 && maximum == 0U && sum == WideValue{0U, 0U};
  }
  if (minimum > maximum || maximum > max_trackable_value_ ||
      BucketIndex(minimum) != first || BucketIndex(maximum) + 1U != used ||
      sum < MultiplyWide(count, minimum) || sum > MultiplyWide(count, maximum)) {
    return false;
  }

  const long double total = std::ldexp(static_cast<long double>(sum.high), 64) +
                            static_cast<long double>(sum.low);
  const double mean = static_cast<double>(total / static_cast<long double>(count));
  if (!std::isfinite(mean)) [[unlikely]] {
    return false;
  }
  snapshot.count = count;
  snapshot.min = minimum;
  snapshot.max = maximum;
  snapshot.mean = std::clamp(mean, static_cast<double>(minimum),
                             static_cast<double>(maximum));
  return true;
}

bool HdrHistogram::Transfer(RecordingBank& scratch,
                            HistogramSnapshot* destination) const noexcept {
  // The guard serializes selectors, not writers. All gate mutations are
  // RMWs: their release sequences publish the transient pointer to admissions
  // and make every retired writer's updates visible to the draining observer.
  uint64_t toggle = kTransientBit;
  if (destination == nullptr) {
    const uint64_t current = gate_.load(std::memory_order_relaxed);
    const unsigned next = (current & kIntervalBit) != 0U ? 0U : 1U;
    total_count_[next].store(0U, std::memory_order_relaxed);
    toggle |= kIntervalBit;
  }
  transient_ = &scratch;
  gate_.fetch_xor(toggle, std::memory_order_acq_rel);
  DrainRetired(gate_, kResidentPins);

  bool consistent = true;
  if (destination != nullptr) {
    consistent = CaptureFrozen(*destination);
  } else {
    resident_.Clear(bucket_count_);
  }

  // Never exit with the scratch pointer published, even on a failed capture.
  gate_.fetch_xor(kTransientBit, std::memory_order_acq_rel);
  DrainRetired(gate_, kTransientPins);
  resident_.MergeFrom(scratch, bucket_count_);
  transient_ = nullptr;
  return consistent;
}

Result<HistogramSnapshot> HdrHistogram::TrySnapshot() const noexcept {
  try {
    ColdGuard guard(cold_guard_);
    HistogramSnapshot result;
    result.max_trackable_value_ = max_trackable_value_;
    result.cumulative_.resize(bucket_count_);
    auto temporary = std::make_unique<Bucket[]>(bucket_count_);
    RecordingBank scratch(temporary.get());
    if (!Transfer(scratch, &result)) [[unlikely]] {
      return Status::InternalError("Histogram frequency, sum or extrema disagree");
    }
    return result;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate histogram snapshot storage");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Histogram snapshot exceeds container capacity");
  }
}

HistogramSnapshot HdrHistogram::Snapshot() const {
  return UnwrapObservation(TrySnapshot());
}

uint64_t HdrHistogram::Percentile(double q) const {
  return Snapshot().Percentile(q);
}

void HdrHistogram::Reset() noexcept {
  ColdGuard guard(cold_guard_);
  ResetLease lease;
  // Static initialization zeroes every workspace; each lease restores all
  // bins it used before returning them, including when capacities differ.
  RecordingBank scratch(lease.Buckets());
  (void)Transfer(scratch, nullptr);
  scratch.Clear(bucket_count_);
}

ScopedLatencyTimer::ScopedLatencyTimer(HdrHistogram* histogram,
                                       const Clock* clock) noexcept
    : histogram_(histogram) {
  if (histogram_ != nullptr) {
    elapsed_.emplace(clock);
  }
}

ScopedLatencyTimer::~ScopedLatencyTimer() noexcept {
  if (elapsed_) {
    histogram_->Record(elapsed_->ElapsedUs());
  }
}

namespace {

// Reject malformed input rather than allowing replacement characters to
// collapse distinct names. ASCII controls and NUL are valid, escaped on output.
bool ValidMetricUtf8(std::string_view bytes) noexcept {
  std::size_t pos = 0U;
  while (pos < bytes.size()) {
    const auto lead = static_cast<uint8_t>(bytes[pos++]);
    if (lead < 0x80U) {
      continue;
    }
    if (lead < 0xC2U || lead > 0xF4U) {
      return false;
    }
    const unsigned extra = lead < 0xE0U ? 1U : (lead < 0xF0U ? 2U : 3U);
    if (extra > bytes.size() - pos) {
      return false;
    }
    const auto second = static_cast<uint8_t>(bytes[pos]);
    if ((lead == 0xE0U && second < 0xA0U) ||
        (lead == 0xEDU && second >= 0xA0U) ||
        (lead == 0xF0U && second < 0x90U) ||
        (lead == 0xF4U && second >= 0x90U)) {
      return false;
    }
    for (unsigned i = 0U; i < extra; ++i) {
      if ((static_cast<uint8_t>(bytes[pos++]) & 0xC0U) != 0x80U) {
        return false;
      }
    }
  }
  return true;
}

using Metric = std::variant<std::unique_ptr<Counter>, std::unique_ptr<Gauge>,
                            std::unique_ptr<HdrHistogram>>;

// Views only refer to immutable map keys and entry fields. No map iterators
// escape the shared lock and there is no removal or replacement operation.
struct MetricView final {
  std::string_view name;
  std::string_view help;
  const Metric* metric;
};

}  // namespace

struct MetricsRegistry::Directory final {
  struct Entry final {
    std::string help;
    Metric metric;
    const Entry* previous{nullptr};

    template <typename T>
    [[nodiscard]] Result<T*> As() const noexcept {
      const auto* owned = std::get_if<std::unique_ptr<T>>(&metric);
      if (owned == nullptr) {
        return Status::TypeMismatch("Metric name already registered with another type");
      }
      return owned->get();
    }
  };

  std::shared_mutex mutex;
  std::map<std::string, Entry, std::less<>> entries;
  std::atomic<const Entry*> head{nullptr};
};

MetricsRegistry::~MetricsRegistry() noexcept {
  // Borrowers have quiesced. The map owns all entries; the reverse publication
  // chain is non-owning and does not recurse during directory destruction.
  delete directory_.load(std::memory_order_relaxed);
}

MetricsRegistry& MetricsRegistry::Global() noexcept {
  static MetricsRegistry registry;
  return registry;
}

template <typename T, typename... Args>
Result<T*> MetricsRegistry::Register(std::string_view name, std::string_view help,
                                     Args... args) noexcept {
  if (name.empty()) [[unlikely]] {
    return Status::InvalidArgument("Metric name cannot be empty");
  }

  try {
    Directory* directory = directory_.load(std::memory_order_acquire);
    if (directory == nullptr) {
      auto fresh = std::make_unique<Directory>();
      if (directory_.compare_exchange_strong(directory, fresh.get(),
                                             std::memory_order_acq_rel,
                                             std::memory_order_acquire)) {
        directory = fresh.release();
      }
    }
    {
      std::shared_lock lock(directory->mutex);
      const auto found = directory->entries.find(name);
      if (found != directory->entries.end()) {
        return found->second.As<T>();
      }
    }

    if (!ValidMetricUtf8(name) || !ValidMetricUtf8(help)) [[unlikely]] {
      return Status::InvalidArgument("Metric name and help must be valid UTF-8");
    }

    // Do not initialize thousands of buckets with the directory locked.
    // Declaring candidates before lock also destroys losing candidates after
    // unlocking. try_emplace rechecks the name without moving a losing entry.
    std::string key(name);
    Directory::Entry candidate{std::string(help), std::make_unique<T>(args...)};
    std::unique_lock lock(directory->mutex);
    const auto [position, inserted] =
        directory->entries.try_emplace(std::move(key), std::move(candidate));
    auto& entry = position->second;
    if (inserted) {
      entry.previous = directory->head.load(std::memory_order_relaxed);
      directory->head.store(&entry, std::memory_order_release);
    }
    return entry.As<T>();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate metric or registry entry");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Metric metadata exceeds container capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to synchronize metric registration");
  }
}

Result<Counter*> MetricsRegistry::TryGetOrCreateCounter(std::string_view name,
                                                        std::string_view help) noexcept {
  return Register<Counter>(name, help);
}

Result<Gauge*> MetricsRegistry::TryGetOrCreateGauge(std::string_view name,
                                                    std::string_view help) noexcept {
  return Register<Gauge>(name, help);
}

Result<HdrHistogram*> MetricsRegistry::TryGetOrCreateHistogram(
    std::string_view name, std::string_view help, uint64_t max_value) noexcept {
  return Register<HdrHistogram>(name, help, max_value);
}

Counter* MetricsRegistry::GetOrCreateCounter(std::string_view name,
                                            std::string_view help) noexcept {
  return TryGetOrCreateCounter(name, help).ValueOr(nullptr);
}

Gauge* MetricsRegistry::GetOrCreateGauge(std::string_view name,
                                        std::string_view help) noexcept {
  return TryGetOrCreateGauge(name, help).ValueOr(nullptr);
}

HdrHistogram* MetricsRegistry::GetOrCreateHistogram(std::string_view name,
                                                   std::string_view help,
                                                   uint64_t max_value) noexcept {
  return TryGetOrCreateHistogram(name, help, max_value).ValueOr(nullptr);
}

void MetricsRegistry::ResetAll() noexcept {
  const Directory* directory = directory_.load(std::memory_order_acquire);
  if (directory == nullptr) {
    return;
  }
  // Only the first pointer load determines membership. Later registrations
  // cannot extend this traversal or invalidate any of the existing links.
  const auto* entry = directory->head.load(std::memory_order_acquire);
  for (; entry != nullptr; entry = entry->previous) {
    std::visit([](const auto& owned) noexcept {
      using T = typename std::remove_cvref_t<decltype(owned)>::element_type;
      if constexpr (std::is_same_v<T, Gauge>) {
        owned->Set(0);
      } else {
        owned->Reset();
      }
    }, entry->metric);
  }
}

namespace {

void AppendUnicodeEscape(std::string& output, unsigned code) {
  constexpr char digits[] = "0123456789abcdef";
  const char escape[] = {'\\', 'u', digits[(code >> 12U) & 15U],
                         digits[(code >> 8U) & 15U], digits[(code >> 4U) & 15U],
                         digits[code & 15U]};
  output.append(escape, sizeof(escape));
}

// Both formats use JSON quoting. Text additionally protects terminal control
// characters and Unicode line breaks so a metric occupies one physical line.
void AppendQuoted(std::string& output, std::string_view value, bool text) {
  output.push_back('"');
  std::size_t start = 0U;
  for (std::size_t i = 0U; i < value.size(); ++i) {
    const auto byte = static_cast<uint8_t>(value[i]);
    unsigned code = byte;
    std::size_t width = 1U;
    if (byte >= 0x20U && byte != '"' && byte != '\\') {
      if (!text) {
        continue;
      }
      if (byte == 0xC2U && value.size() - i >= 2U &&
          static_cast<uint8_t>(value[i + 1U]) <= 0x9FU) {
        code = static_cast<uint8_t>(value[i + 1U]);
        width = 2U;
      } else if (byte == 0xE2U && value.size() - i >= 3U &&
                 static_cast<uint8_t>(value[i + 1U]) == 0x80U &&
                 (static_cast<uint8_t>(value[i + 2U]) == 0xA8U ||
                  static_cast<uint8_t>(value[i + 2U]) == 0xA9U)) {
        code = 0x2000U + (static_cast<uint8_t>(value[i + 2U]) & 0x3FU);
        width = 3U;
      } else if (byte != 0x7FU) {
        continue;
      }
    }

    output.append(value.substr(start, i - start));
    switch (code) {
      case '"': output.append("\\\""); break;
      case '\\': output.append("\\\\"); break;
      case '\b': output.append("\\b"); break;
      case '\f': output.append("\\f"); break;
      case '\n': output.append("\\n"); break;
      case '\r': output.append("\\r"); break;
      case '\t': output.append("\\t"); break;
      default: AppendUnicodeEscape(output, code); break;
    }
    i += width - 1U;
    start = i + 1U;
  }
  output.append(value.substr(start));
  output.push_back('"');
}

template <typename Number>
Status AppendNumber(std::string& output, Number number) {
  // 20 decimal digits plus sign for integers; general binary64 formatting
  // needs at most 17 significant digits plus sign, point and exponent.
  char buffer[64];
  std::to_chars_result converted;
  if constexpr (std::is_floating_point_v<Number>) {
    if (!std::isfinite(number)) [[unlikely]] {
      return Status::InternalError("Nonfinite metric mean");
    }
    if (number == 0.0) {
      output.append("0.0");
      return Status::Ok();
    }
    converted = std::to_chars(buffer, buffer + sizeof(buffer), number,
                              std::chars_format::general);
  } else {
    converted = std::to_chars(buffer, buffer + sizeof(buffer), number);
  }
  if (converted.ec != std::errc{}) [[unlikely]] {
    return Status::InternalError("Metric number conversion failed");
  }
  output.append(buffer, static_cast<std::size_t>(converted.ptr - buffer));
  return Status::Ok();
}

Status AppendHistogram(std::string& output, const HdrHistogram& histogram, bool json) {
  AETHER_ASSIGN_OR_RETURN(const auto snapshot, histogram.TrySnapshot());
  if (json) {
    output.push_back('{');
  }
  bool first = true;
  const auto field = [&](std::string_view name, auto number) -> Status {
    if (!first) {
      output.push_back(json ? ',' : ' ');
    }
    first = false;
    if (json) {
      output.push_back('"');
      output.append(name);
      output.append("\":");
    } else {
      output.append(name);
      output.push_back('=');
    }
    return AppendNumber(output, number);
  };
  AETHER_RETURN_IF_ERROR(field("count", snapshot.count));
  AETHER_RETURN_IF_ERROR(field("min", snapshot.min));
  AETHER_RETURN_IF_ERROR(field("max", snapshot.max));
  AETHER_RETURN_IF_ERROR(field("mean", snapshot.mean));
  AETHER_RETURN_IF_ERROR(field("p50", snapshot.p50()));
  AETHER_RETURN_IF_ERROR(field("p90", snapshot.p90()));
  if (!json) {
    AETHER_RETURN_IF_ERROR(field("p95", snapshot.p95()));
  }
  AETHER_RETURN_IF_ERROR(field("p99", snapshot.p99()));
  AETHER_RETURN_IF_ERROR(field("p999", snapshot.p999()));
  if (json) {
    output.push_back('}');
  }
  return Status::Ok();
}

template <typename T>
Status AppendMetricValue(std::string& output, const T& metric, bool json) {
  if constexpr (std::is_same_v<T, HdrHistogram>) {
    return AppendHistogram(output, metric, json);
  } else {
    if (!json) {
      output.append("value=");
    }
    return AppendNumber(output, metric.Value());
  }
}

void AppendJsonKey(std::string& output, std::string_view name, bool& first) {
  if (!first) {
    output.push_back(',');
  }
  first = false;
  AppendQuoted(output, name, false);
  output.push_back(':');
}

template <typename T>
Status AppendJsonGroup(std::string& output, std::span<const MetricView> views) {
  bool first = true;
  output.push_back('{');
  for (const auto& view : views) {
    const auto* owned = std::get_if<std::unique_ptr<T>>(view.metric);
    if (owned != nullptr) {
      AppendJsonKey(output, view.name, first);
      AETHER_RETURN_IF_ERROR(AppendMetricValue(output, **owned, true));
    }
  }
  output.push_back('}');
  return Status::Ok();
}

Status RenderJson(std::string& output, std::span<const MetricView> views) {
  output.append("{\"counters\":");
  AETHER_RETURN_IF_ERROR(AppendJsonGroup<Counter>(output, views));
  output.append(",\"gauges\":");
  AETHER_RETURN_IF_ERROR(AppendJsonGroup<Gauge>(output, views));

  bool first_help = true;
  for (const auto& view : views) {
    if (!view.help.empty()) {
      if (first_help) {
        output.append(",\"help\":{");
      }
      AppendJsonKey(output, view.name, first_help);
      AppendQuoted(output, view.help, false);
    }
  }
  if (!first_help) {
    output.push_back('}');
  }
  output.append(",\"histograms\":");
  AETHER_RETURN_IF_ERROR(AppendJsonGroup<HdrHistogram>(output, views));
  output.push_back('}');
  return Status::Ok();
}

Status RenderText(std::string& output, std::span<const MetricView> views) {
  constexpr std::array<std::string_view, std::variant_size_v<Metric>> columns{
      "counter    ", "gauge      ", "histogram  "};
  for (const auto& view : views) {
    output.append(columns[view.metric->index()]);
    AppendQuoted(output, view.name, true);
    output.push_back(' ');
    const auto render = [&](const auto& owned) {
      return AppendMetricValue(output, *owned, false);
    };
    AETHER_RETURN_IF_ERROR(std::visit(render, *view.metric));
    if (!view.help.empty()) {
      output.append(" help=");
      AppendQuoted(output, view.help, true);
    }
    output.push_back('\n');
  }
  return Status::Ok();
}

}  // namespace

Result<std::string> MetricsRegistry::TryExport(ReportFormat format) const noexcept {
  try {
    std::vector<MetricView> views;
    if (Directory* directory = directory_.load(std::memory_order_acquire)) {
      std::shared_lock lock(directory->mutex);
      views.reserve(directory->entries.size());
      for (const auto& [name, entry] : directory->entries) {
        views.push_back({name, entry.help, &entry.metric});
      }
    }

    // No registry lock while waiting for observers or growing the report.
    std::string output;
    if (format == ReportFormat::kJson) {
      AETHER_RETURN_IF_ERROR(RenderJson(output, views));
    } else {
      AETHER_RETURN_IF_ERROR(RenderText(output, views));
    }
    return output;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate metrics report");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Metrics report exceeds container capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to synchronize metrics export");
  }
}

Result<std::string> MetricsRegistry::TryExportJson() const noexcept {
  return TryExport(ReportFormat::kJson);
}

Result<std::string> MetricsRegistry::TryExportText() const noexcept {
  return TryExport(ReportFormat::kText);
}

std::string MetricsRegistry::ExportJson() const {
  return UnwrapObservation(TryExportJson());
}

std::string MetricsRegistry::ExportText() const {
  return UnwrapObservation(TryExportText());
}

}  // namespace aether::common
