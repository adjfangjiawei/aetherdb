#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <limits>
#include <random>
#include <span>
#include <utility>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

// Deterministic 64-bit SplitMix64 generator (Sebastiano Vigna, 2015).
// Used primarily for expanding 64-bit seeds into non-zero multi-word PRNG states.
class SplitMix64 final {
 public:
  using result_type = uint64_t;

  explicit constexpr SplitMix64(uint64_t seed = 0ULL) noexcept : state_(seed) {}

  [[nodiscard]] constexpr uint64_t Next() noexcept {
    uint64_t z = (state_ += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31U);
  }

  [[nodiscard]] constexpr uint64_t operator()() noexcept { return Next(); }

  [[nodiscard]] static constexpr uint64_t min() noexcept {
    return std::numeric_limits<uint64_t>::min();
  }
  [[nodiscard]] static constexpr uint64_t max() noexcept {
    return std::numeric_limits<uint64_t>::max();
  }

  [[nodiscard]] constexpr uint64_t state() const noexcept { return state_; }
  constexpr void Reset(uint64_t seed) noexcept { state_ = seed; }

  [[nodiscard]] constexpr bool operator==(const SplitMix64&) const noexcept =
      default;

 private:
  uint64_t state_{0ULL};
};

static_assert(std::uniform_random_bit_generator<SplitMix64>,
              "SplitMix64 must satisfy std::uniform_random_bit_generator");

// Deterministic, platform-independent Xoroshiro128++ 1.0 PRNG
// (David Blackman & Sebastiano Vigna, 2019).
//
// All sampling algorithms (UniformBelow, UniformRange, UniformDouble, Bernoulli,
// ExponentialJitterUs, GeometricLevel, Shuffle) are implemented directly in C++20
// without delegating to std::uniform_int_distribution / std::exponential_distribution,
// guaranteeing 100% bit-identical cross-compiler/cross-stdlib sequences for
// Raft deterministic SQL replay (I16) and cluster fault-injection simulations (V12).
class alignas(16) Prng final {
 public:
  using result_type = uint64_t;

  static constexpr uint64_t kDefaultSeed = 0x853C49E6748FEA9BULL;
  static constexpr uint64_t kFallbackState0 = 0x9E3779B97F4A7C15ULL;
  static constexpr uint64_t kFallbackState1 = 0xBF58476D1CE4E5B9ULL;

  constexpr Prng() noexcept { Reseed(kDefaultSeed); }
  explicit constexpr Prng(uint64_t seed) noexcept { Reseed(seed); }

  constexpr Prng(const Prng&) noexcept = default;
  constexpr Prng& operator=(const Prng&) noexcept = default;
  constexpr Prng(Prng&&) noexcept = default;
  constexpr Prng& operator=(Prng&&) noexcept = default;
  ~Prng() noexcept = default;

  [[nodiscard]] static constexpr Prng FromState(uint64_t s0,
                                                uint64_t s1) noexcept {
    Prng out(0ULL, 0ULL);
    if ((s0 | s1) == 0ULL) [[unlikely]] {
      out.s0_ = kFallbackState0;
      out.s1_ = kFallbackState1;
    } else {
      out.s0_ = s0;
      out.s1_ = s1;
    }
    return out;
  }

  [[nodiscard]] static Result<Prng> FromSystemEntropy() noexcept;

  constexpr void Reseed(uint64_t seed) noexcept {
    SplitMix64 expander(seed);
    const uint64_t a = expander.Next();
    const uint64_t b = expander.Next();
    if ((a | b) == 0ULL) [[unlikely]] {
      s0_ = kFallbackState0;
      s1_ = kFallbackState1;
    } else {
      s0_ = a;
      s1_ = b;
    }
  }

  [[nodiscard]] constexpr std::pair<uint64_t, uint64_t> State() const noexcept {
    return {s0_, s1_};
  }

  void WriteStateLE16(void* dst) const noexcept {
    auto* bytes = static_cast<uint8_t*>(dst);
    endian::StoreLE64(bytes, s0_);
    endian::StoreLE64(bytes + 8U, s1_);
  }

  [[nodiscard]] static Prng ReadStateLE16(const void* src) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(src);
    return FromState(endian::LoadLE64(bytes), endian::LoadLE64(bytes + 8U));
  }

  // Core xoroshiro128++ 1.0 step
  [[nodiscard]] constexpr uint64_t UniformU64() noexcept {
    const uint64_t s0 = s0_;
    uint64_t s1 = s1_;
    const uint64_t result = std::rotl(s0 + s1, 17) + s0;

    s1 ^= s0;
    s0_ = std::rotl(s0, 49) ^ s1 ^ (s1 << 21U);
    s1_ = std::rotl(s1, 28);
    return result;
  }

  [[nodiscard]] constexpr uint32_t UniformU32() noexcept {
    return static_cast<uint32_t>(UniformU64() >> 32U);
  }

  [[nodiscard]] constexpr uint64_t operator()() noexcept {
    return UniformU64();
  }

  [[nodiscard]] static constexpr uint64_t min() noexcept {
    return std::numeric_limits<uint64_t>::min();
  }
  [[nodiscard]] static constexpr uint64_t max() noexcept {
    return std::numeric_limits<uint64_t>::max();
  }

  // Unbiased integer in [0, bound) via Lemire's 128-bit multiplication + rejection.
  // Returns 0 when bound <= 1.
  [[nodiscard]] constexpr uint64_t UniformBelow(uint64_t bound) noexcept {
    if (bound <= 1ULL) {
      return 0ULL;
    }
    __extension__ using UInt128Local = unsigned __int128;
    uint64_t x = UniformU64();
    UInt128Local prod =
        static_cast<UInt128Local>(x) * static_cast<UInt128Local>(bound);
    auto low = static_cast<uint64_t>(prod);
    if (low < bound) [[unlikely]] {
      const uint64_t threshold = (0ULL - bound) % bound;
      while (low < threshold) {
        x = UniformU64();
        prod = static_cast<UInt128Local>(x) * static_cast<UInt128Local>(bound);
        low = static_cast<uint64_t>(prod);
      }
    }
    return static_cast<uint64_t>(prod >> 64U);
  }

  // Unbiased unsigned integer in [min_inclusive, max_inclusive].
  [[nodiscard]] constexpr uint64_t UniformRangeU64(
      uint64_t min_inclusive, uint64_t max_inclusive) noexcept {
    if (min_inclusive == max_inclusive) {
      return min_inclusive;
    }
    if (min_inclusive > max_inclusive) [[unlikely]] {
      std::swap(min_inclusive, max_inclusive);
    }
    const uint64_t span_minus_one = max_inclusive - min_inclusive;
    if (span_minus_one == std::numeric_limits<uint64_t>::max()) [[unlikely]] {
      return UniformU64();
    }
    return min_inclusive + UniformBelow(span_minus_one + 1ULL);
  }

  // Unbiased signed integer in [min_inclusive, max_inclusive].
  // Overflow-safe across full [INT64_MIN, INT64_MAX] range.
  [[nodiscard]] constexpr int64_t UniformRange(
      int64_t min_inclusive, int64_t max_inclusive) noexcept {
    if (min_inclusive == max_inclusive) {
      return min_inclusive;
    }
    if (min_inclusive > max_inclusive) [[unlikely]] {
      std::swap(min_inclusive, max_inclusive);
    }
    const uint64_t u_min = static_cast<uint64_t>(min_inclusive);
    const uint64_t u_max = static_cast<uint64_t>(max_inclusive);
    const uint64_t span_minus_one = u_max - u_min;
    if (span_minus_one == std::numeric_limits<uint64_t>::max()) [[unlikely]] {
      return static_cast<int64_t>(UniformU64());
    }
    const uint64_t offset = UniformBelow(span_minus_one + 1ULL);
    return static_cast<int64_t>(u_min + offset);
  }

  // Uniform IEEE-754 double in [0.0, 1.0) with 53-bit dyadic precision.
  [[nodiscard]] constexpr double UniformDouble() noexcept {
    return static_cast<double>(UniformU64() >> 11U) * 0x1.0p-53;
  }

  [[nodiscard]] constexpr double UniformDoubleRange(double min_val,
                                                    double max_val) noexcept {
    if (min_val > max_val) [[unlikely]] {
      std::swap(min_val, max_val);
    }
    const double u = UniformDouble();
    return min_val + (max_val - min_val) * u;
  }

  // Strictly false when probability <= 0.0 or NaN; strictly true when >= 1.0.
  [[nodiscard]] bool Bernoulli(double probability) noexcept;

  // Exponentially distributed jitter with mean `mean_us`, clamped to [0, max_cap_us].
  [[nodiscard]] uint64_t ExponentialJitterUs(double mean_us,
                                             uint64_t max_cap_us) noexcept;

  [[nodiscard]] uint64_t ExponentialJitter(
      double mean_us,
      uint64_t max_cap_us = std::numeric_limits<uint64_t>::max()) noexcept {
    return ExponentialJitterUs(mean_us, max_cap_us);
  }

  // SkipList tower height in [1, max(1, max_level)] with promotion prob 1 / branching.
  [[nodiscard]] int GeometricLevel(int max_level, int branching = 4) noexcept;

  void FillBytes(void* dst, std::size_t len) noexcept;
  void FillBytes(std::span<uint8_t> dst) noexcept {
    FillBytes(dst.data(), dst.size());
  }

  // Deterministic Fisher-Yates shuffle independent of std::shuffle.
  template <typename RandomIt>
  constexpr void Shuffle(RandomIt first, RandomIt last) {
    const auto dist = std::distance(first, last);
    if (dist <= 1) {
      return;
    }
    using DiffT = typename std::iterator_traits<RandomIt>::difference_type;
    const auto n = static_cast<uint64_t>(dist);
    for (uint64_t i = n - 1ULL; i > 0ULL; --i) {
      const uint64_t j = UniformBelow(i + 1ULL);
      if (i != j) {
        std::iter_swap(first + static_cast<DiffT>(i),
                       first + static_cast<DiffT>(j));
      }
    }
  }

  // Advances state by 2^64 calls to UniformU64() (equivalent to 2^64 non-overlapping
  // sub-streams of length 2^64).
  constexpr void Jump() noexcept {
    ApplyJumpPolynomial(0x2BD7A6A6E99C2DDCULL, 0x0992CCAF6A6FCA05ULL);
  }

  // Advances state by 2^96 calls to UniformU64() (equivalent to 2^32 non-overlapping
  // cluster-level sub-streams each containing 2^32 Jump() streams).
  constexpr void LongJump() noexcept {
    ApplyJumpPolynomial(0x360FD5F2CF8D5D99ULL, 0x9C6E6877736C46E3ULL);
  }

  // Forks an independent child stream starting at current state and advances
  // `*this` by 2^64 steps so parent and child streams do not overlap.
  [[nodiscard]] constexpr Prng Fork() noexcept {
    const Prng child = *this;
    Jump();
    return child;
  }

  [[nodiscard]] constexpr Prng LongFork() noexcept {
    const Prng child = *this;
    LongJump();
    return child;
  }

  // Pure const keyed sub-stream derivation (does not mutate `*this`).
  [[nodiscard]] constexpr Prng DeriveSubstream(
      uint64_t stream_tag) const noexcept {
    SplitMix64 mixer(s0_ ^ std::rotl(s1_, 23) ^ stream_tag);
    const uint64_t c0 = mixer.Next() ^ s1_;
    const uint64_t c1 = mixer.Next() ^ s0_;
    return FromState(c0, c1);
  }

  [[nodiscard]] constexpr bool operator==(const Prng&) const noexcept = default;

 private:
  constexpr Prng(uint64_t raw_s0, uint64_t raw_s1) noexcept
      : s0_(raw_s0), s1_(raw_s1) {}

  constexpr void ApplyJumpPolynomial(uint64_t poly0, uint64_t poly1) noexcept {
    const std::array<uint64_t, 2> kPoly = {poly0, poly1};
    uint64_t ns0 = 0ULL;
    uint64_t ns1 = 0ULL;
    for (const uint64_t word : kPoly) {
      for (unsigned bit = 0U; bit < 64U; ++bit) {
        if ((word & (uint64_t{1} << bit)) != 0ULL) {
          ns0 ^= s0_;
          ns1 ^= s1_;
        }
        (void)UniformU64();
      }
    }
    s0_ = ns0;
    s1_ = ns1;
  }

  uint64_t s0_{kFallbackState0};
  uint64_t s1_{kFallbackState1};
};

using Xoroshiro128PlusPlus = Prng;

static_assert(sizeof(Prng) == 16U, "Prng must occupy 16 bytes");
static_assert(std::uniform_random_bit_generator<Prng>,
              "Prng must satisfy std::uniform_random_bit_generator");

}  // namespace aether::common

namespace aether {

using common::Prng;
using common::SplitMix64;
using common::Xoroshiro128PlusPlus;

}  // namespace aether
