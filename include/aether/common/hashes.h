#pragma once

#include <array>
#include <bit>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <string_view>
#include <type_traits>

#include "aether/common/slice.h"

namespace aether::common {

// ============================================================================
// Bijective Integer Finalizers, Seed Combiners & Fast Range Reducers
// ============================================================================

[[nodiscard]] constexpr uint64_t SplitMix64Finalize(uint64_t x) noexcept {
  x ^= x >> 30U;
  x *= 0xBF58476D1CE4E5B9ULL;
  x ^= x >> 27U;
  x *= 0x94D049BB133111EBULL;
  x ^= x >> 31U;
  return x;
}

[[nodiscard]] constexpr uint64_t Murmur3Finalize64(uint64_t k) noexcept {
  k ^= k >> 33U;
  k *= 0xFF51AFD7ED558CCDULL;
  k ^= k >> 33U;
  k *= 0xC4CEB9FE1A85EC53ULL;
  k ^= k >> 33U;
  return k;
}

[[nodiscard]] constexpr uint32_t Murmur3Finalize32(uint32_t h) noexcept {
  h ^= h >> 16U;
  h *= 0x85EBCA6BU;
  h ^= h >> 13U;
  h *= 0xC2B2AE35U;
  h ^= h >> 16U;
  return h;
}

[[nodiscard]] constexpr uint64_t HashCombine64(uint64_t seed,
                                               uint64_t value) noexcept {
  constexpr uint64_t kGoldenRatio64 = 0x9E3779B97F4A7C15ULL;
  const uint64_t mixed_val = SplitMix64Finalize(value + kGoldenRatio64);
  const uint64_t combined =
      seed ^ (mixed_val + kGoldenRatio64 + (seed << 6U) + (seed >> 2U));
  return SplitMix64Finalize(combined);
}

[[nodiscard]] constexpr uint32_t HashCombine32(uint32_t seed,
                                               uint32_t value) noexcept {
  constexpr uint32_t kGoldenRatio32 = 0x9E3779B9U;
  const uint32_t mixed_val = Murmur3Finalize32(value + kGoldenRatio32);
  const uint32_t combined =
      seed ^ (mixed_val + kGoldenRatio32 + (seed << 6U) + (seed >> 2U));
  return Murmur3Finalize32(combined);
}

[[nodiscard]] constexpr uint64_t FastRange64(uint64_t hash,
                                             uint64_t range) noexcept {
  __extension__ const unsigned __int128 prod =
      static_cast<unsigned __int128>(hash) *
      static_cast<unsigned __int128>(range);
  return static_cast<uint64_t>(prod >> 64U);
}

[[nodiscard]] constexpr uint32_t FastRange32(uint32_t hash,
                                             uint32_t range) noexcept {
  const uint64_t prod =
      static_cast<uint64_t>(hash) * static_cast<uint64_t>(range);
  return static_cast<uint32_t>(prod >> 32U);
}

// ============================================================================
// 128-Bit Dual-Lane Hash Value (`MurmurHash3_x64_128` Output & Double-Hashing)
// ============================================================================

struct Hash128 final {
  uint64_t low{0ULL};
  uint64_t high{0ULL};

  [[nodiscard]] constexpr auto operator<=>(const Hash128&) const noexcept =
      default;

  // Kirsch-Mitzenmacher linear double-hashing probe: h_i = low + i * high.
  [[nodiscard]] constexpr uint64_t KirschMitzenmacherProbe(
      uint32_t probe_idx) const noexcept {
    return low + static_cast<uint64_t>(probe_idx) * high;
  }

  // Enhanced double-hashing with tetrahedral step to break high==0 / even-cycle
  // degeneracies on power-of-two bit arrays: h_i = low + i*high + i*(i-1)/2.
  [[nodiscard]] constexpr uint64_t EnhancedDoubleHashProbe(
      uint32_t probe_idx) const noexcept {
    const uint64_t i = static_cast<uint64_t>(probe_idx);
    const uint64_t tri = (probe_idx > 1U) ? ((i * (i - 1ULL)) >> 1U) : 0ULL;
    return low + i * high + tri;
  }

  [[nodiscard]] constexpr uint64_t Fold64() const noexcept {
    return HashCombine64(low, high);
  }

  void WriteLE16Bytes(void* dst) const noexcept {
    auto* bytes = static_cast<uint8_t*>(dst);
    endian::StoreLE64(bytes, low);
    endian::StoreLE64(bytes + 8U, high);
  }

  [[nodiscard]] static Hash128 ReadLE16Bytes(const void* src) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(src);
    return Hash128{endian::LoadLE64(bytes), endian::LoadLE64(bytes + 8U)};
  }

  void WriteBE16Bytes(void* dst) const noexcept {
    auto* bytes = static_cast<uint8_t*>(dst);
    endian::StoreBE64(bytes, high);
    endian::StoreBE64(bytes + 8U, low);
  }

  [[nodiscard]] static Hash128 ReadBE16Bytes(const void* src) noexcept {
    const auto* bytes = static_cast<const uint8_t*>(src);
    const uint64_t hi = endian::LoadBE64(bytes);
    const uint64_t lo = endian::LoadBE64(bytes + 8U);
    return Hash128{lo, hi};
  }

  [[nodiscard]] std::string ToHex(bool uppercase = false) const;
};

static_assert(sizeof(Hash128) == 16U, "Hash128 must occupy exactly 16 bytes");
static_assert(std::is_trivially_copyable_v<Hash128>,
              "Hash128 must be trivially copyable");

// ============================================================================
// Canonical xxHash64 (One-Shot & Non-Destructive Streaming State)
// ============================================================================

class XXHash64 final {
 public:
  static constexpr uint64_t kPrime1 = 0x9E3779B185EBCA87ULL;
  static constexpr uint64_t kPrime2 = 0xC2B2AE3D27D4EB4FULL;
  static constexpr uint64_t kPrime3 = 0x165667B19E3779F9ULL;
  static constexpr uint64_t kPrime4 = 0x85EBCA77C2B2AE63ULL;
  static constexpr uint64_t kPrime5 = 0x27D4EB2F165667C5ULL;

  static constexpr uint64_t P1 = kPrime1;
  static constexpr uint64_t P2 = kPrime2;
  static constexpr uint64_t P3 = kPrime3;
  static constexpr uint64_t P4 = kPrime4;
  static constexpr uint64_t P5 = kPrime5;

  XXHash64() = delete;

  [[nodiscard]] static uint64_t Hash(Slice data, uint64_t seed = 0ULL) noexcept {
    return Hash(data.data(), data.size(), seed);
  }

  [[nodiscard]] static uint64_t Hash(const void* data, std::size_t len,
                                     uint64_t seed = 0ULL) noexcept;

  [[nodiscard]] static uint64_t HashLE64(uint64_t value,
                                         uint64_t seed = 0ULL) noexcept;

  [[nodiscard]] static constexpr uint64_t Avalanche(uint64_t h64) noexcept {
    h64 ^= h64 >> 33U;
    h64 *= kPrime2;
    h64 ^= h64 >> 29U;
    h64 *= kPrime3;
    h64 ^= h64 >> 32U;
    return h64;
  }

  [[nodiscard]] static std::array<uint8_t, 8> CanonicalBytes(
      uint64_t digest) noexcept {
    std::array<uint8_t, 8> out{};
    endian::StoreBE64(out.data(), digest);
    return out;
  }

  [[nodiscard]] static uint64_t FromCanonicalBytes(const void* src) noexcept {
    return endian::LoadBE64(src);
  }

  [[nodiscard]] static std::string ToHex(uint64_t digest,
                                         bool uppercase = false);
};

class alignas(8) XXHash64State final {
 public:
  static constexpr std::size_t kStripeBytes = 32U;

  constexpr explicit XXHash64State(uint64_t seed = 0ULL) noexcept {
    Reset(seed);
  }

  constexpr XXHash64State(const XXHash64State&) noexcept = default;
  constexpr XXHash64State& operator=(const XXHash64State&) noexcept = default;
  constexpr XXHash64State(XXHash64State&&) noexcept = default;
  constexpr XXHash64State& operator=(XXHash64State&&) noexcept = default;
  ~XXHash64State() noexcept = default;

  constexpr void Reset(uint64_t seed = 0ULL) noexcept {
    total_len_ = 0ULL;
    seed_ = seed;
    v1_ = seed + XXHash64::kPrime1 + XXHash64::kPrime2;
    v2_ = seed + XXHash64::kPrime2;
    v3_ = seed;
    v4_ = seed - XXHash64::kPrime1;
    mem64_.fill(0U);
    memsize_ = 0U;
    large_len_ = false;
  }

  void Update(Slice data) noexcept { Update(data.data(), data.size()); }
  void Update(const void* data, std::size_t len) noexcept;

  void UpdateU8(uint8_t value) noexcept { Update(&value, sizeof(value)); }

  void UpdateLE16(uint16_t value) noexcept {
    uint8_t buf[2];
    endian::StoreLE16(buf, value);
    Update(buf, sizeof(buf));
  }

  void UpdateLE32(uint32_t value) noexcept {
    uint8_t buf[4];
    endian::StoreLE32(buf, value);
    Update(buf, sizeof(buf));
  }

  void UpdateLE64(uint64_t value) noexcept {
    uint8_t buf[8];
    endian::StoreLE64(buf, value);
    Update(buf, sizeof(buf));
  }

  [[nodiscard]] uint64_t Digest() const noexcept;

  [[nodiscard]] constexpr uint64_t total_len() const noexcept {
    return total_len_;
  }
  [[nodiscard]] constexpr uint64_t seed() const noexcept { return seed_; }
  [[nodiscard]] constexpr std::size_t buffered_bytes() const noexcept {
    return memsize_;
  }
  [[nodiscard]] constexpr bool has_stripe() const noexcept {
    return large_len_;
  }
  [[nodiscard]] constexpr bool ValidateInvariants() const noexcept {
    return memsize_ < kStripeBytes && (large_len_ || total_len_ < kStripeBytes);
  }

 private:
  uint64_t total_len_{0ULL};
  uint64_t seed_{0ULL};
  uint64_t v1_{0ULL};
  uint64_t v2_{0ULL};
  uint64_t v3_{0ULL};
  uint64_t v4_{0ULL};
  std::array<uint8_t, kStripeBytes> mem64_{};
  uint32_t memsize_{0U};
  bool large_len_{false};
};

static_assert(std::is_trivially_copyable_v<XXHash64State>,
              "XXHash64State must be trivially copyable");

// ============================================================================
// Canonical xxHash32 (One-Shot & Non-Destructive Streaming State)
// ============================================================================

class XXHash32 final {
 public:
  static constexpr uint32_t kPrime1 = 0x9E3779B1U;
  static constexpr uint32_t kPrime2 = 0x85EBCA77U;
  static constexpr uint32_t kPrime3 = 0xC2B2AE3DU;
  static constexpr uint32_t kPrime4 = 0x27D4EB2FU;
  static constexpr uint32_t kPrime5 = 0x165667B1U;

  static constexpr uint32_t P1 = kPrime1;
  static constexpr uint32_t P2 = kPrime2;
  static constexpr uint32_t P3 = kPrime3;
  static constexpr uint32_t P4 = kPrime4;
  static constexpr uint32_t P5 = kPrime5;

  XXHash32() = delete;

  [[nodiscard]] static uint32_t Hash(Slice data, uint32_t seed = 0U) noexcept {
    return Hash(data.data(), data.size(), seed);
  }

  [[nodiscard]] static uint32_t Hash(const void* data, std::size_t len,
                                     uint32_t seed = 0U) noexcept;

  [[nodiscard]] static uint32_t HashLE32(uint32_t value,
                                         uint32_t seed = 0U) noexcept;

  [[nodiscard]] static constexpr uint32_t Avalanche(uint32_t h32) noexcept {
    h32 ^= h32 >> 15U;
    h32 *= kPrime2;
    h32 ^= h32 >> 13U;
    h32 *= kPrime3;
    h32 ^= h32 >> 16U;
    return h32;
  }

  [[nodiscard]] static std::array<uint8_t, 4> CanonicalBytes(
      uint32_t digest) noexcept {
    std::array<uint8_t, 4> out{};
    endian::StoreBE32(out.data(), digest);
    return out;
  }

  [[nodiscard]] static uint32_t FromCanonicalBytes(const void* src) noexcept {
    return endian::LoadBE32(src);
  }

  [[nodiscard]] static std::string ToHex(uint32_t digest,
                                         bool uppercase = false);
};

class alignas(8) XXHash32State final {
 public:
  static constexpr std::size_t kStripeBytes = 16U;

  constexpr explicit XXHash32State(uint32_t seed = 0U) noexcept {
    Reset(seed);
  }

  constexpr XXHash32State(const XXHash32State&) noexcept = default;
  constexpr XXHash32State& operator=(const XXHash32State&) noexcept = default;
  constexpr XXHash32State(XXHash32State&&) noexcept = default;
  constexpr XXHash32State& operator=(XXHash32State&&) noexcept = default;
  ~XXHash32State() noexcept = default;

  constexpr void Reset(uint32_t seed = 0U) noexcept {
    total_len_ = 0ULL;
    seed_ = seed;
    v1_ = seed + XXHash32::kPrime1 + XXHash32::kPrime2;
    v2_ = seed + XXHash32::kPrime2;
    v3_ = seed;
    v4_ = seed - XXHash32::kPrime1;
    mem32_.fill(0U);
    memsize_ = 0U;
    large_len_ = false;
  }

  void Update(Slice data) noexcept { Update(data.data(), data.size()); }
  void Update(const void* data, std::size_t len) noexcept;

  void UpdateU8(uint8_t value) noexcept { Update(&value, sizeof(value)); }

  void UpdateLE16(uint16_t value) noexcept {
    uint8_t buf[2];
    endian::StoreLE16(buf, value);
    Update(buf, sizeof(buf));
  }

  void UpdateLE32(uint32_t value) noexcept {
    uint8_t buf[4];
    endian::StoreLE32(buf, value);
    Update(buf, sizeof(buf));
  }

  void UpdateLE64(uint64_t value) noexcept {
    uint8_t buf[8];
    endian::StoreLE64(buf, value);
    Update(buf, sizeof(buf));
  }

  [[nodiscard]] uint32_t Digest() const noexcept;

  [[nodiscard]] constexpr uint64_t total_len() const noexcept {
    return total_len_;
  }
  [[nodiscard]] constexpr uint32_t seed() const noexcept { return seed_; }
  [[nodiscard]] constexpr std::size_t buffered_bytes() const noexcept {
    return memsize_;
  }
  [[nodiscard]] constexpr bool has_stripe() const noexcept {
    return large_len_;
  }
  [[nodiscard]] constexpr bool ValidateInvariants() const noexcept {
    return memsize_ < kStripeBytes && (large_len_ || total_len_ < kStripeBytes);
  }

 private:
  uint64_t total_len_{0ULL};
  uint32_t seed_{0U};
  uint32_t v1_{0U};
  uint32_t v2_{0U};
  uint32_t v3_{0U};
  uint32_t v4_{0U};
  std::array<uint8_t, kStripeBytes> mem32_{};
  uint32_t memsize_{0U};
  bool large_len_{false};
};

static_assert(std::is_trivially_copyable_v<XXHash32State>,
              "XXHash32State must be trivially copyable");

// ============================================================================
// Canonical MurmurHash3_x64_128 (Austin Appleby x64_128 & Streaming State)
// ============================================================================

class MurmurHash3_x64_128 final {
 public:
  static constexpr uint64_t kC1 = 0x87C37B91114253D5ULL;
  static constexpr uint64_t kC2 = 0x4CF5AD432745937FULL;

  static constexpr uint64_t c1 = kC1;
  static constexpr uint64_t c2 = kC2;

  MurmurHash3_x64_128() = delete;

  [[nodiscard]] static Hash128 Hash(Slice data, uint32_t seed = 0U) noexcept {
    return Hash(data.data(), data.size(), seed);
  }

  [[nodiscard]] static Hash128 Hash(const void* data, std::size_t len,
                                    uint32_t seed = 0U) noexcept;

  [[nodiscard]] static uint64_t Hash64(Slice data,
                                       uint32_t seed = 0U) noexcept {
    return Hash(data.data(), data.size(), seed).low;
  }

  [[nodiscard]] static uint64_t Hash64(const void* data, std::size_t len,
                                       uint32_t seed = 0U) noexcept {
    return Hash(data, len, seed).low;
  }

  [[nodiscard]] static constexpr uint64_t Fmix64(uint64_t k) noexcept {
    return Murmur3Finalize64(k);
  }
};

class alignas(8) MurmurHash3State final {
 public:
  static constexpr std::size_t kBlockBytes = 16U;

  constexpr explicit MurmurHash3State(uint32_t seed = 0U) noexcept {
    Reset(seed);
  }

  constexpr MurmurHash3State(const MurmurHash3State&) noexcept = default;
  constexpr MurmurHash3State& operator=(const MurmurHash3State&) noexcept =
      default;
  constexpr MurmurHash3State(MurmurHash3State&&) noexcept = default;
  constexpr MurmurHash3State& operator=(MurmurHash3State&&) noexcept = default;
  ~MurmurHash3State() noexcept = default;

  constexpr void Reset(uint32_t seed = 0U) noexcept {
    total_len_ = 0ULL;
    h1_ = static_cast<uint64_t>(seed);
    h2_ = static_cast<uint64_t>(seed);
    seed_ = seed;
    tail_size_ = 0U;
    tail_.fill(0U);
  }

  void Update(Slice data) noexcept { Update(data.data(), data.size()); }
  void Update(const void* data, std::size_t len) noexcept;

  void UpdateU8(uint8_t value) noexcept { Update(&value, sizeof(value)); }

  void UpdateLE16(uint16_t value) noexcept {
    uint8_t buf[2];
    endian::StoreLE16(buf, value);
    Update(buf, sizeof(buf));
  }

  void UpdateLE32(uint32_t value) noexcept {
    uint8_t buf[4];
    endian::StoreLE32(buf, value);
    Update(buf, sizeof(buf));
  }

  void UpdateLE64(uint64_t value) noexcept {
    uint8_t buf[8];
    endian::StoreLE64(buf, value);
    Update(buf, sizeof(buf));
  }

  [[nodiscard]] Hash128 Digest() const noexcept;

  [[nodiscard]] uint64_t Digest64() const noexcept { return Digest().low; }

  [[nodiscard]] constexpr uint64_t total_len() const noexcept {
    return total_len_;
  }
  [[nodiscard]] constexpr uint32_t seed() const noexcept { return seed_; }
  [[nodiscard]] constexpr std::size_t buffered_bytes() const noexcept {
    return tail_size_;
  }
  [[nodiscard]] constexpr bool ValidateInvariants() const noexcept {
    return tail_size_ < kBlockBytes &&
           (tail_size_ == static_cast<uint32_t>(total_len_ & 15ULL));
  }

 private:
  uint64_t total_len_{0ULL};
  uint64_t h1_{0ULL};
  uint64_t h2_{0ULL};
  uint32_t seed_{0U};
  uint32_t tail_size_{0U};
  std::array<uint8_t, kBlockBytes> tail_{};
};

using MurmurHash3_x64_128State = MurmurHash3State;

static_assert(std::is_trivially_copyable_v<MurmurHash3State>,
              "MurmurHash3State must be trivially copyable");

// ============================================================================
// Transparent Slice / String Hash & Equality Functors for Hash Containers
// ============================================================================

struct SliceHash final {
  using is_transparent = void;

  uint64_t seed{0ULL};

  constexpr explicit SliceHash(uint64_t hash_seed = 0ULL) noexcept
      : seed(hash_seed) {}

  [[nodiscard]] std::size_t operator()(Slice s) const noexcept {
    return static_cast<std::size_t>(XXHash64::Hash(s, seed));
  }

  [[nodiscard]] std::size_t operator()(std::string_view sv) const noexcept {
    return static_cast<std::size_t>(XXHash64::Hash(Slice(sv), seed));
  }

  [[nodiscard]] std::size_t operator()(const std::string& str) const noexcept {
    return static_cast<std::size_t>(XXHash64::Hash(Slice(str), seed));
  }

  [[nodiscard]] std::size_t operator()(const ByteBuffer& buf) const noexcept {
    return static_cast<std::size_t>(XXHash64::Hash(buf.AsSlice(), seed));
  }
};

struct SliceEqual final {
  using is_transparent = void;

  [[nodiscard]] bool operator()(Slice lhs, Slice rhs) const noexcept {
    return lhs == rhs;
  }
};

}  // namespace aether::common

namespace aether {

using common::FastRange32;
using common::FastRange64;
using common::Hash128;
using common::HashCombine32;
using common::HashCombine64;
using common::Murmur3Finalize32;
using common::Murmur3Finalize64;
using common::MurmurHash3_x64_128;
using common::MurmurHash3_x64_128State;
using common::MurmurHash3State;
using common::SliceEqual;
using common::SliceHash;
using common::SplitMix64Finalize;
using common::XXHash32;
using common::XXHash32State;
using common::XXHash64;
using common::XXHash64State;

}  // namespace aether

namespace std {

template <>
struct hash<aether::common::Hash128> {
  [[nodiscard]] constexpr std::size_t operator()(
      const aether::common::Hash128& h) const noexcept {
    return static_cast<std::size_t>(h.Fold64());
  }
};

}  // namespace std
