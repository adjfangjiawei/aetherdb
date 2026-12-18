#include "aether/common/hashes.h"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

namespace aether::common {

namespace {

constexpr char kHexLower[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
constexpr char kHexUpper[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

// Unaligned-safe LE loaders that emit direct `endian::LoadLE{32,64}` calls at
// runtime while supporting `consteval` verification at compile time.
[[nodiscard]] constexpr uint32_t LoadLE32Compat(const uint8_t* p) noexcept {
  if (!std::is_constant_evaluated()) {
    return endian::LoadLE32(p);
  }
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8U) |
         (static_cast<uint32_t>(p[2]) << 16U) |
         (static_cast<uint32_t>(p[3]) << 24U);
}

[[nodiscard]] constexpr uint64_t LoadLE64Compat(const uint8_t* p) noexcept {
  if (!std::is_constant_evaluated()) {
    return endian::LoadLE64(p);
  }
  uint64_t out = 0ULL;
  for (std::size_t i = 0U; i < 8U; ++i) {
    out |= static_cast<uint64_t>(p[i]) << (i * 8U);
  }
  return out;
}

constexpr void StoreLE64Compat(uint8_t* dst, uint64_t v) noexcept {
  if (!std::is_constant_evaluated()) {
    endian::StoreLE64(dst, v);
    return;
  }
  for (std::size_t i = 0U; i < 8U; ++i) {
    dst[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFULL);
  }
}

constexpr void CopyBytesCompat(uint8_t* dst, const uint8_t* src,
                               std::size_t n) noexcept {
  if (std::is_constant_evaluated()) {
    for (std::size_t i = 0U; i < n; ++i) {
      dst[i] = src[i];
    }
  } else if (n > 0U) {
    std::memcpy(dst, src, n);
  }
}

void FormatWordHexBE64(uint64_t word, bool uppercase, char out[16]) noexcept {
  const char* alphabet = uppercase ? kHexUpper : kHexLower;
  for (std::size_t i = 0U; i < 16U; ++i) {
    const unsigned shift = static_cast<unsigned>((15U - i) * 4U);
    out[i] = alphabet[(word >> shift) & 0x0FULL];
  }
}

void FormatWordHexBE32(uint32_t word, bool uppercase, char out[8]) noexcept {
  const char* alphabet = uppercase ? kHexUpper : kHexLower;
  for (std::size_t i = 0U; i < 8U; ++i) {
    const unsigned shift = static_cast<unsigned>((7U - i) * 4U);
    out[i] = alphabet[(word >> shift) & 0x0FU];
  }
}

// ============================================================================
// xxHash64 Core Kernels
// ============================================================================

[[nodiscard]] constexpr uint64_t Xxh64Round(uint64_t acc,
                                            uint64_t input) noexcept {
  acc += input * XXHash64::kPrime2;
  acc = std::rotl(acc, 31);
  acc *= XXHash64::kPrime1;
  return acc;
}

[[nodiscard]] constexpr uint64_t Xxh64MergeAccumulator(uint64_t acc,
                                                       uint64_t val) noexcept {
  val = Xxh64Round(0ULL, val);
  acc ^= val;
  acc = acc * XXHash64::kPrime1 + XXHash64::kPrime4;
  return acc;
}

[[nodiscard]] constexpr uint64_t Xxh64Converge(uint64_t v1, uint64_t v2,
                                               uint64_t v3,
                                               uint64_t v4) noexcept {
  uint64_t h64 = std::rotl(v1, 1) + std::rotl(v2, 7) + std::rotl(v3, 12) +
                 std::rotl(v4, 18);
  h64 = Xxh64MergeAccumulator(h64, v1);
  h64 = Xxh64MergeAccumulator(h64, v2);
  h64 = Xxh64MergeAccumulator(h64, v3);
  h64 = Xxh64MergeAccumulator(h64, v4);
  return h64;
}

[[nodiscard]] constexpr uint64_t Xxh64FinalizeTail(uint64_t h64,
                                                   const uint8_t* p,
                                                   std::size_t rem) noexcept {
  while (rem >= 8U) {
    const uint64_t k1 = Xxh64Round(0ULL, LoadLE64Compat(p));
    p += 8U;
    rem -= 8U;
    h64 ^= k1;
    h64 = std::rotl(h64, 27) * XXHash64::kPrime1 + XXHash64::kPrime4;
  }

  if (rem >= 4U) {
    h64 ^= static_cast<uint64_t>(LoadLE32Compat(p)) * XXHash64::kPrime1;
    p += 4U;
    rem -= 4U;
    h64 = std::rotl(h64, 23) * XXHash64::kPrime2 + XXHash64::kPrime3;
  }

  while (rem > 0U) {
    h64 ^= static_cast<uint64_t>(*p++) * XXHash64::kPrime5;
    --rem;
    h64 = std::rotl(h64, 11) * XXHash64::kPrime1;
  }

  return XXHash64::Avalanche(h64);
}

[[nodiscard]] constexpr uint64_t Xxh64OneShotImpl(const uint8_t* data,
                                                  std::size_t len,
                                                  uint64_t seed) noexcept {
  constexpr uint8_t kZeroByte = 0U;
  const uint8_t* p = (data != nullptr) ? data : &kZeroByte;
  const std::size_t effective_len = (data != nullptr) ? len : 0U;
  std::size_t rem = effective_len;
  uint64_t h64 = 0ULL;

  if (effective_len >= 32U) {
    uint64_t v1 = seed + XXHash64::kPrime1 + XXHash64::kPrime2;
    uint64_t v2 = seed + XXHash64::kPrime2;
    uint64_t v3 = seed;
    uint64_t v4 = seed - XXHash64::kPrime1;

    // 2-stripe (64B) unrolled register-promoted loop.
    while (rem >= 64U) {
      v1 = Xxh64Round(v1, LoadLE64Compat(p + 0U));
      v2 = Xxh64Round(v2, LoadLE64Compat(p + 8U));
      v3 = Xxh64Round(v3, LoadLE64Compat(p + 16U));
      v4 = Xxh64Round(v4, LoadLE64Compat(p + 24U));

      v1 = Xxh64Round(v1, LoadLE64Compat(p + 32U));
      v2 = Xxh64Round(v2, LoadLE64Compat(p + 40U));
      v3 = Xxh64Round(v3, LoadLE64Compat(p + 48U));
      v4 = Xxh64Round(v4, LoadLE64Compat(p + 56U));

      p += 64U;
      rem -= 64U;
    }

    if (rem >= 32U) {
      v1 = Xxh64Round(v1, LoadLE64Compat(p + 0U));
      v2 = Xxh64Round(v2, LoadLE64Compat(p + 8U));
      v3 = Xxh64Round(v3, LoadLE64Compat(p + 16U));
      v4 = Xxh64Round(v4, LoadLE64Compat(p + 24U));
      p += 32U;
      rem -= 32U;
    }

    h64 = Xxh64Converge(v1, v2, v3, v4);
  } else {
    h64 = seed + XXHash64::kPrime5;
  }

  h64 += static_cast<uint64_t>(effective_len);
  return Xxh64FinalizeTail(h64, p, rem);
}

// ============================================================================
// xxHash32 Core Kernels
// ============================================================================

[[nodiscard]] constexpr uint32_t Xxh32Round(uint32_t acc,
                                            uint32_t input) noexcept {
  acc += input * XXHash32::kPrime2;
  acc = std::rotl(acc, 13);
  acc *= XXHash32::kPrime1;
  return acc;
}

[[nodiscard]] constexpr uint32_t Xxh32Converge(uint32_t v1, uint32_t v2,
                                               uint32_t v3,
                                               uint32_t v4) noexcept {
  return std::rotl(v1, 1) + std::rotl(v2, 7) + std::rotl(v3, 12) +
         std::rotl(v4, 18);
}

[[nodiscard]] constexpr uint32_t Xxh32FinalizeTail(uint32_t h32,
                                                   const uint8_t* p,
                                                   std::size_t rem) noexcept {
  while (rem >= 4U) {
    h32 += LoadLE32Compat(p) * XXHash32::kPrime3;
    p += 4U;
    rem -= 4U;
    h32 = std::rotl(h32, 17) * XXHash32::kPrime4;
  }

  while (rem > 0U) {
    h32 += static_cast<uint32_t>(*p++) * XXHash32::kPrime5;
    --rem;
    h32 = std::rotl(h32, 11) * XXHash32::kPrime1;
  }

  return XXHash32::Avalanche(h32);
}

[[nodiscard]] constexpr uint32_t Xxh32OneShotImpl(const uint8_t* data,
                                                  std::size_t len,
                                                  uint32_t seed) noexcept {
  constexpr uint8_t kZeroByte = 0U;
  const uint8_t* p = (data != nullptr) ? data : &kZeroByte;
  const std::size_t effective_len = (data != nullptr) ? len : 0U;
  std::size_t rem = effective_len;
  uint32_t h32 = 0U;

  if (effective_len >= 16U) {
    uint32_t v1 = seed + XXHash32::kPrime1 + XXHash32::kPrime2;
    uint32_t v2 = seed + XXHash32::kPrime2;
    uint32_t v3 = seed;
    uint32_t v4 = seed - XXHash32::kPrime1;

    // 2-stripe (32B) unrolled register-promoted loop.
    while (rem >= 32U) {
      v1 = Xxh32Round(v1, LoadLE32Compat(p + 0U));
      v2 = Xxh32Round(v2, LoadLE32Compat(p + 4U));
      v3 = Xxh32Round(v3, LoadLE32Compat(p + 8U));
      v4 = Xxh32Round(v4, LoadLE32Compat(p + 12U));

      v1 = Xxh32Round(v1, LoadLE32Compat(p + 16U));
      v2 = Xxh32Round(v2, LoadLE32Compat(p + 20U));
      v3 = Xxh32Round(v3, LoadLE32Compat(p + 24U));
      v4 = Xxh32Round(v4, LoadLE32Compat(p + 28U));

      p += 32U;
      rem -= 32U;
    }

    if (rem >= 16U) {
      v1 = Xxh32Round(v1, LoadLE32Compat(p + 0U));
      v2 = Xxh32Round(v2, LoadLE32Compat(p + 4U));
      v3 = Xxh32Round(v3, LoadLE32Compat(p + 8U));
      v4 = Xxh32Round(v4, LoadLE32Compat(p + 12U));
      p += 16U;
      rem -= 16U;
    }

    h32 = Xxh32Converge(v1, v2, v3, v4);
  } else {
    h32 = seed + XXHash32::kPrime5;
  }

  h32 += static_cast<uint32_t>(effective_len);
  return Xxh32FinalizeTail(h32, p, rem);
}

// ============================================================================
// MurmurHash3_x64_128 Core Kernels (Austin Appleby Specification)
// ============================================================================

[[nodiscard]] constexpr uint64_t MurmurMixK1(uint64_t k1) noexcept {
  k1 *= MurmurHash3_x64_128::kC1;
  k1 = std::rotl(k1, 31);
  k1 *= MurmurHash3_x64_128::kC2;
  return k1;
}

[[nodiscard]] constexpr uint64_t MurmurMixK2(uint64_t k2) noexcept {
  k2 *= MurmurHash3_x64_128::kC2;
  k2 = std::rotl(k2, 33);
  k2 *= MurmurHash3_x64_128::kC1;
  return k2;
}

constexpr void MurmurMixBlock128(uint64_t& h1, uint64_t& h2, uint64_t k1,
                                 uint64_t k2) noexcept {
  h1 ^= MurmurMixK1(k1);
  h1 = std::rotl(h1, 27);
  h1 += h2;
  h1 = h1 * 5ULL + 0x52DCE729ULL;

  h2 ^= MurmurMixK2(k2);
  h2 = std::rotl(h2, 31);
  h2 += h1;
  h2 = h2 * 5ULL + 0x38495AB5ULL;
}

[[nodiscard]] constexpr Hash128 MurmurFinalizeTailAndFmix(
    uint64_t h1, uint64_t h2, const uint8_t* tail, std::size_t tail_len,
    uint64_t total_len) noexcept {
  uint64_t k1 = 0ULL;
  uint64_t k2 = 0ULL;

  switch (tail_len & 15U) {
    case 15U:
      k2 ^= static_cast<uint64_t>(tail[14]) << 48U;
      [[fallthrough]];
    case 14U:
      k2 ^= static_cast<uint64_t>(tail[13]) << 40U;
      [[fallthrough]];
    case 13U:
      k2 ^= static_cast<uint64_t>(tail[12]) << 32U;
      [[fallthrough]];
    case 12U:
      k2 ^= static_cast<uint64_t>(tail[11]) << 24U;
      [[fallthrough]];
    case 11U:
      k2 ^= static_cast<uint64_t>(tail[10]) << 16U;
      [[fallthrough]];
    case 10U:
      k2 ^= static_cast<uint64_t>(tail[9]) << 8U;
      [[fallthrough]];
    case 9U:
      k2 ^= static_cast<uint64_t>(tail[8]) << 0U;
      h2 ^= MurmurMixK2(k2);
      [[fallthrough]];

    case 8U:
      k1 ^= static_cast<uint64_t>(tail[7]) << 56U;
      [[fallthrough]];
    case 7U:
      k1 ^= static_cast<uint64_t>(tail[6]) << 48U;
      [[fallthrough]];
    case 6U:
      k1 ^= static_cast<uint64_t>(tail[5]) << 40U;
      [[fallthrough]];
    case 5U:
      k1 ^= static_cast<uint64_t>(tail[4]) << 32U;
      [[fallthrough]];
    case 4U:
      k1 ^= static_cast<uint64_t>(tail[3]) << 24U;
      [[fallthrough]];
    case 3U:
      k1 ^= static_cast<uint64_t>(tail[2]) << 16U;
      [[fallthrough]];
    case 2U:
      k1 ^= static_cast<uint64_t>(tail[1]) << 8U;
      [[fallthrough]];
    case 1U:
      k1 ^= static_cast<uint64_t>(tail[0]) << 0U;
      h1 ^= MurmurMixK1(k1);
      break;
    default:
      break;
  }

  h1 ^= total_len;
  h2 ^= total_len;

  h1 += h2;
  h2 += h1;

  h1 = MurmurHash3_x64_128::Fmix64(h1);
  h2 = MurmurHash3_x64_128::Fmix64(h2);

  h1 += h2;
  h2 += h1;

  return Hash128{h1, h2};
}

[[nodiscard]] constexpr Hash128 MurmurOneShotImpl(const uint8_t* data,
                                                  std::size_t len,
                                                  uint32_t seed) noexcept {
  constexpr uint8_t kZeroByte = 0U;
  const uint8_t* p = (data != nullptr) ? data : &kZeroByte;
  const std::size_t effective_len = (data != nullptr) ? len : 0U;

  uint64_t h1 = static_cast<uint64_t>(seed);
  uint64_t h2 = static_cast<uint64_t>(seed);

  const std::size_t nblocks = effective_len >> 4U;
  for (std::size_t i = 0U; i < nblocks; ++i) {
    const uint64_t k1 = LoadLE64Compat(p + (i << 4U));
    const uint64_t k2 = LoadLE64Compat(p + (i << 4U) + 8U);
    MurmurMixBlock128(h1, h2, k1, k2);
  }

  const uint8_t* tail = p + (nblocks << 4U);
  return MurmurFinalizeTailAndFmix(h1, h2, tail, effective_len & 15U,
                                   static_cast<uint64_t>(effective_len));
}

// ============================================================================
// Shared `constexpr` Streaming State Helpers (Used by Runtime & `consteval`)
// ============================================================================

constexpr void Xxh64StateUpdateImpl(uint64_t& total_len, bool& large_len,
                                    uint64_t& v1_ref, uint64_t& v2_ref,
                                    uint64_t& v3_ref, uint64_t& v4_ref,
                                    uint8_t* mem64, uint32_t& memsize,
                                    const uint8_t* p,
                                    std::size_t len) noexcept {
  if (len == 0U || p == nullptr) {
    return;
  }

  const uint64_t prev_total = total_len;
  total_len += static_cast<uint64_t>(len);
  if (len >= 32U || total_len >= 32ULL || total_len < prev_total) {
    large_len = true;
  }

  if (static_cast<std::size_t>(memsize) + len < 32U) {
    CopyBytesCompat(mem64 + memsize, p, len);
    memsize += static_cast<uint32_t>(len);
    return;
  }

  std::size_t rem = len;
  if (memsize > 0U) {
    const std::size_t fill = 32U - static_cast<std::size_t>(memsize);
    CopyBytesCompat(mem64 + memsize, p, fill);
    v1_ref = Xxh64Round(v1_ref, LoadLE64Compat(mem64 + 0U));
    v2_ref = Xxh64Round(v2_ref, LoadLE64Compat(mem64 + 8U));
    v3_ref = Xxh64Round(v3_ref, LoadLE64Compat(mem64 + 16U));
    v4_ref = Xxh64Round(v4_ref, LoadLE64Compat(mem64 + 24U));
    p += fill;
    rem -= fill;
    memsize = 0U;
  }

  if (rem >= 32U) {
    uint64_t v1 = v1_ref;
    uint64_t v2 = v2_ref;
    uint64_t v3 = v3_ref;
    uint64_t v4 = v4_ref;

    while (rem >= 64U) {
      v1 = Xxh64Round(v1, LoadLE64Compat(p + 0U));
      v2 = Xxh64Round(v2, LoadLE64Compat(p + 8U));
      v3 = Xxh64Round(v3, LoadLE64Compat(p + 16U));
      v4 = Xxh64Round(v4, LoadLE64Compat(p + 24U));

      v1 = Xxh64Round(v1, LoadLE64Compat(p + 32U));
      v2 = Xxh64Round(v2, LoadLE64Compat(p + 40U));
      v3 = Xxh64Round(v3, LoadLE64Compat(p + 48U));
      v4 = Xxh64Round(v4, LoadLE64Compat(p + 56U));

      p += 64U;
      rem -= 64U;
    }

    if (rem >= 32U) {
      v1 = Xxh64Round(v1, LoadLE64Compat(p + 0U));
      v2 = Xxh64Round(v2, LoadLE64Compat(p + 8U));
      v3 = Xxh64Round(v3, LoadLE64Compat(p + 16U));
      v4 = Xxh64Round(v4, LoadLE64Compat(p + 24U));
      p += 32U;
      rem -= 32U;
    }

    v1_ref = v1;
    v2_ref = v2;
    v3_ref = v3;
    v4_ref = v4;
  }

  if (rem > 0U) {
    CopyBytesCompat(mem64, p, rem);
    memsize = static_cast<uint32_t>(rem);
  }
}

[[nodiscard]] constexpr uint64_t Xxh64StateDigestImpl(
    uint64_t total_len, bool large_len, uint64_t seed, uint64_t v1, uint64_t v2,
    uint64_t v3, uint64_t v4, const uint8_t* mem64, uint32_t memsize) noexcept {
  uint64_t h64 =
      large_len ? Xxh64Converge(v1, v2, v3, v4) : (seed + XXHash64::kPrime5);
  h64 += total_len;
  return Xxh64FinalizeTail(h64, mem64, static_cast<std::size_t>(memsize));
}

constexpr void Xxh32StateUpdateImpl(uint64_t& total_len, bool& large_len,
                                    uint32_t& v1_ref, uint32_t& v2_ref,
                                    uint32_t& v3_ref, uint32_t& v4_ref,
                                    uint8_t* mem32, uint32_t& memsize,
                                    const uint8_t* p,
                                    std::size_t len) noexcept {
  if (len == 0U || p == nullptr) {
    return;
  }

  const uint64_t prev_total = total_len;
  total_len += static_cast<uint64_t>(len);
  if (len >= 16U || total_len >= 16ULL || total_len < prev_total) {
    large_len = true;
  }

  if (static_cast<std::size_t>(memsize) + len < 16U) {
    CopyBytesCompat(mem32 + memsize, p, len);
    memsize += static_cast<uint32_t>(len);
    return;
  }

  std::size_t rem = len;
  if (memsize > 0U) {
    const std::size_t fill = 16U - static_cast<std::size_t>(memsize);
    CopyBytesCompat(mem32 + memsize, p, fill);
    v1_ref = Xxh32Round(v1_ref, LoadLE32Compat(mem32 + 0U));
    v2_ref = Xxh32Round(v2_ref, LoadLE32Compat(mem32 + 4U));
    v3_ref = Xxh32Round(v3_ref, LoadLE32Compat(mem32 + 8U));
    v4_ref = Xxh32Round(v4_ref, LoadLE32Compat(mem32 + 12U));
    p += fill;
    rem -= fill;
    memsize = 0U;
  }

  if (rem >= 16U) {
    uint32_t v1 = v1_ref;
    uint32_t v2 = v2_ref;
    uint32_t v3 = v3_ref;
    uint32_t v4 = v4_ref;

    while (rem >= 32U) {
      v1 = Xxh32Round(v1, LoadLE32Compat(p + 0U));
      v2 = Xxh32Round(v2, LoadLE32Compat(p + 4U));
      v3 = Xxh32Round(v3, LoadLE32Compat(p + 8U));
      v4 = Xxh32Round(v4, LoadLE32Compat(p + 12U));

      v1 = Xxh32Round(v1, LoadLE32Compat(p + 16U));
      v2 = Xxh32Round(v2, LoadLE32Compat(p + 20U));
      v3 = Xxh32Round(v3, LoadLE32Compat(p + 24U));
      v4 = Xxh32Round(v4, LoadLE32Compat(p + 28U));

      p += 32U;
      rem -= 32U;
    }

    if (rem >= 16U) {
      v1 = Xxh32Round(v1, LoadLE32Compat(p + 0U));
      v2 = Xxh32Round(v2, LoadLE32Compat(p + 4U));
      v3 = Xxh32Round(v3, LoadLE32Compat(p + 8U));
      v4 = Xxh32Round(v4, LoadLE32Compat(p + 12U));
      p += 16U;
      rem -= 16U;
    }

    v1_ref = v1;
    v2_ref = v2;
    v3_ref = v3;
    v4_ref = v4;
  }

  if (rem > 0U) {
    CopyBytesCompat(mem32, p, rem);
    memsize = static_cast<uint32_t>(rem);
  }
}

[[nodiscard]] constexpr uint32_t Xxh32StateDigestImpl(
    uint64_t total_len, bool large_len, uint32_t seed, uint32_t v1, uint32_t v2,
    uint32_t v3, uint32_t v4, const uint8_t* mem32, uint32_t memsize) noexcept {
  uint32_t h32 =
      large_len ? Xxh32Converge(v1, v2, v3, v4) : (seed + XXHash32::kPrime5);
  h32 += static_cast<uint32_t>(total_len);
  return Xxh32FinalizeTail(h32, mem32, static_cast<std::size_t>(memsize));
}

constexpr void MurmurStateUpdateImpl(uint64_t& total_len, uint64_t& h1_ref,
                                     uint64_t& h2_ref, uint8_t* tail,
                                     uint32_t& tail_size, const uint8_t* p,
                                     std::size_t len) noexcept {
  if (len == 0U || p == nullptr) {
    return;
  }

  total_len += static_cast<uint64_t>(len);

  if (static_cast<std::size_t>(tail_size) + len < 16U) {
    CopyBytesCompat(tail + tail_size, p, len);
    tail_size += static_cast<uint32_t>(len);
    return;
  }

  std::size_t rem = len;
  if (tail_size > 0U) {
    const std::size_t fill = 16U - static_cast<std::size_t>(tail_size);
    CopyBytesCompat(tail + tail_size, p, fill);
    MurmurMixBlock128(h1_ref, h2_ref, LoadLE64Compat(tail),
                      LoadLE64Compat(tail + 8U));
    p += fill;
    rem -= fill;
    tail_size = 0U;
  }

  if (rem >= 16U) {
    uint64_t h1 = h1_ref;
    uint64_t h2 = h2_ref;
    while (rem >= 16U) {
      MurmurMixBlock128(h1, h2, LoadLE64Compat(p), LoadLE64Compat(p + 8U));
      p += 16U;
      rem -= 16U;
    }
    h1_ref = h1;
    h2_ref = h2;
  }

  if (rem > 0U) {
    CopyBytesCompat(tail, p, rem);
    tail_size = static_cast<uint32_t>(rem);
  }
}

// ============================================================================
// Compile-Time Self-Verification (`static_assert` — Zero Runtime Overhead)
// ============================================================================

consteval bool VerifyOfficialVectorsAndStreaming() noexcept {
  // E1: Official empty-string vectors (seed = 0).
  if (Xxh64OneShotImpl(nullptr, 0U, 0ULL) != 0xEF46DB3751D8E999ULL) {
    return false;
  }
  if (Xxh32OneShotImpl(nullptr, 0U, 0U) != 0x02CC5D05U) {
    return false;
  }

  // Official xxHash sanity-buffer generator (`byteGen` from xxHash spec):
  // byteGen starts at PRIME32_1; buf[i] = byteGen >> 56; byteGen *= PRIME64_1.
  std::array<uint8_t, 128> sanity{};
  uint64_t byte_gen = XXHash32::kPrime1;
  for (std::size_t i = 0U; i < sanity.size(); ++i) {
    sanity[i] = static_cast<uint8_t>(byte_gen >> 56U);
    byte_gen *= XXHash64::kPrime1;
  }
  // Ensure high-bit bytes (>= 0x80) are explicitly present in test buffer.
  sanity[0] = 0xFFU;
  sanity[15] = 0x80U;
  sanity[31] = 0xFEU;
  sanity[32] = 0xA5U;
  sanity[99] = 0xF0U;

  // E4: Empty Slice with non-zero seeds produces distinct non-zero hashes.
  const uint64_t x64_empty_seeded =
      Xxh64OneShotImpl(sanity.data(), 0U, 0x9E3779B1ULL);
  const uint32_t x32_empty_seeded =
      Xxh32OneShotImpl(sanity.data(), 0U, 0x9E3779B1U);
  const Hash128 mm_empty_0 = MurmurOneShotImpl(sanity.data(), 0U, 0U);
  const Hash128 mm_empty_seeded =
      MurmurOneShotImpl(sanity.data(), 0U, 0x9E3779B1U);
  if (x64_empty_seeded == 0ULL || x64_empty_seeded == 0xEF46DB3751D8E999ULL) {
    return false;
  }
  if (x32_empty_seeded == 0U || x32_empty_seeded == 0x02CC5D05U) {
    return false;
  }
  if (mm_empty_0.low != 0ULL || mm_empty_0.high != 0ULL) {
    return false;
  }
  if (mm_empty_seeded.low == 0ULL || mm_empty_seeded.high == 0ULL ||
      mm_empty_seeded.low == mm_empty_seeded.high) {
    return false;
  }

  // C1, E1, E2: Cross-chunk streaming equivalence + non-destructive Digest()
  // across key boundary lengths (0, 1, 4, 15, 16, 17, 31, 32, 33, 64, 100)
  // and prime/stripe step sizes (1, 3, 7, 16, 17, 31, 32, 33).
  constexpr std::array<std::size_t, 8> kChunkSizes = {1U,  3U,  7U,  16U,
                                                      17U, 31U, 32U, 33U};
  constexpr uint64_t kSeed64 = 0x123456789ABCDEF0ULL;
  constexpr uint32_t kSeed32 = 0x9E3779B1U;

  for (const std::size_t chunk_sz : kChunkSizes) {
    uint64_t x64_len = 0ULL;
    bool x64_large = false;
    uint64_t x64_v1 = kSeed64 + XXHash64::kPrime1 + XXHash64::kPrime2;
    uint64_t x64_v2 = kSeed64 + XXHash64::kPrime2;
    uint64_t x64_v3 = kSeed64;
    uint64_t x64_v4 = kSeed64 - XXHash64::kPrime1;
    std::array<uint8_t, 32> x64_mem{};
    uint32_t x64_memsize = 0U;

    uint64_t x32_len = 0ULL;
    bool x32_large = false;
    uint32_t x32_v1 = kSeed32 + XXHash32::kPrime1 + XXHash32::kPrime2;
    uint32_t x32_v2 = kSeed32 + XXHash32::kPrime2;
    uint32_t x32_v3 = kSeed32;
    uint32_t x32_v4 = kSeed32 - XXHash32::kPrime1;
    std::array<uint8_t, 16> x32_mem{};
    uint32_t x32_memsize = 0U;

    uint64_t mm_len = 0ULL;
    uint64_t mm_h1 = kSeed32;
    uint64_t mm_h2 = kSeed32;
    std::array<uint8_t, 16> mm_tail{};
    uint32_t mm_tail_size = 0U;

    std::size_t offset = 0U;
    while (offset <= 100U) {
      // E2: Call Digest() twice at every intermediate prefix before advancing!
      const uint64_t d64_a = Xxh64StateDigestImpl(
          x64_len, x64_large, kSeed64, x64_v1, x64_v2, x64_v3, x64_v4,
          x64_mem.data(), x64_memsize);
      const uint64_t d64_b = Xxh64StateDigestImpl(
          x64_len, x64_large, kSeed64, x64_v1, x64_v2, x64_v3, x64_v4,
          x64_mem.data(), x64_memsize);
      if (d64_a != d64_b ||
          d64_a != Xxh64OneShotImpl(sanity.data(), offset, kSeed64)) {
        return false;
      }

      const uint32_t d32_a = Xxh32StateDigestImpl(
          x32_len, x32_large, kSeed32, x32_v1, x32_v2, x32_v3, x32_v4,
          x32_mem.data(), x32_memsize);
      const uint32_t d32_b = Xxh32StateDigestImpl(
          x32_len, x32_large, kSeed32, x32_v1, x32_v2, x32_v3, x32_v4,
          x32_mem.data(), x32_memsize);
      if (d32_a != d32_b ||
          d32_a != Xxh32OneShotImpl(sanity.data(), offset, kSeed32)) {
        return false;
      }

      const Hash128 dmm = MurmurFinalizeTailAndFmix(
          mm_h1, mm_h2, mm_tail.data(), mm_tail_size, mm_len);
      if (dmm != MurmurOneShotImpl(sanity.data(), offset, kSeed32)) {
        return false;
      }

      if (offset == 100U) {
        break;
      }
      const std::size_t step =
          (offset + chunk_sz <= 100U) ? chunk_sz : (100U - offset);
      Xxh64StateUpdateImpl(x64_len, x64_large, x64_v1, x64_v2, x64_v3, x64_v4,
                           x64_mem.data(), x64_memsize, sanity.data() + offset,
                           step);
      Xxh32StateUpdateImpl(x32_len, x32_large, x32_v1, x32_v2, x32_v3, x32_v4,
                           x32_mem.data(), x32_memsize, sanity.data() + offset,
                           step);
      MurmurStateUpdateImpl(mm_len, mm_h1, mm_h2, mm_tail.data(), mm_tail_size,
                            sanity.data() + offset, step);
      offset += step;
    }
  }

  // E3: Canonical Austin Appleby SMHasher `VerificationTest` (0x6384BA69U)
  // Exercises all lengths 0..255 (every tail length 0..15 and high-bit bytes
  // 0x80..0xFF) with seeds 256..1.
  std::array<uint8_t, 256> sm_key{};
  std::array<uint8_t, 16U * 256U> sm_hashes{};
  for (std::size_t i = 0U; i < 256U; ++i) {
    sm_key[i] = static_cast<uint8_t>(i);
    const Hash128 h = MurmurOneShotImpl(sm_key.data(), i,
                                        static_cast<uint32_t>(256U - i));
    StoreLE64Compat(sm_hashes.data() + i * 16U, h.low);
    StoreLE64Compat(sm_hashes.data() + i * 16U + 8U, h.high);
  }
  const Hash128 sm_final =
      MurmurOneShotImpl(sm_hashes.data(), sm_hashes.size(), 0U);
  if (static_cast<uint32_t>(sm_final.low & 0xFFFFFFFFULL) != 0x6384BA69U) {
    return false;
  }

  // Mixers & Combiners algebraic sanity checks.
  if (SplitMix64Finalize(0ULL) != 0ULL) {
    return false;
  }
  if (HashCombine64(0ULL, 0ULL) == 0ULL) {
    return false;
  }
  if (HashCombine64(1ULL, 2ULL) == HashCombine64(2ULL, 1ULL)) {
    return false;
  }

  return true;
}

static_assert(VerifyOfficialVectorsAndStreaming(),
              "Hash algorithms failed compile-time specification verification");

}  // namespace

// ============================================================================
// Hash128 Public Out-of-Line Methods
// ============================================================================

std::string Hash128::ToHex(bool uppercase) const {
  std::string out(32U, '\0');
  FormatWordHexBE64(high, uppercase, out.data());
  FormatWordHexBE64(low, uppercase, out.data() + 16U);
  return out;
}

// ============================================================================
// XXHash64 & XXHash64State Public Implementations
// ============================================================================

uint64_t XXHash64::Hash(const void* data, std::size_t len,
                        uint64_t seed) noexcept {
  return Xxh64OneShotImpl(static_cast<const uint8_t*>(data), len, seed);
}

uint64_t XXHash64::HashLE64(uint64_t value, uint64_t seed) noexcept {
  uint64_t h64 = seed + kPrime5 + 8ULL;
  const uint64_t k1 = Xxh64Round(0ULL, value);
  h64 ^= k1;
  h64 = std::rotl(h64, 27) * kPrime1 + kPrime4;
  return Avalanche(h64);
}

std::string XXHash64::ToHex(uint64_t digest, bool uppercase) {
  std::string out(16U, '\0');
  FormatWordHexBE64(digest, uppercase, out.data());
  return out;
}

void XXHash64State::Update(const void* data, std::size_t len) noexcept {
  Xxh64StateUpdateImpl(total_len_, large_len_, v1_, v2_, v3_, v4_,
                       mem64_.data(), memsize_,
                       static_cast<const uint8_t*>(data), len);
}

uint64_t XXHash64State::Digest() const noexcept {
  return Xxh64StateDigestImpl(total_len_, large_len_, seed_, v1_, v2_, v3_, v4_,
                              mem64_.data(), memsize_);
}

// ============================================================================
// XXHash32 & XXHash32State Public Implementations
// ============================================================================

uint32_t XXHash32::Hash(const void* data, std::size_t len,
                        uint32_t seed) noexcept {
  return Xxh32OneShotImpl(static_cast<const uint8_t*>(data), len, seed);
}

uint32_t XXHash32::HashLE32(uint32_t value, uint32_t seed) noexcept {
  uint32_t h32 = seed + kPrime5 + 4U;
  h32 += value * kPrime3;
  h32 = std::rotl(h32, 17) * kPrime4;
  return Avalanche(h32);
}

std::string XXHash32::ToHex(uint32_t digest, bool uppercase) {
  std::string out(8U, '\0');
  FormatWordHexBE32(digest, uppercase, out.data());
  return out;
}

void XXHash32State::Update(const void* data, std::size_t len) noexcept {
  Xxh32StateUpdateImpl(total_len_, large_len_, v1_, v2_, v3_, v4_,
                       mem32_.data(), memsize_,
                       static_cast<const uint8_t*>(data), len);
}

uint32_t XXHash32State::Digest() const noexcept {
  return Xxh32StateDigestImpl(total_len_, large_len_, seed_, v1_, v2_, v3_, v4_,
                              mem32_.data(), memsize_);
}

// ============================================================================
// MurmurHash3_x64_128 & MurmurHash3State Public Implementations
// ============================================================================

Hash128 MurmurHash3_x64_128::Hash(const void* data, std::size_t len,
                                  uint32_t seed) noexcept {
  return MurmurOneShotImpl(static_cast<const uint8_t*>(data), len, seed);
}

void MurmurHash3State::Update(const void* data, std::size_t len) noexcept {
  MurmurStateUpdateImpl(total_len_, h1_, h2_, tail_.data(), tail_size_,
                        static_cast<const uint8_t*>(data), len);
}

Hash128 MurmurHash3State::Digest() const noexcept {
  return MurmurFinalizeTailAndFmix(
      h1_, h2_, tail_.data(), static_cast<std::size_t>(tail_size_), total_len_);
}

}  // namespace aether::common
