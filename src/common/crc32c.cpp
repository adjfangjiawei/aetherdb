#include "aether/common/crc32c.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#include <nmmintrin.h>
#define AETHER_ARCH_X86_64 1
#else
#define AETHER_ARCH_X86_64 0
#endif

namespace aether::common {

namespace {

using SlicingTable = std::array<std::array<uint32_t, 256>, 8>;
using ZeroShiftTable = std::array<std::array<uint32_t, 256>, 4>;
using Gf2Matrix = std::array<uint32_t, 32>;

consteval SlicingTable BuildSlicingTable() noexcept {
  SlicingTable table{};
  for (uint32_t i = 0U; i < 256U; ++i) {
    uint32_t crc = i;
    for (int bit = 0; bit < 8; ++bit) {
      crc = (crc & 1U) != 0U ? ((crc >> 1U) ^ Crc32c::kCastagnoliPolynomial)
                             : (crc >> 1U);
    }
    table[0][i] = crc;
  }
  for (std::size_t slice = 1U; slice < 8U; ++slice) {
    for (std::size_t i = 0U; i < 256U; ++i) {
      const uint32_t prev = table[slice - 1U][i];
      table[slice][i] = (prev >> 8U) ^ table[0][prev & 0xFFU];
    }
  }
  return table;
}

alignas(64) constexpr SlicingTable kCrc32cTable = BuildSlicingTable();

[[nodiscard]] constexpr uint32_t ApplyZeroShift(
    const ZeroShiftTable& table, uint32_t crc) noexcept {
  return table[0][crc & 0xFFU] ^ table[1][(crc >> 8U) & 0xFFU] ^
         table[2][(crc >> 16U) & 0xFFU] ^ table[3][(crc >> 24U) & 0xFFU];
}

[[nodiscard]] constexpr uint32_t Gf2MatrixTimes(const Gf2Matrix& mat,
                                                uint32_t vec) noexcept {
  uint32_t sum = 0U;
  std::size_t idx = 0U;
  while (vec != 0U) {
    if ((vec & 1U) != 0U) {
      sum ^= mat[idx];
    }
    vec >>= 1U;
    ++idx;
  }
  return sum;
}

[[nodiscard]] constexpr Gf2Matrix Gf2MatrixSquare(
    const Gf2Matrix& mat) noexcept {
  Gf2Matrix sq{};
  for (std::size_t n = 0U; n < 32U; ++n) {
    sq[n] = Gf2MatrixTimes(mat, mat[n]);
  }
  return sq;
}

consteval Gf2Matrix BuildZeroBytesOperatorPow2(unsigned int log2_bytes) noexcept {
  Gf2Matrix mat{};
  mat[0] = Crc32c::kCastagnoliPolynomial;
  uint32_t row = 1U;
  for (std::size_t n = 1U; n < 32U; ++n) {
    mat[n] = row;
    row <<= 1U;
  }
  // 3 squarings convert 1 zero-bit operator -> 1 zero-byte (8 bits) operator,
  // plus log2_bytes squarings for 2^log2_bytes zero bytes.
  const unsigned int total_squarings = 3U + log2_bytes;
  for (unsigned int s = 0U; s < total_squarings; ++s) {
    mat = Gf2MatrixSquare(mat);
  }
  return mat;
}

constexpr Gf2Matrix kZeroByteMatrix = BuildZeroBytesOperatorPow2(0U);

consteval ZeroShiftTable BuildZeroShiftTableLog2(
    unsigned int log2_bytes) noexcept {
  const Gf2Matrix mat = BuildZeroBytesOperatorPow2(log2_bytes);
  ZeroShiftTable shift{};
  for (std::size_t lane = 0U; lane < 4U; ++lane) {
    shift[lane][0] = 0U;
    for (std::size_t bit = 0U; bit < 8U; ++bit) {
      const uint32_t basis_col = mat[lane * 8U + bit];
      const std::size_t stride = std::size_t{1U} << bit;
      for (std::size_t prev = 0U; prev < stride; ++prev) {
        shift[lane][stride + prev] = shift[lane][prev] ^ basis_col;
      }
    }
  }
  return shift;
}

alignas(64) constexpr ZeroShiftTable kZeroShift64Table =
    BuildZeroShiftTableLog2(6U);
alignas(64) constexpr ZeroShiftTable kZeroShift256Table =
    BuildZeroShiftTableLog2(8U);

[[nodiscard]] constexpr uint32_t CombineImpl(uint32_t crc_a, uint32_t crc_b,
                                             std::size_t len_b) noexcept {
  if (len_b == 0U) {
    return crc_a;
  }
  if (crc_a == 0U) {
    return crc_b;
  }

  Gf2Matrix op = kZeroByteMatrix;
  uint32_t shifted = crc_a;
  std::size_t rem = len_b;
  while (true) {
    if ((rem & 1U) != 0U) {
      shifted = Gf2MatrixTimes(op, shifted);
    }
    rem >>= 1U;
    if (rem == 0U) {
      break;
    }
    op = Gf2MatrixSquare(op);
  }
  return shifted ^ crc_b;
}

// ============================================================================
// Compile-Time RFC 3720 & Parallel-Shift Verification
// ============================================================================

consteval uint32_t ConstexprExtend(uint32_t prev_crc, const uint8_t* data,
                                   std::size_t len) noexcept {
  uint32_t crc = ~prev_crc;
  for (std::size_t i = 0U; i < len; ++i) {
    crc = (crc >> 8U) ^ kCrc32cTable[0][(crc ^ data[i]) & 0xFFU];
  }
  return ~crc;
}

consteval bool VerifyRfc3720AndParallelTables() noexcept {
  constexpr uint8_t kDigits[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  if (ConstexprExtend(0U, nullptr, 0U) != 0x00000000U) {
    return false;
  }
  if (ConstexprExtend(0U, kDigits, 9U) != 0xE3069283U) {
    return false;
  }

  uint8_t zeros[32]{};
  if (ConstexprExtend(0U, zeros, 32U) != 0x8A9136AAU) {
    return false;
  }

  uint8_t ones[32]{};
  for (uint8_t& b : ones) {
    b = 0xFFU;
  }
  if (ConstexprExtend(0U, ones, 32U) != 0x62A8AB43U) {
    return false;
  }

  uint8_t inc[32]{};
  uint8_t dec[32]{};
  for (std::size_t i = 0U; i < 32U; ++i) {
    inc[i] = static_cast<uint8_t>(i);
    dec[i] = static_cast<uint8_t>(31U - i);
  }
  if (ConstexprExtend(0U, inc, 32U) != 0x46DD794EU) {
    return false;
  }
  if (ConstexprExtend(0U, dec, 32U) != 0x113FDB5CU) {
    return false;
  }

  const uint32_t crc_part1 = ConstexprExtend(0U, kDigits, 4U);
  const uint32_t crc_part2 = ConstexprExtend(0U, kDigits + 4U, 5U);
  if (CombineImpl(crc_part1, crc_part2, 5U) != 0xE3069283U) {
    return false;
  }

  // Verify 3-way 64-byte (192B) parallel stripe identity against sequential.
  uint8_t block192[192]{};
  for (std::size_t i = 0U; i < 192U; ++i) {
    block192[i] = static_cast<uint8_t>((i * 131U + 17U) & 0xFFU);
  }
  const uint32_t seq192 = ConstexprExtend(0x12345678U, block192, 192U);
  uint32_t s0 = ~0x12345678U;
  uint32_t s1 = 0U;
  uint32_t s2 = 0U;
  for (std::size_t i = 0U; i < 64U; ++i) {
    s0 = (s0 >> 8U) ^ kCrc32cTable[0][(s0 ^ block192[i]) & 0xFFU];
    s1 = (s1 >> 8U) ^ kCrc32cTable[0][(s1 ^ block192[64U + i]) & 0xFFU];
    s2 = (s2 >> 8U) ^ kCrc32cTable[0][(s2 ^ block192[128U + i]) & 0xFFU];
  }
  const uint32_t merged192 =
      ~(ApplyZeroShift(kZeroShift64Table,
                       ApplyZeroShift(kZeroShift64Table, s0) ^ s1) ^
        s2);
  if (merged192 != seq192) {
    return false;
  }

  // Verify 256-byte zero shift matches 4x 64-byte zero shifts.
  const uint32_t test_seed = 0xDEADBEEFU;
  uint32_t via64 = test_seed;
  for (int k = 0; k < 4; ++k) {
    via64 = ApplyZeroShift(kZeroShift64Table, via64);
  }
  if (ApplyZeroShift(kZeroShift256Table, test_seed) != via64) {
    return false;
  }

  return true;
}

static_assert(VerifyRfc3720AndParallelTables(),
              "Compile-time Castagnoli CRC32C RFC 3720 self-test failed");
static_assert(Crc32c::Unmask(Crc32c::Mask(0U)) == 0U);
static_assert(Crc32c::Unmask(Crc32c::Mask(0xFFFFFFFFU)) == 0xFFFFFFFFU);
static_assert(Crc32c::Unmask(Crc32c::Mask(0xE3069283U)) == 0xE3069283U);
static_assert(Crc32c::Mask(Crc32c::Unmask(0xA282EAD8U)) == 0xA282EAD8U);

#if AETHER_ARCH_X86_64

[[nodiscard]] bool QueryCpuSse42() noexcept {
  unsigned int eax = 0U;
  unsigned int ebx = 0U;
  unsigned int ecx = 0U;
  unsigned int edx = 0U;
  if (__get_cpuid(1U, &eax, &ebx, &ecx, &edx) == 0) {
    return false;
  }
  constexpr unsigned int kSse42Bit = 1U << 20U;
  return (ecx & kSse42Bit) != 0U;
}

__attribute__((target("sse4.2"))) uint32_t ExtendSse42Kernel(
    uint32_t prev_crc, const uint8_t* p, std::size_t len) noexcept {
  uint64_t c0 = static_cast<uint64_t>(~prev_crc);

  if (len >= 64U) {
    while ((reinterpret_cast<uintptr_t>(p) & 7U) != 0U) {
      c0 = _mm_crc32_u8(static_cast<uint32_t>(c0), *p);
      ++p;
      --len;
    }

    // 3-way parallel 768B (3 x 256B) pipeline for 4KB WAL & 8KB Page frames.
    while (len >= 768U) {
      uint64_t c1 = 0ULL;
      uint64_t c2 = 0ULL;
      const uint8_t* const end_s0 = p + 256U;
      const uint8_t* cur = p;
      while (cur < end_s0) {
        c0 = _mm_crc32_u64(c0, endian::LoadLE64(cur));
        c1 = _mm_crc32_u64(c1, endian::LoadLE64(cur + 256U));
        c2 = _mm_crc32_u64(c2, endian::LoadLE64(cur + 512U));
        c0 = _mm_crc32_u64(c0, endian::LoadLE64(cur + 8U));
        c1 = _mm_crc32_u64(c1, endian::LoadLE64(cur + 264U));
        c2 = _mm_crc32_u64(c2, endian::LoadLE64(cur + 520U));
        cur += 16U;
      }
      const uint32_t r01 = ApplyZeroShift(kZeroShift256Table,
                                          static_cast<uint32_t>(c0)) ^
                           static_cast<uint32_t>(c1);
      c0 = static_cast<uint64_t>(
          ApplyZeroShift(kZeroShift256Table, r01) ^ static_cast<uint32_t>(c2));
      p += 768U;
      len -= 768U;
    }

    // 3-way parallel 192B (3 x 64B) pipeline for medium WAL/SSTable records.
    while (len >= 192U) {
      uint64_t c1 = 0ULL;
      uint64_t c2 = 0ULL;
      for (std::size_t off = 0U; off < 64U; off += 8U) {
        c0 = _mm_crc32_u64(c0, endian::LoadLE64(p + off));
        c1 = _mm_crc32_u64(c1, endian::LoadLE64(p + 64U + off));
        c2 = _mm_crc32_u64(c2, endian::LoadLE64(p + 128U + off));
      }
      const uint32_t r01 = ApplyZeroShift(kZeroShift64Table,
                                          static_cast<uint32_t>(c0)) ^
                           static_cast<uint32_t>(c1);
      c0 = static_cast<uint64_t>(
          ApplyZeroShift(kZeroShift64Table, r01) ^ static_cast<uint32_t>(c2));
      p += 192U;
      len -= 192U;
    }

    while (len >= 32U) {
      c0 = _mm_crc32_u64(c0, endian::LoadLE64(p));
      c0 = _mm_crc32_u64(c0, endian::LoadLE64(p + 8U));
      c0 = _mm_crc32_u64(c0, endian::LoadLE64(p + 16U));
      c0 = _mm_crc32_u64(c0, endian::LoadLE64(p + 24U));
      p += 32U;
      len -= 32U;
    }
  }

  while (len >= 8U) {
    c0 = _mm_crc32_u64(c0, endian::LoadLE64(p));
    p += 8U;
    len -= 8U;
  }

  uint32_t crc32 = static_cast<uint32_t>(c0);
  if (len >= 4U) {
    crc32 = _mm_crc32_u32(crc32, endian::LoadLE32(p));
    p += 4U;
    len -= 4U;
  }
  while (len > 0U) {
    crc32 = _mm_crc32_u8(crc32, *p);
    ++p;
    --len;
  }
  return ~crc32;
}

#endif  // AETHER_ARCH_X86_64

}  // namespace

bool Crc32c::HasHardwareSupport() noexcept {
#if AETHER_ARCH_X86_64
  static const bool kSupported = QueryCpuSse42();
  return kSupported;
#else
  return false;
#endif
}

uint32_t Crc32c::ExtendSoftware(uint32_t prev_crc, const uint8_t* data,
                                std::size_t len) noexcept {
  if (len == 0U || data == nullptr) {
    return prev_crc;
  }

  uint32_t crc = ~prev_crc;
  const uint8_t* p = data;

  while (len > 0U && (reinterpret_cast<uintptr_t>(p) & 7U) != 0U) {
    crc = (crc >> 8U) ^ kCrc32cTable[0][(crc ^ *p) & 0xFFU];
    ++p;
    --len;
  }

  while (len >= 8U) {
    const uint32_t lo = endian::LoadLE32(p) ^ crc;
    const uint32_t hi = endian::LoadLE32(p + 4U);
    crc = kCrc32cTable[7][lo & 0xFFU] ^
          kCrc32cTable[6][(lo >> 8U) & 0xFFU] ^
          kCrc32cTable[5][(lo >> 16U) & 0xFFU] ^
          kCrc32cTable[4][(lo >> 24U) & 0xFFU] ^
          kCrc32cTable[3][hi & 0xFFU] ^
          kCrc32cTable[2][(hi >> 8U) & 0xFFU] ^
          kCrc32cTable[1][(hi >> 16U) & 0xFFU] ^
          kCrc32cTable[0][(hi >> 24U) & 0xFFU];
    p += 8U;
    len -= 8U;
  }

  while (len > 0U) {
    crc = (crc >> 8U) ^ kCrc32cTable[0][(crc ^ *p) & 0xFFU];
    ++p;
    --len;
  }

  return ~crc;
}

uint32_t Crc32c::ExtendHardware(uint32_t prev_crc, const uint8_t* data,
                                std::size_t len) noexcept {
  if (len == 0U || data == nullptr) {
    return prev_crc;
  }
#if AETHER_ARCH_X86_64
  if (HasHardwareSupport()) [[likely]] {
    return ExtendSse42Kernel(prev_crc, data, len);
  }
#endif
  return ExtendSoftware(prev_crc, data, len);
}

uint32_t Crc32c::Extend(uint32_t prev_crc, const void* data,
                        std::size_t len) noexcept {
  if (len == 0U || data == nullptr) {
    return prev_crc;
  }
  const auto* const bytes = static_cast<const uint8_t*>(data);
#if AETHER_ARCH_X86_64
  using KernelFn = uint32_t (*)(uint32_t, const uint8_t*, std::size_t) noexcept;
  static const KernelFn kDispatch =
      HasHardwareSupport() ? &ExtendSse42Kernel
                           : static_cast<KernelFn>(&Crc32c::ExtendSoftware);
  return kDispatch(prev_crc, bytes, len);
#else
  return ExtendSoftware(prev_crc, bytes, len);
#endif
}

uint32_t Crc32c::Combine(uint32_t crc_a, uint32_t crc_b,
                         std::size_t len_b) noexcept {
  return CombineImpl(crc_a, crc_b, len_b);
}

}  // namespace aether::common
