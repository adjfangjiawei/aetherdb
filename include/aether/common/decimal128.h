#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <string_view>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

__extension__ using Int128 = __int128;
__extension__ using UInt128 = unsigned __int128;

inline constexpr uint8_t kMaxDecimalPrecision = 38U;

namespace detail {

consteval std::array<Int128, kMaxDecimalPrecision + 1U>
BuildDecimalPow10Table() noexcept {
  std::array<Int128, kMaxDecimalPrecision + 1U> table{};
  Int128 cur = 1;
  table[0] = cur;
  for (std::size_t i = 1U; i <= kMaxDecimalPrecision; ++i) {
    cur *= 10;
    table[i] = cur;
  }
  return table;
}

}  // namespace detail

inline constexpr std::array<Int128, kMaxDecimalPrecision + 1U> kPow10 =
    detail::BuildDecimalPow10Table();

struct UInt256 final {
  // Little-endian 64-bit limbs: value = limbs[0] + limbs[1]*2^64 + ...
  std::array<uint64_t, 4> limbs{0ULL, 0ULL, 0ULL, 0ULL};

  constexpr UInt256() noexcept = default;

  constexpr UInt256(uint64_t l0, uint64_t l1, uint64_t l2,
                    uint64_t l3) noexcept
      : limbs{l0, l1, l2, l3} {}

  [[nodiscard]] static constexpr UInt256 FromUInt64(uint64_t v) noexcept {
    return UInt256{v, 0ULL, 0ULL, 0ULL};
  }

  [[nodiscard]] static constexpr UInt256 FromUInt128(UInt128 v) noexcept {
    return UInt256{static_cast<uint64_t>(v), static_cast<uint64_t>(v >> 64U),
                   0ULL, 0ULL};
  }

  [[nodiscard]] constexpr bool IsZero() const noexcept {
    return (limbs[0] | limbs[1] | limbs[2] | limbs[3]) == 0ULL;
  }

  [[nodiscard]] constexpr bool FitsInUInt128() const noexcept {
    return (limbs[2] | limbs[3]) == 0ULL;
  }

  [[nodiscard]] constexpr UInt128 ToUInt128() const noexcept {
    return (static_cast<UInt128>(limbs[1]) << 64U) |
           static_cast<UInt128>(limbs[0]);
  }

  [[nodiscard]] static UInt256 Mul128x128(UInt128 a, UInt128 b) noexcept;
  [[nodiscard]] static bool Add256(const UInt256& a, const UInt256& b,
                                   UInt256* out) noexcept;
  [[nodiscard]] static UInt256 Sub256(const UInt256& a,
                                      const UInt256& b) noexcept;
  [[nodiscard]] static int Compare256(const UInt256& a,
                                      const UInt256& b) noexcept;

  struct DivModResult;

  [[nodiscard]] static DivModResult DivMod256(const UInt256& num,
                                              const UInt256& den) noexcept;
};

struct UInt256::DivModResult {
  UInt256 quot;
  UInt256 rem;
};

struct ParsedDecimalLiteral;

class Decimal128 final {
 public:
  constexpr Decimal128() noexcept = default;
  constexpr explicit Decimal128(Int128 raw) noexcept : value_(raw) {}

  [[nodiscard]] static constexpr Decimal128 Zero() noexcept {
    return Decimal128(0);
  }

  [[nodiscard]] static constexpr Decimal128 FromHighLow(int64_t hi,
                                                        uint64_t lo) noexcept {
    const UInt128 combined = (static_cast<UInt128>(static_cast<uint64_t>(hi))
                              << 64U) |
                             static_cast<UInt128>(lo);
    return Decimal128(static_cast<Int128>(combined));
  }

  [[nodiscard]] static constexpr Decimal128 MaxValue(
      uint8_t precision = kMaxDecimalPrecision) noexcept {
    if (precision == 0U || precision > kMaxDecimalPrecision) {
      return Decimal128(kPow10[kMaxDecimalPrecision] - 1);
    }
    return Decimal128(kPow10[precision] - 1);
  }

  [[nodiscard]] static constexpr Decimal128 MinValue(
      uint8_t precision = kMaxDecimalPrecision) noexcept {
    if (precision == 0U || precision > kMaxDecimalPrecision) {
      return Decimal128(-(kPow10[kMaxDecimalPrecision] - 1));
    }
    return Decimal128(-(kPow10[precision] - 1));
  }

  [[nodiscard]] constexpr Int128 raw_value() const noexcept { return value_; }

  [[nodiscard]] constexpr int64_t high_bits() const noexcept {
    return static_cast<int64_t>(
        static_cast<uint64_t>(static_cast<UInt128>(value_) >> 64U));
  }

  [[nodiscard]] constexpr uint64_t low_bits() const noexcept {
    return static_cast<uint64_t>(static_cast<UInt128>(value_));
  }

  [[nodiscard]] constexpr bool IsZero() const noexcept { return value_ == 0; }
  [[nodiscard]] constexpr bool IsNegative() const noexcept {
    return value_ < 0;
  }

  [[nodiscard]] constexpr int Sign() const noexcept {
    if (value_ < 0) {
      return -1;
    }
    if (value_ > 0) {
      return 1;
    }
    return 0;
  }

  [[nodiscard]] bool FitsInPrecision(uint8_t precision) const noexcept;

  // Checked arithmetic
  [[nodiscard]] static Result<Decimal128> CheckedAddSameScale(
      Decimal128 a, Decimal128 b,
      uint8_t precision = kMaxDecimalPrecision) noexcept;

  [[nodiscard]] static Result<Decimal128> CheckedSubSameScale(
      Decimal128 a, Decimal128 b,
      uint8_t precision = kMaxDecimalPrecision) noexcept;

  [[nodiscard]] static Result<Decimal128> CheckedAdd(
      Decimal128 a, uint8_t scale_a, Decimal128 b, uint8_t scale_b,
      uint8_t* out_scale,
      uint8_t target_precision = kMaxDecimalPrecision) noexcept;

  [[nodiscard]] static Result<Decimal128> CheckedSub(
      Decimal128 a, uint8_t scale_a, Decimal128 b, uint8_t scale_b,
      uint8_t* out_scale,
      uint8_t target_precision = kMaxDecimalPrecision) noexcept;

  [[nodiscard]] Result<Decimal128> CheckedNegate(
      uint8_t precision = kMaxDecimalPrecision) const noexcept;

  [[nodiscard]] Result<Decimal128> CheckedAbs(
      uint8_t precision = kMaxDecimalPrecision) const noexcept;

  [[nodiscard]] static Result<Decimal128> CheckedMultiply(
      Decimal128 a, uint8_t scale_a, Decimal128 b, uint8_t scale_b,
      uint8_t target_precision, uint8_t target_scale) noexcept;

  [[nodiscard]] static Result<Decimal128> CheckedDivide(
      Decimal128 a, uint8_t scale_a, Decimal128 b, uint8_t scale_b,
      uint8_t target_precision, uint8_t target_scale) noexcept;

  [[nodiscard]] static Result<Decimal128> CheckedModulo(
      Decimal128 a, uint8_t scale_a, Decimal128 b, uint8_t scale_b,
      uint8_t* out_scale,
      uint8_t target_precision = kMaxDecimalPrecision) noexcept;

  // Rescaling & SQL rounding primitives
  [[nodiscard]] Result<Decimal128> Rescale(
      uint8_t from_scale, uint8_t to_scale,
      uint8_t target_precision = kMaxDecimalPrecision) const noexcept;

  [[nodiscard]] Result<Decimal128> TruncateScale(
      uint8_t from_scale, int32_t target_places,
      uint8_t precision = kMaxDecimalPrecision) const noexcept;

  [[nodiscard]] Result<Decimal128> RoundScale(
      uint8_t from_scale, int32_t target_places,
      uint8_t precision = kMaxDecimalPrecision) const noexcept;

  [[nodiscard]] Result<Decimal128> Floor(
      uint8_t scale, uint8_t precision = kMaxDecimalPrecision) const noexcept;

  [[nodiscard]] Result<Decimal128> Ceil(
      uint8_t scale, uint8_t precision = kMaxDecimalPrecision) const noexcept;

  // Cross-scale exact comparison & conversions
  [[nodiscard]] static int Compare(Decimal128 a, uint8_t scale_a, Decimal128 b,
                                   uint8_t scale_b) noexcept;

  [[nodiscard]] static Result<Decimal128> Parse(std::string_view text,
                                                uint8_t target_precision,
                                                uint8_t target_scale) noexcept;

  [[nodiscard]] static Result<ParsedDecimalLiteral> ParseLiteral(
      std::string_view text) noexcept;

  [[nodiscard]] static Result<Decimal128> FromInt64(
      int64_t val, uint8_t target_precision, uint8_t target_scale) noexcept;

  [[nodiscard]] static Result<Decimal128> FromDouble(
      double val, uint8_t target_precision, uint8_t target_scale) noexcept;

  [[nodiscard]] Result<int64_t> ToInt64Rounded(uint8_t scale) const noexcept;
  [[nodiscard]] Result<int64_t> ToInt64Truncated(uint8_t scale) const noexcept;
  [[nodiscard]] double ToDouble(uint8_t scale) const noexcept;
  [[nodiscard]] std::string ToString(uint8_t scale) const;

  // Unaligned-safe 16-byte little-endian binary serialization
  void WriteLE16Bytes(void* dst) const noexcept {
    uint8_t* bytes = static_cast<uint8_t*>(dst);
    endian::StoreLE64(bytes, low_bits());
    endian::StoreLE64(bytes + sizeof(uint64_t),
                      static_cast<uint64_t>(high_bits()));
  }

  [[nodiscard]] static Decimal128 ReadLE16Bytes(const void* src) noexcept {
    const uint8_t* bytes = static_cast<const uint8_t*>(src);
    const uint64_t lo = endian::LoadLE64(bytes);
    const int64_t hi =
        static_cast<int64_t>(endian::LoadLE64(bytes + sizeof(uint64_t)));
    return FromHighLow(hi, lo);
  }

  [[nodiscard]] constexpr bool operator==(
      const Decimal128& other) const noexcept {
    return value_ == other.value_;
  }

  [[nodiscard]] constexpr std::strong_ordering operator<=>(
      const Decimal128& other) const noexcept {
    if (value_ < other.value_) {
      return std::strong_ordering::less;
    }
    if (value_ > other.value_) {
      return std::strong_ordering::greater;
    }
    return std::strong_ordering::equal;
  }

 private:
  Int128 value_{0};
};

static_assert(sizeof(Decimal128) == 16U,
              "Decimal128 must occupy exactly 16 bytes");

struct ParsedDecimalLiteral final {
  Decimal128 value{};
  uint8_t inferred_precision{1U};
  uint8_t inferred_scale{0U};
};

}  // namespace aether::common

namespace aether {

using common::Decimal128;
using common::Int128;
using common::kMaxDecimalPrecision;
using common::kPow10;
using common::ParsedDecimalLiteral;
using common::UInt128;
using common::UInt256;

}  // namespace aether
