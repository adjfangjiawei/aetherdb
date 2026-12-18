#include "aether/common/decimal128.h"

#include <algorithm>
#include <array>
#include <bit>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

namespace aether::common {

namespace {

[[nodiscard]] constexpr Status ValidatePrecisionOnly(
    uint8_t precision) noexcept {
  if (precision == 0U || precision > kMaxDecimalPrecision) [[unlikely]] {
    return Status::InvalidArgument(
        "Decimal precision must be in range [1, 38]");
  }
  return Status::Ok();
}

[[nodiscard]] constexpr Status ValidatePrecisionAndScale(
    uint8_t precision, uint8_t scale) noexcept {
  if (precision == 0U || precision > kMaxDecimalPrecision) [[unlikely]] {
    return Status::InvalidArgument(
        "Decimal precision must be in range [1, 38]");
  }
  if (scale > precision) [[unlikely]] {
    return Status::InvalidArgument(
        "Decimal scale must not exceed decimal precision");
  }
  return Status::Ok();
}

[[nodiscard]] constexpr Status ValidateScaleOnly(uint8_t scale) noexcept {
  if (scale > kMaxDecimalPrecision) [[unlikely]] {
    return Status::InvalidArgument("Decimal scale must be in range [0, 38]");
  }
  return Status::Ok();
}

[[nodiscard]] constexpr UInt128 UnsignedMagnitude(Int128 v) noexcept {
  if (v < 0) {
    return static_cast<UInt128>(0) - static_cast<UInt128>(v);
  }
  return static_cast<UInt128>(v);
}

[[nodiscard]] Result<Decimal128> FinalizeSignedMagnitude(
    bool negative, UInt128 mag, uint8_t precision) noexcept {
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));
  const UInt128 limit = static_cast<UInt128>(kPow10[precision]);
  if (mag >= limit) [[unlikely]] {
    return Status::NumericOverflow("Decimal128 value exceeds target precision");
  }
  if (mag == 0U) {
    return Decimal128::Zero();
  }
  const Int128 signed_val = negative
                                ? -static_cast<Int128>(mag)
                                : static_cast<Int128>(mag);
  return Decimal128(signed_val);
}

[[nodiscard]] Result<Decimal128> FinalizeSignedUInt256(
    bool negative, const UInt256& mag, uint8_t precision) noexcept {
  if (!mag.FitsInUInt128()) [[unlikely]] {
    return Status::NumericOverflow("Decimal128 256-bit result overflows");
  }
  return FinalizeSignedMagnitude(negative, mag.ToUInt128(), precision);
}

[[nodiscard]] int BitLength256(const UInt256& v) noexcept {
  for (int i = 3; i >= 0; --i) {
    if (v.limbs[static_cast<std::size_t>(i)] != 0ULL) {
      return i * 64 +
             (64 - std::countl_zero(v.limbs[static_cast<std::size_t>(i)]));
    }
  }
  return 0;
}

[[nodiscard]] UInt256 ShiftLeft256(const UInt256& v, int shift) noexcept {
  if (shift <= 0) {
    return v;
  }
  if (shift >= 256) {
    return UInt256{};
  }
  UInt256 out{};
  const int limb_shift = shift / 64;
  const int bit_shift = shift % 64;
  for (int i = 3; i >= limb_shift; --i) {
    uint64_t val =
        v.limbs[static_cast<std::size_t>(i - limb_shift)] << bit_shift;
    if (bit_shift > 0 && (i - limb_shift - 1) >= 0) {
      val |= v.limbs[static_cast<std::size_t>(i - limb_shift - 1)] >>
             (64 - bit_shift);
    }
    out.limbs[static_cast<std::size_t>(i)] = val;
  }
  return out;
}

[[nodiscard]] UInt256 ShiftRight1_256(const UInt256& v) noexcept {
  return UInt256{
      (v.limbs[0] >> 1U) | (v.limbs[1] << 63U),
      (v.limbs[1] >> 1U) | (v.limbs[2] << 63U),
      (v.limbs[2] >> 1U) | (v.limbs[3] << 63U),
      (v.limbs[3] >> 1U),
  };
}

// Multiplies a 256-bit unsigned value by a 128-bit unsigned value; returns
// false if the product exceeds 256 bits.
[[nodiscard]] bool CheckedMul256By128(const UInt256& a, UInt128 b,
                                      UInt256* out) noexcept {
  const uint64_t b_limbs[2] = {static_cast<uint64_t>(b),
                               static_cast<uint64_t>(b >> 64U)};
  std::array<uint64_t, 6> prod{0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL};

  for (std::size_t i = 0U; i < 4U; ++i) {
    uint64_t carry = 0ULL;
    for (std::size_t j = 0U; j < 2U; ++j) {
      const UInt128 cur =
          static_cast<UInt128>(a.limbs[i]) * static_cast<UInt128>(b_limbs[j]) +
          static_cast<UInt128>(prod[i + j]) + static_cast<UInt128>(carry);
      prod[i + j] = static_cast<uint64_t>(cur);
      carry = static_cast<uint64_t>(cur >> 64U);
    }
    std::size_t k = i + 2U;
    while (carry != 0ULL && k < prod.size()) {
      const UInt128 sum =
          static_cast<UInt128>(prod[k]) + static_cast<UInt128>(carry);
      prod[k] = static_cast<uint64_t>(sum);
      carry = static_cast<uint64_t>(sum >> 64U);
      ++k;
    }
  }

  if (prod[4] != 0ULL || prod[5] != 0ULL) {
    return false;
  }
  *out = UInt256{prod[0], prod[1], prod[2], prod[3]};
  return true;
}

// Computes mag * 10^exp in 256-bit unsigned space (0 <= exp <= 76).
[[nodiscard]] bool CheckedScalePow10_256(UInt128 mag, uint32_t exp,
                                         UInt256* out) noexcept {
  if (mag == 0U) {
    *out = UInt256{};
    return true;
  }
  if (exp == 0U) {
    *out = UInt256::FromUInt128(mag);
    return true;
  }
  if (exp <= kMaxDecimalPrecision) {
    *out = UInt256::Mul128x128(mag, static_cast<UInt128>(kPow10[exp]));
    return true;
  }
  if (exp <= 2U * kMaxDecimalPrecision) {
    const UInt256 first = UInt256::Mul128x128(
        mag, static_cast<UInt128>(kPow10[kMaxDecimalPrecision]));
    return CheckedMul256By128(
        first, static_cast<UInt128>(kPow10[exp - kMaxDecimalPrecision]), out);
  }
  return false;
}

[[nodiscard]] UInt256 Pow10_256(uint32_t exp) noexcept {
  if (exp <= kMaxDecimalPrecision) {
    return UInt256::FromUInt128(static_cast<UInt128>(kPow10[exp]));
  }
  return UInt256::Mul128x128(
      static_cast<UInt128>(kPow10[kMaxDecimalPrecision]),
      static_cast<UInt128>(kPow10[exp - kMaxDecimalPrecision]));
}

// Divides num by den and applies SQL half-away-from-zero rounding (2*rem >= den
// computed overflow-safely as rem >= den - rem).
[[nodiscard]] bool DivRoundHalfAwayFromZero256(const UInt256& num,
                                               const UInt256& den,
                                               UInt256* out_quot) noexcept {
  const UInt256::DivModResult dm = UInt256::DivMod256(num, den);
  UInt256 quot = dm.quot;
  if (!dm.rem.IsZero()) {
    const UInt256 complement = UInt256::Sub256(den, dm.rem);
    if (UInt256::Compare256(dm.rem, complement) >= 0) {
      if (UInt256::Add256(quot, UInt256::FromUInt64(1ULL), &quot)) {
        return false;
      }
    }
  }
  *out_quot = quot;
  return true;
}

[[nodiscard]] constexpr bool IsAsciiSpace(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

[[nodiscard]] constexpr bool IsAsciiDigit(char c) noexcept {
  return c >= '0' && c <= '9';
}

struct ScannedDecimalText {
  bool negative{false};
  std::array<uint8_t, 40> sig_digits{};
  std::size_t stored_sig_count{0U};
  int64_t total_sig_digits{0};
  int64_t frac_digits{0};
  int64_t exponent{0};
};

[[nodiscard]] Result<ScannedDecimalText> ScanDecimalString(
    std::string_view text) noexcept {
  while (!text.empty() && IsAsciiSpace(text.front())) {
    text.remove_prefix(1U);
  }
  while (!text.empty() && IsAsciiSpace(text.back())) {
    text.remove_suffix(1U);
  }
  if (text.empty()) {
    return Status::InvalidArgument("Decimal string cannot be empty");
  }

  ScannedDecimalText out{};
  std::size_t pos = 0U;
  if (text[pos] == '+' || text[pos] == '-') {
    out.negative = (text[pos] == '-');
    ++pos;
    if (pos == text.size()) {
      return Status::InvalidArgument("Decimal string has sign without digits");
    }
  }

  bool seen_dot = false;
  int64_t raw_digit_count = 0;

  while (pos < text.size()) {
    const char ch = text[pos];
    if (IsAsciiDigit(ch)) {
      ++raw_digit_count;
      if (seen_dot) {
        ++out.frac_digits;
      }
      const uint8_t d = static_cast<uint8_t>(ch - '0');
      if (d != 0U || out.total_sig_digits > 0) {
        if (out.stored_sig_count < out.sig_digits.size()) {
          out.sig_digits[out.stored_sig_count++] = d;
        }
        ++out.total_sig_digits;
      }
      ++pos;
    } else if (ch == '.' && !seen_dot) {
      seen_dot = true;
      ++pos;
    } else {
      break;
    }
  }

  if (raw_digit_count == 0) {
    return Status::InvalidArgument("Decimal string contains no mantissa digits");
  }

  if (pos < text.size() && (text[pos] == 'e' || text[pos] == 'E')) {
    ++pos;
    bool exp_neg = false;
    if (pos < text.size() && (text[pos] == '+' || text[pos] == '-')) {
      exp_neg = (text[pos] == '-');
      ++pos;
    }
    if (pos == text.size() || !IsAsciiDigit(text[pos])) {
      return Status::InvalidArgument(
          "Invalid exponent in scientific-notation decimal");
    }
    int64_t exp_acc = 0;
    constexpr int64_t kExpClamp = 1'000'000;
    while (pos < text.size() && IsAsciiDigit(text[pos])) {
      if (exp_acc < kExpClamp) {
        exp_acc = exp_acc * 10 + static_cast<int64_t>(text[pos] - '0');
        if (exp_acc > kExpClamp) {
          exp_acc = kExpClamp;
        }
      }
      ++pos;
    }
    out.exponent = exp_neg ? -exp_acc : exp_acc;
  }

  if (pos != text.size()) {
    return Status::InvalidArgument(
        "Unexpected trailing characters in decimal string");
  }

  if (out.total_sig_digits == 0) {
    out.negative = false;
  }
  return out;
}

[[nodiscard]] Result<Decimal128> MaterializeScannedDecimal(
    const ScannedDecimalText& scanned, uint8_t target_precision,
    uint8_t target_scale) noexcept {
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, target_scale));

  if (scanned.total_sig_digits == 0) {
    return Decimal128::Zero();
  }

  // Value * 10^target_scale = 0.sig[0..L-1] * 10^scaled_digits
  const int64_t scaled_digits = scanned.total_sig_digits + scanned.exponent -
                                scanned.frac_digits +
                                static_cast<int64_t>(target_scale);

  if (scaled_digits > static_cast<int64_t>(target_precision)) {
    return Status::NumericOverflow(
        "Parsed decimal exceeds target DECIMAL(p, s) precision");
  }

  if (scaled_digits < 0) {
    return Decimal128::Zero();
  }

  UInt128 mag = 0U;
  for (int64_t i = 0; i < scaled_digits; ++i) {
    const uint8_t digit =
        (static_cast<std::size_t>(i) < scanned.stored_sig_count)
            ? scanned.sig_digits[static_cast<std::size_t>(i)]
            : 0U;
    mag = mag * 10U + static_cast<UInt128>(digit);
  }

  const uint8_t next_digit =
      (static_cast<std::size_t>(scaled_digits) < scanned.stored_sig_count)
          ? scanned.sig_digits[static_cast<std::size_t>(scaled_digits)]
          : 0U;
  if (next_digit >= 5U) {
    ++mag;
  }

  return FinalizeSignedMagnitude(scanned.negative, mag, target_precision);
}

// Formats signed magnitude into a caller-provided stack buffer (returns view).
[[nodiscard]] std::string_view FormatDecimalBuffer(
    Int128 raw_val, uint8_t scale, std::array<char, 64>& buf) noexcept {
  char* cursor = buf.data() + buf.size();
  const bool neg = raw_val < 0;
  UInt128 mag = UnsignedMagnitude(raw_val);

  for (uint8_t s = 0U; s < scale; ++s) {
    *--cursor = static_cast<char>('0' + static_cast<unsigned>(mag % 10U));
    mag /= 10U;
  }
  if (scale > 0U) {
    *--cursor = '.';
  }

  do {
    *--cursor = static_cast<char>('0' + static_cast<unsigned>(mag % 10U));
    mag /= 10U;
  } while (mag != 0U);

  if (neg) {
    *--cursor = '-';
  }

  const auto len =
      static_cast<std::size_t>((buf.data() + buf.size()) - cursor);
  return std::string_view(cursor, len);
}

}  // namespace

UInt256 UInt256::Mul128x128(UInt128 a, UInt128 b) noexcept {
  const uint64_t a0 = static_cast<uint64_t>(a);
  const uint64_t a1 = static_cast<uint64_t>(a >> 64U);
  const uint64_t b0 = static_cast<uint64_t>(b);
  const uint64_t b1 = static_cast<uint64_t>(b >> 64U);

  const UInt128 p00 = static_cast<UInt128>(a0) * static_cast<UInt128>(b0);
  const UInt128 p01 = static_cast<UInt128>(a0) * static_cast<UInt128>(b1);
  const UInt128 p10 = static_cast<UInt128>(a1) * static_cast<UInt128>(b0);
  const UInt128 p11 = static_cast<UInt128>(a1) * static_cast<UInt128>(b1);

  const UInt128 col1 = (p00 >> 64U) +
                       static_cast<UInt128>(static_cast<uint64_t>(p01)) +
                       static_cast<UInt128>(static_cast<uint64_t>(p10));
  const UInt128 col2 = (col1 >> 64U) + (p01 >> 64U) + (p10 >> 64U) +
                       static_cast<UInt128>(static_cast<uint64_t>(p11));
  const UInt128 col3 = (col2 >> 64U) + (p11 >> 64U);

  return UInt256{
      static_cast<uint64_t>(p00),
      static_cast<uint64_t>(col1),
      static_cast<uint64_t>(col2),
      static_cast<uint64_t>(col3),
  };
}

bool UInt256::Add256(const UInt256& a, const UInt256& b,
                     UInt256* out) noexcept {
  UInt256 res{};
  uint64_t carry = 0ULL;
  for (std::size_t i = 0U; i < 4U; ++i) {
    const UInt128 sum = static_cast<UInt128>(a.limbs[i]) +
                        static_cast<UInt128>(b.limbs[i]) +
                        static_cast<UInt128>(carry);
    res.limbs[i] = static_cast<uint64_t>(sum);
    carry = static_cast<uint64_t>(sum >> 64U);
  }
  *out = res;
  return carry != 0ULL;
}

UInt256 UInt256::Sub256(const UInt256& a, const UInt256& b) noexcept {
  UInt256 res{};
  uint64_t borrow = 0ULL;
  for (std::size_t i = 0U; i < 4U; ++i) {
    const UInt128 subtrahend =
        static_cast<UInt128>(b.limbs[i]) + static_cast<UInt128>(borrow);
    const UInt128 minuend = static_cast<UInt128>(a.limbs[i]);
    if (minuend >= subtrahend) {
      res.limbs[i] = static_cast<uint64_t>(minuend - subtrahend);
      borrow = 0ULL;
    } else {
      res.limbs[i] =
          static_cast<uint64_t>((UInt128{1} << 64U) + minuend - subtrahend);
      borrow = 1ULL;
    }
  }
  return res;
}

int UInt256::Compare256(const UInt256& a, const UInt256& b) noexcept {
  for (int i = 3; i >= 0; --i) {
    const uint64_t la = a.limbs[static_cast<std::size_t>(i)];
    const uint64_t lb = b.limbs[static_cast<std::size_t>(i)];
    if (la < lb) {
      return -1;
    }
    if (la > lb) {
      return 1;
    }
  }
  return 0;
}

UInt256::DivModResult UInt256::DivMod256(const UInt256& num,
                                         const UInt256& den) noexcept {
  if (den.IsZero()) [[unlikely]] {
    return DivModResult{UInt256{}, UInt256{}};
  }
  const int cmp = Compare256(num, den);
  if (cmp < 0) {
    return DivModResult{UInt256{}, num};
  }
  if (cmp == 0) {
    return DivModResult{FromUInt64(1ULL), UInt256{}};
  }
  if (num.FitsInUInt128() && den.FitsInUInt128()) [[likely]] {
    const UInt128 n128 = num.ToUInt128();
    const UInt128 d128 = den.ToUInt128();
    return DivModResult{FromUInt128(n128 / d128), FromUInt128(n128 % d128)};
  }

  const int num_bits = BitLength256(num);
  const int den_bits = BitLength256(den);
  const int shift = num_bits - den_bits;

  UInt256 rem = num;
  UInt256 shifted_den = ShiftLeft256(den, shift);
  UInt256 quot{};

  for (int bit = shift; bit >= 0; --bit) {
    if (Compare256(rem, shifted_den) >= 0) {
      rem = Sub256(rem, shifted_den);
      quot.limbs[static_cast<std::size_t>(bit / 64)] |=
          (uint64_t{1} << static_cast<unsigned>(bit % 64));
    }
    if (bit > 0) {
      shifted_den = ShiftRight1_256(shifted_den);
    }
  }

  return DivModResult{quot, rem};
}

bool Decimal128::FitsInPrecision(uint8_t precision) const noexcept {
  if (precision == 0U || precision > kMaxDecimalPrecision) {
    return false;
  }
  return UnsignedMagnitude(value_) < static_cast<UInt128>(kPow10[precision]);
}

Result<Decimal128> Decimal128::CheckedAddSameScale(Decimal128 a, Decimal128 b,
                                                   uint8_t precision) noexcept {
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));
  const bool neg_a = a.IsNegative();
  const bool neg_b = b.IsNegative();
  const UInt128 mag_a = UnsignedMagnitude(a.value_);
  const UInt128 mag_b = UnsignedMagnitude(b.value_);

  if (neg_a == neg_b) {
    UInt256 sum{};
    if (UInt256::Add256(UInt256::FromUInt128(mag_a),
                        UInt256::FromUInt128(mag_b), &sum)) [[unlikely]] {
      return Status::NumericOverflow("Decimal128 addition overflow");
    }
    return FinalizeSignedUInt256(neg_a, sum, precision);
  }

  if (mag_a >= mag_b) {
    return FinalizeSignedMagnitude(neg_a, mag_a - mag_b, precision);
  }
  return FinalizeSignedMagnitude(neg_b, mag_b - mag_a, precision);
}

Result<Decimal128> Decimal128::CheckedSubSameScale(Decimal128 a, Decimal128 b,
                                                   uint8_t precision) noexcept {
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));
  const bool neg_a = a.IsNegative();
  const bool neg_b = !b.IsNegative();
  const UInt128 mag_a = UnsignedMagnitude(a.value_);
  const UInt128 mag_b = UnsignedMagnitude(b.value_);

  if (b.IsZero()) {
    return FinalizeSignedMagnitude(neg_a, mag_a, precision);
  }
  if (neg_a == neg_b) {
    UInt256 sum{};
    if (UInt256::Add256(UInt256::FromUInt128(mag_a),
                        UInt256::FromUInt128(mag_b), &sum)) [[unlikely]] {
      return Status::NumericOverflow("Decimal128 subtraction overflow");
    }
    return FinalizeSignedUInt256(neg_a, sum, precision);
  }
  if (mag_a >= mag_b) {
    return FinalizeSignedMagnitude(neg_a, mag_a - mag_b, precision);
  }
  return FinalizeSignedMagnitude(neg_b, mag_b - mag_a, precision);
}

Result<Decimal128> Decimal128::CheckedAdd(Decimal128 a, uint8_t scale_a,
                                          Decimal128 b, uint8_t scale_b,
                                          uint8_t* out_scale,
                                          uint8_t target_precision) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_a));
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_b));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(target_precision));

  const uint8_t common_scale = std::max(scale_a, scale_b);
  if (common_scale > target_precision) [[unlikely]] {
    return Status::InvalidArgument(
        "Common decimal scale exceeds target precision");
  }
  if (out_scale != nullptr) {
    *out_scale = common_scale;
  }

  if (scale_a == scale_b) {
    return CheckedAddSameScale(a, b, target_precision);
  }

  const UInt256 scaled_a = UInt256::Mul128x128(
      UnsignedMagnitude(a.value_),
      static_cast<UInt128>(kPow10[common_scale - scale_a]));
  const UInt256 scaled_b = UInt256::Mul128x128(
      UnsignedMagnitude(b.value_),
      static_cast<UInt128>(kPow10[common_scale - scale_b]));

  const bool neg_a = a.IsNegative();
  const bool neg_b = b.IsNegative();

  if (neg_a == neg_b) {
    UInt256 sum{};
    if (UInt256::Add256(scaled_a, scaled_b, &sum)) [[unlikely]] {
      return Status::NumericOverflow("Decimal128 cross-scale add overflow");
    }
    return FinalizeSignedUInt256(neg_a, sum, target_precision);
  }

  const int cmp = UInt256::Compare256(scaled_a, scaled_b);
  if (cmp == 0) {
    return Decimal128::Zero();
  }
  if (cmp > 0) {
    return FinalizeSignedUInt256(
        neg_a, UInt256::Sub256(scaled_a, scaled_b), target_precision);
  }
  return FinalizeSignedUInt256(
      neg_b, UInt256::Sub256(scaled_b, scaled_a), target_precision);
}

Result<Decimal128> Decimal128::CheckedSub(Decimal128 a, uint8_t scale_a,
                                          Decimal128 b, uint8_t scale_b,
                                          uint8_t* out_scale,
                                          uint8_t target_precision) noexcept {
  if (b.IsZero()) {
    AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_a));
    AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_b));
    const uint8_t common_scale = std::max(scale_a, scale_b);
    if (out_scale != nullptr) {
      *out_scale = common_scale;
    }
    return a.Rescale(scale_a, common_scale, target_precision);
  }
  // Flip sign of b in unsigned magnitude representation via CheckedAdd logic
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_a));
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_b));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(target_precision));

  const uint8_t common_scale = std::max(scale_a, scale_b);
  if (common_scale > target_precision) [[unlikely]] {
    return Status::InvalidArgument(
        "Common decimal scale exceeds target precision");
  }
  if (out_scale != nullptr) {
    *out_scale = common_scale;
  }

  const UInt256 scaled_a = UInt256::Mul128x128(
      UnsignedMagnitude(a.value_),
      static_cast<UInt128>(kPow10[common_scale - scale_a]));
  const UInt256 scaled_b = UInt256::Mul128x128(
      UnsignedMagnitude(b.value_),
      static_cast<UInt128>(kPow10[common_scale - scale_b]));

  const bool neg_a = a.IsNegative();
  const bool neg_b = !b.IsNegative();

  if (neg_a == neg_b) {
    UInt256 sum{};
    if (UInt256::Add256(scaled_a, scaled_b, &sum)) [[unlikely]] {
      return Status::NumericOverflow("Decimal128 cross-scale sub overflow");
    }
    return FinalizeSignedUInt256(neg_a, sum, target_precision);
  }

  const int cmp = UInt256::Compare256(scaled_a, scaled_b);
  if (cmp == 0) {
    return Decimal128::Zero();
  }
  if (cmp > 0) {
    return FinalizeSignedUInt256(
        neg_a, UInt256::Sub256(scaled_a, scaled_b), target_precision);
  }
  return FinalizeSignedUInt256(
      neg_b, UInt256::Sub256(scaled_b, scaled_a), target_precision);
}

Result<Decimal128> Decimal128::CheckedNegate(uint8_t precision) const noexcept {
  return FinalizeSignedMagnitude(!IsNegative(), UnsignedMagnitude(value_),
                                 precision);
}

Result<Decimal128> Decimal128::CheckedAbs(uint8_t precision) const noexcept {
  return FinalizeSignedMagnitude(false, UnsignedMagnitude(value_), precision);
}

Result<Decimal128> Decimal128::CheckedMultiply(Decimal128 a, uint8_t scale_a,
                                               Decimal128 b, uint8_t scale_b,
                                               uint8_t target_precision,
                                               uint8_t target_scale) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_a));
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_b));
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, target_scale));

  if (a.IsZero() || b.IsZero()) {
    return Decimal128::Zero();
  }

  const bool neg = a.IsNegative() != b.IsNegative();
  const UInt128 mag_a = UnsignedMagnitude(a.value_);
  const UInt128 mag_b = UnsignedMagnitude(b.value_);
  const UInt256 product = UInt256::Mul128x128(mag_a, mag_b);

  const uint32_t raw_scale =
      static_cast<uint32_t>(scale_a) + static_cast<uint32_t>(scale_b);

  UInt256 rescaled{};
  if (raw_scale == target_scale) {
    rescaled = product;
  } else if (raw_scale > target_scale) {
    const UInt256 divisor = Pow10_256(raw_scale - target_scale);
    if (!DivRoundHalfAwayFromZero256(product, divisor, &rescaled)) {
      return Status::NumericOverflow("Decimal128 multiplication overflow");
    }
  } else {
    const uint32_t scale_up =
        static_cast<uint32_t>(target_scale) - raw_scale;
    if (!CheckedMul256By128(
            product, static_cast<UInt128>(kPow10[scale_up]), &rescaled)) {
      return Status::NumericOverflow("Decimal128 multiplication overflow");
    }
  }

  return FinalizeSignedUInt256(neg, rescaled, target_precision);
}

Result<Decimal128> Decimal128::CheckedDivide(Decimal128 a, uint8_t scale_a,
                                             Decimal128 b, uint8_t scale_b,
                                             uint8_t target_precision,
                                             uint8_t target_scale) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_a));
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_b));
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, target_scale));

  if (b.IsZero()) [[unlikely]] {
    return Status::DivisionByZero("Decimal128 division by zero");
  }
  if (a.IsZero()) {
    return Decimal128::Zero();
  }

  const bool neg = a.IsNegative() != b.IsNegative();
  const UInt128 mag_a = UnsignedMagnitude(a.value_);
  const UInt128 mag_b = UnsignedMagnitude(b.value_);

  const int32_t shift = static_cast<int32_t>(target_scale) +
                        static_cast<int32_t>(scale_b) -
                        static_cast<int32_t>(scale_a);

  UInt256 num{};
  UInt256 den{};

  if (shift >= 0) {
    if (!CheckedScalePow10_256(mag_a, static_cast<uint32_t>(shift), &num)) {
      return Status::NumericOverflow(
          "Decimal128 division numerator scaling overflow");
    }
    den = UInt256::FromUInt128(mag_b);
  } else {
    num = UInt256::FromUInt128(mag_a);
    const uint32_t neg_shift = static_cast<uint32_t>(-shift);
    if (!CheckedScalePow10_256(mag_b, neg_shift, &den)) {
      return Decimal128::Zero();
    }
  }

  UInt256 quot{};
  if (!DivRoundHalfAwayFromZero256(num, den, &quot)) {
    return Status::NumericOverflow("Decimal128 division quotient overflow");
  }
  return FinalizeSignedUInt256(neg, quot, target_precision);
}

Result<Decimal128> Decimal128::CheckedModulo(Decimal128 a, uint8_t scale_a,
                                             Decimal128 b, uint8_t scale_b,
                                             uint8_t* out_scale,
                                             uint8_t target_precision) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_a));
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale_b));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(target_precision));

  if (b.IsZero()) [[unlikely]] {
    return Status::DivisionByZero("Decimal128 modulo by zero");
  }

  const uint8_t common_scale = std::max(scale_a, scale_b);
  if (common_scale > target_precision) [[unlikely]] {
    return Status::InvalidArgument(
        "Modulo result scale exceeds target precision");
  }
  if (out_scale != nullptr) {
    *out_scale = common_scale;
  }

  if (a.IsZero()) {
    return Decimal128::Zero();
  }

  const UInt256 scaled_a = UInt256::Mul128x128(
      UnsignedMagnitude(a.value_),
      static_cast<UInt128>(kPow10[common_scale - scale_a]));
  const UInt256 scaled_b = UInt256::Mul128x128(
      UnsignedMagnitude(b.value_),
      static_cast<UInt128>(kPow10[common_scale - scale_b]));

  const UInt256::DivModResult dm = UInt256::DivMod256(scaled_a, scaled_b);
  return FinalizeSignedUInt256(a.IsNegative(), dm.rem, target_precision);
}

Result<Decimal128> Decimal128::Rescale(uint8_t from_scale, uint8_t to_scale,
                                       uint8_t target_precision) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(from_scale));
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, to_scale));

  if (IsZero()) {
    return Decimal128::Zero();
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);

  if (from_scale == to_scale) {
    return FinalizeSignedMagnitude(neg, mag, target_precision);
  }

  if (to_scale > from_scale) {
    const uint8_t diff = static_cast<uint8_t>(to_scale - from_scale);
    const UInt256 scaled =
        UInt256::Mul128x128(mag, static_cast<UInt128>(kPow10[diff]));
    return FinalizeSignedUInt256(neg, scaled, target_precision);
  }

  const uint8_t diff = static_cast<uint8_t>(from_scale - to_scale);
  const UInt128 divisor = static_cast<UInt128>(kPow10[diff]);
  UInt128 quot = mag / divisor;
  const UInt128 rem = mag % divisor;
  if (rem >= (divisor - rem)) {
    ++quot;
  }
  return FinalizeSignedMagnitude(neg, quot, target_precision);
}

Result<Decimal128> Decimal128::TruncateScale(uint8_t from_scale,
                                             int32_t target_places,
                                             uint8_t precision) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(from_scale));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));

  if (IsZero()) {
    return Decimal128::Zero();
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);

  if (target_places >= static_cast<int32_t>(from_scale)) {
    return FinalizeSignedMagnitude(neg, mag, precision);
  }

  const int64_t drop_digits =
      static_cast<int64_t>(from_scale) - static_cast<int64_t>(target_places);
  if (drop_digits > static_cast<int64_t>(kMaxDecimalPrecision)) {
    return Decimal128::Zero();
  }

  const UInt128 factor =
      static_cast<UInt128>(kPow10[static_cast<std::size_t>(drop_digits)]);
  const UInt128 truncated = (mag / factor) * factor;
  return FinalizeSignedMagnitude(neg, truncated, precision);
}

Result<Decimal128> Decimal128::RoundScale(uint8_t from_scale,
                                          int32_t target_places,
                                          uint8_t precision) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(from_scale));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));

  if (IsZero()) {
    return Decimal128::Zero();
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);

  if (target_places >= static_cast<int32_t>(from_scale)) {
    return FinalizeSignedMagnitude(neg, mag, precision);
  }

  const int64_t drop_digits =
      static_cast<int64_t>(from_scale) - static_cast<int64_t>(target_places);
  if (drop_digits > static_cast<int64_t>(kMaxDecimalPrecision) + 1) {
    return Decimal128::Zero();
  }

  if (drop_digits == static_cast<int64_t>(kMaxDecimalPrecision) + 1) {
    // Only possible to round up to 10^39 which overflows precision <= 38 if
    // mag >= 5 * 10^38; since valid decimals have mag < 10^38, always 0 unless
    // unvalidated raw Int128 >= 5 * 10^38.
    const UInt256 factor = Pow10_256(static_cast<uint32_t>(drop_digits));
    UInt256 q{};
    if (!DivRoundHalfAwayFromZero256(UInt256::FromUInt128(mag), factor, &q) ||
        !q.IsZero()) {
      return Status::NumericOverflow("Decimal128 RoundScale overflow");
    }
    return Decimal128::Zero();
  }

  const UInt128 factor =
      static_cast<UInt128>(kPow10[static_cast<std::size_t>(drop_digits)]);
  UInt128 quot = mag / factor;
  const UInt128 rem = mag % factor;
  if (rem >= (factor - rem)) {
    ++quot;
  }
  const UInt256 rescaled = UInt256::Mul128x128(quot, factor);
  return FinalizeSignedUInt256(neg, rescaled, precision);
}

Result<Decimal128> Decimal128::Floor(uint8_t scale,
                                     uint8_t precision) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));

  if (IsZero() || scale == 0U) {
    return FinalizeSignedMagnitude(IsNegative(), UnsignedMagnitude(value_),
                                   precision);
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);
  const UInt128 factor = static_cast<UInt128>(kPow10[scale]);
  UInt128 int_part = mag / factor;
  const UInt128 rem = mag % factor;

  if (neg && rem != 0U) {
    ++int_part;
  }
  const UInt256 floored = UInt256::Mul128x128(int_part, factor);
  return FinalizeSignedUInt256(neg, floored, precision);
}

Result<Decimal128> Decimal128::Ceil(uint8_t scale,
                                    uint8_t precision) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale));
  AETHER_RETURN_IF_ERROR(ValidatePrecisionOnly(precision));

  if (IsZero() || scale == 0U) {
    return FinalizeSignedMagnitude(IsNegative(), UnsignedMagnitude(value_),
                                   precision);
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);
  const UInt128 factor = static_cast<UInt128>(kPow10[scale]);
  UInt128 int_part = mag / factor;
  const UInt128 rem = mag % factor;

  if (!neg && rem != 0U) {
    ++int_part;
  }
  const UInt256 ceiled = UInt256::Mul128x128(int_part, factor);
  return FinalizeSignedUInt256(neg, ceiled, precision);
}

int Decimal128::Compare(Decimal128 a, uint8_t scale_a, Decimal128 b,
                        uint8_t scale_b) noexcept {
  const int sign_a = a.Sign();
  const int sign_b = b.Sign();
  if (sign_a != sign_b) {
    return (sign_a < sign_b) ? -1 : 1;
  }
  if (sign_a == 0) {
    return 0;
  }

  if (scale_a == scale_b) {
    if (a.value_ < b.value_) {
      return -1;
    }
    if (a.value_ > b.value_) {
      return 1;
    }
    return 0;
  }

  const uint8_t max_scale = std::max(scale_a, scale_b);
  const uint8_t diff_a = static_cast<uint8_t>(
      std::min<uint8_t>(kMaxDecimalPrecision, max_scale - scale_a));
  const uint8_t diff_b = static_cast<uint8_t>(
      std::min<uint8_t>(kMaxDecimalPrecision, max_scale - scale_b));

  const UInt256 mag_a = UInt256::Mul128x128(
      UnsignedMagnitude(a.value_), static_cast<UInt128>(kPow10[diff_a]));
  const UInt256 mag_b = UInt256::Mul128x128(
      UnsignedMagnitude(b.value_), static_cast<UInt128>(kPow10[diff_b]));

  const int mag_cmp = UInt256::Compare256(mag_a, mag_b);
  return (sign_a < 0) ? -mag_cmp : mag_cmp;
}

Result<Decimal128> Decimal128::Parse(std::string_view text,
                                     uint8_t target_precision,
                                     uint8_t target_scale) noexcept {
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, target_scale));
  AETHER_ASSIGN_OR_RETURN(const ScannedDecimalText scanned,
                          ScanDecimalString(text));
  return MaterializeScannedDecimal(scanned, target_precision, target_scale);
}

Result<ParsedDecimalLiteral> Decimal128::ParseLiteral(
    std::string_view text) noexcept {
  AETHER_ASSIGN_OR_RETURN(const ScannedDecimalText scanned,
                          ScanDecimalString(text));

  if (scanned.total_sig_digits == 0) {
    const int64_t raw_eff_scale =
        std::max<int64_t>(0, scanned.frac_digits - scanned.exponent);
    const uint8_t scale = static_cast<uint8_t>(
        std::min<int64_t>(kMaxDecimalPrecision, raw_eff_scale));
    const uint8_t precision = static_cast<uint8_t>(std::min<int64_t>(
        kMaxDecimalPrecision, std::max<int64_t>(1, static_cast<int64_t>(scale) + 1)));
    return ParsedDecimalLiteral{Decimal128::Zero(), precision, scale};
  }

  const int64_t k = scanned.exponent - scanned.frac_digits;
  const int64_t int_digits =
      std::max<int64_t>(0, scanned.total_sig_digits + k);
  if (int_digits > static_cast<int64_t>(kMaxDecimalPrecision)) {
    return Status::NumericOverflow(
        "Decimal literal integer digits exceed maximum precision 38");
  }

  const int64_t desired_scale = std::max<int64_t>(0, -k);
  const int64_t avail_scale =
      std::min<int64_t>(desired_scale,
                        static_cast<int64_t>(kMaxDecimalPrecision) - int_digits);
  uint8_t inferred_scale = static_cast<uint8_t>(avail_scale);
  uint8_t inferred_precision =
      static_cast<uint8_t>(std::max<int64_t>(1, int_digits + avail_scale));

  Result<Decimal128> val_res =
      MaterializeScannedDecimal(scanned, inferred_precision, inferred_scale);
  if (!val_res.ok()) {
    if (inferred_precision < kMaxDecimalPrecision) {
      ++inferred_precision;
      val_res = MaterializeScannedDecimal(scanned, inferred_precision,
                                          inferred_scale);
    } else if (inferred_scale > 0U) {
      --inferred_scale;
      val_res = MaterializeScannedDecimal(scanned, inferred_precision,
                                          inferred_scale);
    }
  }
  AETHER_ASSIGN_OR_RETURN(const Decimal128 val, std::move(val_res));
  return ParsedDecimalLiteral{val, inferred_precision, inferred_scale};
}

Result<Decimal128> Decimal128::FromInt64(int64_t val, uint8_t target_precision,
                                         uint8_t target_scale) noexcept {
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, target_scale));
  if (val == 0) {
    return Decimal128::Zero();
  }
  const bool neg = val < 0;
  const uint64_t mag64 =
      neg ? (uint64_t{0} - static_cast<uint64_t>(val))
          : static_cast<uint64_t>(val);
  const UInt256 scaled = UInt256::Mul128x128(
      static_cast<UInt128>(mag64),
      static_cast<UInt128>(kPow10[target_scale]));
  return FinalizeSignedUInt256(neg, scaled, target_precision);
}

Result<Decimal128> Decimal128::FromDouble(double val, uint8_t target_precision,
                                          uint8_t target_scale) noexcept {
  AETHER_RETURN_IF_ERROR(
      ValidatePrecisionAndScale(target_precision, target_scale));
  if (std::isnan(val)) [[unlikely]] {
    return Status::InvalidArgument("Cannot convert NaN to Decimal128");
  }
  if (std::isinf(val)) [[unlikely]] {
    return Status::NumericOverflow("Cannot convert Infinity to Decimal128");
  }
  if (val == 0.0) {
    return Decimal128::Zero();
  }

  std::array<char, 64> buf{};
  const std::to_chars_result res =
      std::to_chars(buf.data(), buf.data() + buf.size(), val,
                    std::chars_format::general, 17);
  if (res.ec != std::errc{}) [[unlikely]] {
    return Status::InternalError("Failed to format double for Decimal128");
  }
  return Parse(
      std::string_view(buf.data(), static_cast<std::size_t>(res.ptr - buf.data())),
      target_precision, target_scale);
}

Result<int64_t> Decimal128::ToInt64Rounded(uint8_t scale) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale));
  if (IsZero()) {
    return int64_t{0};
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);
  const UInt128 divisor = static_cast<UInt128>(kPow10[scale]);
  UInt128 quot = mag / divisor;
  const UInt128 rem = mag % divisor;
  if (rem >= (divisor - rem)) {
    ++quot;
  }

  constexpr UInt128 kMaxPosI64 =
      static_cast<UInt128>(std::numeric_limits<int64_t>::max());
  constexpr UInt128 kMaxNegI64 = kMaxPosI64 + 1U;

  if (!neg) {
    if (quot > kMaxPosI64) [[unlikely]] {
      return Status::NumericOverflow("Decimal128 overflows int64_t");
    }
    return static_cast<int64_t>(quot);
  }

  if (quot > kMaxNegI64) [[unlikely]] {
    return Status::NumericOverflow("Decimal128 underflows int64_t");
  }
  if (quot == kMaxNegI64) {
    return std::numeric_limits<int64_t>::min();
  }
  return -static_cast<int64_t>(quot);
}

Result<int64_t> Decimal128::ToInt64Truncated(uint8_t scale) const noexcept {
  AETHER_RETURN_IF_ERROR(ValidateScaleOnly(scale));
  if (IsZero()) {
    return int64_t{0};
  }

  const bool neg = IsNegative();
  const UInt128 mag = UnsignedMagnitude(value_);
  const UInt128 quot = mag / static_cast<UInt128>(kPow10[scale]);

  constexpr UInt128 kMaxPosI64 =
      static_cast<UInt128>(std::numeric_limits<int64_t>::max());
  constexpr UInt128 kMaxNegI64 = kMaxPosI64 + 1U;

  if (!neg) {
    if (quot > kMaxPosI64) [[unlikely]] {
      return Status::NumericOverflow("Decimal128 overflows int64_t");
    }
    return static_cast<int64_t>(quot);
  }

  if (quot > kMaxNegI64) [[unlikely]] {
    return Status::NumericOverflow("Decimal128 underflows int64_t");
  }
  if (quot == kMaxNegI64) {
    return std::numeric_limits<int64_t>::min();
  }
  return -static_cast<int64_t>(quot);
}

double Decimal128::ToDouble(uint8_t scale) const noexcept {
  if (value_ == 0) {
    return 0.0;
  }
  const uint8_t clamped_scale = std::min<uint8_t>(scale, kMaxDecimalPrecision);
  std::array<char, 64> buf{};
  const std::string_view sv = FormatDecimalBuffer(value_, clamped_scale, buf);
  double out = 0.0;
  const std::from_chars_result res =
      std::from_chars(sv.data(), sv.data() + sv.size(), out);
  if (res.ec != std::errc{}) [[unlikely]] {
    return IsNegative() ? -std::numeric_limits<double>::infinity()
                        : std::numeric_limits<double>::infinity();
  }
  return (out == 0.0) ? 0.0 : out;
}

std::string Decimal128::ToString(uint8_t scale) const {
  const uint8_t clamped_scale = std::min<uint8_t>(scale, kMaxDecimalPrecision);
  std::array<char, 64> buf{};
  const std::string_view sv = FormatDecimalBuffer(value_, clamped_scale, buf);
  return std::string(sv);
}

}  // namespace aether::common
