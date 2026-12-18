#include "aether/common/temporal.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

namespace aether::common {

namespace {

[[nodiscard]] constexpr bool IsAsciiSpace(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

[[nodiscard]] constexpr bool IsAsciiDigit(char c) noexcept {
  return c >= '0' && c <= '9';
}

[[nodiscard]] constexpr bool IsAsciiAlpha(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

[[nodiscard]] constexpr char ToAsciiLower(char c) noexcept {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] constexpr std::string_view TrimAsciiSpaces(
    std::string_view sv) noexcept {
  while (!sv.empty() && IsAsciiSpace(sv.front())) {
    sv.remove_prefix(1U);
  }
  while (!sv.empty() && IsAsciiSpace(sv.back())) {
    sv.remove_suffix(1U);
  }
  return sv;
}

[[nodiscard]] bool EqualsIgnoreCase(std::string_view a,
                                    std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0U; i < a.size(); ++i) {
    if (ToAsciiLower(a[i]) != ToAsciiLower(b[i])) {
      return false;
    }
  }
  return true;
}

// Euclidean floor division & modulo for divisor b > 0.
[[nodiscard]] constexpr int64_t FloorDivI64(int64_t a, int64_t b) noexcept {
  int64_t q = a / b;
  const int64_t r = a % b;
  if (r < 0) {
    --q;
  }
  return q;
}

[[nodiscard]] constexpr int64_t FloorModI64(int64_t a, int64_t b) noexcept {
  int64_t r = a % b;
  if (r < 0) {
    r += b;
  }
  return r;
}

[[nodiscard]] constexpr Int128 FloorDiv128(Int128 a, Int128 b) noexcept {
  Int128 q = a / b;
  const Int128 r = a % b;
  if (r < 0) {
    --q;
  }
  return q;
}

void AppendZeroPadded(std::string& out, uint32_t value,
                      std::size_t min_width) {
  char digits[16];
  std::size_t len = 0U;
  do {
    digits[len++] = static_cast<char>('0' + (value % 10U));
    value /= 10U;
  } while (value != 0U);

  while (len < min_width) {
    digits[len++] = '0';
  }
  for (std::size_t i = len; i > 0U; --i) {
    out.push_back(digits[i - 1U]);
  }
}

void FormatYMDCore(const YearMonthDay& ymd, std::string& out) {
  const uint32_t display_year =
      (ymd.year <= 0) ? static_cast<uint32_t>(1 - ymd.year)
                      : static_cast<uint32_t>(ymd.year);
  AppendZeroPadded(out, display_year, 4U);
  out.push_back('-');
  AppendZeroPadded(out, ymd.month, 2U);
  out.push_back('-');
  AppendZeroPadded(out, ymd.day, 2U);
}

[[nodiscard]] bool ParseUnsignedDigits(std::string_view& cursor,
                                       std::size_t min_digits,
                                       std::size_t max_digits,
                                       uint32_t* out_val) noexcept {
  std::size_t count = 0U;
  uint64_t acc = 0ULL;
  while (count < cursor.size() && count < max_digits &&
         IsAsciiDigit(cursor[count])) {
    acc = acc * 10ULL + static_cast<uint64_t>(cursor[count] - '0');
    if (acc > std::numeric_limits<uint32_t>::max()) {
      return false;
    }
    ++count;
  }
  if (count < min_digits) {
    return false;
  }
  cursor.remove_prefix(count);
  *out_val = static_cast<uint32_t>(acc);
  return true;
}

// Strips optional trailing "BC" or "AD" (case-insensitive, with optional space)
[[nodiscard]] Status ConsumeEraSuffix(std::string_view& sv, bool has_minus_sign,
                                      bool* out_is_bc) noexcept {
  *out_is_bc = false;
  sv = TrimAsciiSpaces(sv);
  if (sv.size() >= 2U) {
    const std::string_view tail2 = sv.substr(sv.size() - 2U);
    if (EqualsIgnoreCase(tail2, "bc")) {
      if (has_minus_sign) {
        return Status::InvalidArgument(
            "Cannot combine leading minus sign with BC suffix");
      }
      *out_is_bc = true;
      sv.remove_suffix(2U);
      sv = TrimAsciiSpaces(sv);
    } else if (EqualsIgnoreCase(tail2, "ad")) {
      if (has_minus_sign) {
        return Status::InvalidArgument(
            "Cannot combine leading minus sign with AD suffix");
      }
      sv.remove_suffix(2U);
      sv = TrimAsciiSpaces(sv);
    }
  }
  return Status::Ok();
}

// Parses leading [+-]?YYYY-MM-DD prefix from cursor.
[[nodiscard]] Result<YearMonthDay> ParseDatePrefix(std::string_view& cursor,
                                                   bool* out_had_minus) noexcept {
  *out_had_minus = false;
  bool plus_or_minus = false;
  if (!cursor.empty() && (cursor.front() == '-' || cursor.front() == '+')) {
    *out_had_minus = (cursor.front() == '-');
    plus_or_minus = true;
    cursor.remove_prefix(1U);
  }
  (void)plus_or_minus;

  uint32_t raw_year = 0U;
  if (!ParseUnsignedDigits(cursor, 1U, 6U, &raw_year)) {
    return Status::InvalidArgument("Invalid year in date literal");
  }
  if (cursor.empty() || cursor.front() != '-') {
    return Status::InvalidArgument("Expected '-' after year in date literal");
  }
  cursor.remove_prefix(1U);

  uint32_t month = 0U;
  if (!ParseUnsignedDigits(cursor, 1U, 2U, &month)) {
    return Status::InvalidArgument("Invalid month in date literal");
  }
  if (cursor.empty() || cursor.front() != '-') {
    return Status::InvalidArgument("Expected '-' after month in date literal");
  }
  cursor.remove_prefix(1U);

  uint32_t day = 0U;
  if (!ParseUnsignedDigits(cursor, 1U, 2U, &day)) {
    return Status::InvalidArgument("Invalid day in date literal");
  }

  const int32_t signed_year = *out_had_minus
                                  ? -static_cast<int32_t>(raw_year)
                                  : static_cast<int32_t>(raw_year);
  return YearMonthDay{signed_year, month, day};
}

// Parses fractional digits (.ffffff...) into microseconds [0..1000000] rounded
// half-away-from-zero when > 6 digits are supplied.
[[nodiscard]] Result<uint32_t> ParseFractionalMicros(
    std::string_view& cursor) noexcept {
  if (cursor.empty() || cursor.front() != '.') {
    return uint32_t{0U};
  }
  cursor.remove_prefix(1U);
  if (cursor.empty() || !IsAsciiDigit(cursor.front())) {
    return Status::InvalidArgument(
        "Decimal point in timestamp/interval must be followed by digits");
  }

  uint32_t micros = 0U;
  std::size_t digits_read = 0U;
  uint32_t seventh_digit = 0U;

  while (!cursor.empty() && IsAsciiDigit(cursor.front())) {
    const uint32_t d = static_cast<uint32_t>(cursor.front() - '0');
    if (digits_read < 6U) {
      micros = micros * 10U + d;
    } else if (digits_read == 6U) {
      seventh_digit = d;
    }
    ++digits_read;
    cursor.remove_prefix(1U);
  }

  while (digits_read < 6U) {
    micros *= 10U;
    ++digits_read;
  }

  if (seventh_digit >= 5U) {
    ++micros;
  }
  return micros;
}

[[nodiscard]] Result<Timestamp> ValidateAndMakeTimestamp(Int128 utc_us) noexcept {
  if (utc_us < static_cast<Int128>(kMinTimestampMicros) ||
      utc_us > static_cast<Int128>(kMaxTimestampMicros)) [[unlikely]] {
    return Status::NumericOverflow("Timestamp out of supported Gregorian range");
  }
  return Timestamp(static_cast<int64_t>(utc_us));
}

[[nodiscard]] Result<Timestamp> ApplyIntervalSigned(Timestamp ts,
                                                    int64_t delta_months,
                                                    int64_t delta_days,
                                                    Int128 delta_micros) noexcept {
  DateTimeParts parts = ts.Split();
  const int64_t time_of_day_us =
      static_cast<int64_t>(parts.hour) * kMicrosPerHour +
      static_cast<int64_t>(parts.minute) * kMicrosPerMinute +
      static_cast<int64_t>(parts.second) * kMicrosPerSecond +
      static_cast<int64_t>(parts.microsecond);

  int64_t base_days = 0;
  if (delta_months != 0) {
    const int64_t cur_total_months =
        static_cast<int64_t>(parts.year) * 12LL +
        static_cast<int64_t>(parts.month - 1U);
    if ((delta_months > 0 &&
         cur_total_months >
             std::numeric_limits<int64_t>::max() - delta_months) ||
        (delta_months < 0 &&
         cur_total_months <
             std::numeric_limits<int64_t>::min() - delta_months)) [[unlikely]] {
      return Status::NumericOverflow("Month addition overflow in AddInterval");
    }
    const int64_t new_total_months = cur_total_months + delta_months;
    const int64_t new_year64 = FloorDivI64(new_total_months, 12LL);
    const uint32_t new_month =
        static_cast<uint32_t>(FloorModI64(new_total_months, 12LL) + 1LL);

    if (new_year64 < static_cast<int64_t>(kMinDateYear) ||
        new_year64 > static_cast<int64_t>(kMaxDateYear)) [[unlikely]] {
      return Status::NumericOverflow(
          "Resulting year out of range in AddInterval");
    }
    const auto new_year = static_cast<int32_t>(new_year64);
    const uint32_t clamped_day =
        std::min(parts.day, Date::DaysInMonth(new_year, new_month));
    base_days = detail::CivilDaysFromYMD(new_year, new_month, clamped_day);
  } else {
    base_days =
        detail::CivilDaysFromYMD(parts.year, parts.month, parts.day);
  }

  const Int128 total_days =
      static_cast<Int128>(base_days) + static_cast<Int128>(delta_days);
  const Int128 total_us =
      total_days * static_cast<Int128>(kMicrosPerDay) +
      static_cast<Int128>(time_of_day_us) + delta_micros;
  return ValidateAndMakeTimestamp(total_us);
}

enum class IntervalUnitKind : uint8_t {
  kMicrosecond,
  kMillisecond,
  kSecond,
  kMinute,
  kHour,
  kDay,
  kWeek,
  kMonth,
  kQuarter,
  kYear,
  kDecade,
  kCentury,
  kMillennium,
};

[[nodiscard]] Result<IntervalUnitKind> ClassifyIntervalUnit(
    std::string_view unit) noexcept {
  if (EqualsIgnoreCase(unit, "us") || EqualsIgnoreCase(unit, "usec") ||
      EqualsIgnoreCase(unit, "usecs") ||
      EqualsIgnoreCase(unit, "microsecond") ||
      EqualsIgnoreCase(unit, "microseconds")) {
    return IntervalUnitKind::kMicrosecond;
  }
  if (EqualsIgnoreCase(unit, "ms") || EqualsIgnoreCase(unit, "msec") ||
      EqualsIgnoreCase(unit, "msecs") ||
      EqualsIgnoreCase(unit, "millisecond") ||
      EqualsIgnoreCase(unit, "milliseconds")) {
    return IntervalUnitKind::kMillisecond;
  }
  if (EqualsIgnoreCase(unit, "s") || EqualsIgnoreCase(unit, "sec") ||
      EqualsIgnoreCase(unit, "secs") || EqualsIgnoreCase(unit, "second") ||
      EqualsIgnoreCase(unit, "seconds")) {
    return IntervalUnitKind::kSecond;
  }
  if (EqualsIgnoreCase(unit, "m") || EqualsIgnoreCase(unit, "min") ||
      EqualsIgnoreCase(unit, "mins") || EqualsIgnoreCase(unit, "minute") ||
      EqualsIgnoreCase(unit, "minutes")) {
    return IntervalUnitKind::kMinute;
  }
  if (EqualsIgnoreCase(unit, "h") || EqualsIgnoreCase(unit, "hr") ||
      EqualsIgnoreCase(unit, "hrs") || EqualsIgnoreCase(unit, "hour") ||
      EqualsIgnoreCase(unit, "hours")) {
    return IntervalUnitKind::kHour;
  }
  if (EqualsIgnoreCase(unit, "d") || EqualsIgnoreCase(unit, "day") ||
      EqualsIgnoreCase(unit, "days")) {
    return IntervalUnitKind::kDay;
  }
  if (EqualsIgnoreCase(unit, "w") || EqualsIgnoreCase(unit, "week") ||
      EqualsIgnoreCase(unit, "weeks")) {
    return IntervalUnitKind::kWeek;
  }
  if (EqualsIgnoreCase(unit, "mon") || EqualsIgnoreCase(unit, "mons") ||
      EqualsIgnoreCase(unit, "month") || EqualsIgnoreCase(unit, "months")) {
    return IntervalUnitKind::kMonth;
  }
  if (EqualsIgnoreCase(unit, "qtr") || EqualsIgnoreCase(unit, "quarter") ||
      EqualsIgnoreCase(unit, "quarters")) {
    return IntervalUnitKind::kQuarter;
  }
  if (EqualsIgnoreCase(unit, "y") || EqualsIgnoreCase(unit, "yr") ||
      EqualsIgnoreCase(unit, "yrs") || EqualsIgnoreCase(unit, "year") ||
      EqualsIgnoreCase(unit, "years")) {
    return IntervalUnitKind::kYear;
  }
  if (EqualsIgnoreCase(unit, "decade") || EqualsIgnoreCase(unit, "decades")) {
    return IntervalUnitKind::kDecade;
  }
  if (EqualsIgnoreCase(unit, "c") || EqualsIgnoreCase(unit, "cent") ||
      EqualsIgnoreCase(unit, "century") ||
      EqualsIgnoreCase(unit, "centuries")) {
    return IntervalUnitKind::kCentury;
  }
  if (EqualsIgnoreCase(unit, "mil") || EqualsIgnoreCase(unit, "millennium") ||
      EqualsIgnoreCase(unit, "millennia") ||
      EqualsIgnoreCase(unit, "millenniums")) {
    return IntervalUnitKind::kMillennium;
  }
  return Status::InvalidArgument("Unrecognized interval unit");
}

struct IntervalAccumulator {
  Int128 months{0};
  Int128 days{0};
  Int128 microseconds{0};

  [[nodiscard]] Status ValidateBounds() const noexcept {
    if (months < std::numeric_limits<int32_t>::min() ||
        months > std::numeric_limits<int32_t>::max() ||
        days < std::numeric_limits<int32_t>::min() ||
        days > std::numeric_limits<int32_t>::max() ||
        microseconds < std::numeric_limits<int64_t>::min() ||
        microseconds > std::numeric_limits<int64_t>::max()) [[unlikely]] {
      return Status::NumericOverflow("Interval component overflow");
    }
    return Status::Ok();
  }

  [[nodiscard]] Result<Interval> Build() const noexcept {
    AETHER_RETURN_IF_ERROR(ValidateBounds());
    return Interval(static_cast<int32_t>(months), static_cast<int32_t>(days),
                    static_cast<int64_t>(microseconds));
  }
};

// Adds signed fixed-point quantity (scaled by 10^6) of the specified unit.
[[nodiscard]] Status AccumulateUnitScaledMicros(IntervalAccumulator* acc,
                                                Int128 scaled_e6,
                                                IntervalUnitKind kind) noexcept {
  auto round_div_e6 = [](Int128 num) noexcept -> Int128 {
    const bool neg = num < 0;
    const UInt128 mag =
        neg ? (UInt128{0} - static_cast<UInt128>(num)) : static_cast<UInt128>(num);
    UInt128 q = mag / 1'000'000ULL;
    const UInt128 r = mag % 1'000'000ULL;
    if (r >= 500'000ULL) {
      ++q;
    }
    return neg ? -static_cast<Int128>(q) : static_cast<Int128>(q);
  };

  auto add_fractional_months = [&](Int128 total_months_e6) noexcept {
    const Int128 whole_months = total_months_e6 / 1'000'000LL;
    const Int128 rem_months_e6 = total_months_e6 % 1'000'000LL;
    acc->months += whole_months;
    if (rem_months_e6 != 0) {
      const Int128 days_e6 = rem_months_e6 * kDaysPerStandardMonth;
      const Int128 whole_days = days_e6 / 1'000'000LL;
      const Int128 rem_days_e6 = days_e6 % 1'000'000LL;
      acc->days += whole_days;
      acc->microseconds += round_div_e6(rem_days_e6 * kMicrosPerDay);
    }
  };

  auto add_fractional_days = [&](Int128 total_days_e6) noexcept {
    const Int128 whole_days = total_days_e6 / 1'000'000LL;
    const Int128 rem_days_e6 = total_days_e6 % 1'000'000LL;
    acc->days += whole_days;
    if (rem_days_e6 != 0) {
      acc->microseconds += round_div_e6(rem_days_e6 * kMicrosPerDay);
    }
  };

  switch (kind) {
    case IntervalUnitKind::kMicrosecond:
      acc->microseconds += round_div_e6(scaled_e6);
      break;
    case IntervalUnitKind::kMillisecond:
      acc->microseconds += round_div_e6(scaled_e6 * kMicrosPerMillisecond);
      break;
    case IntervalUnitKind::kSecond:
      acc->microseconds += scaled_e6;
      break;
    case IntervalUnitKind::kMinute:
      acc->microseconds += scaled_e6 * 60LL;
      break;
    case IntervalUnitKind::kHour:
      acc->microseconds += scaled_e6 * 3600LL;
      break;
    case IntervalUnitKind::kDay:
      add_fractional_days(scaled_e6);
      break;
    case IntervalUnitKind::kWeek:
      add_fractional_days(scaled_e6 * 7LL);
      break;
    case IntervalUnitKind::kMonth:
      add_fractional_months(scaled_e6);
      break;
    case IntervalUnitKind::kQuarter:
      add_fractional_months(scaled_e6 * 3LL);
      break;
    case IntervalUnitKind::kYear:
      add_fractional_months(scaled_e6 * 12LL);
      break;
    case IntervalUnitKind::kDecade:
      add_fractional_months(scaled_e6 * 120LL);
      break;
    case IntervalUnitKind::kCentury:
      add_fractional_months(scaled_e6 * 1200LL);
      break;
    case IntervalUnitKind::kMillennium:
      add_fractional_months(scaled_e6 * 12000LL);
      break;
  }
  return acc->ValidateBounds();
}

[[nodiscard]] Result<Int128> ParseScaledE6Quantity(
    std::string_view& cursor) noexcept {
  bool neg = false;
  if (!cursor.empty() && (cursor.front() == '+' || cursor.front() == '-')) {
    neg = (cursor.front() == '-');
    cursor.remove_prefix(1U);
  }

  std::size_t int_digits = 0U;
  UInt128 whole = 0U;
  constexpr UInt128 kMaxSafeWhole =
      static_cast<UInt128>(std::numeric_limits<int64_t>::max());

  while (!cursor.empty() && IsAsciiDigit(cursor.front())) {
    const uint32_t d = static_cast<uint32_t>(cursor.front() - '0');
    if (whole > kMaxSafeWhole) {
      return Status::NumericOverflow("Numeric quantity overflow in interval");
    }
    whole = whole * 10U + d;
    ++int_digits;
    cursor.remove_prefix(1U);
  }

  uint32_t frac_us = 0U;
  bool had_frac = false;
  if (!cursor.empty() && cursor.front() == '.') {
    had_frac = true;
    AETHER_ASSIGN_OR_RETURN(frac_us, ParseFractionalMicros(cursor));
  }

  if (int_digits == 0U && !had_frac) {
    return Status::InvalidArgument("Expected numeric quantity in interval");
  }
  if (whole > kMaxSafeWhole) {
    return Status::NumericOverflow("Numeric quantity overflow in interval");
  }

  const UInt128 scaled = whole * 1'000'000ULL + static_cast<UInt128>(frac_us);
  return neg ? -static_cast<Int128>(scaled) : static_cast<Int128>(scaled);
}

[[nodiscard]] Result<Interval> ParseIso8601Interval(
    std::string_view sv) noexcept {
  int global_sign = 1;
  if (sv.front() == '+' || sv.front() == '-') {
    global_sign = (sv.front() == '-') ? -1 : 1;
    sv.remove_prefix(1U);
  }
  if (sv.empty() || (sv.front() != 'P' && sv.front() != 'p')) {
    return Status::InvalidArgument("Invalid ISO-8601 duration prefix");
  }
  sv.remove_prefix(1U);
  if (sv.empty()) {
    return Status::InvalidArgument("Empty ISO-8601 duration 'P'");
  }

  IntervalAccumulator acc{};
  bool in_time = false;
  std::size_t parsed_fields = 0U;

  while (!sv.empty()) {
    if (sv.front() == 'T' || sv.front() == 't') {
      if (in_time) {
        return Status::InvalidArgument(
            "Duplicate 'T' designator in ISO-8601 duration");
      }
      in_time = true;
      sv.remove_prefix(1U);
      if (sv.empty()) {
        return Status::InvalidArgument(
            "Trailing 'T' with no time fields in ISO-8601 duration");
      }
      continue;
    }

    AETHER_ASSIGN_OR_RETURN(Int128 qty_e6, ParseScaledE6Quantity(sv));
    qty_e6 *= global_sign;
    if (sv.empty()) {
      return Status::InvalidArgument(
          "Missing unit designator in ISO-8601 duration");
    }

    const char desig = ToAsciiLower(sv.front());
    sv.remove_prefix(1U);

    IntervalUnitKind kind{};
    if (!in_time) {
      if (desig == 'y') {
        kind = IntervalUnitKind::kYear;
      } else if (desig == 'm') {
        kind = IntervalUnitKind::kMonth;
      } else if (desig == 'w') {
        kind = IntervalUnitKind::kWeek;
      } else if (desig == 'd') {
        kind = IntervalUnitKind::kDay;
      } else {
        return Status::InvalidArgument(
            "Invalid date designator in ISO-8601 duration");
      }
    } else {
      if (desig == 'h') {
        kind = IntervalUnitKind::kHour;
      } else if (desig == 'm') {
        kind = IntervalUnitKind::kMinute;
      } else if (desig == 's') {
        kind = IntervalUnitKind::kSecond;
      } else {
        return Status::InvalidArgument(
            "Invalid time designator in ISO-8601 duration");
      }
    }

    AETHER_RETURN_IF_ERROR(AccumulateUnitScaledMicros(&acc, qty_e6, kind));
    ++parsed_fields;
  }

  if (parsed_fields == 0U) {
    return Status::InvalidArgument("ISO-8601 duration contains no fields");
  }
  return acc.Build();
}

[[nodiscard]] Status ParseColonTimeToken(IntervalAccumulator* acc,
                                         std::string_view& cursor) noexcept {
  bool neg = false;
  if (!cursor.empty() && (cursor.front() == '+' || cursor.front() == '-')) {
    neg = (cursor.front() == '-');
    cursor.remove_prefix(1U);
  }

  uint32_t hours = 0U;
  if (!ParseUnsignedDigits(cursor, 1U, 9U, &hours)) {
    return Status::InvalidArgument("Invalid hours in HH:MM:SS interval");
  }
  if (cursor.empty() || cursor.front() != ':') {
    return Status::InvalidArgument("Expected ':' after hours in interval");
  }
  cursor.remove_prefix(1U);

  uint32_t minutes = 0U;
  if (!ParseUnsignedDigits(cursor, 1U, 2U, &minutes) || minutes >= 60U) {
    return Status::InvalidArgument("Invalid minutes in HH:MM:SS interval");
  }

  uint32_t seconds = 0U;
  uint32_t frac_us = 0U;
  if (!cursor.empty() && cursor.front() == ':') {
    cursor.remove_prefix(1U);
    if (!ParseUnsignedDigits(cursor, 1U, 2U, &seconds) || seconds >= 60U) {
      return Status::InvalidArgument("Invalid seconds in HH:MM:SS interval");
    }
    if (!cursor.empty() && cursor.front() == '.') {
      AETHER_ASSIGN_OR_RETURN(frac_us, ParseFractionalMicros(cursor));
    }
  }

  const Int128 total_us =
      static_cast<Int128>(hours) * kMicrosPerHour +
      static_cast<Int128>(minutes) * kMicrosPerMinute +
      static_cast<Int128>(seconds) * kMicrosPerSecond +
      static_cast<Int128>(frac_us);
  acc->microseconds += neg ? -total_us : total_us;
  return acc->ValidateBounds();
}

[[nodiscard]] bool LooksLikeColonTime(std::string_view sv) noexcept {
  std::size_t i = 0U;
  if (i < sv.size() && (sv[i] == '+' || sv[i] == '-')) {
    ++i;
  }
  const std::size_t start = i;
  while (i < sv.size() && IsAsciiDigit(sv[i])) {
    ++i;
  }
  return i > start && i < sv.size() && sv[i] == ':';
}

}  // namespace

Result<Date> Date::FromDaysChecked(int64_t days) noexcept {
  if (days < static_cast<int64_t>(kMinDateDays) ||
      days > static_cast<int64_t>(kMaxDateDays)) [[unlikely]] {
    return Status::NumericOverflow("Date out of proleptic Gregorian range");
  }
  return Date(static_cast<int32_t>(days));
}

Result<Date> Date::FromYMD(int32_t year, uint32_t month,
                           uint32_t day) noexcept {
  if (!IsValidYMD(year, month, day)) [[unlikely]] {
    return Status::InvalidArgument("Invalid calendar date Y-M-D");
  }
  return Date(static_cast<int32_t>(
      detail::CivilDaysFromYMD(year, month, day)));
}

YearMonthDay Date::ToYMD() const noexcept {
  const int64_t z = static_cast<int64_t>(days_since_epoch_) + 719468LL;
  const int64_t era = (z >= 0 ? z : z - 146096LL) / 146097LL;
  const auto doe = static_cast<uint32_t>(z - era * 146097LL);
  const uint32_t yoe =
      (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
  const int64_t y = static_cast<int64_t>(yoe) + era * 400LL;
  const uint32_t doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
  const uint32_t mp = (5U * doy + 2U) / 153U;
  const uint32_t d = doy - (153U * mp + 2U) / 5U + 1U;
  const uint32_t m = (mp < 10U) ? (mp + 3U) : (mp - 9U);
  return YearMonthDay{static_cast<int32_t>(y + (m <= 2U ? 1 : 0)), m, d};
}

int Date::DayOfWeek() const noexcept {
  return static_cast<int>(
      FloorModI64(static_cast<int64_t>(days_since_epoch_) + 4LL, 7LL));
}

int Date::IsoDayOfWeek() const noexcept {
  return static_cast<int>(
      FloorModI64(static_cast<int64_t>(days_since_epoch_) + 3LL, 7LL) + 1LL);
}

int Date::DayOfYear() const noexcept {
  const YearMonthDay ymd = ToYMD();
  const int64_t jan1 = detail::CivilDaysFromYMD(ymd.year, 1U, 1U);
  return static_cast<int>(static_cast<int64_t>(days_since_epoch_) - jan1 + 1LL);
}

int Date::IsoWeek() const noexcept {
  const int iso_dow = IsoDayOfWeek();
  const Date thursday(days_since_epoch_ + static_cast<int32_t>(4 - iso_dow));
  return (thursday.DayOfYear() - 1) / 7 + 1;
}

Result<Date> Date::Parse(std::string_view text) noexcept {
  std::string_view sv = TrimAsciiSpaces(text);
  if (sv.empty()) {
    return Status::InvalidArgument("Date string cannot be empty");
  }

  const bool leading_minus = (sv.front() == '-');
  bool is_bc = false;
  AETHER_RETURN_IF_ERROR(ConsumeEraSuffix(sv, leading_minus, &is_bc));

  bool had_minus = false;
  AETHER_ASSIGN_OR_RETURN(YearMonthDay ymd, ParseDatePrefix(sv, &had_minus));
  if (!sv.empty()) {
    return Status::InvalidArgument("Unexpected trailing characters in Date");
  }

  if (is_bc) {
    if (ymd.year <= 0) {
      return Status::InvalidArgument("BC year must be >= 1");
    }
    ymd.year = 1 - ymd.year;
  }
  return FromYMD(ymd.year, ymd.month, ymd.day);
}

std::string Date::ToString() const {
  const YearMonthDay ymd = ToYMD();
  std::string out;
  out.reserve(16U);
  FormatYMDCore(ymd, out);
  if (ymd.year <= 0) {
    out.append(" BC");
  }
  return out;
}

Result<Timestamp> Timestamp::FromParts(int32_t year, uint32_t month,
                                       uint32_t day, uint32_t hour,
                                       uint32_t minute, uint32_t second,
                                       uint32_t microsecond,
                                       int32_t tz_offset_seconds) noexcept {
  AETHER_ASSIGN_OR_RETURN(const Date d, Date::FromYMD(year, month, day));

  int64_t extra_days = 0;
  if (hour == 24U && minute == 0U && second == 0U && microsecond == 0U) {
    hour = 0U;
    extra_days = 1;
  } else if (hour >= 24U || minute >= 60U || second >= 60U ||
             microsecond >= 1'000'000U) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid time-of-day field in Timestamp::FromParts");
  }

  // Max legal timezone offset is +/-16 hours (57,600 seconds)
  if (tz_offset_seconds < -16 * 3600 || tz_offset_seconds > 16 * 3600) {
    return Status::InvalidArgument("Invalid timezone offset in Timestamp");
  }

  const Int128 local_us =
      (static_cast<Int128>(d.days_since_epoch()) + extra_days) *
          static_cast<Int128>(kMicrosPerDay) +
      static_cast<Int128>(hour) * kMicrosPerHour +
      static_cast<Int128>(minute) * kMicrosPerMinute +
      static_cast<Int128>(second) * kMicrosPerSecond +
      static_cast<Int128>(microsecond);
  const Int128 utc_us =
      local_us - static_cast<Int128>(tz_offset_seconds) * kMicrosPerSecond;
  return ValidateAndMakeTimestamp(utc_us);
}

Result<Timestamp> Timestamp::FromDate(Date d) noexcept {
  const Int128 us = static_cast<Int128>(d.days_since_epoch()) * kMicrosPerDay;
  return ValidateAndMakeTimestamp(us);
}

Result<Timestamp> Timestamp::FromEpochSeconds(double seconds) noexcept {
  if (!std::isfinite(seconds)) [[unlikely]] {
    return Status::InvalidArgument("Non-finite epoch seconds in TO_TIMESTAMP");
  }
  const double scaled = std::round(seconds * 1'000'000.0);
  if (scaled < static_cast<double>(kMinTimestampMicros) ||
      scaled >= 9223372036854775808.0) [[unlikely]] {
    return Status::NumericOverflow("Epoch seconds out of Timestamp range");
  }
  return Timestamp(static_cast<int64_t>(scaled));
}

Result<Timestamp> Timestamp::FromEpochMillis(int64_t ms) noexcept {
  const Int128 us = static_cast<Int128>(ms) * kMicrosPerMillisecond;
  return ValidateAndMakeTimestamp(us);
}

int64_t Timestamp::EpochMillis() const noexcept {
  return FloorDivI64(microseconds_utc_, kMicrosPerMillisecond);
}

Date Timestamp::ToDate() const noexcept {
  return Date(
      static_cast<int32_t>(FloorDivI64(microseconds_utc_, kMicrosPerDay)));
}

DateTimeParts Timestamp::Split() const noexcept {
  const int64_t days = FloorDivI64(microseconds_utc_, kMicrosPerDay);
  int64_t rem_us = FloorModI64(microseconds_utc_, kMicrosPerDay);

  const YearMonthDay ymd = Date(static_cast<int32_t>(days)).ToYMD();

  const auto hour = static_cast<uint32_t>(rem_us / kMicrosPerHour);
  rem_us %= kMicrosPerHour;
  const auto minute = static_cast<uint32_t>(rem_us / kMicrosPerMinute);
  rem_us %= kMicrosPerMinute;
  const auto second = static_cast<uint32_t>(rem_us / kMicrosPerSecond);
  const auto microsecond = static_cast<uint32_t>(rem_us % kMicrosPerSecond);

  return DateTimeParts{ymd.year, ymd.month, ymd.day,     hour,
                       minute,   second,    microsecond};
}

Result<Timestamp> Timestamp::Parse(std::string_view text) noexcept {
  std::string_view sv = TrimAsciiSpaces(text);
  if (sv.empty()) {
    return Status::InvalidArgument("Timestamp string cannot be empty");
  }

  const bool leading_minus = (sv.front() == '-');
  bool is_bc = false;
  AETHER_RETURN_IF_ERROR(ConsumeEraSuffix(sv, leading_minus, &is_bc));

  bool had_minus = false;
  AETHER_ASSIGN_OR_RETURN(YearMonthDay ymd, ParseDatePrefix(sv, &had_minus));
  if (is_bc) {
    if (ymd.year <= 0) {
      return Status::InvalidArgument("BC year must be >= 1");
    }
    ymd.year = 1 - ymd.year;
  }

  // Date-only literal -> 00:00:00 UTC
  if (sv.empty()) {
    return FromParts(ymd.year, ymd.month, ymd.day, 0U, 0U, 0U, 0U, 0);
  }

  if (sv.front() != ' ' && sv.front() != 'T' && sv.front() != 't') {
    return Status::InvalidArgument(
        "Expected ' ' or 'T' separator between date and time");
  }
  if (sv.front() == ' ') {
    while (!sv.empty() && sv.front() == ' ') {
      sv.remove_prefix(1U);
    }
  } else {
    sv.remove_prefix(1U);
  }

  uint32_t hour = 0U;
  if (!ParseUnsignedDigits(sv, 1U, 2U, &hour)) {
    return Status::InvalidArgument("Invalid hour in Timestamp literal");
  }
  if (sv.empty() || sv.front() != ':') {
    return Status::InvalidArgument("Expected ':' after hour in Timestamp");
  }
  sv.remove_prefix(1U);

  uint32_t minute = 0U;
  if (!ParseUnsignedDigits(sv, 2U, 2U, &minute)) {
    return Status::InvalidArgument("Invalid minute in Timestamp literal");
  }
  if (sv.empty() || sv.front() != ':') {
    return Status::InvalidArgument("Expected ':' after minute in Timestamp");
  }
  sv.remove_prefix(1U);

  uint32_t second = 0U;
  if (!ParseUnsignedDigits(sv, 2U, 2U, &second)) {
    return Status::InvalidArgument("Invalid second in Timestamp literal");
  }

  AETHER_ASSIGN_OR_RETURN(uint32_t microsecond, ParseFractionalMicros(sv));

  int64_t carry_us = 0;
  if (microsecond == 1'000'000U) {
    // 7th-digit rounding carry from .9999995+
    if (hour >= 24U || minute >= 60U || second >= 60U) {
      return Status::InvalidArgument("Invalid time-of-day in Timestamp");
    }
    microsecond = 0U;
    carry_us = kMicrosPerSecond;
  }

  // Optional timezone designator: Z / z / [+-]HH[:MM[:SS]] / [+-]HHMM
  sv = TrimAsciiSpaces(sv);
  int32_t tz_offset_seconds = 0;
  if (!sv.empty()) {
    if ((sv.front() == 'Z' || sv.front() == 'z') && sv.size() == 1U) {
      sv.remove_prefix(1U);
    } else if (sv.front() == '+' || sv.front() == '-') {
      const int tz_sign = (sv.front() == '-') ? -1 : 1;
      sv.remove_prefix(1U);

      uint32_t tz_hour = 0U;
      uint32_t tz_min = 0U;
      uint32_t tz_sec = 0U;

      // Support +HH:MM[:SS], +HHMM, and +HH
      if (sv.size() == 4U && IsAsciiDigit(sv[0]) && IsAsciiDigit(sv[1]) &&
          IsAsciiDigit(sv[2]) && IsAsciiDigit(sv[3])) {
        tz_hour = static_cast<uint32_t>((sv[0] - '0') * 10 + (sv[1] - '0'));
        tz_min = static_cast<uint32_t>((sv[2] - '0') * 10 + (sv[3] - '0'));
        sv.remove_prefix(4U);
      } else {
        if (!ParseUnsignedDigits(sv, 1U, 2U, &tz_hour)) {
          return Status::InvalidArgument("Invalid timezone hour in Timestamp");
        }
        if (!sv.empty() && sv.front() == ':') {
          sv.remove_prefix(1U);
          if (!ParseUnsignedDigits(sv, 2U, 2U, &tz_min)) {
            return Status::InvalidArgument(
                "Invalid timezone minute in Timestamp");
          }
          if (!sv.empty() && sv.front() == ':') {
            sv.remove_prefix(1U);
            if (!ParseUnsignedDigits(sv, 2U, 2U, &tz_sec)) {
              return Status::InvalidArgument(
                  "Invalid timezone second in Timestamp");
            }
          }
        }
      }

      if (tz_hour > 16U || tz_min >= 60U || tz_sec >= 60U ||
          (tz_hour == 16U && (tz_min > 0U || tz_sec > 0U))) {
        return Status::InvalidArgument("Timezone offset out of valid range");
      }
      tz_offset_seconds = tz_sign * static_cast<int32_t>(
                                        tz_hour * 3600U + tz_min * 60U + tz_sec);
    }
  }

  if (!sv.empty()) {
    return Status::InvalidArgument(
        "Unexpected trailing characters in Timestamp literal");
  }

  AETHER_ASSIGN_OR_RETURN(
      const Timestamp base_ts,
      FromParts(ymd.year, ymd.month, ymd.day, hour, minute, second, microsecond,
                tz_offset_seconds));
  if (carry_us != 0) {
    return ValidateAndMakeTimestamp(
        static_cast<Int128>(base_ts.EpochMicros()) + carry_us);
  }
  return base_ts;
}

std::string Timestamp::ToString() const {
  const DateTimeParts parts = Split();
  std::string out;
  out.reserve(32U);
  FormatYMDCore(YearMonthDay{parts.year, parts.month, parts.day}, out);
  out.push_back(' ');
  AppendZeroPadded(out, parts.hour, 2U);
  out.push_back(':');
  AppendZeroPadded(out, parts.minute, 2U);
  out.push_back(':');
  AppendZeroPadded(out, parts.second, 2U);

  if (parts.microsecond != 0U) {
    out.push_back('.');
    char frac[6];
    uint32_t us = parts.microsecond;
    for (int i = 5; i >= 0; --i) {
      frac[i] = static_cast<char>('0' + (us % 10U));
      us /= 10U;
    }
    std::size_t frac_len = 6U;
    while (frac_len > 1U && frac[frac_len - 1U] == '0') {
      --frac_len;
    }
    out.append(frac, frac_len);
  }

  if (parts.year <= 0) {
    out.append(" BC");
  }
  return out;
}

Result<Interval> Interval::CheckedAdd(const Interval& other) const noexcept {
  const int64_t m = static_cast<int64_t>(months) + static_cast<int64_t>(other.months);
  const int64_t d = static_cast<int64_t>(days) + static_cast<int64_t>(other.days);
  const Int128 us =
      static_cast<Int128>(microseconds) + static_cast<Int128>(other.microseconds);

  if (m < std::numeric_limits<int32_t>::min() ||
      m > std::numeric_limits<int32_t>::max() ||
      d < std::numeric_limits<int32_t>::min() ||
      d > std::numeric_limits<int32_t>::max() ||
      us < std::numeric_limits<int64_t>::min() ||
      us > std::numeric_limits<int64_t>::max()) [[unlikely]] {
    return Status::NumericOverflow("Interval addition overflow");
  }
  return Interval(static_cast<int32_t>(m), static_cast<int32_t>(d),
                  static_cast<int64_t>(us));
}

Result<Interval> Interval::CheckedSub(const Interval& other) const noexcept {
  const int64_t m = static_cast<int64_t>(months) - static_cast<int64_t>(other.months);
  const int64_t d = static_cast<int64_t>(days) - static_cast<int64_t>(other.days);
  const Int128 us =
      static_cast<Int128>(microseconds) - static_cast<Int128>(other.microseconds);

  if (m < std::numeric_limits<int32_t>::min() ||
      m > std::numeric_limits<int32_t>::max() ||
      d < std::numeric_limits<int32_t>::min() ||
      d > std::numeric_limits<int32_t>::max() ||
      us < std::numeric_limits<int64_t>::min() ||
      us > std::numeric_limits<int64_t>::max()) [[unlikely]] {
    return Status::NumericOverflow("Interval subtraction overflow");
  }
  return Interval(static_cast<int32_t>(m), static_cast<int32_t>(d),
                  static_cast<int64_t>(us));
}

Result<Interval> Interval::CheckedNegate() const noexcept {
  if (months == std::numeric_limits<int32_t>::min() ||
      days == std::numeric_limits<int32_t>::min() ||
      microseconds == std::numeric_limits<int64_t>::min()) [[unlikely]] {
    return Status::NumericOverflow("Interval negation overflow");
  }
  return Interval(-months, -days, -microseconds);
}

Result<Interval> Interval::CheckedScale(int64_t factor) const noexcept {
  const Int128 m = static_cast<Int128>(months) * static_cast<Int128>(factor);
  const Int128 d = static_cast<Int128>(days) * static_cast<Int128>(factor);
  const Int128 us =
      static_cast<Int128>(microseconds) * static_cast<Int128>(factor);

  if (m < std::numeric_limits<int32_t>::min() ||
      m > std::numeric_limits<int32_t>::max() ||
      d < std::numeric_limits<int32_t>::min() ||
      d > std::numeric_limits<int32_t>::max() ||
      us < std::numeric_limits<int64_t>::min() ||
      us > std::numeric_limits<int64_t>::max()) [[unlikely]] {
    return Status::NumericOverflow("Interval integer scale overflow");
  }
  return Interval(static_cast<int32_t>(m), static_cast<int32_t>(d),
                  static_cast<int64_t>(us));
}

Result<Interval> Interval::CheckedScaleDouble(double factor) const noexcept {
  if (!std::isfinite(factor)) [[unlikely]] {
    return Status::InvalidArgument("Non-finite scale factor for Interval");
  }
  const double raw_months = static_cast<double>(months) * factor;
  const double whole_months = std::trunc(raw_months);
  const double frac_months = raw_months - whole_months;

  const double raw_days =
      static_cast<double>(days) * factor + frac_months * kDaysPerStandardMonth;
  const double whole_days = std::trunc(raw_days);
  const double frac_days = raw_days - whole_days;

  const double raw_us = std::round(static_cast<double>(microseconds) * factor +
                                   frac_days * static_cast<double>(kMicrosPerDay));

  if (whole_months < static_cast<double>(std::numeric_limits<int32_t>::min()) ||
      whole_months > static_cast<double>(std::numeric_limits<int32_t>::max()) ||
      whole_days < static_cast<double>(std::numeric_limits<int32_t>::min()) ||
      whole_days > static_cast<double>(std::numeric_limits<int32_t>::max()) ||
      raw_us < static_cast<double>(std::numeric_limits<int64_t>::min()) ||
      raw_us >= 9223372036854775808.0) [[unlikely]] {
    return Status::NumericOverflow("Interval floating-point scale overflow");
  }

  return Interval(static_cast<int32_t>(whole_months),
                  static_cast<int32_t>(whole_days),
                  static_cast<int64_t>(raw_us));
}

Result<Interval> Interval::Parse(std::string_view text) noexcept {
  std::string_view sv = TrimAsciiSpaces(text);
  if (sv.empty()) {
    return Status::InvalidArgument("Interval string cannot be empty");
  }

  // ISO-8601 duration mode: [+-]?P...
  if (sv.front() == 'P' || sv.front() == 'p' ||
      ((sv.front() == '+' || sv.front() == '-') && sv.size() >= 2U &&
       (sv[1] == 'P' || sv[1] == 'p'))) {
    return ParseIso8601Interval(sv);
  }

  // Optional PostgreSQL leading '@'
  if (sv.front() == '@') {
    sv.remove_prefix(1U);
    sv = TrimAsciiSpaces(sv);
  }

  // Optional trailing "ago"
  bool trailing_ago = false;
  if (sv.size() >= 4U && IsAsciiSpace(sv[sv.size() - 4U]) &&
      EqualsIgnoreCase(sv.substr(sv.size() - 3U), "ago")) {
    trailing_ago = true;
    sv.remove_suffix(3U);
    sv = TrimAsciiSpaces(sv);
  }

  if (sv.empty()) {
    return Status::InvalidArgument("Interval string contains no quantities");
  }

  IntervalAccumulator acc{};
  std::size_t tokens_parsed = 0U;

  while (!sv.empty()) {
    while (!sv.empty() && (IsAsciiSpace(sv.front()) || sv.front() == ',')) {
      sv.remove_prefix(1U);
    }
    if (sv.empty()) {
      break;
    }

    if (LooksLikeColonTime(sv)) {
      AETHER_RETURN_IF_ERROR(ParseColonTimeToken(&acc, sv));
      ++tokens_parsed;
      continue;
    }

    AETHER_ASSIGN_OR_RETURN(const Int128 qty_e6, ParseScaledE6Quantity(sv));
    while (!sv.empty() && IsAsciiSpace(sv.front())) {
      sv.remove_prefix(1U);
    }

    // Bare number at end of string defaults to seconds in SQL interval syntax
    if (sv.empty()) {
      AETHER_RETURN_IF_ERROR(
          AccumulateUnitScaledMicros(&acc, qty_e6, IntervalUnitKind::kSecond));
      ++tokens_parsed;
      break;
    }

    // Day count immediately followed by HH:MM[:SS] (e.g. "3 04:05:06")
    if (LooksLikeColonTime(sv)) {
      AETHER_RETURN_IF_ERROR(
          AccumulateUnitScaledMicros(&acc, qty_e6, IntervalUnitKind::kDay));
      AETHER_RETURN_IF_ERROR(ParseColonTimeToken(&acc, sv));
      tokens_parsed += 2U;
      continue;
    }

    std::size_t unit_len = 0U;
    while (unit_len < sv.size() && IsAsciiAlpha(sv[unit_len])) {
      ++unit_len;
    }
    if (unit_len == 0U) {
      return Status::InvalidArgument("Expected unit name in Interval literal");
    }

    const std::string_view unit_token = sv.substr(0U, unit_len);
    sv.remove_prefix(unit_len);

    AETHER_ASSIGN_OR_RETURN(const IntervalUnitKind kind,
                            ClassifyIntervalUnit(unit_token));
    AETHER_RETURN_IF_ERROR(AccumulateUnitScaledMicros(&acc, qty_e6, kind));
    ++tokens_parsed;
  }

  if (tokens_parsed == 0U) {
    return Status::InvalidArgument("Interval string contains no valid fields");
  }

  AETHER_ASSIGN_OR_RETURN(Interval result, acc.Build());
  if (trailing_ago) {
    return result.CheckedNegate();
  }
  return result;
}

std::string Interval::ToString() const {
  if (IsZero()) {
    return "00:00:00";
  }

  std::string out;
  out.reserve(48U);

  auto append_sep = [&]() {
    if (!out.empty()) {
      out.push_back(' ');
    }
  };

  if (months != 0) {
    const int32_t years = months / 12;
    const int32_t rem_months = months % 12;
    if (years != 0) {
      append_sep();
      out.append(std::to_string(years));
      out.append((years == 1 || years == -1) ? " year" : " years");
    }
    if (rem_months != 0) {
      append_sep();
      out.append(std::to_string(rem_months));
      out.append((rem_months == 1 || rem_months == -1) ? " mon" : " mons");
    }
  }

  if (days != 0) {
    append_sep();
    out.append(std::to_string(days));
    out.append((days == 1 || days == -1) ? " day" : " days");
  }

  if (microseconds != 0 || out.empty()) {
    append_sep();
    const bool neg_time = microseconds < 0;
    uint64_t mag_us = neg_time
                          ? (uint64_t{0} - static_cast<uint64_t>(microseconds))
                          : static_cast<uint64_t>(microseconds);
    if (neg_time) {
      out.push_back('-');
    }
    const uint64_t hours = mag_us / static_cast<uint64_t>(kMicrosPerHour);
    mag_us %= static_cast<uint64_t>(kMicrosPerHour);
    const auto minutes =
        static_cast<uint32_t>(mag_us / static_cast<uint64_t>(kMicrosPerMinute));
    mag_us %= static_cast<uint64_t>(kMicrosPerMinute);
    const auto seconds =
        static_cast<uint32_t>(mag_us / static_cast<uint64_t>(kMicrosPerSecond));
    const auto rem_us =
        static_cast<uint32_t>(mag_us % static_cast<uint64_t>(kMicrosPerSecond));

    if (hours > std::numeric_limits<uint32_t>::max()) {
      out.append(std::to_string(hours));
    } else {
      AppendZeroPadded(out, static_cast<uint32_t>(hours), 2U);
    }
    out.push_back(':');
    AppendZeroPadded(out, minutes, 2U);
    out.push_back(':');
    AppendZeroPadded(out, seconds, 2U);

    if (rem_us != 0U) {
      out.push_back('.');
      char frac[6];
      uint32_t tmp = rem_us;
      for (int i = 5; i >= 0; --i) {
        frac[i] = static_cast<char>('0' + (tmp % 10U));
        tmp /= 10U;
      }
      std::size_t frac_len = 6U;
      while (frac_len > 1U && frac[frac_len - 1U] == '0') {
        --frac_len;
      }
      out.append(frac, frac_len);
    }
  }

  return out;
}

Result<TemporalField> ParseTemporalField(std::string_view field_name) noexcept {
  const std::string_view name = TrimAsciiSpaces(field_name);
  if (EqualsIgnoreCase(name, "microsecond") ||
      EqualsIgnoreCase(name, "microseconds") || EqualsIgnoreCase(name, "us") ||
      EqualsIgnoreCase(name, "usec") || EqualsIgnoreCase(name, "usecs")) {
    return TemporalField::kMicrosecond;
  }
  if (EqualsIgnoreCase(name, "millisecond") ||
      EqualsIgnoreCase(name, "milliseconds") || EqualsIgnoreCase(name, "ms") ||
      EqualsIgnoreCase(name, "msec") || EqualsIgnoreCase(name, "msecs")) {
    return TemporalField::kMillisecond;
  }
  if (EqualsIgnoreCase(name, "second") || EqualsIgnoreCase(name, "seconds") ||
      EqualsIgnoreCase(name, "s") || EqualsIgnoreCase(name, "sec") ||
      EqualsIgnoreCase(name, "secs")) {
    return TemporalField::kSecond;
  }
  if (EqualsIgnoreCase(name, "minute") || EqualsIgnoreCase(name, "minutes") ||
      EqualsIgnoreCase(name, "m") || EqualsIgnoreCase(name, "min") ||
      EqualsIgnoreCase(name, "mins")) {
    return TemporalField::kMinute;
  }
  if (EqualsIgnoreCase(name, "hour") || EqualsIgnoreCase(name, "hours") ||
      EqualsIgnoreCase(name, "h") || EqualsIgnoreCase(name, "hr") ||
      EqualsIgnoreCase(name, "hrs")) {
    return TemporalField::kHour;
  }
  if (EqualsIgnoreCase(name, "day") || EqualsIgnoreCase(name, "days") ||
      EqualsIgnoreCase(name, "d")) {
    return TemporalField::kDay;
  }
  if (EqualsIgnoreCase(name, "week") || EqualsIgnoreCase(name, "weeks") ||
      EqualsIgnoreCase(name, "w")) {
    return TemporalField::kWeek;
  }
  if (EqualsIgnoreCase(name, "month") || EqualsIgnoreCase(name, "months") ||
      EqualsIgnoreCase(name, "mon") || EqualsIgnoreCase(name, "mons")) {
    return TemporalField::kMonth;
  }
  if (EqualsIgnoreCase(name, "quarter") || EqualsIgnoreCase(name, "quarters") ||
      EqualsIgnoreCase(name, "qtr")) {
    return TemporalField::kQuarter;
  }
  if (EqualsIgnoreCase(name, "year") || EqualsIgnoreCase(name, "years") ||
      EqualsIgnoreCase(name, "y") || EqualsIgnoreCase(name, "yr") ||
      EqualsIgnoreCase(name, "yrs")) {
    return TemporalField::kYear;
  }
  if (EqualsIgnoreCase(name, "decade") || EqualsIgnoreCase(name, "decades")) {
    return TemporalField::kDecade;
  }
  if (EqualsIgnoreCase(name, "century") ||
      EqualsIgnoreCase(name, "centuries") || EqualsIgnoreCase(name, "c")) {
    return TemporalField::kCentury;
  }
  if (EqualsIgnoreCase(name, "millennium") ||
      EqualsIgnoreCase(name, "millennia") ||
      EqualsIgnoreCase(name, "millenniums") || EqualsIgnoreCase(name, "mil")) {
    return TemporalField::kMillennium;
  }
  if (EqualsIgnoreCase(name, "dow") || EqualsIgnoreCase(name, "dayofweek")) {
    return TemporalField::kDow;
  }
  if (EqualsIgnoreCase(name, "isodow")) {
    return TemporalField::kIsoDow;
  }
  if (EqualsIgnoreCase(name, "doy") || EqualsIgnoreCase(name, "dayofyear")) {
    return TemporalField::kDoy;
  }
  if (EqualsIgnoreCase(name, "epoch")) {
    return TemporalField::kEpoch;
  }
  return Status::InvalidArgument("Unrecognized temporal field");
}

Result<Timestamp> DateTrunc(TemporalField unit, Timestamp ts) noexcept {
  const int64_t us = ts.EpochMicros();
  switch (unit) {
    case TemporalField::kMicrosecond:
      return ts;
    case TemporalField::kMillisecond:
      return Timestamp(FloorDivI64(us, kMicrosPerMillisecond) *
                       kMicrosPerMillisecond);
    case TemporalField::kSecond:
      return Timestamp(FloorDivI64(us, kMicrosPerSecond) * kMicrosPerSecond);
    case TemporalField::kMinute:
      return Timestamp(FloorDivI64(us, kMicrosPerMinute) * kMicrosPerMinute);
    case TemporalField::kHour:
      return Timestamp(FloorDivI64(us, kMicrosPerHour) * kMicrosPerHour);
    case TemporalField::kDay:
      return Timestamp(FloorDivI64(us, kMicrosPerDay) * kMicrosPerDay);
    case TemporalField::kWeek: {
      const Date d = ts.ToDate();
      const int iso_dow = d.IsoDayOfWeek();
      AETHER_ASSIGN_OR_RETURN(
          const Date monday,
          Date::FromDaysChecked(static_cast<int64_t>(d.days_since_epoch()) -
                                static_cast<int64_t>(iso_dow - 1)));
      return Timestamp::FromDate(monday);
    }
    case TemporalField::kMonth: {
      const YearMonthDay ymd = ts.ToDate().ToYMD();
      AETHER_ASSIGN_OR_RETURN(const Date d,
                              Date::FromYMD(ymd.year, ymd.month, 1U));
      return Timestamp::FromDate(d);
    }
    case TemporalField::kQuarter: {
      const YearMonthDay ymd = ts.ToDate().ToYMD();
      const uint32_t q_month = ((ymd.month - 1U) / 3U) * 3U + 1U;
      AETHER_ASSIGN_OR_RETURN(const Date d,
                              Date::FromYMD(ymd.year, q_month, 1U));
      return Timestamp::FromDate(d);
    }
    case TemporalField::kYear: {
      const YearMonthDay ymd = ts.ToDate().ToYMD();
      AETHER_ASSIGN_OR_RETURN(const Date d, Date::FromYMD(ymd.year, 1U, 1U));
      return Timestamp::FromDate(d);
    }
    case TemporalField::kDecade: {
      const YearMonthDay ymd = ts.ToDate().ToYMD();
      const auto dec_year =
          static_cast<int32_t>(FloorDivI64(ymd.year, 10LL) * 10LL);
      AETHER_ASSIGN_OR_RETURN(const Date d, Date::FromYMD(dec_year, 1U, 1U));
      return Timestamp::FromDate(d);
    }
    case TemporalField::kCentury: {
      const YearMonthDay ymd = ts.ToDate().ToYMD();
      const int32_t cent_year =
          (ymd.year > 0) ? (((ymd.year - 1) / 100) * 100 + 1)
                         : ((ymd.year / 100) * 100 - 99);
      AETHER_ASSIGN_OR_RETURN(const Date d, Date::FromYMD(cent_year, 1U, 1U));
      return Timestamp::FromDate(d);
    }
    case TemporalField::kMillennium: {
      const YearMonthDay ymd = ts.ToDate().ToYMD();
      const int32_t mill_year =
          (ymd.year > 0) ? (((ymd.year - 1) / 1000) * 1000 + 1)
                         : ((ymd.year / 1000) * 1000 - 999);
      AETHER_ASSIGN_OR_RETURN(const Date d, Date::FromYMD(mill_year, 1U, 1U));
      return Timestamp::FromDate(d);
    }
    default:
      return Status::InvalidArgument(
          "Field cannot be used as truncation precision in DATE_TRUNC");
  }
}

Result<double> DatePart(TemporalField field, Timestamp ts) noexcept {
  const DateTimeParts parts = ts.Split();
  const Date d = ts.ToDate();

  switch (field) {
    case TemporalField::kMicrosecond:
      return static_cast<double>(parts.second) * 1'000'000.0 +
             static_cast<double>(parts.microsecond);
    case TemporalField::kMillisecond:
      return static_cast<double>(parts.second) * 1'000.0 +
             static_cast<double>(parts.microsecond) / 1'000.0;
    case TemporalField::kSecond:
      return static_cast<double>(parts.second) +
             static_cast<double>(parts.microsecond) / 1'000'000.0;
    case TemporalField::kMinute:
      return static_cast<double>(parts.minute);
    case TemporalField::kHour:
      return static_cast<double>(parts.hour);
    case TemporalField::kDay:
      return static_cast<double>(parts.day);
    case TemporalField::kWeek:
      return static_cast<double>(d.IsoWeek());
    case TemporalField::kMonth:
      return static_cast<double>(parts.month);
    case TemporalField::kQuarter:
      return static_cast<double>(d.Quarter());
    case TemporalField::kYear:
      return static_cast<double>(parts.year);
    case TemporalField::kDecade:
      return static_cast<double>(parts.year / 10);
    case TemporalField::kCentury:
      return (parts.year > 0) ? static_cast<double>((parts.year - 1) / 100 + 1)
                              : static_cast<double>(parts.year / 100 - 1);
    case TemporalField::kMillennium:
      return (parts.year > 0)
                 ? static_cast<double>((parts.year - 1) / 1000 + 1)
                 : static_cast<double>(parts.year / 1000 - 1);
    case TemporalField::kDow:
      return static_cast<double>(d.DayOfWeek());
    case TemporalField::kIsoDow:
      return static_cast<double>(d.IsoDayOfWeek());
    case TemporalField::kDoy:
      return static_cast<double>(d.DayOfYear());
    case TemporalField::kEpoch:
      return ts.EpochSeconds();
  }
  return Status::InvalidArgument("Unknown TemporalField in DatePart");
}

Result<double> DatePart(TemporalField field, Interval iv) noexcept {
  switch (field) {
    case TemporalField::kMicrosecond:
      return static_cast<double>(iv.microseconds % kMicrosPerMinute);
    case TemporalField::kMillisecond:
      return static_cast<double>(iv.microseconds % kMicrosPerMinute) / 1'000.0;
    case TemporalField::kSecond:
      return static_cast<double>(iv.microseconds % kMicrosPerMinute) /
             1'000'000.0;
    case TemporalField::kMinute:
      return static_cast<double>((iv.microseconds % kMicrosPerHour) /
                                 kMicrosPerMinute);
    case TemporalField::kHour:
      return static_cast<double>(iv.microseconds / kMicrosPerHour);
    case TemporalField::kDay:
      return static_cast<double>(iv.days);
    case TemporalField::kMonth:
      return static_cast<double>(iv.months % 12);
    case TemporalField::kQuarter:
      return static_cast<double>((iv.months % 12) / 3 +
                                 (iv.months >= 0 ? 1 : -1));
    case TemporalField::kYear:
      return static_cast<double>(iv.months / 12);
    case TemporalField::kDecade:
      return static_cast<double>((iv.months / 12) / 10);
    case TemporalField::kCentury:
      return static_cast<double>((iv.months / 12) / 100);
    case TemporalField::kMillennium:
      return static_cast<double>((iv.months / 12) / 1000);
    case TemporalField::kEpoch:
      return static_cast<double>(iv.NormalizedTotalMicros128()) / 1'000'000.0;
    default:
      return Status::InvalidArgument(
          "TemporalField not supported for INTERVAL in DatePart");
  }
}

Result<Timestamp> AddInterval(Timestamp ts, Interval iv) noexcept {
  return ApplyIntervalSigned(ts, static_cast<int64_t>(iv.months),
                             static_cast<int64_t>(iv.days),
                             static_cast<Int128>(iv.microseconds));
}

Result<Timestamp> SubInterval(Timestamp ts, Interval iv) noexcept {
  return ApplyIntervalSigned(ts, -static_cast<int64_t>(iv.months),
                             -static_cast<int64_t>(iv.days),
                             -static_cast<Int128>(iv.microseconds));
}

Result<Date> AddDays(Date d, int32_t delta_days) noexcept {
  return Date::FromDaysChecked(static_cast<int64_t>(d.days_since_epoch()) +
                               static_cast<int64_t>(delta_days));
}

Interval Age(Timestamp ts1, Timestamp ts2) noexcept {
  if (ts1 == ts2) {
    return Interval{};
  }
  const bool swapped = ts1 < ts2;
  const Timestamp hi_ts = swapped ? ts2 : ts1;
  const Timestamp lo_ts = swapped ? ts1 : ts2;

  const DateTimeParts hi = hi_ts.Split();
  const DateTimeParts lo = lo_ts.Split();

  int64_t diff_us =
      (static_cast<int64_t>(hi.hour) * kMicrosPerHour +
       static_cast<int64_t>(hi.minute) * kMicrosPerMinute +
       static_cast<int64_t>(hi.second) * kMicrosPerSecond +
       static_cast<int64_t>(hi.microsecond)) -
      (static_cast<int64_t>(lo.hour) * kMicrosPerHour +
       static_cast<int64_t>(lo.minute) * kMicrosPerMinute +
       static_cast<int64_t>(lo.second) * kMicrosPerSecond +
       static_cast<int64_t>(lo.microsecond));

  int32_t borrow_day = 0;
  if (diff_us < 0) {
    diff_us += kMicrosPerDay;
    borrow_day = 1;
  }

  int32_t diff_days =
      static_cast<int32_t>(hi.day) - static_cast<int32_t>(lo.day) - borrow_day;
  int32_t borrow_month = 0;
  if (diff_days < 0) {
    const uint32_t prev_month = (hi.month == 1U) ? 12U : (hi.month - 1U);
    const int32_t prev_year = (hi.month == 1U) ? (hi.year - 1) : hi.year;
    diff_days += static_cast<int32_t>(Date::DaysInMonth(prev_year, prev_month));
    borrow_month = 1;
  }

  const int64_t total_months64 =
      (static_cast<int64_t>(hi.year) - static_cast<int64_t>(lo.year)) * 12LL +
      (static_cast<int64_t>(hi.month) - static_cast<int64_t>(lo.month)) -
      borrow_month;
  const auto diff_months = static_cast<int32_t>(total_months64);

  if (swapped) {
    return Interval(-diff_months, -diff_days, -diff_us);
  }
  return Interval(diff_months, diff_days, diff_us);
}

Result<Timestamp> TimeBucket(Interval bucket_width, Timestamp ts,
                             Timestamp origin) noexcept {
  // Pure calendar-month bucketing (e.g., '1 month', '3 months', '1 year')
  if (bucket_width.months > 0 && bucket_width.days == 0 &&
      bucket_width.microseconds == 0) {
    const DateTimeParts orig_parts = origin.Split();
    const DateTimeParts ts_parts = ts.Split();

    const int64_t orig_months =
        static_cast<int64_t>(orig_parts.year) * 12LL +
        static_cast<int64_t>(orig_parts.month - 1U);
    const int64_t ts_months =
        static_cast<int64_t>(ts_parts.year) * 12LL +
        static_cast<int64_t>(ts_parts.month - 1U);

    const int64_t width_m = static_cast<int64_t>(bucket_width.months);
    int64_t bucket_idx = FloorDivI64(ts_months - orig_months, width_m);

    // Compute candidate bucket start = AddInterval(origin, bucket_idx * width);
    // if ts precedes candidate due to intra-month day/time offset of origin,
    // step back one bucket so bucket_start <= ts < next_bucket_start.
    AETHER_ASSIGN_OR_RETURN(
        Timestamp candidate,
        ApplyIntervalSigned(origin, bucket_idx * width_m, 0, 0));
    if (ts < candidate) {
      --bucket_idx;
      AETHER_ASSIGN_OR_RETURN(
          candidate, ApplyIntervalSigned(origin, bucket_idx * width_m, 0, 0));
    }
    return candidate;
  }

  if (bucket_width.months != 0) [[unlikely]] {
    return Status::InvalidArgument(
        "TIME_BUCKET does not allow negative or mixed month/day intervals");
  }

  const Int128 width_us = bucket_width.NormalizedTotalMicros128();
  if (width_us <= 0) [[unlikely]] {
    return Status::InvalidArgument(
        "TIME_BUCKET interval width must be strictly positive");
  }

  const Int128 delta = static_cast<Int128>(ts.EpochMicros()) -
                       static_cast<Int128>(origin.EpochMicros());
  const Int128 bucket_idx = FloorDiv128(delta, width_us);
  const Int128 aligned =
      static_cast<Int128>(origin.EpochMicros()) + bucket_idx * width_us;
  return ValidateAndMakeTimestamp(aligned);
}

}  // namespace aether::common
