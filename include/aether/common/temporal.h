#pragma once

#include <compare>
#include <cstdint>
#include <iosfwd>
#include <limits>
#include <string>
#include <string_view>

#include "aether/common/decimal128.h"
#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

inline constexpr int64_t kMicrosPerMillisecond = 1'000LL;
inline constexpr int64_t kMicrosPerSecond = 1'000'000LL;
inline constexpr int64_t kMicrosPerMinute = 60'000'000LL;
inline constexpr int64_t kMicrosPerHour = 3'600'000'000LL;
inline constexpr int64_t kMicrosPerDay = 86'400'000'000LL;
inline constexpr int32_t kDaysPerStandardMonth = 30;

// Proleptic Gregorian supported range: 4713-01-01 BC (astronomical year -4712)
// through 294276-12-31 AD.
inline constexpr int32_t kMinDateYear = -4712;
inline constexpr int32_t kMaxDateYear = 294276;

namespace detail {

[[nodiscard]] constexpr int64_t CivilDaysFromYMD(int64_t year, uint32_t month,
                                                 uint32_t day) noexcept {
  year -= (month <= 2U) ? 1 : 0;
  const int64_t era = (year >= 0 ? year : year - 399) / 400;
  const uint32_t yoe = static_cast<uint32_t>(year - era * 400);
  const uint32_t doy =
      (153U * (month > 2U ? month - 3U : month + 9U) + 2U) / 5U + day - 1U;
  const uint32_t doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
  return era * 146097LL + static_cast<int64_t>(doe) - 719468LL;
}

}  // namespace detail

inline constexpr int32_t kMinDateDays =
    static_cast<int32_t>(detail::CivilDaysFromYMD(kMinDateYear, 1U, 1U));
inline constexpr int32_t kMaxDateDays =
    static_cast<int32_t>(detail::CivilDaysFromYMD(kMaxDateYear, 12U, 31U));

inline constexpr int64_t kMinTimestampMicros =
    static_cast<int64_t>(kMinDateDays) * kMicrosPerDay;
inline constexpr int64_t kMaxTimestampMicros =
    std::numeric_limits<int64_t>::max();

struct YearMonthDay final {
  int32_t year{1970};
  uint32_t month{1U};
  uint32_t day{1U};

  [[nodiscard]] constexpr bool operator==(
      const YearMonthDay& other) const noexcept = default;
};

struct DateTimeParts final {
  int32_t year{1970};
  uint32_t month{1U};
  uint32_t day{1U};
  uint32_t hour{0U};
  uint32_t minute{0U};
  uint32_t second{0U};
  uint32_t microsecond{0U};

  [[nodiscard]] constexpr bool operator==(
      const DateTimeParts& other) const noexcept = default;
};

class Date final {
 public:
  constexpr Date() noexcept = default;
  constexpr explicit Date(int32_t days_since_epoch) noexcept
      : days_since_epoch_(days_since_epoch) {}

  [[nodiscard]] static constexpr bool IsLeapYear(int32_t year) noexcept {
    return (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0));
  }

  [[nodiscard]] static constexpr uint32_t DaysInMonth(int32_t year,
                                                      uint32_t month) noexcept {
    switch (month) {
      case 1U:
      case 3U:
      case 5U:
      case 7U:
      case 8U:
      case 10U:
      case 12U:
        return 31U;
      case 4U:
      case 6U:
      case 9U:
      case 11U:
        return 30U;
      case 2U:
        return IsLeapYear(year) ? 29U : 28U;
      default:
        return 0U;
    }
  }

  [[nodiscard]] static constexpr bool IsValidYMD(int32_t year, uint32_t month,
                                                 uint32_t day) noexcept {
    if (year < kMinDateYear || year > kMaxDateYear) {
      return false;
    }
    const uint32_t dim = DaysInMonth(year, month);
    return dim > 0U && day >= 1U && day <= dim;
  }

  [[nodiscard]] static Result<Date> FromDaysChecked(int64_t days) noexcept;
  [[nodiscard]] static Result<Date> FromYMD(int32_t year, uint32_t month,
                                            uint32_t day) noexcept;

  [[nodiscard]] constexpr int32_t days_since_epoch() const noexcept {
    return days_since_epoch_;
  }

  [[nodiscard]] YearMonthDay ToYMD() const noexcept;

  // 0 = Sunday .. 6 = Saturday
  [[nodiscard]] int DayOfWeek() const noexcept;

  // 1 = Monday .. 7 = Sunday
  [[nodiscard]] int IsoDayOfWeek() const noexcept;

  // 1 .. 366
  [[nodiscard]] int DayOfYear() const noexcept;

  // 1 .. 53 (ISO-8601 week of year)
  [[nodiscard]] int IsoWeek() const noexcept;

  // 1 .. 4
  [[nodiscard]] int Quarter() const noexcept {
    return static_cast<int>((ToYMD().month - 1U) / 3U + 1U);
  }

  [[nodiscard]] static Result<Date> Parse(std::string_view text) noexcept;
  [[nodiscard]] std::string ToString() const;

  [[nodiscard]] constexpr bool operator==(const Date& other) const noexcept =
      default;
  [[nodiscard]] constexpr std::strong_ordering operator<=>(
      const Date& other) const noexcept = default;

 private:
  int32_t days_since_epoch_{0};
};

static_assert(sizeof(Date) == sizeof(int32_t), "Date must be 4 bytes");

class Timestamp final {
 public:
  constexpr Timestamp() noexcept = default;
  constexpr explicit Timestamp(int64_t microseconds_utc) noexcept
      : microseconds_utc_(microseconds_utc) {}

  [[nodiscard]] static Result<Timestamp> FromParts(
      int32_t year, uint32_t month, uint32_t day, uint32_t hour,
      uint32_t minute, uint32_t second, uint32_t microsecond = 0U,
      int32_t tz_offset_seconds = 0) noexcept;

  [[nodiscard]] static Result<Timestamp> FromDate(Date d) noexcept;
  [[nodiscard]] static Result<Timestamp> FromEpochSeconds(
      double seconds) noexcept;
  [[nodiscard]] static Result<Timestamp> FromEpochMillis(int64_t ms) noexcept;

  [[nodiscard]] static constexpr Timestamp FromEpochMicros(
      int64_t us) noexcept {
    return Timestamp(us);
  }

  [[nodiscard]] constexpr int64_t microseconds_utc() const noexcept {
    return microseconds_utc_;
  }

  [[nodiscard]] constexpr int64_t EpochMicros() const noexcept {
    return microseconds_utc_;
  }

  [[nodiscard]] int64_t EpochMillis() const noexcept;

  [[nodiscard]] double EpochSeconds() const noexcept {
    return static_cast<double>(microseconds_utc_) /
           static_cast<double>(kMicrosPerSecond);
  }

  [[nodiscard]] Date ToDate() const noexcept;
  [[nodiscard]] DateTimeParts Split() const noexcept;

  [[nodiscard]] static Result<Timestamp> Parse(std::string_view text) noexcept;
  [[nodiscard]] std::string ToString() const;

  [[nodiscard]] constexpr bool operator==(
      const Timestamp& other) const noexcept = default;
  [[nodiscard]] constexpr std::strong_ordering operator<=>(
      const Timestamp& other) const noexcept = default;

 private:
  int64_t microseconds_utc_{0};
};

static_assert(sizeof(Timestamp) == sizeof(int64_t),
              "Timestamp must be 8 bytes");

struct Interval final {
  int32_t months{0};
  int32_t days{0};
  int64_t microseconds{0};

  constexpr Interval() noexcept = default;
  constexpr Interval(int32_t m, int32_t d, int64_t us) noexcept
      : months(m), days(d), microseconds(us) {}

  [[nodiscard]] constexpr bool IsZero() const noexcept {
    return months == 0 && days == 0 && microseconds == 0;
  }

  [[nodiscard]] constexpr Int128 NormalizedTotalMicros128() const noexcept {
    return (static_cast<Int128>(months) * kDaysPerStandardMonth +
            static_cast<Int128>(days)) *
               static_cast<Int128>(kMicrosPerDay) +
           static_cast<Int128>(microseconds);
  }

  [[nodiscard]] constexpr int CompareTotalOrder(
      const Interval& other) const noexcept {
    const Int128 lhs_norm = NormalizedTotalMicros128();
    const Int128 rhs_norm = other.NormalizedTotalMicros128();
    if (lhs_norm < rhs_norm) {
      return -1;
    }
    if (lhs_norm > rhs_norm) {
      return 1;
    }
    if (months != other.months) {
      return (months < other.months) ? -1 : 1;
    }
    if (days != other.days) {
      return (days < other.days) ? -1 : 1;
    }
    if (microseconds != other.microseconds) {
      return (microseconds < other.microseconds) ? -1 : 1;
    }
    return 0;
  }

  [[nodiscard]] Result<Interval> CheckedAdd(const Interval& other) const noexcept;
  [[nodiscard]] Result<Interval> CheckedSub(const Interval& other) const noexcept;
  [[nodiscard]] Result<Interval> CheckedNegate() const noexcept;
  [[nodiscard]] Result<Interval> CheckedScale(int64_t factor) const noexcept;
  [[nodiscard]] Result<Interval> CheckedScaleDouble(
      double factor) const noexcept;

  [[nodiscard]] static Result<Interval> Parse(std::string_view text) noexcept;
  [[nodiscard]] std::string ToString() const;

  void WriteLE16Bytes(void* dst) const noexcept {
    uint8_t* p = static_cast<uint8_t*>(dst);
    endian::StoreILE32(p, months);
    endian::StoreILE32(p + 4U, days);
    endian::StoreILE64(p + 8U, microseconds);
  }

  [[nodiscard]] static Interval ReadLE16Bytes(const void* src) noexcept {
    const uint8_t* p = static_cast<const uint8_t*>(src);
    return Interval(endian::LoadILE32(p), endian::LoadILE32(p + 4U),
                    endian::LoadILE64(p + 8U));
  }

  [[nodiscard]] constexpr bool operator==(
      const Interval& other) const noexcept = default;

  [[nodiscard]] constexpr std::strong_ordering operator<=>(
      const Interval& other) const noexcept {
    const int cmp = CompareTotalOrder(other);
    if (cmp < 0) {
      return std::strong_ordering::less;
    }
    if (cmp > 0) {
      return std::strong_ordering::greater;
    }
    return std::strong_ordering::equal;
  }
};

static_assert(sizeof(Interval) == 16U, "Interval must occupy 16 bytes");

enum class TemporalField : uint8_t {
  kMicrosecond = 0,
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
  kDow,
  kIsoDow,
  kDoy,
  kEpoch,
};

[[nodiscard]] Result<TemporalField> ParseTemporalField(
    std::string_view field_name) noexcept;

[[nodiscard]] Result<Timestamp> DateTrunc(TemporalField unit,
                                          Timestamp ts) noexcept;

[[nodiscard]] Result<double> DatePart(TemporalField field,
                                      Timestamp ts) noexcept;

[[nodiscard]] Result<double> DatePart(TemporalField field,
                                      Interval iv) noexcept;

[[nodiscard]] Result<Timestamp> AddInterval(Timestamp ts,
                                            Interval iv) noexcept;

[[nodiscard]] Result<Timestamp> SubInterval(Timestamp ts,
                                            Interval iv) noexcept;

[[nodiscard]] Result<Date> AddDays(Date d, int32_t delta_days) noexcept;

[[nodiscard]] Interval Age(Timestamp ts1, Timestamp ts2) noexcept;

[[nodiscard]] Result<Timestamp> TimeBucket(
    Interval bucket_width, Timestamp ts,
    Timestamp origin = Timestamp(0)) noexcept;

}  // namespace aether::common

namespace aether {

using common::AddDays;
using common::AddInterval;
using common::Age;
using common::Date;
using common::DatePart;
using common::DateTimeParts;
using common::DateTrunc;
using common::Interval;
using common::kDaysPerStandardMonth;
using common::kMaxDateDays;
using common::kMaxDateYear;
using common::kMaxTimestampMicros;
using common::kMicrosPerDay;
using common::kMicrosPerHour;
using common::kMicrosPerMillisecond;
using common::kMicrosPerMinute;
using common::kMicrosPerSecond;
using common::kMinDateDays;
using common::kMinDateYear;
using common::kMinTimestampMicros;
using common::ParseTemporalField;
using common::SubInterval;
using common::TemporalField;
using common::TimeBucket;
using common::Timestamp;
using common::YearMonthDay;

}  // namespace aether
