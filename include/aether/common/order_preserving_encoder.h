#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "aether/common/arena.h"
#include "aether/common/decimal128.h"
#include "aether/common/slice.h"
#include "aether/common/status.h"
#include "aether/common/temporal.h"
#include "aether/common/uuid.h"

namespace aether::common {

// ============================================================================
// Sort Direction, Null Placement & Per-Column Key Specification
// ============================================================================

enum class SortDirection : uint8_t {
  kAsc = 0,
  kDesc = 1,
};

enum class NullsOrder : uint8_t {
  kNullsFirst = 0,
  kNullsLast = 1,
};

struct SortKeySpec final {
  SortDirection direction{SortDirection::kAsc};
  NullsOrder nulls_order{NullsOrder::kNullsFirst};
  uint8_t decimal_scale{0U};

  constexpr SortKeySpec() noexcept = default;
  constexpr SortKeySpec(SortDirection dir, NullsOrder nulls,
                        uint8_t dec_scale = 0U) noexcept
      : direction(dir), nulls_order(nulls), decimal_scale(dec_scale) {}

  [[nodiscard]] static constexpr SortKeySpec AscNullsFirst(
      uint8_t dec_scale = 0U) noexcept {
    return SortKeySpec(SortDirection::kAsc, NullsOrder::kNullsFirst, dec_scale);
  }

  [[nodiscard]] static constexpr SortKeySpec AscNullsLast(
      uint8_t dec_scale = 0U) noexcept {
    return SortKeySpec(SortDirection::kAsc, NullsOrder::kNullsLast, dec_scale);
  }

  [[nodiscard]] static constexpr SortKeySpec DescNullsFirst(
      uint8_t dec_scale = 0U) noexcept {
    return SortKeySpec(SortDirection::kDesc, NullsOrder::kNullsFirst,
                       dec_scale);
  }

  [[nodiscard]] static constexpr SortKeySpec DescNullsLast(
      uint8_t dec_scale = 0U) noexcept {
    return SortKeySpec(SortDirection::kDesc, NullsOrder::kNullsLast, dec_scale);
  }

  // SQL standard default: ASC -> NULLS LAST, DESC -> NULLS FIRST.
  [[nodiscard]] static constexpr SortKeySpec SqlDefault(
      SortDirection dir, uint8_t dec_scale = 0U) noexcept {
    return SortKeySpec(dir,
                       (dir == SortDirection::kAsc) ? NullsOrder::kNullsLast
                                                    : NullsOrder::kNullsFirst,
                       dec_scale);
  }

  [[nodiscard]] constexpr bool IsValid() const noexcept {
    return (direction == SortDirection::kAsc ||
            direction == SortDirection::kDesc) &&
           (nulls_order == NullsOrder::kNullsFirst ||
            nulls_order == NullsOrder::kNullsLast) &&
           decimal_scale <= kMaxDecimalPrecision;
  }

  // Absolute null/non-null markers (independent of `direction`).
  [[nodiscard]] constexpr uint8_t NullMarker() const noexcept {
    return (nulls_order == NullsOrder::kNullsFirst) ? 0x00U : 0xFFU;
  }

  [[nodiscard]] constexpr uint8_t NonNullMarker() const noexcept {
    return (nulls_order == NullsOrder::kNullsFirst) ? 0x01U : 0xFEU;
  }

  [[nodiscard]] constexpr uint8_t DescMask() const noexcept {
    return (direction == SortDirection::kDesc) ? 0xFFU : 0x00U;
  }

  [[nodiscard]] constexpr bool operator==(const SortKeySpec&) const noexcept =
      default;
};

// ============================================================================
// 16 SQL Key Domains (`S1`-Self-Contained Without `catalog/` Dependency)
// ============================================================================

enum class KeyDomain : uint8_t {
  kBool = 0,
  kInt8 = 1,
  kInt16 = 2,
  kInt32 = 3,
  kInt64 = 4,
  kFloat32 = 5,
  kFloat64 = 6,
  kDecimal128 = 7,
  kVarchar = 8,
  kText = 9,
  kBlob = 10,
  kJson = 11,
  kDate = 12,
  kTimestamp = 13,
  kInterval = 14,
  kUuid = 15,
};

inline constexpr std::size_t kKeyDomainCount = 16U;

[[nodiscard]] constexpr bool IsValidKeyDomain(KeyDomain domain) noexcept {
  return static_cast<std::size_t>(domain) < kKeyDomainCount;
}

[[nodiscard]] constexpr bool IsVariableLengthDomain(KeyDomain domain) noexcept {
  return domain == KeyDomain::kVarchar || domain == KeyDomain::kText ||
         domain == KeyDomain::kBlob || domain == KeyDomain::kJson;
}

// Returns fixed payload size in bytes (excluding the 1-byte null marker), or 0
// for variable-length byte/string domains.
[[nodiscard]] constexpr std::size_t FixedPayloadByteSize(
    KeyDomain domain) noexcept {
  switch (domain) {
    case KeyDomain::kBool:
    case KeyDomain::kInt8:
      return 1U;
    case KeyDomain::kInt16:
      return 2U;
    case KeyDomain::kInt32:
    case KeyDomain::kFloat32:
    case KeyDomain::kDate:
      return 4U;
    case KeyDomain::kInt64:
    case KeyDomain::kFloat64:
    case KeyDomain::kTimestamp:
      return 8U;
    case KeyDomain::kDecimal128:
    case KeyDomain::kUuid:
      return 16U;
    case KeyDomain::kInterval:
      return 32U;
    case KeyDomain::kVarchar:
    case KeyDomain::kText:
    case KeyDomain::kBlob:
    case KeyDomain::kJson:
      return 0U;
  }
  return 0U;
}

[[nodiscard]] std::string_view KeyDomainName(KeyDomain domain) noexcept;

// ============================================================================
// Tagged `SortableKeyElement` Value Container (SSO-Safe Copy/Move Semantics)
// ============================================================================

class SortableKeyElement final {
 public:
  SortableKeyElement() noexcept = default;
  SortableKeyElement(const SortableKeyElement&) = default;
  SortableKeyElement& operator=(const SortableKeyElement&) = default;
  SortableKeyElement(SortableKeyElement&&) noexcept = default;
  SortableKeyElement& operator=(SortableKeyElement&&) noexcept = default;
  ~SortableKeyElement() noexcept = default;

  // Factories for NULL and all 16 SQL domains.
  [[nodiscard]] static SortableKeyElement Null(
      KeyDomain domain = KeyDomain::kInt64) noexcept {
    SortableKeyElement out;
    out.domain_ = domain;
    out.is_null_ = true;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Bool(bool v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kBool;
    out.is_null_ = false;
    out.scalar_.b = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Int8(int8_t v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kInt8;
    out.is_null_ = false;
    out.scalar_.i8 = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Int16(int16_t v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kInt16;
    out.is_null_ = false;
    out.scalar_.i16 = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Int32(int32_t v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kInt32;
    out.is_null_ = false;
    out.scalar_.i32 = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Int64(int64_t v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kInt64;
    out.is_null_ = false;
    out.scalar_.i64 = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Float32(float v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kFloat32;
    out.is_null_ = false;
    out.scalar_.f32 = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Float64(double v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kFloat64;
    out.is_null_ = false;
    out.scalar_.f64 = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Decimal(Decimal128 v) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kDecimal128;
    out.is_null_ = false;
    out.scalar_.dec = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement DecimalWithScale(
      Decimal128 v, uint8_t scale) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kDecimal128;
    out.is_null_ = false;
    out.has_explicit_decimal_scale_ = true;
    out.decimal_scale_ = scale;
    out.scalar_.dec = v;
    return out;
  }

  [[nodiscard]] static SortableKeyElement Varchar(Slice s) noexcept {
    return BorrowedBytes(KeyDomain::kVarchar, s);
  }
  [[nodiscard]] static SortableKeyElement Text(Slice s) noexcept {
    return BorrowedBytes(KeyDomain::kText, s);
  }
  [[nodiscard]] static SortableKeyElement Blob(Slice s) noexcept {
    return BorrowedBytes(KeyDomain::kBlob, s);
  }
  [[nodiscard]] static SortableKeyElement Json(Slice canonical_json) noexcept {
    return BorrowedBytes(KeyDomain::kJson, canonical_json);
  }

  [[nodiscard]] static SortableKeyElement BorrowedBytes(KeyDomain domain,
                                                        Slice s) noexcept {
    SortableKeyElement out;
    out.domain_ = domain;
    out.is_null_ = false;
    out.uses_owned_bytes_ = false;
    out.borrowed_bytes_ = s;
    return out;
  }

  [[nodiscard]] static SortableKeyElement OwnedBytes(
      KeyDomain domain, ByteBuffer&& buf) noexcept {
    SortableKeyElement out;
    out.domain_ = domain;
    out.is_null_ = false;
    out.uses_owned_bytes_ = true;
    out.owned_bytes_ = std::move(buf);
    return out;
  }

  [[nodiscard]] static SortableKeyElement DateVal(Date d) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kDate;
    out.is_null_ = false;
    out.scalar_.date = d;
    return out;
  }

  [[nodiscard]] static SortableKeyElement TimestampVal(Timestamp ts) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kTimestamp;
    out.is_null_ = false;
    out.scalar_.ts = ts;
    return out;
  }

  [[nodiscard]] static SortableKeyElement IntervalVal(Interval iv) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kInterval;
    out.is_null_ = false;
    out.scalar_.iv = iv;
    return out;
  }

  [[nodiscard]] static SortableKeyElement UuidVal(Uuid u) noexcept {
    SortableKeyElement out;
    out.domain_ = KeyDomain::kUuid;
    out.is_null_ = false;
    out.scalar_.uuid = u;
    return out;
  }

  // Accessors.
  [[nodiscard]] constexpr bool is_null() const noexcept { return is_null_; }
  [[nodiscard]] constexpr KeyDomain domain() const noexcept { return domain_; }
  [[nodiscard]] constexpr bool has_explicit_decimal_scale() const noexcept {
    return has_explicit_decimal_scale_;
  }
  [[nodiscard]] constexpr uint8_t decimal_scale() const noexcept {
    return decimal_scale_;
  }

  [[nodiscard]] constexpr bool bool_val() const noexcept { return scalar_.b; }
  [[nodiscard]] constexpr int8_t int8_val() const noexcept {
    return scalar_.i8;
  }
  [[nodiscard]] constexpr int16_t int16_val() const noexcept {
    return scalar_.i16;
  }
  [[nodiscard]] constexpr int32_t int32_val() const noexcept {
    return scalar_.i32;
  }
  [[nodiscard]] constexpr int64_t int64_val() const noexcept {
    return scalar_.i64;
  }
  [[nodiscard]] constexpr float float32_val() const noexcept {
    return scalar_.f32;
  }
  [[nodiscard]] constexpr double float64_val() const noexcept {
    return scalar_.f64;
  }
  [[nodiscard]] constexpr Decimal128 decimal_val() const noexcept {
    return scalar_.dec;
  }
  [[nodiscard]] constexpr Date date_val() const noexcept {
    return scalar_.date;
  }
  [[nodiscard]] constexpr Timestamp timestamp_val() const noexcept {
    return scalar_.ts;
  }
  [[nodiscard]] constexpr Interval interval_val() const noexcept {
    return scalar_.iv;
  }
  [[nodiscard]] constexpr Uuid uuid_val() const noexcept {
    return scalar_.uuid;
  }
  [[nodiscard]] Slice bytes_val() const noexcept {
    return uses_owned_bytes_ ? owned_bytes_.AsSlice() : borrowed_bytes_;
  }

  // Exact SQL total-order comparator honoring `spec` (`-0.0 == +0.0`,
  // `NaN > +Inf`, `Interval::CompareTotalOrder`, `NULLS FIRST/LAST`, `ASC/DESC`).
  [[nodiscard]] static Result<int> CompareLogical(
      const SortableKeyElement& lhs, const SortableKeyElement& rhs,
      const SortKeySpec& spec) noexcept;

 private:
  union ScalarStorage {
    bool b;
    int8_t i8;
    int16_t i16;
    int32_t i32;
    int64_t i64;
    float f32;
    double f64;
    Decimal128 dec;
    Date date;
    Timestamp ts;
    Interval iv;
    Uuid uuid;

    constexpr ScalarStorage() noexcept : i64(0LL) {}
  };

  ScalarStorage scalar_{};
  Slice borrowed_bytes_{};
  ByteBuffer owned_bytes_{};
  KeyDomain domain_{KeyDomain::kInt64};
  uint8_t decimal_scale_{0U};
  bool is_null_{true};
  bool has_explicit_decimal_scale_{false};
  bool uses_owned_bytes_{false};
};

// ============================================================================
// `OrderPreservingEncoder` — `memcmp`-Isomorphic Composite Key Codec (`I1`)
// ============================================================================

class OrderPreservingEncoder final {
 public:
  OrderPreservingEncoder() = delete;

  // Null header helpers.
  [[nodiscard]] static Status EncodeNull(ByteBuffer* out,
                                         const SortKeySpec& spec = {}) noexcept;
  [[nodiscard]] static Status DecodeNullHeader(Slice* input,
                                               const SortKeySpec& spec,
                                               bool* out_is_null) noexcept;

  // Zero-allocation element skipper for covering-index projection pruning.
  [[nodiscard]] static Status SkipElement(Slice* input, KeyDomain domain,
                                          const SortKeySpec& spec) noexcept;

  // Scalar non-null encoders (emitting 1-byte non-null marker + payload).
  [[nodiscard]] static Status EncodeBool(bool value, const SortKeySpec& spec,
                                         ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeInt8(int8_t value, const SortKeySpec& spec,
                                         ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeInt16(int16_t value,
                                          const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeInt32(int32_t value,
                                          const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeInt64(int64_t value,
                                          const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeFloat32(float value,
                                            const SortKeySpec& spec,
                                            ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeFloat64(double value,
                                            const SortKeySpec& spec,
                                            ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeDecimal128(Decimal128 value,
                                               const SortKeySpec& spec,
                                               ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeBytes(Slice value, const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeDate(Date value, const SortKeySpec& spec,
                                         ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeTimestamp(Timestamp value,
                                              const SortKeySpec& spec,
                                              ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeInterval(const Interval& value,
                                             const SortKeySpec& spec,
                                             ByteBuffer* out) noexcept;
  [[nodiscard]] static Status EncodeUuid(const Uuid& value,
                                         const SortKeySpec& spec,
                                         ByteBuffer* out) noexcept;

  // Scalar transactional decoders (advancing `Slice* input` only on full valid
  // decode; if NULL, sets `*out_is_null = true` and consumes the 1-byte marker).
  [[nodiscard]] static Status DecodeBool(Slice* input, const SortKeySpec& spec,
                                         bool* out_is_null,
                                         bool* out_value) noexcept;
  [[nodiscard]] static Status DecodeInt8(Slice* input, const SortKeySpec& spec,
                                         bool* out_is_null,
                                         int8_t* out_value) noexcept;
  [[nodiscard]] static Status DecodeInt16(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          int16_t* out_value) noexcept;
  [[nodiscard]] static Status DecodeInt32(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          int32_t* out_value) noexcept;
  [[nodiscard]] static Status DecodeInt64(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          int64_t* out_value) noexcept;
  [[nodiscard]] static Status DecodeFloat32(Slice* input,
                                            const SortKeySpec& spec,
                                            bool* out_is_null,
                                            float* out_value) noexcept;
  [[nodiscard]] static Status DecodeFloat64(Slice* input,
                                            const SortKeySpec& spec,
                                            bool* out_is_null,
                                            double* out_value) noexcept;
  [[nodiscard]] static Status DecodeDecimal128(Slice* input,
                                               const SortKeySpec& spec,
                                               bool* out_is_null,
                                               Decimal128* out_value) noexcept;
  [[nodiscard]] static Status DecodeBytes(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          ByteBuffer* out_value) noexcept;
  [[nodiscard]] static Status DecodeBytes(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          ArenaAllocator* arena,
                                          Slice* out_slice) noexcept;
  [[nodiscard]] static Status DecodeDate(Slice* input, const SortKeySpec& spec,
                                         bool* out_is_null,
                                         Date* out_value) noexcept;
  [[nodiscard]] static Status DecodeTimestamp(Slice* input,
                                              const SortKeySpec& spec,
                                              bool* out_is_null,
                                              Timestamp* out_value) noexcept;
  [[nodiscard]] static Status DecodeInterval(Slice* input,
                                             const SortKeySpec& spec,
                                             bool* out_is_null,
                                             Interval* out_value) noexcept;
  [[nodiscard]] static Status DecodeUuid(Slice* input, const SortKeySpec& spec,
                                         bool* out_is_null,
                                         Uuid* out_value) noexcept;

  // Tagged single-element codec.
  [[nodiscard]] static Status EncodeElement(const SortableKeyElement& element,
                                            const SortKeySpec& spec,
                                            ByteBuffer* out) noexcept;
  [[nodiscard]] static Status DecodeElement(
      Slice* input, KeyDomain domain, const SortKeySpec& spec,
      SortableKeyElement* out, ArenaAllocator* string_arena = nullptr) noexcept;

  // Composite multi-column key codec.
  // `EncodeCompositeKey` clears `out` before encoding; `AppendCompositeKey`
  // appends onto existing prefix bytes in `out` (rolling back on error).
  [[nodiscard]] static Status EncodeCompositeKey(
      std::span<const SortableKeyElement> elements,
      std::span<const SortKeySpec> specs, ByteBuffer* out) noexcept;

  [[nodiscard]] static Status AppendCompositeKey(
      std::span<const SortableKeyElement> elements,
      std::span<const SortKeySpec> specs, ByteBuffer* out) noexcept;

  // `DecodeCompositeKey` requires `encoded` to be consumed completely (returning
  // `kCorruption` on trailing garbage bytes). `DecodeCompositeKeyPrefix`
  // decodes `domains.size()` leading columns and leaves any suffix in `input`.
  [[nodiscard]] static Result<std::vector<SortableKeyElement>>
  DecodeCompositeKey(Slice encoded, std::span<const KeyDomain> domains,
                     std::span<const SortKeySpec> specs,
                     ArenaAllocator* string_arena = nullptr) noexcept;

  [[nodiscard]] static Result<std::vector<SortableKeyElement>>
  DecodeCompositeKeyPrefix(Slice* input, std::span<const KeyDomain> domains,
                           std::span<const SortKeySpec> specs,
                           ArenaAllocator* string_arena = nullptr) noexcept;

  // Computes the shortest byte sequence strictly greater than all keys starting
  // with `prefix` (`[prefix, out_upper_bound)`). Returns `false` if `prefix`
  // is empty or consists solely of `0xFF` bytes (unbounded upper end).
  [[nodiscard]] static bool NextPrefixKey(Slice prefix,
                                          ByteBuffer* out_upper_bound);
};

}  // namespace aether::common

namespace aether {

using common::FixedPayloadByteSize;
using common::IsValidKeyDomain;
using common::IsVariableLengthDomain;
using common::KeyDomain;
using common::KeyDomainName;
using common::kKeyDomainCount;
using common::NullsOrder;
using common::OrderPreservingEncoder;
using common::SortableKeyElement;
using common::SortDirection;
using common::SortKeySpec;

}  // namespace aether
