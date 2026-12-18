#include "aether/common/order_preserving_encoder.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <vector>

namespace aether::common {

namespace {

constexpr std::array<std::string_view, kKeyDomainCount> kDomainNames = {
    "BOOLEAN", "TINYINT",   "SMALLINT",   "INT",     "BIGINT", "FLOAT",
    "DOUBLE",  "DECIMAL128", "VARCHAR",   "TEXT",    "BLOB",   "JSON",
    "DATE",    "TIMESTAMP",  "INTERVAL",  "UUID"};

constexpr uint32_t kFloatExpMask = 0x7F800000U;
constexpr uint32_t kFloatFracMask = 0x007FFFFFU;
constexpr uint32_t kCanonicalQNaN32 = 0x7FC00000U;

constexpr uint64_t kDoubleExpMask = 0x7FF0000000000000ULL;
constexpr uint64_t kDoubleFracMask = 0x000FFFFFFFFFFFFFULL;
constexpr uint64_t kCanonicalQNaN64 = 0x7FF8000000000000ULL;

[[nodiscard]] constexpr bool IsNaNBits32(uint32_t bits) noexcept {
  return ((bits & kFloatExpMask) == kFloatExpMask) &&
         ((bits & kFloatFracMask) != 0U);
}

[[nodiscard]] constexpr bool IsNaNBits64(uint64_t bits) noexcept {
  return ((bits & kDoubleExpMask) == kDoubleExpMask) &&
         ((bits & kDoubleFracMask) != 0ULL);
}

// ============================================================================
// Pure `constexpr` Order-Preserving Bit Transforms (Shared With `consteval`)
// ============================================================================

[[nodiscard]] constexpr uint32_t EncodeFloat32SortableBits(float v) noexcept {
  uint32_t u = std::bit_cast<uint32_t>(v);
  if (IsNaNBits32(u)) {
    u = kCanonicalQNaN32;
  } else if ((u & 0x7FFFFFFFU) == 0U) {
    u = 0U;  // Normalize -0.0f -> +0.0f.
  }
  return ((u & 0x80000000U) != 0U) ? ~u : (u ^ 0x80000000U);
}

[[nodiscard]] constexpr float DecodeFloat32SortableBits(uint32_t s) noexcept {
  uint32_t u = ((s & 0x80000000U) != 0U) ? (s ^ 0x80000000U) : ~s;
  if (IsNaNBits32(u)) {
    u = kCanonicalQNaN32;
  } else if ((u & 0x7FFFFFFFU) == 0U) {
    u = 0U;
  }
  return std::bit_cast<float>(u);
}

[[nodiscard]] constexpr uint64_t EncodeFloat64SortableBits(double v) noexcept {
  uint64_t u = std::bit_cast<uint64_t>(v);
  if (IsNaNBits64(u)) {
    u = kCanonicalQNaN64;
  } else if ((u & 0x7FFFFFFFFFFFFFFFULL) == 0ULL) {
    u = 0ULL;  // Normalize -0.0 -> +0.0.
  }
  return ((u & 0x8000000000000000ULL) != 0ULL) ? ~u
                                               : (u ^ 0x8000000000000000ULL);
}

[[nodiscard]] constexpr double DecodeFloat64SortableBits(uint64_t s) noexcept {
  uint64_t u = ((s & 0x8000000000000000ULL) != 0ULL)
                   ? (s ^ 0x8000000000000000ULL)
                   : ~s;
  if (IsNaNBits64(u)) {
    u = kCanonicalQNaN64;
  } else if ((u & 0x7FFFFFFFFFFFFFFFULL) == 0ULL) {
    u = 0ULL;
  }
  return std::bit_cast<double>(u);
}

constexpr void EncodeSigned128BE(Int128 raw, uint8_t out[16]) noexcept {
  const UInt128 u = static_cast<UInt128>(raw);
  const uint64_t hi =
      static_cast<uint64_t>(u >> 64U) ^ 0x8000000000000000ULL;
  const uint64_t lo = static_cast<uint64_t>(u);
  for (std::size_t i = 0U; i < 8U; ++i) {
    out[i] = static_cast<uint8_t>((hi >> ((7U - i) * 8U)) & 0xFFULL);
    out[8U + i] = static_cast<uint8_t>((lo >> ((7U - i) * 8U)) & 0xFFULL);
  }
}

[[nodiscard]] constexpr Int128 DecodeSigned128BE(
    const uint8_t in[16]) noexcept {
  uint64_t hi = 0ULL;
  uint64_t lo = 0ULL;
  for (std::size_t i = 0U; i < 8U; ++i) {
    hi = (hi << 8U) | static_cast<uint64_t>(in[i]);
    lo = (lo << 8U) | static_cast<uint64_t>(in[8U + i]);
  }
  hi ^= 0x8000000000000000ULL;
  return static_cast<Int128>((static_cast<UInt128>(hi) << 64U) |
                             static_cast<UInt128>(lo));
}

[[nodiscard]] Status ValidateSpecAndOut(const SortKeySpec& spec,
                                        const ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to OrderPreservingEncoder");
  }
  if (!spec.IsValid()) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid SortKeySpec passed to OrderPreservingEncoder");
  }
  return Status::Ok();
}

[[nodiscard]] Status ValidateDecodeArgs(const Slice* input,
                                        const SortKeySpec& spec,
                                        const bool* out_is_null,
                                        const void* out_val) noexcept {
  if (input == nullptr || out_is_null == nullptr || out_val == nullptr)
      [[unlikely]] {
    return Status::InvalidArgument(
        "Null argument passed to OrderPreservingEncoder::Decode");
  }
  if (!spec.IsValid()) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid SortKeySpec passed to OrderPreservingEncoder::Decode");
  }
  return Status::Ok();
}

[[nodiscard]] Status EmitFixedWithMarker(ByteBuffer* out,
                                         const SortKeySpec& spec,
                                         const uint8_t* payload,
                                         std::size_t payload_len) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateSpecAndOut(spec, out));
  uint8_t frame[33];  // Max fixed payload is 32B (Interval) + 1B marker.
  frame[0] = spec.NonNullMarker();
  const uint8_t mask = spec.DescMask();
  for (std::size_t i = 0U; i < payload_len; ++i) {
    frame[1U + i] = static_cast<uint8_t>(payload[i] ^ mask);
  }
  return out->TryAppend(frame, 1U + payload_len);
}

[[nodiscard]] Status ReadFixedAfterMarker(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          uint8_t* out_payload,
                                          std::size_t payload_len) noexcept {
  Slice cursor = *input;
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(
      OrderPreservingEncoder::DecodeNullHeader(&cursor, spec, &is_null));
  if (is_null) {
    *out_is_null = true;
    *input = cursor;
    return Status::Ok();
  }
  if (cursor.size() < payload_len) [[unlikely]] {
    return Status::Corruption(
        "Truncated fixed-width payload in OrderPreservingEncoder");
  }
  const uint8_t mask = spec.DescMask();
  const uint8_t* p = cursor.data();
  for (std::size_t i = 0U; i < payload_len; ++i) {
    out_payload[i] = static_cast<uint8_t>(p[i] ^ mask);
  }
  cursor.RemovePrefix(payload_len);
  *out_is_null = false;
  *input = cursor;
  return Status::Ok();
}

[[nodiscard]] bool SliceAliasesBuffer(Slice value,
                                      const ByteBuffer& buf) noexcept {
  if (value.empty() || buf.capacity() == 0U) {
    return false;
  }
  const auto val_addr = reinterpret_cast<uintptr_t>(value.data());
  const auto buf_addr = reinterpret_cast<uintptr_t>(buf.data());
  return val_addr >= buf_addr && (val_addr - buf_addr) < buf.capacity();
}

// ============================================================================
// Compile-Time `consteval` Proof of `I1` Isomorphism & Boundary Guards (`E1..E5`)
// ============================================================================

struct ConstexprKeyBuf final {
  std::array<uint8_t, 96> data{};
  std::size_t len{0U};

  constexpr void Push(uint8_t b) noexcept { data[len++] = b; }

  constexpr void EncodeBytes(const uint8_t* src, std::size_t n, bool is_null,
                             SortKeySpec spec) noexcept {
    if (is_null) {
      Push(spec.NullMarker());
      return;
    }
    Push(spec.NonNullMarker());
    const uint8_t mask = spec.DescMask();
    for (std::size_t i = 0U; i < n; ++i) {
      const uint8_t b = src[i];
      if (b == 0x00U) {
        Push(static_cast<uint8_t>(0x00U ^ mask));
        Push(static_cast<uint8_t>(0xFFU ^ mask));
      } else {
        Push(static_cast<uint8_t>(b ^ mask));
      }
    }
    Push(static_cast<uint8_t>(0x00U ^ mask));
    Push(static_cast<uint8_t>(0x00U ^ mask));
  }

  constexpr void EncodeI64(int64_t v, bool is_null, SortKeySpec spec) noexcept {
    if (is_null) {
      Push(spec.NullMarker());
      return;
    }
    Push(spec.NonNullMarker());
    const uint64_t u =
        static_cast<uint64_t>(v) ^ 0x8000000000000000ULL;
    const uint8_t mask = spec.DescMask();
    for (std::size_t i = 0U; i < 8U; ++i) {
      const auto b = static_cast<uint8_t>((u >> ((7U - i) * 8U)) & 0xFFULL);
      Push(static_cast<uint8_t>(b ^ mask));
    }
  }

  [[nodiscard]] static constexpr int LexCompare(
      const ConstexprKeyBuf& a, const ConstexprKeyBuf& b) noexcept {
    const std::size_t m = (a.len < b.len) ? a.len : b.len;
    for (std::size_t i = 0U; i < m; ++i) {
      if (a.data[i] != b.data[i]) {
        return (a.data[i] < b.data[i]) ? -1 : 1;
      }
    }
    return (a.len < b.len) ? -1 : ((a.len > b.len) ? 1 : 0);
  }
};

consteval bool VerifyOrderPreservingInvariants() noexcept {
  // E1: Prefix & embedded-\x00/\xFF string total order in ASC and DESC:
  // "" < "\x00" < "\x00\x00" < "\x00\xFF" < "a" < "a\x00" < "aa" < "\xFF"
  struct StrSample {
    std::array<uint8_t, 4> bytes;
    std::size_t len;
  };
  constexpr std::array<StrSample, 8> kSortedStrings = {{
      {{0U, 0U, 0U, 0U}, 0U},
      {{0x00U, 0U, 0U, 0U}, 1U},
      {{0x00U, 0x00U, 0U, 0U}, 2U},
      {{0x00U, 0xFFU, 0U, 0U}, 2U},
      {{'a', 0U, 0U, 0U}, 1U},
      {{'a', 0x00U, 0U, 0U}, 2U},
      {{'a', 'a', 0U, 0U}, 2U},
      {{0xFFU, 0U, 0U, 0U}, 1U},
  }};

  for (const auto nulls : {NullsOrder::kNullsFirst, NullsOrder::kNullsLast}) {
    const SortKeySpec asc(SortDirection::kAsc, nulls);
    const SortKeySpec desc(SortDirection::kDesc, nulls);

    ConstexprKeyBuf k_null_asc{};
    k_null_asc.EncodeBytes(nullptr, 0U, true, asc);
    ConstexprKeyBuf k_null_desc{};
    k_null_desc.EncodeBytes(nullptr, 0U, true, desc);

    for (std::size_t i = 0U; i < kSortedStrings.size(); ++i) {
      ConstexprKeyBuf ki_asc{};
      ki_asc.EncodeBytes(kSortedStrings[i].bytes.data(), kSortedStrings[i].len,
                         false, asc);
      ConstexprKeyBuf ki_desc{};
      ki_desc.EncodeBytes(kSortedStrings[i].bytes.data(), kSortedStrings[i].len,
                          false, desc);

      // E2: Verify NULLS FIRST vs NULLS LAST in both ASC and DESC.
      const int expected_null_cmp =
          (nulls == NullsOrder::kNullsFirst) ? -1 : 1;
      if (ConstexprKeyBuf::LexCompare(k_null_asc, ki_asc) !=
              expected_null_cmp ||
          ConstexprKeyBuf::LexCompare(k_null_desc, ki_desc) !=
              expected_null_cmp) {
        return false;
      }

      for (std::size_t j = i + 1U; j < kSortedStrings.size(); ++j) {
        ConstexprKeyBuf kj_asc{};
        kj_asc.EncodeBytes(kSortedStrings[j].bytes.data(),
                           kSortedStrings[j].len, false, asc);
        ConstexprKeyBuf kj_desc{};
        kj_desc.EncodeBytes(kSortedStrings[j].bytes.data(),
                            kSortedStrings[j].len, false, desc);

        if (ConstexprKeyBuf::LexCompare(ki_asc, kj_asc) >= 0) {
          return false;
        }
        if (ConstexprKeyBuf::LexCompare(ki_desc, kj_desc) <= 0) {
          return false;
        }
      }
    }
  }

  // Composite 2-column key test: `(VARCHAR DESC, INT64 ASC)` where col1 has
  // prefix relationships: ("aa", -100) < ("a\x00", 0) < ("a", -5) < ("a", 10).
  const SortKeySpec s_col1 = SortKeySpec::DescNullsLast();
  const SortKeySpec s_col2 = SortKeySpec::AscNullsFirst();
  ConstexprKeyBuf c0{}, c1{}, c2{}, c3{};
  constexpr uint8_t kAA[2] = {'a', 'a'};
  constexpr uint8_t kANul[2] = {'a', 0x00U};
  constexpr uint8_t kA[1] = {'a'};
  c0.EncodeBytes(kAA, 2U, false, s_col1);
  c0.EncodeI64(-100LL, false, s_col2);
  c1.EncodeBytes(kANul, 2U, false, s_col1);
  c1.EncodeI64(0LL, false, s_col2);
  c2.EncodeBytes(kA, 1U, false, s_col1);
  c2.EncodeI64(-5LL, false, s_col2);
  c3.EncodeBytes(kA, 1U, false, s_col1);
  c3.EncodeI64(10LL, false, s_col2);
  if (!(ConstexprKeyBuf::LexCompare(c0, c1) < 0 &&
        ConstexprKeyBuf::LexCompare(c1, c2) < 0 &&
        ConstexprKeyBuf::LexCompare(c2, c3) < 0)) {
    return false;
  }

  // C3: IEEE-754 Float64 total order & roundtrip:
  // -Inf < -DBL_MAX < -1.0 < -subnormal < (-0.0 == +0.0) < +subnormal < +1.0 <
  // +DBL_MAX < +Inf < qNaN (== -sNaN).
  const std::array<double, 10> ordered_f64 = {
      -std::numeric_limits<double>::infinity(),
      -std::numeric_limits<double>::max(),
      -1.0,
      -std::numeric_limits<double>::denorm_min(),
      0.0,
      std::numeric_limits<double>::denorm_min(),
      1.0,
      std::numeric_limits<double>::max(),
      std::numeric_limits<double>::infinity(),
      std::numeric_limits<double>::quiet_NaN()};

  if (EncodeFloat64SortableBits(-0.0) != EncodeFloat64SortableBits(+0.0)) {
    return false;
  }
  const double neg_snan = std::bit_cast<double>(0xFFF0000000000001ULL);
  if (EncodeFloat64SortableBits(neg_snan) !=
      EncodeFloat64SortableBits(std::numeric_limits<double>::quiet_NaN())) {
    return false;
  }
  for (std::size_t i = 0U; i < ordered_f64.size(); ++i) {
    const uint64_t si = EncodeFloat64SortableBits(ordered_f64[i]);
    const double roundtrip = DecodeFloat64SortableBits(si);
    if (i < 9U && std::bit_cast<uint64_t>(roundtrip) !=
                      std::bit_cast<uint64_t>(ordered_f64[i])) {
      return false;
    }
    if (i == 9U &&
        std::bit_cast<uint64_t>(roundtrip) != kCanonicalQNaN64) {
      return false;
    }
    if (i + 1U < ordered_f64.size() &&
        !(si < EncodeFloat64SortableBits(ordered_f64[i + 1U]))) {
      return false;
    }
  }

  // E3: Signed 128-bit (`Decimal128` +/- (10^38 - 1)) roundtrip & order.
  const Int128 d_min = Decimal128::MinValue(38U).raw_value();
  const Int128 d_neg1 = -1;
  const Int128 d_zero = 0;
  const Int128 d_pos1 = 1;
  const Int128 d_max = Decimal128::MaxValue(38U).raw_value();
  const std::array<Int128, 5> decs = {d_min, d_neg1, d_zero, d_pos1, d_max};
  for (std::size_t i = 0U; i < decs.size(); ++i) {
    uint8_t bi[16]{};
    EncodeSigned128BE(decs[i], bi);
    if (DecodeSigned128BE(bi) != decs[i]) {
      return false;
    }
    if (i + 1U < decs.size()) {
      uint8_t bj[16]{};
      EncodeSigned128BE(decs[i + 1U], bj);
      int cmp = 0;
      for (std::size_t k = 0U; k < 16U; ++k) {
        if (bi[k] != bj[k]) {
          cmp = (bi[k] < bj[k]) ? -1 : 1;
          break;
        }
      }
      if (cmp >= 0) {
        return false;
      }
    }
  }

  return true;
}

static_assert(VerifyOrderPreservingInvariants(),
              "OrderPreservingEncoder failed I1 compile-time verification");

}  // namespace

// ============================================================================
// Domain Metadata & Logical Element Comparison (`SortableKeyElement`)
// ============================================================================

std::string_view KeyDomainName(KeyDomain domain) noexcept {
  const auto idx = static_cast<std::size_t>(domain);
  return (idx < kKeyDomainCount) ? kDomainNames[idx] : "UNKNOWN_DOMAIN";
}

Result<int> SortableKeyElement::CompareLogical(
    const SortableKeyElement& lhs, const SortableKeyElement& rhs,
    const SortKeySpec& spec) noexcept {
  if (!spec.IsValid()) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid SortKeySpec in SortableKeyElement::CompareLogical");
  }
  if (!lhs.is_null() && !rhs.is_null() && lhs.domain() != rhs.domain())
      [[unlikely]] {
    return Status::TypeMismatch(
        "Cannot compare SortableKeyElements of different domains");
  }

  if (lhs.is_null() && rhs.is_null()) {
    return 0;
  }
  if (lhs.is_null()) {
    return (spec.nulls_order == NullsOrder::kNullsFirst) ? -1 : 1;
  }
  if (rhs.is_null()) {
    return (spec.nulls_order == NullsOrder::kNullsFirst) ? 1 : -1;
  }

  int asc_cmp = 0;
  switch (lhs.domain()) {
    case KeyDomain::kBool:
      asc_cmp = (lhs.bool_val() == rhs.bool_val())
                    ? 0
                    : (lhs.bool_val() ? 1 : -1);
      break;
    case KeyDomain::kInt8:
      asc_cmp = (lhs.int8_val() < rhs.int8_val())
                    ? -1
                    : ((lhs.int8_val() > rhs.int8_val()) ? 1 : 0);
      break;
    case KeyDomain::kInt16:
      asc_cmp = (lhs.int16_val() < rhs.int16_val())
                    ? -1
                    : ((lhs.int16_val() > rhs.int16_val()) ? 1 : 0);
      break;
    case KeyDomain::kInt32:
      asc_cmp = (lhs.int32_val() < rhs.int32_val())
                    ? -1
                    : ((lhs.int32_val() > rhs.int32_val()) ? 1 : 0);
      break;
    case KeyDomain::kInt64:
      asc_cmp = (lhs.int64_val() < rhs.int64_val())
                    ? -1
                    : ((lhs.int64_val() > rhs.int64_val()) ? 1 : 0);
      break;
    case KeyDomain::kFloat32: {
      const uint32_t a = EncodeFloat32SortableBits(lhs.float32_val());
      const uint32_t b = EncodeFloat32SortableBits(rhs.float32_val());
      asc_cmp = (a < b) ? -1 : ((a > b) ? 1 : 0);
      break;
    }
    case KeyDomain::kFloat64: {
      const uint64_t a = EncodeFloat64SortableBits(lhs.float64_val());
      const uint64_t b = EncodeFloat64SortableBits(rhs.float64_val());
      asc_cmp = (a < b) ? -1 : ((a > b) ? 1 : 0);
      break;
    }
    case KeyDomain::kDecimal128: {
      const uint8_t sa = lhs.has_explicit_decimal_scale() ? lhs.decimal_scale()
                                                          : spec.decimal_scale;
      const uint8_t sb = rhs.has_explicit_decimal_scale() ? rhs.decimal_scale()
                                                          : spec.decimal_scale;
      asc_cmp = Decimal128::Compare(lhs.decimal_val(), sa, rhs.decimal_val(),
                                    sb);
      break;
    }
    case KeyDomain::kVarchar:
    case KeyDomain::kText:
    case KeyDomain::kBlob:
    case KeyDomain::kJson: {
      const int raw_cmp = lhs.bytes_val().Compare(rhs.bytes_val());
      asc_cmp = (raw_cmp < 0) ? -1 : ((raw_cmp > 0) ? 1 : 0);
      break;
    }
    case KeyDomain::kDate:
      asc_cmp = (lhs.date_val() < rhs.date_val())
                    ? -1
                    : ((lhs.date_val() > rhs.date_val()) ? 1 : 0);
      break;
    case KeyDomain::kTimestamp:
      asc_cmp = (lhs.timestamp_val() < rhs.timestamp_val())
                    ? -1
                    : ((lhs.timestamp_val() > rhs.timestamp_val()) ? 1 : 0);
      break;
    case KeyDomain::kInterval:
      asc_cmp = lhs.interval_val().CompareTotalOrder(rhs.interval_val());
      break;
    case KeyDomain::kUuid:
      asc_cmp = lhs.uuid_val().Compare(rhs.uuid_val());
      break;
    default:
      return Status::InvalidArgument("Unrecognized KeyDomain in CompareLogical");
  }

  return (spec.direction == SortDirection::kDesc) ? -asc_cmp : asc_cmp;
}

// ============================================================================
// Null Header & Element Skipper
// ============================================================================

Status OrderPreservingEncoder::EncodeNull(ByteBuffer* out,
                                          const SortKeySpec& spec) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateSpecAndOut(spec, out));
  const uint8_t marker = spec.NullMarker();
  return out->TryAppend(&marker, 1U);
}

Status OrderPreservingEncoder::DecodeNullHeader(Slice* input,
                                                const SortKeySpec& spec,
                                                bool* out_is_null) noexcept {
  if (input == nullptr || out_is_null == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null argument passed to OrderPreservingEncoder::DecodeNullHeader");
  }
  if (!spec.IsValid()) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid SortKeySpec passed to DecodeNullHeader");
  }
  if (input->empty()) [[unlikely]] {
    return Status::Corruption(
        "Unexpected end of encoded key while reading nullability marker");
  }

  const uint8_t marker = (*input)[0];
  if (marker == spec.NullMarker()) {
    *out_is_null = true;
    input->RemovePrefix(1U);
    return Status::Ok();
  }
  if (marker == spec.NonNullMarker()) {
    *out_is_null = false;
    input->RemovePrefix(1U);
    return Status::Ok();
  }
  return Status::Corruption(
      "Invalid nullability marker byte in OrderPreservingEncoder");
}

Status OrderPreservingEncoder::SkipElement(Slice* input, KeyDomain domain,
                                           const SortKeySpec& spec) noexcept {
  if (input == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null Slice cursor passed to OrderPreservingEncoder::SkipElement");
  }
  if (!IsValidKeyDomain(domain) || !spec.IsValid()) [[unlikely]] {
    return Status::InvalidArgument("Invalid domain or spec in SkipElement");
  }

  Slice cursor = *input;
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(DecodeNullHeader(&cursor, spec, &is_null));
  if (is_null) {
    *input = cursor;
    return Status::Ok();
  }

  if (!IsVariableLengthDomain(domain)) {
    const std::size_t fixed_len = FixedPayloadByteSize(domain);
    if (cursor.size() < fixed_len) [[unlikely]] {
      return Status::Corruption("Truncated fixed-width key component");
    }
    if (domain == KeyDomain::kBool) {
      const uint8_t b = static_cast<uint8_t>(cursor[0] ^ spec.DescMask());
      if (b > 0x01U) [[unlikely]] {
        return Status::Corruption("Invalid boolean payload byte in key");
      }
    } else if (domain == KeyDomain::kInterval) {
      Interval iv{};
      Slice check_cursor = *input;
      bool dummy_null = false;
      AETHER_RETURN_IF_ERROR(
          DecodeInterval(&check_cursor, spec, &dummy_null, &iv));
      *input = check_cursor;
      return Status::Ok();
    }
    cursor.RemovePrefix(fixed_len);
    *input = cursor;
    return Status::Ok();
  }

  const uint8_t mask = spec.DescMask();
  const uint8_t* p = cursor.data();
  const std::size_t n = cursor.size();
  std::size_t idx = 0U;

  while (idx < n) {
    const uint8_t logical = static_cast<uint8_t>(p[idx++] ^ mask);
    if (logical != 0x00U) {
      continue;
    }
    if (idx >= n) [[unlikely]] {
      return Status::Corruption(
          "Truncated escape sequence in variable-length key component");
    }
    const uint8_t esc = static_cast<uint8_t>(p[idx++] ^ mask);
    if (esc == 0x00U) {
      cursor.RemovePrefix(idx);
      *input = cursor;
      return Status::Ok();
    }
    if (esc != 0xFFU) [[unlikely]] {
      return Status::Corruption(
          "Illegal escape byte following 0x00 in variable-length key");
    }
  }
  return Status::Corruption(
      "Missing 0x00 0x00 terminator in variable-length key component");
}

// ============================================================================
// Scalar Encoders
// ============================================================================

Status OrderPreservingEncoder::EncodeBool(bool value, const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept {
  const uint8_t b = value ? 0x01U : 0x00U;
  return EmitFixedWithMarker(out, spec, &b, 1U);
}

Status OrderPreservingEncoder::EncodeInt8(int8_t value, const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept {
  const auto u = static_cast<uint8_t>(static_cast<uint8_t>(value) ^ 0x80U);
  return EmitFixedWithMarker(out, spec, &u, 1U);
}

Status OrderPreservingEncoder::EncodeInt16(int16_t value,
                                           const SortKeySpec& spec,
                                           ByteBuffer* out) noexcept {
  const auto u = static_cast<uint16_t>(static_cast<uint16_t>(value) ^ 0x8000U);
  uint8_t be[2];
  endian::StoreBE16(be, u);
  return EmitFixedWithMarker(out, spec, be, sizeof(be));
}

Status OrderPreservingEncoder::EncodeInt32(int32_t value,
                                           const SortKeySpec& spec,
                                           ByteBuffer* out) noexcept {
  const uint32_t u = static_cast<uint32_t>(value) ^ 0x80000000U;
  uint8_t be[4];
  endian::StoreBE32(be, u);
  return EmitFixedWithMarker(out, spec, be, sizeof(be));
}

Status OrderPreservingEncoder::EncodeInt64(int64_t value,
                                           const SortKeySpec& spec,
                                           ByteBuffer* out) noexcept {
  const uint64_t u = static_cast<uint64_t>(value) ^ 0x8000000000000000ULL;
  uint8_t be[8];
  endian::StoreBE64(be, u);
  return EmitFixedWithMarker(out, spec, be, sizeof(be));
}

Status OrderPreservingEncoder::EncodeFloat32(float value,
                                             const SortKeySpec& spec,
                                             ByteBuffer* out) noexcept {
  uint8_t be[4];
  endian::StoreBE32(be, EncodeFloat32SortableBits(value));
  return EmitFixedWithMarker(out, spec, be, sizeof(be));
}

Status OrderPreservingEncoder::EncodeFloat64(double value,
                                             const SortKeySpec& spec,
                                             ByteBuffer* out) noexcept {
  uint8_t be[8];
  endian::StoreBE64(be, EncodeFloat64SortableBits(value));
  return EmitFixedWithMarker(out, spec, be, sizeof(be));
}

Status OrderPreservingEncoder::EncodeDecimal128(Decimal128 value,
                                                const SortKeySpec& spec,
                                                ByteBuffer* out) noexcept {
  const Int128 raw = value.IsZero() ? Int128{0} : value.raw_value();
  uint8_t be[16];
  EncodeSigned128BE(raw, be);
  return EmitFixedWithMarker(out, spec, be, sizeof(be));
}

Status OrderPreservingEncoder::EncodeBytes(Slice value, const SortKeySpec& spec,
                                           ByteBuffer* out) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateSpecAndOut(spec, out));

  const std::size_t initial_size = out->size();
  const bool aliased = SliceAliasesBuffer(value, *out);
  const std::size_t alias_offset =
      aliased ? static_cast<std::size_t>(value.data() - out->data()) : 0U;

  // Count embedded 0x00 bytes to pre-reserve exact output size in 1 allocation.
  std::size_t zero_count = 0U;
  for (std::size_t i = 0U; i < value.size(); ++i) {
    if (value[i] == 0x00U) {
      ++zero_count;
    }
  }

  // Output size = 1 (marker) + value.size() + zero_count + 2 (terminator).
  if (value.size() > std::numeric_limits<std::size_t>::max() - 3U ||
      zero_count >
          std::numeric_limits<std::size_t>::max() - (value.size() + 3U))
      [[unlikely]] {
    return Status::OutOfMemory("OrderPreservingEncoder::EncodeBytes overflow");
  }
  const std::size_t encoded_len = 1U + value.size() + zero_count + 2U;
  if (encoded_len > std::numeric_limits<std::size_t>::max() - initial_size)
      [[unlikely]] {
    return Status::OutOfMemory("OrderPreservingEncoder::EncodeBytes overflow");
  }

  AETHER_RETURN_IF_ERROR(out->TryReserve(initial_size + encoded_len));

  const uint8_t* src = aliased ? (out->data() + alias_offset) : value.data();
  const std::size_t src_len = value.size();
  const uint8_t mask = spec.DescMask();
  const uint8_t marker = spec.NonNullMarker();

  Status st = out->TryAppend(&marker, 1U);
  if (!st.ok()) [[unlikely]] {
    out->Truncate(initial_size);
    return st;
  }

  if (mask == 0x00U) {
    // Fast ascending path: copy contiguous non-zero spans via memchr.
    std::size_t pos = 0U;
    constexpr uint8_t kEscapedZero[2] = {0x00U, 0xFFU};
    while (pos < src_len) {
      const void* zptr = std::memchr(src + pos, 0, src_len - pos);
      if (zptr == nullptr) {
        st = out->TryAppend(src + pos, src_len - pos);
        if (!st.ok()) [[unlikely]] {
          out->Truncate(initial_size);
          return st;
        }
        break;
      }
      const auto zidx =
          static_cast<std::size_t>(static_cast<const uint8_t*>(zptr) - src);
      if (zidx > pos) {
        st = out->TryAppend(src + pos, zidx - pos);
        if (!st.ok()) [[unlikely]] {
          out->Truncate(initial_size);
          return st;
        }
      }
      st = out->TryAppend(kEscapedZero, sizeof(kEscapedZero));
      if (!st.ok()) [[unlikely]] {
        out->Truncate(initial_size);
        return st;
      }
      pos = zidx + 1U;
    }
    constexpr uint8_t kTerminatorAsc[2] = {0x00U, 0x00U};
    st = out->TryAppend(kTerminatorAsc, sizeof(kTerminatorAsc));
  } else {
    // Descending path: bitwise-complement every escaped/payload/terminator byte
    // in 64-byte stack chunks.
    uint8_t chunk[64];
    std::size_t chunk_len = 0U;
    auto flush_chunk = [&]() noexcept -> Status {
      if (chunk_len == 0U) {
        return Status::Ok();
      }
      const Status s = out->TryAppend(chunk, chunk_len);
      chunk_len = 0U;
      return s;
    };

    for (std::size_t i = 0U; i < src_len; ++i) {
      if (chunk_len >= sizeof(chunk) - 2U) {
        st = flush_chunk();
        if (!st.ok()) [[unlikely]] {
          out->Truncate(initial_size);
          return st;
        }
      }
      const uint8_t b = src[i];
      if (b == 0x00U) {
        chunk[chunk_len++] = 0xFFU;  // ~(0x00)
        chunk[chunk_len++] = 0x00U;  // ~(0xFF)
      } else {
        chunk[chunk_len++] = static_cast<uint8_t>(~b);
      }
    }
    st = flush_chunk();
    if (!st.ok()) [[unlikely]] {
      out->Truncate(initial_size);
      return st;
    }
    constexpr uint8_t kTerminatorDesc[2] = {0xFFU, 0xFFU};
    st = out->TryAppend(kTerminatorDesc, sizeof(kTerminatorDesc));
  }

  if (!st.ok()) [[unlikely]] {
    out->Truncate(initial_size);
    return st;
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::EncodeDate(Date value, const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept {
  return EncodeInt32(value.days_since_epoch(), spec, out);
}

Status OrderPreservingEncoder::EncodeTimestamp(Timestamp value,
                                               const SortKeySpec& spec,
                                               ByteBuffer* out) noexcept {
  return EncodeInt64(value.microseconds_utc(), spec, out);
}

Status OrderPreservingEncoder::EncodeInterval(const Interval& value,
                                              const SortKeySpec& spec,
                                              ByteBuffer* out) noexcept {
  uint8_t payload[32];
  EncodeSigned128BE(value.NormalizedTotalMicros128(), payload);
  endian::StoreBE32(payload + 16U,
                    static_cast<uint32_t>(value.months) ^ 0x80000000U);
  endian::StoreBE32(payload + 20U,
                    static_cast<uint32_t>(value.days) ^ 0x80000000U);
  endian::StoreBE64(
      payload + 24U,
      static_cast<uint64_t>(value.microseconds) ^ 0x8000000000000000ULL);
  return EmitFixedWithMarker(out, spec, payload, sizeof(payload));
}

Status OrderPreservingEncoder::EncodeUuid(const Uuid& value,
                                          const SortKeySpec& spec,
                                          ByteBuffer* out) noexcept {
  return EmitFixedWithMarker(out, spec, value.data(), Uuid::kByteLength);
}

// ============================================================================
// Scalar Transactional Decoders
// ============================================================================

Status OrderPreservingEncoder::DecodeBool(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          bool* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  Slice shadow = *input;
  uint8_t raw = 0U;
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(ReadFixedAfterMarker(&shadow, spec, &is_null, &raw, 1U));
  if (is_null) {
    *out_is_null = true;
    *input = shadow;
    return Status::Ok();
  }
  if (raw > 0x01U) [[unlikely]] {
    return Status::Corruption(
        "Invalid boolean payload byte in OrderPreservingEncoder::DecodeBool");
  }
  *out_is_null = false;
  *out_value = (raw == 0x01U);
  *input = shadow;
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeInt8(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          int8_t* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t raw = 0U;
  AETHER_RETURN_IF_ERROR(ReadFixedAfterMarker(input, spec, out_is_null, &raw, 1U));
  if (!*out_is_null) {
    *out_value = static_cast<int8_t>(static_cast<uint8_t>(raw ^ 0x80U));
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeInt16(Slice* input,
                                           const SortKeySpec& spec,
                                           bool* out_is_null,
                                           int16_t* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t be[2];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, be, sizeof(be)));
  if (!*out_is_null) {
    *out_value = static_cast<int16_t>(
        static_cast<uint16_t>(endian::LoadBE16(be) ^ 0x8000U));
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeInt32(Slice* input,
                                           const SortKeySpec& spec,
                                           bool* out_is_null,
                                           int32_t* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t be[4];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, be, sizeof(be)));
  if (!*out_is_null) {
    *out_value = static_cast<int32_t>(endian::LoadBE32(be) ^ 0x80000000U);
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeInt64(Slice* input,
                                           const SortKeySpec& spec,
                                           bool* out_is_null,
                                           int64_t* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t be[8];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, be, sizeof(be)));
  if (!*out_is_null) {
    *out_value =
        static_cast<int64_t>(endian::LoadBE64(be) ^ 0x8000000000000000ULL);
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeFloat32(Slice* input,
                                             const SortKeySpec& spec,
                                             bool* out_is_null,
                                             float* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t be[4];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, be, sizeof(be)));
  if (!*out_is_null) {
    *out_value = DecodeFloat32SortableBits(endian::LoadBE32(be));
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeFloat64(Slice* input,
                                             const SortKeySpec& spec,
                                             bool* out_is_null,
                                             double* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t be[8];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, be, sizeof(be)));
  if (!*out_is_null) {
    *out_value = DecodeFloat64SortableBits(endian::LoadBE64(be));
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeDecimal128(
    Slice* input, const SortKeySpec& spec, bool* out_is_null,
    Decimal128* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t be[16];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, be, sizeof(be)));
  if (!*out_is_null) {
    const Int128 raw = DecodeSigned128BE(be);
    *out_value = Decimal128(raw == 0 ? Int128{0} : raw);
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeBytes(Slice* input,
                                           const SortKeySpec& spec,
                                           bool* out_is_null,
                                           ByteBuffer* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));

  Slice cursor = *input;
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(DecodeNullHeader(&cursor, spec, &is_null));
  if (is_null) {
    out_value->Clear();
    *out_is_null = true;
    *input = cursor;
    return Status::Ok();
  }

  ByteBuffer decoded;
  const uint8_t mask = spec.DescMask();
  const uint8_t* p = cursor.data();
  const std::size_t n = cursor.size();
  std::size_t idx = 0U;

  uint8_t chunk[64];
  std::size_t chunk_len = 0U;
  auto flush_chunk = [&]() noexcept -> Status {
    if (chunk_len == 0U) {
      return Status::Ok();
    }
    const Status s = decoded.TryAppend(chunk, chunk_len);
    chunk_len = 0U;
    return s;
  };

  while (idx < n) {
    const uint8_t logical = static_cast<uint8_t>(p[idx++] ^ mask);
    if (logical != 0x00U) {
      chunk[chunk_len++] = logical;
      if (chunk_len == sizeof(chunk)) {
        AETHER_RETURN_IF_ERROR(flush_chunk());
      }
      continue;
    }

    if (idx >= n) [[unlikely]] {
      return Status::Corruption(
          "Truncated escape sequence in OrderPreservingEncoder::DecodeBytes");
    }
    const uint8_t esc = static_cast<uint8_t>(p[idx++] ^ mask);
    if (esc == 0x00U) {
      AETHER_RETURN_IF_ERROR(flush_chunk());
      cursor.RemovePrefix(idx);
      *out_is_null = false;
      *out_value = std::move(decoded);
      *input = cursor;
      return Status::Ok();
    }
    if (esc != 0xFFU) [[unlikely]] {
      return Status::Corruption(
          "Illegal escape sequence in OrderPreservingEncoder::DecodeBytes");
    }

    chunk[chunk_len++] = 0x00U;
    if (chunk_len == sizeof(chunk)) {
      AETHER_RETURN_IF_ERROR(flush_chunk());
    }
  }

  return Status::Corruption(
      "Missing string terminator in OrderPreservingEncoder::DecodeBytes");
}

Status OrderPreservingEncoder::DecodeBytes(Slice* input,
                                           const SortKeySpec& spec,
                                           bool* out_is_null,
                                           ArenaAllocator* arena,
                                           Slice* out_slice) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_slice));
  if (arena == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ArenaAllocator passed to OrderPreservingEncoder::DecodeBytes");
  }

  ByteBuffer tmp;
  bool is_null = false;
  Slice shadow = *input;
  AETHER_RETURN_IF_ERROR(DecodeBytes(&shadow, spec, &is_null, &tmp));
  if (is_null) {
    *out_is_null = true;
    *out_slice = Slice{};
    *input = shadow;
    return Status::Ok();
  }

  AETHER_ASSIGN_OR_RETURN(const Slice copied,
                          arena->TryCopySlice(tmp.AsSlice()));
  *out_is_null = false;
  *out_slice = copied;
  *input = shadow;
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeDate(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          Date* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  int32_t days = 0;
  Slice shadow = *input;
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(DecodeInt32(&shadow, spec, &is_null, &days));
  if (is_null) {
    *out_is_null = true;
    *input = shadow;
    return Status::Ok();
  }
  if (days < kMinDateDays || days > kMaxDateDays) [[unlikely]] {
    return Status::Corruption("Decoded Date days out of valid Gregorian range");
  }
  *out_is_null = false;
  *out_value = Date(days);
  *input = shadow;
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeTimestamp(Slice* input,
                                               const SortKeySpec& spec,
                                               bool* out_is_null,
                                               Timestamp* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  int64_t us = 0LL;
  Slice shadow = *input;
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(DecodeInt64(&shadow, spec, &is_null, &us));
  if (is_null) {
    *out_is_null = true;
    *input = shadow;
    return Status::Ok();
  }
  if (us < kMinTimestampMicros) [[unlikely]] {
    return Status::Corruption(
        "Decoded Timestamp microseconds below minimum supported range");
  }
  *out_is_null = false;
  *out_value = Timestamp(us);
  *input = shadow;
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeInterval(Slice* input,
                                              const SortKeySpec& spec,
                                              bool* out_is_null,
                                              Interval* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  Slice shadow = *input;
  uint8_t raw[32];
  bool is_null = false;
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(&shadow, spec, &is_null, raw, sizeof(raw)));
  if (is_null) {
    *out_is_null = true;
    *input = shadow;
    return Status::Ok();
  }

  const Int128 encoded_norm = DecodeSigned128BE(raw);
  const auto months =
      static_cast<int32_t>(endian::LoadBE32(raw + 16U) ^ 0x80000000U);
  const auto days =
      static_cast<int32_t>(endian::LoadBE32(raw + 20U) ^ 0x80000000U);
  const auto microseconds = static_cast<int64_t>(endian::LoadBE64(raw + 24U) ^
                                                 0x8000000000000000ULL);

  const Interval candidate(months, days, microseconds);
  if (candidate.NormalizedTotalMicros128() != encoded_norm) [[unlikely]] {
    return Status::Corruption(
        "Corrupt encoded Interval: normalized duration disagrees with fields");
  }
  *out_is_null = false;
  *out_value = candidate;
  *input = shadow;
  return Status::Ok();
}

Status OrderPreservingEncoder::DecodeUuid(Slice* input, const SortKeySpec& spec,
                                          bool* out_is_null,
                                          Uuid* out_value) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateDecodeArgs(input, spec, out_is_null, out_value));
  uint8_t raw[Uuid::kByteLength];
  AETHER_RETURN_IF_ERROR(
      ReadFixedAfterMarker(input, spec, out_is_null, raw, sizeof(raw)));
  if (!*out_is_null) {
    *out_value = Uuid::FromBytesUnchecked(raw);
  }
  return Status::Ok();
}

// ============================================================================
// Tagged Element & Composite Key Encoders / Decoders
// ============================================================================

Status OrderPreservingEncoder::EncodeElement(const SortableKeyElement& element,
                                             const SortKeySpec& spec,
                                             ByteBuffer* out) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateSpecAndOut(spec, out));
  if (!IsValidKeyDomain(element.domain())) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid KeyDomain in OrderPreservingEncoder::EncodeElement");
  }
  if (element.is_null()) {
    return EncodeNull(out, spec);
  }

  switch (element.domain()) {
    case KeyDomain::kBool:
      return EncodeBool(element.bool_val(), spec, out);
    case KeyDomain::kInt8:
      return EncodeInt8(element.int8_val(), spec, out);
    case KeyDomain::kInt16:
      return EncodeInt16(element.int16_val(), spec, out);
    case KeyDomain::kInt32:
      return EncodeInt32(element.int32_val(), spec, out);
    case KeyDomain::kInt64:
      return EncodeInt64(element.int64_val(), spec, out);
    case KeyDomain::kFloat32:
      return EncodeFloat32(element.float32_val(), spec, out);
    case KeyDomain::kFloat64:
      return EncodeFloat64(element.float64_val(), spec, out);
    case KeyDomain::kDecimal128: {
      Decimal128 dec = element.decimal_val();
      if (element.has_explicit_decimal_scale() &&
          element.decimal_scale() != spec.decimal_scale) {
        AETHER_ASSIGN_OR_RETURN(
            dec, dec.Rescale(element.decimal_scale(), spec.decimal_scale));
      }
      return EncodeDecimal128(dec, spec, out);
    }
    case KeyDomain::kVarchar:
    case KeyDomain::kText:
    case KeyDomain::kBlob:
    case KeyDomain::kJson:
      return EncodeBytes(element.bytes_val(), spec, out);
    case KeyDomain::kDate:
      return EncodeDate(element.date_val(), spec, out);
    case KeyDomain::kTimestamp:
      return EncodeTimestamp(element.timestamp_val(), spec, out);
    case KeyDomain::kInterval:
      return EncodeInterval(element.interval_val(), spec, out);
    case KeyDomain::kUuid:
      return EncodeUuid(element.uuid_val(), spec, out);
  }
  return Status::InvalidArgument("Unrecognized KeyDomain in EncodeElement");
}

Status OrderPreservingEncoder::DecodeElement(
    Slice* input, KeyDomain domain, const SortKeySpec& spec,
    SortableKeyElement* out, ArenaAllocator* string_arena) noexcept {
  if (input == nullptr || out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null argument passed to OrderPreservingEncoder::DecodeElement");
  }
  if (!IsValidKeyDomain(domain) || !spec.IsValid()) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid domain or SortKeySpec in DecodeElement");
  }

  bool is_null = false;
  switch (domain) {
    case KeyDomain::kBool: {
      bool v = false;
      AETHER_RETURN_IF_ERROR(DecodeBool(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Bool(v);
      return Status::Ok();
    }
    case KeyDomain::kInt8: {
      int8_t v = 0;
      AETHER_RETURN_IF_ERROR(DecodeInt8(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Int8(v);
      return Status::Ok();
    }
    case KeyDomain::kInt16: {
      int16_t v = 0;
      AETHER_RETURN_IF_ERROR(DecodeInt16(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Int16(v);
      return Status::Ok();
    }
    case KeyDomain::kInt32: {
      int32_t v = 0;
      AETHER_RETURN_IF_ERROR(DecodeInt32(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Int32(v);
      return Status::Ok();
    }
    case KeyDomain::kInt64: {
      int64_t v = 0LL;
      AETHER_RETURN_IF_ERROR(DecodeInt64(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Int64(v);
      return Status::Ok();
    }
    case KeyDomain::kFloat32: {
      float v = 0.0f;
      AETHER_RETURN_IF_ERROR(DecodeFloat32(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Float32(v);
      return Status::Ok();
    }
    case KeyDomain::kFloat64: {
      double v = 0.0;
      AETHER_RETURN_IF_ERROR(DecodeFloat64(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::Float64(v);
      return Status::Ok();
    }
    case KeyDomain::kDecimal128: {
      Decimal128 v{};
      AETHER_RETURN_IF_ERROR(DecodeDecimal128(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::DecimalWithScale(v,
                                                            spec.decimal_scale);
      return Status::Ok();
    }
    case KeyDomain::kVarchar:
    case KeyDomain::kText:
    case KeyDomain::kBlob:
    case KeyDomain::kJson: {
      if (string_arena != nullptr) {
        Slice s{};
        AETHER_RETURN_IF_ERROR(
            DecodeBytes(input, spec, &is_null, string_arena, &s));
        *out = is_null ? SortableKeyElement::Null(domain)
                       : SortableKeyElement::BorrowedBytes(domain, s);
      } else {
        ByteBuffer buf;
        AETHER_RETURN_IF_ERROR(DecodeBytes(input, spec, &is_null, &buf));
        *out = is_null ? SortableKeyElement::Null(domain)
                       : SortableKeyElement::OwnedBytes(domain, std::move(buf));
      }
      return Status::Ok();
    }
    case KeyDomain::kDate: {
      Date v{};
      AETHER_RETURN_IF_ERROR(DecodeDate(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::DateVal(v);
      return Status::Ok();
    }
    case KeyDomain::kTimestamp: {
      Timestamp v{};
      AETHER_RETURN_IF_ERROR(DecodeTimestamp(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::TimestampVal(v);
      return Status::Ok();
    }
    case KeyDomain::kInterval: {
      Interval v{};
      AETHER_RETURN_IF_ERROR(DecodeInterval(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::IntervalVal(v);
      return Status::Ok();
    }
    case KeyDomain::kUuid: {
      Uuid v{};
      AETHER_RETURN_IF_ERROR(DecodeUuid(input, spec, &is_null, &v));
      *out = is_null ? SortableKeyElement::Null(domain)
                     : SortableKeyElement::UuidVal(v);
      return Status::Ok();
    }
  }
  return Status::InvalidArgument("Unrecognized KeyDomain in DecodeElement");
}

Status OrderPreservingEncoder::AppendCompositeKey(
    std::span<const SortableKeyElement> elements,
    std::span<const SortKeySpec> specs, ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to OrderPreservingEncoder::AppendCompositeKey");
  }
  if (elements.size() != specs.size()) [[unlikely]] {
    return Status::InvalidArgument(
        "Composite key elements count does not match SortKeySpec count");
  }

  const std::size_t initial_size = out->size();
  for (std::size_t i = 0U; i < elements.size(); ++i) {
    const Status st = EncodeElement(elements[i], specs[i], out);
    if (!st.ok()) [[unlikely]] {
      out->Truncate(initial_size);
      return st;
    }
  }
  return Status::Ok();
}

Status OrderPreservingEncoder::EncodeCompositeKey(
    std::span<const SortableKeyElement> elements,
    std::span<const SortKeySpec> specs, ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to OrderPreservingEncoder::EncodeCompositeKey");
  }
  out->Clear();
  return AppendCompositeKey(elements, specs, out);
}

Result<std::vector<SortableKeyElement>>
OrderPreservingEncoder::DecodeCompositeKeyPrefix(
    Slice* input, std::span<const KeyDomain> domains,
    std::span<const SortKeySpec> specs, ArenaAllocator* string_arena) noexcept {
  if (input == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null Slice cursor passed to DecodeCompositeKeyPrefix");
  }
  if (domains.size() != specs.size()) [[unlikely]] {
    return Status::InvalidArgument(
        "Composite key domains count does not match SortKeySpec count");
  }

  std::vector<SortableKeyElement> results;
  try {
    results.reserve(domains.size());
  } catch (...) {
    return Status::OutOfMemory(
        "Failed to allocate vector in DecodeCompositeKeyPrefix");
  }

  Slice shadow = *input;
  for (std::size_t i = 0U; i < domains.size(); ++i) {
    SortableKeyElement elem;
    AETHER_RETURN_IF_ERROR(
        DecodeElement(&shadow, domains[i], specs[i], &elem, string_arena));
    try {
      results.push_back(std::move(elem));
    } catch (...) {
      return Status::OutOfMemory(
          "Failed to append element in DecodeCompositeKeyPrefix");
    }
  }

  *input = shadow;
  return results;
}

Result<std::vector<SortableKeyElement>>
OrderPreservingEncoder::DecodeCompositeKey(
    Slice encoded, std::span<const KeyDomain> domains,
    std::span<const SortKeySpec> specs, ArenaAllocator* string_arena) noexcept {
  Slice cursor = encoded;
  AETHER_ASSIGN_OR_RETURN(
      auto decoded,
      DecodeCompositeKeyPrefix(&cursor, domains, specs, string_arena));
  if (!cursor.empty()) [[unlikely]] {
    return Status::Corruption(
        "Trailing unconsumed bytes in OrderPreservingEncoder::DecodeCompositeKey");
  }
  return decoded;
}

bool OrderPreservingEncoder::NextPrefixKey(Slice prefix,
                                           ByteBuffer* out_upper_bound) {
  if (out_upper_bound == nullptr) {
    return false;
  }
  if (prefix.empty()) {
    out_upper_bound->Clear();
    return false;
  }

  // Scan right-to-left for the last byte < 0xFF.
  std::size_t idx = prefix.size();
  while (idx > 0U) {
    --idx;
    if (prefix[idx] != 0xFFU) {
      // Handle potential self-aliasing (`prefix` pointing into
      // `out_upper_bound`).
      ByteBuffer next(idx + 1U);
      if (idx > 0U) {
        next.Append(prefix.data(), idx);
      }
      next.AppendByte(static_cast<uint8_t>(prefix[idx] + 1U));
      *out_upper_bound = std::move(next);
      return true;
    }
  }

  out_upper_bound->Clear();
  return false;
}

}  // namespace aether::common
