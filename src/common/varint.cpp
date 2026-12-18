#include "aether/common/varint.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>

namespace aether::common::varint {

namespace {

// Shared `constexpr` multi-byte decoders used by both runtime fallback paths
// and compile-time `consteval` verification (`C2` overflow guards + `C3`
// non-clobbering failure semantics).
[[nodiscard]] constexpr const uint8_t* DecodeVarint32Core(
    const uint8_t* p, const uint8_t* limit, uint32_t* out) noexcept {
  if (p == nullptr || limit == nullptr || out == nullptr || p >= limit) {
    return nullptr;
  }

  uint32_t result = 0U;
  for (unsigned shift = 0U; shift <= 21U; shift += 7U) {
    if (p >= limit) {
      return nullptr;
    }
    const uint32_t byte = *p++;
    result |= (byte & 0x7FU) << shift;
    if ((byte & 0x80U) == 0U) {
      *out = result;
      return p;
    }
  }

  // 5th byte (shift == 28): only bits 0..3 may be non-zero (`< 0x10U`).
  // Any byte >= 0x10U either sets bit 32..34 (overflow) or bit 7 (>5B overlong).
  if (p >= limit) {
    return nullptr;
  }
  const uint32_t byte4 = *p++;
  if (byte4 >= 0x10U) {
    return nullptr;
  }
  *out = result | (byte4 << 28U);
  return p;
}

[[nodiscard]] constexpr const uint8_t* DecodeVarint64Core(
    const uint8_t* p, const uint8_t* limit, uint64_t* out) noexcept {
  if (p == nullptr || limit == nullptr || out == nullptr || p >= limit) {
    return nullptr;
  }

  uint64_t result = 0ULL;
  for (unsigned shift = 0U; shift <= 56U; shift += 7U) {
    if (p >= limit) {
      return nullptr;
    }
    const uint64_t byte = *p++;
    result |= (byte & 0x7FULL) << shift;
    if ((byte & 0x80ULL) == 0ULL) {
      *out = result;
      return p;
    }
  }

  // 10th byte (shift == 63): only bit 0 may be set (`0x00` or `0x01`).
  // Any byte >= 0x02U either overflows 64 bits or sets continuation bit 7.
  if (p >= limit) {
    return nullptr;
  }
  const uint64_t byte9 = *p++;
  if (byte9 >= 0x02ULL) {
    return nullptr;
  }
  *out = result | (byte9 << 63U);
  return p;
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
// Compile-Time `consteval` Self-Verification (`E1..E4` & `C1..C4`)
// ============================================================================

consteval bool VerifyVarintAndZigZag() noexcept {
  // Verify O(1) VarintLength32 / VarintLength64 across all bit-widths 0..64.
  if (VarintLength32(0U) != 1U || VarintLength64(0ULL) != 1U) {
    return false;
  }
  for (unsigned b = 0U; b < 64U; ++b) {
    const uint64_t val = 1ULL << b;
    const std::size_t expected = static_cast<std::size_t>((b / 7U) + 1U);
    if (VarintLength64(val) != expected) {
      return false;
    }
    if (b < 32U && VarintLength32(static_cast<uint32_t>(val)) != expected) {
      return false;
    }
  }
  if (VarintLength32(std::numeric_limits<uint32_t>::max()) != 5U ||
      VarintLength64(std::numeric_limits<uint64_t>::max()) != 10U) {
    return false;
  }

  // E1: Roundtrip all boundary values for Varint32 and Varint64.
  constexpr std::array<uint32_t, 12> kVals32 = {
      0U,
      1U,
      127U,
      128U,
      16383U,
      16384U,
      (1U << 21U) - 1U,
      (1U << 21U),
      (1U << 28U) - 1U,
      (1U << 28U),
      0x80000000U,
      std::numeric_limits<uint32_t>::max()};

  for (const uint32_t v : kVals32) {
    std::array<uint8_t, kMaxVarint32Bytes> buf{};
    uint8_t* end = EncodeVarint32(buf.data(), v);
    const auto written = static_cast<std::size_t>(end - buf.data());
    if (written != VarintLength32(v)) {
      return false;
    }
    uint32_t decoded = 0xDEADBEEFU;
    const uint8_t* next = DecodeVarint32Core(buf.data(), end, &decoded);
    if (next != end || decoded != v) {
      return false;
    }

    // Fixed 5-byte padded LEB128 roundtrip.
    std::array<uint8_t, kMaxVarint32Bytes> fixed{};
    EncodeFixedVarint32(fixed.data(), v);
    uint32_t fixed_dec = 0U;
    if (DecodeVarint32Core(fixed.data(), fixed.data() + fixed.size(),
                           &fixed_dec) != fixed.data() + fixed.size() ||
        fixed_dec != v) {
      return false;
    }
  }

  constexpr std::array<uint64_t, 16> kVals64 = {
      0ULL,
      1ULL,
      127ULL,
      128ULL,
      16383ULL,
      16384ULL,
      (1ULL << 21U) - 1ULL,
      (1ULL << 28U) - 1ULL,
      (1ULL << 35U) - 1ULL,
      (1ULL << 35U),
      (1ULL << 42U) - 1ULL,
      (1ULL << 49U) - 1ULL,
      (1ULL << 56U) - 1ULL,
      (1ULL << 63U) - 1ULL,
      (1ULL << 63U),
      std::numeric_limits<uint64_t>::max()};

  for (const uint64_t v : kVals64) {
    std::array<uint8_t, kMaxVarint64Bytes> buf{};
    uint8_t* end = EncodeVarint64(buf.data(), v);
    const auto written = static_cast<std::size_t>(end - buf.data());
    if (written != VarintLength64(v)) {
      return false;
    }
    uint64_t decoded = 0xCAFEBABECAFEBABEULL;
    const uint8_t* next = DecodeVarint64Core(buf.data(), end, &decoded);
    if (next != end || decoded != v) {
      return false;
    }
  }

  // C4 & E1: ZigZag32 / ZigZag64 bijection & boundary verification.
  if (ZigZagEncode32(0) != 0U || ZigZagEncode32(-1) != 1U ||
      ZigZagEncode32(1) != 2U || ZigZagEncode32(-2) != 3U ||
      ZigZagEncode32(std::numeric_limits<int32_t>::max()) != 0xFFFFFFFEU ||
      ZigZagEncode32(std::numeric_limits<int32_t>::min()) != 0xFFFFFFFFU) {
    return false;
  }
  for (const int32_t s32 :
       {int32_t{0}, int32_t{-1}, int32_t{1}, int32_t{-64}, int32_t{63},
        std::numeric_limits<int32_t>::min(),
        std::numeric_limits<int32_t>::max()}) {
    if (ZigZagDecode32(ZigZagEncode32(s32)) != s32) {
      return false;
    }
  }

  if (ZigZagEncode64(0LL) != 0ULL || ZigZagEncode64(-1LL) != 1ULL ||
      ZigZagEncode64(1LL) != 2ULL || ZigZagEncode64(-2LL) != 3ULL ||
      ZigZagEncode64(std::numeric_limits<int64_t>::max()) !=
          std::numeric_limits<uint64_t>::max() - 1ULL ||
      ZigZagEncode64(std::numeric_limits<int64_t>::min()) !=
          std::numeric_limits<uint64_t>::max()) {
    return false;
  }
  for (const int64_t s64 :
       {int64_t{0}, int64_t{-1}, int64_t{1}, int64_t{-64}, int64_t{63},
        std::numeric_limits<int64_t>::min(),
        std::numeric_limits<int64_t>::max()}) {
    if (ZigZagDecode64(ZigZagEncode64(s64)) != s64) {
      return false;
    }
  }

  // E2: Truncated continuation sequences must return nullptr without clobbering
  // output sentinel.
  std::array<uint8_t, 10> all_cont{};
  all_cont.fill(0x80U);
  for (std::size_t len = 0U; len <= 9U; ++len) {
    uint64_t sentinel64 = 0x1122334455667788ULL;
    if (DecodeVarint64Core(all_cont.data(), all_cont.data() + len,
                           &sentinel64) != nullptr ||
        sentinel64 != 0x1122334455667788ULL) {
      return false;
    }
    if (len <= 4U) {
      uint32_t sentinel32 = 0x11223344U;
      if (DecodeVarint32Core(all_cont.data(), all_cont.data() + len,
                             &sentinel32) != nullptr ||
          sentinel32 != 0x11223344U) {
        return false;
      }
    }
  }

  // E3: 5-byte Varint32 overflow (`\x80\x80\x80\x80\x10`) and 6-byte overlong
  // (`\x80\x80\x80\x80\x80\x00`) must fail cleanly.
  constexpr std::array<uint8_t, 5> kOverflow32 = {0x80U, 0x80U, 0x80U, 0x80U,
                                                  0x10U};
  constexpr std::array<uint8_t, 6> kOverlong32 = {0x80U, 0x80U, 0x80U,
                                                  0x80U, 0x80U, 0x00U};
  uint32_t out32 = 0x55AA55AAU;
  if (DecodeVarint32Core(kOverflow32.data(),
                         kOverflow32.data() + kOverflow32.size(),
                         &out32) != nullptr ||
      out32 != 0x55AA55AAU) {
    return false;
  }
  if (DecodeVarint32Core(kOverlong32.data(),
                         kOverlong32.data() + kOverlong32.size(),
                         &out32) != nullptr ||
      out32 != 0x55AA55AAU) {
    return false;
  }

  // E3: 10-byte Varint64 overflow (`\x80...\x02`) and 11-byte overlong
  // (`\x80...\x80\x00`) must fail cleanly.
  constexpr std::array<uint8_t, 10> kOverflow64 = {
      0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x02U};
  constexpr std::array<uint8_t, 11> kOverlong64 = {
      0x80U, 0x80U, 0x80U, 0x80U, 0x80U, 0x80U,
      0x80U, 0x80U, 0x80U, 0x80U, 0x00U};
  uint64_t out64 = 0x55AA55AA55AA55AAULL;
  if (DecodeVarint64Core(kOverflow64.data(),
                         kOverflow64.data() + kOverflow64.size(),
                         &out64) != nullptr ||
      out64 != 0x55AA55AA55AA55AAULL) {
    return false;
  }
  if (DecodeVarint64Core(kOverlong64.data(),
                         kOverlong64.data() + kOverlong64.size(),
                         &out64) != nullptr ||
      out64 != 0x55AA55AA55AA55AAULL) {
    return false;
  }

  return true;
}

static_assert(VerifyVarintAndZigZag(),
              "LEB128 Varint / ZigZag codecs failed compile-time verification");

}  // namespace

// ============================================================================
// Bounds-Checked Raw Pointer Encoders & Fallback Decoders
// ============================================================================

uint8_t* EncodeVarint32Bounded(uint8_t* dst, uint8_t* limit,
                               uint32_t v) noexcept {
  if (dst == nullptr || limit == nullptr || dst > limit) [[unlikely]] {
    return nullptr;
  }
  const std::size_t needed = VarintLength32(v);
  if (static_cast<std::size_t>(limit - dst) < needed) [[unlikely]] {
    return nullptr;
  }
  return EncodeVarint32(dst, v);
}

uint8_t* EncodeVarint64Bounded(uint8_t* dst, uint8_t* limit,
                               uint64_t v) noexcept {
  if (dst == nullptr || limit == nullptr || dst > limit) [[unlikely]] {
    return nullptr;
  }
  const std::size_t needed = VarintLength64(v);
  if (static_cast<std::size_t>(limit - dst) < needed) [[unlikely]] {
    return nullptr;
  }
  return EncodeVarint64(dst, v);
}

namespace detail {

const uint8_t* DecodeVarint32Fallback(const uint8_t* p, const uint8_t* limit,
                                      uint32_t* out) noexcept {
  return DecodeVarint32Core(p, limit, out);
}

const uint8_t* DecodeVarint64Fallback(const uint8_t* p, const uint8_t* limit,
                                      uint64_t* out) noexcept {
  return DecodeVarint64Core(p, limit, out);
}

}  // namespace detail

// ============================================================================
// `ByteBuffer` Appenders
// ============================================================================

Status TryPutVarint32(ByteBuffer* dst, uint32_t v) noexcept {
  if (dst == nullptr) [[unlikely]] {
    return Status::InvalidArgument("Null ByteBuffer passed to TryPutVarint32");
  }
  uint8_t scratch[kMaxVarint32Bytes];
  uint8_t* end = EncodeVarint32(scratch, v);
  return dst->TryAppend(scratch, static_cast<std::size_t>(end - scratch));
}

Status TryPutVarint64(ByteBuffer* dst, uint64_t v) noexcept {
  if (dst == nullptr) [[unlikely]] {
    return Status::InvalidArgument("Null ByteBuffer passed to TryPutVarint64");
  }
  uint8_t scratch[kMaxVarint64Bytes];
  uint8_t* end = EncodeVarint64(scratch, v);
  return dst->TryAppend(scratch, static_cast<std::size_t>(end - scratch));
}

Status TryPutSignedVarint32(ByteBuffer* dst, int32_t n) noexcept {
  return TryPutVarint32(dst, ZigZagEncode32(n));
}

Status TryPutSignedVarint64(ByteBuffer* dst, int64_t n) noexcept {
  return TryPutVarint64(dst, ZigZagEncode64(n));
}

Status TryPutLengthPrefixedSlice(ByteBuffer* dst, Slice value) noexcept {
  if (dst == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to TryPutLengthPrefixedSlice");
  }

  uint8_t hdr[kMaxVarint64Bytes];
  uint8_t* hdr_end = EncodeVarint64(hdr, static_cast<uint64_t>(value.size()));
  const auto hdr_len = static_cast<std::size_t>(hdr_end - hdr);

  if (value.size() > std::numeric_limits<std::size_t>::max() - hdr_len ||
      hdr_len + value.size() >
          std::numeric_limits<std::size_t>::max() - dst->size()) [[unlikely]] {
    return Status::OutOfMemory("Length-prefixed slice overflows ByteBuffer");
  }

  const std::size_t total_needed = dst->size() + hdr_len + value.size();
  const bool aliased = SliceAliasesBuffer(value, *dst);
  const std::size_t alias_offset =
      aliased ? static_cast<std::size_t>(value.data() - dst->data()) : 0U;

  AETHER_RETURN_IF_ERROR(dst->TryReserve(total_needed));
  AETHER_RETURN_IF_ERROR(dst->TryAppend(hdr, hdr_len));
  if (!value.empty()) {
    const uint8_t* payload_src =
        aliased ? (dst->data() + alias_offset) : value.data();
    AETHER_RETURN_IF_ERROR(dst->TryAppend(payload_src, value.size()));
  }
  return Status::Ok();
}

void PutVarint32(ByteBuffer* dst, uint32_t v) {
  if (dst == nullptr) [[unlikely]] {
    return;
  }
  uint8_t scratch[kMaxVarint32Bytes];
  uint8_t* end = EncodeVarint32(scratch, v);
  dst->Append(scratch, static_cast<std::size_t>(end - scratch));
}

void PutVarint64(ByteBuffer* dst, uint64_t v) {
  if (dst == nullptr) [[unlikely]] {
    return;
  }
  uint8_t scratch[kMaxVarint64Bytes];
  uint8_t* end = EncodeVarint64(scratch, v);
  dst->Append(scratch, static_cast<std::size_t>(end - scratch));
}

void PutSignedVarint32(ByteBuffer* dst, int32_t n) {
  PutVarint32(dst, ZigZagEncode32(n));
}

void PutSignedVarint64(ByteBuffer* dst, int64_t n) {
  PutVarint64(dst, ZigZagEncode64(n));
}

void PutLengthPrefixedSlice(ByteBuffer* dst, Slice value) {
  if (dst == nullptr) [[unlikely]] {
    return;
  }
  const Status st = TryPutLengthPrefixedSlice(dst, value);
  if (!st.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

// ============================================================================
// Transactional `Slice*` Cursor Decoders (`C3` & `E2..E4`)
// ============================================================================

Status GetVarint32(Slice* input, uint32_t* out) noexcept {
  if (input == nullptr || out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("Null pointer passed to varint::GetVarint32");
  }
  const uint8_t* begin = input->data();
  const uint8_t* limit = begin + input->size();
  const uint8_t* next = DecodeVarint32Ptr(begin, limit, out);
  if (next == nullptr) [[unlikely]] {
    return Status::Corruption("Corrupt or truncated LEB128 Varint32");
  }
  input->RemovePrefix(static_cast<std::size_t>(next - begin));
  return Status::Ok();
}

Status GetVarint64(Slice* input, uint64_t* out) noexcept {
  if (input == nullptr || out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("Null pointer passed to varint::GetVarint64");
  }
  const uint8_t* begin = input->data();
  const uint8_t* limit = begin + input->size();
  const uint8_t* next = DecodeVarint64Ptr(begin, limit, out);
  if (next == nullptr) [[unlikely]] {
    return Status::Corruption("Corrupt or truncated LEB128 Varint64");
  }
  input->RemovePrefix(static_cast<std::size_t>(next - begin));
  return Status::Ok();
}

Status GetSignedVarint32(Slice* input, int32_t* out) noexcept {
  if (input == nullptr || out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null pointer passed to varint::GetSignedVarint32");
  }
  uint32_t raw = 0U;
  AETHER_RETURN_IF_ERROR(GetVarint32(input, &raw));
  *out = ZigZagDecode32(raw);
  return Status::Ok();
}

Status GetSignedVarint64(Slice* input, int64_t* out) noexcept {
  if (input == nullptr || out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null pointer passed to varint::GetSignedVarint64");
  }
  uint64_t raw = 0ULL;
  AETHER_RETURN_IF_ERROR(GetVarint64(input, &raw));
  *out = ZigZagDecode64(raw);
  return Status::Ok();
}

Status GetLengthPrefixedSlice(Slice* input, Slice* out) noexcept {
  if (input == nullptr || out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null pointer passed to varint::GetLengthPrefixedSlice");
  }

  // Operate on a shadow cursor so `*input` is untouched if length or payload
  // validation fails (`C3`, `E4`).
  Slice cursor = *input;
  uint64_t payload_len = 0ULL;
  AETHER_RETURN_IF_ERROR(GetVarint64(&cursor, &payload_len));

  if (payload_len > static_cast<uint64_t>(cursor.size())) [[unlikely]] {
    return Status::Corruption(
        "Truncated length-prefixed Slice: declared length exceeds buffer");
  }

  const auto n = static_cast<std::size_t>(payload_len);
  *out = Slice(cursor.data(), n);
  cursor.RemovePrefix(n);
  *input = cursor;
  return Status::Ok();
}

Result<uint32_t> ReadVarint32(Slice* input) noexcept {
  uint32_t out = 0U;
  AETHER_RETURN_IF_ERROR(GetVarint32(input, &out));
  return out;
}

Result<uint64_t> ReadVarint64(Slice* input) noexcept {
  uint64_t out = 0ULL;
  AETHER_RETURN_IF_ERROR(GetVarint64(input, &out));
  return out;
}

Result<int32_t> ReadSignedVarint32(Slice* input) noexcept {
  int32_t out = 0;
  AETHER_RETURN_IF_ERROR(GetSignedVarint32(input, &out));
  return out;
}

Result<int64_t> ReadSignedVarint64(Slice* input) noexcept {
  int64_t out = 0LL;
  AETHER_RETURN_IF_ERROR(GetSignedVarint64(input, &out));
  return out;
}

Result<Slice> ReadLengthPrefixedSlice(Slice* input) noexcept {
  Slice out{};
  AETHER_RETURN_IF_ERROR(GetLengthPrefixedSlice(input, &out));
  return out;
}

}  // namespace aether::common::varint
