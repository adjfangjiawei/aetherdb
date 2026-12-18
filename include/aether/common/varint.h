#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common::varint {

inline constexpr std::size_t kMaxVarint32Bytes = 5U;
inline constexpr std::size_t kMaxVarint64Bytes = 10U;

// ============================================================================
// Signed ZigZag Bijections (UB-Free Unsigned Left-Shift)
// ============================================================================

[[nodiscard]] constexpr uint32_t ZigZagEncode32(int32_t n) noexcept {
  return (static_cast<uint32_t>(n) << 1U) ^ static_cast<uint32_t>(n >> 31);
}

[[nodiscard]] constexpr int32_t ZigZagDecode32(uint32_t u) noexcept {
  return static_cast<int32_t>((u >> 1U) ^ (~(u & 1U) + 1U));
}

[[nodiscard]] constexpr uint64_t ZigZagEncode64(int64_t n) noexcept {
  return (static_cast<uint64_t>(n) << 1U) ^ static_cast<uint64_t>(n >> 63);
}

[[nodiscard]] constexpr int64_t ZigZagDecode64(uint64_t u) noexcept {
  return static_cast<int64_t>((u >> 1U) ^ (~(u & 1ULL) + 1ULL));
}

// ============================================================================
// O(1) Division-Free LEB128 Encoded Byte-Length Queries
// ============================================================================

[[nodiscard]] constexpr std::size_t VarintLength32(uint32_t v) noexcept {
  const uint32_t width = static_cast<uint32_t>(std::bit_width(v | 1U));
  return static_cast<std::size_t>((width * 9U + 64U) >> 6U);
}

[[nodiscard]] constexpr std::size_t VarintLength64(uint64_t v) noexcept {
  const uint32_t width = static_cast<uint32_t>(std::bit_width(v | 1ULL));
  return static_cast<std::size_t>((width * 9U + 64U) >> 6U);
}

[[nodiscard]] constexpr std::size_t SignedVarintLength32(int32_t n) noexcept {
  return VarintLength32(ZigZagEncode32(n));
}

[[nodiscard]] constexpr std::size_t SignedVarintLength64(int64_t n) noexcept {
  return VarintLength64(ZigZagEncode64(n));
}

[[nodiscard]] constexpr std::size_t LengthPrefixedSliceBytes(
    Slice value) noexcept {
  return VarintLength64(static_cast<uint64_t>(value.size())) + value.size();
}

// ============================================================================
// Raw & Bounds-Checked LEB128 Pointer Encoders
// ============================================================================

constexpr uint8_t* EncodeVarint32(uint8_t* dst, uint32_t v) noexcept {
  while (v >= 0x80U) {
    *dst++ = static_cast<uint8_t>((v & 0x7FU) | 0x80U);
    v >>= 7U;
  }
  *dst++ = static_cast<uint8_t>(v);
  return dst;
}

constexpr uint8_t* EncodeVarint64(uint8_t* dst, uint64_t v) noexcept {
  while (v >= 0x80ULL) {
    *dst++ = static_cast<uint8_t>((v & 0x7FULL) | 0x80ULL);
    v >>= 7U;
  }
  *dst++ = static_cast<uint8_t>(v);
  return dst;
}

constexpr uint8_t* EncodeSignedVarint32(uint8_t* dst, int32_t n) noexcept {
  return EncodeVarint32(dst, ZigZagEncode32(n));
}

constexpr uint8_t* EncodeSignedVarint64(uint8_t* dst, int64_t n) noexcept {
  return EncodeVarint64(dst, ZigZagEncode64(n));
}

// Padded 5-byte LEB128 patcher for forward-reserved header slots.
constexpr void EncodeFixedVarint32(uint8_t* dst, uint32_t v) noexcept {
  dst[0] = static_cast<uint8_t>((v & 0x7FU) | 0x80U);
  dst[1] = static_cast<uint8_t>(((v >> 7U) & 0x7FU) | 0x80U);
  dst[2] = static_cast<uint8_t>(((v >> 14U) & 0x7FU) | 0x80U);
  dst[3] = static_cast<uint8_t>(((v >> 21U) & 0x7FU) | 0x80U);
  dst[4] = static_cast<uint8_t>((v >> 28U) & 0x0FU);
}

[[nodiscard]] uint8_t* EncodeVarint32Bounded(uint8_t* dst, uint8_t* limit,
                                             uint32_t v) noexcept;

[[nodiscard]] uint8_t* EncodeVarint64Bounded(uint8_t* dst, uint8_t* limit,
                                             uint64_t v) noexcept;

// ============================================================================
// `ByteBuffer` Appenders (Throwing & OOM-Checked `Try*` Variants)
// ============================================================================

void PutVarint32(ByteBuffer* dst, uint32_t v);
void PutVarint64(ByteBuffer* dst, uint64_t v);
void PutSignedVarint32(ByteBuffer* dst, int32_t n);
void PutSignedVarint64(ByteBuffer* dst, int64_t n);
void PutLengthPrefixedSlice(ByteBuffer* dst, Slice value);

[[nodiscard]] Status TryPutVarint32(ByteBuffer* dst, uint32_t v) noexcept;
[[nodiscard]] Status TryPutVarint64(ByteBuffer* dst, uint64_t v) noexcept;
[[nodiscard]] Status TryPutSignedVarint32(ByteBuffer* dst, int32_t n) noexcept;
[[nodiscard]] Status TryPutSignedVarint64(ByteBuffer* dst, int64_t n) noexcept;
[[nodiscard]] Status TryPutLengthPrefixedSlice(ByteBuffer* dst,
                                               Slice value) noexcept;

// ============================================================================
// Bounds-Checked LEB128 Pointer & Transactional `Slice*` Decoders
// ============================================================================

namespace detail {

[[nodiscard]] const uint8_t* DecodeVarint32Fallback(const uint8_t* p,
                                                    const uint8_t* limit,
                                                    uint32_t* out) noexcept;

[[nodiscard]] const uint8_t* DecodeVarint64Fallback(const uint8_t* p,
                                                    const uint8_t* limit,
                                                    uint64_t* out) noexcept;

}  // namespace detail

// C1: Inline 1-byte fast path for values < 128; multi-byte slow path in .cpp.
[[nodiscard]] inline const uint8_t* DecodeVarint32Ptr(const uint8_t* p,
                                                      const uint8_t* limit,
                                                      uint32_t* out) noexcept {
  if (p != nullptr && limit != nullptr && out != nullptr && p < limit)
      [[likely]] {
    const uint32_t b0 = *p;
    if ((b0 & 0x80U) == 0U) [[likely]] {
      *out = b0;
      return p + 1;
    }
  }
  return detail::DecodeVarint32Fallback(p, limit, out);
}

[[nodiscard]] inline const uint8_t* DecodeVarint64Ptr(const uint8_t* p,
                                                      const uint8_t* limit,
                                                      uint64_t* out) noexcept {
  if (p != nullptr && limit != nullptr && out != nullptr && p < limit)
      [[likely]] {
    const uint64_t b0 = *p;
    if ((b0 & 0x80ULL) == 0ULL) [[likely]] {
      *out = b0;
      return p + 1;
    }
  }
  return detail::DecodeVarint64Fallback(p, limit, out);
}

// Fast 3-field prefix-compressed SSTable entry header decoder:
// atomically decodes `(a, b, c)` without clobbering outputs on partial failure.
[[nodiscard]] inline const uint8_t* DecodeTripleVarint32Ptr(
    const uint8_t* p, const uint8_t* limit, uint32_t* a, uint32_t* b,
    uint32_t* c) noexcept {
  if (p == nullptr || limit == nullptr || a == nullptr || b == nullptr ||
      c == nullptr || p >= limit) [[unlikely]] {
    return nullptr;
  }
  if (static_cast<std::size_t>(limit - p) >= 3U &&
      ((p[0] | p[1] | p[2]) & 0x80U) == 0U) [[likely]] {
    *a = p[0];
    *b = p[1];
    *c = p[2];
    return p + 3;
  }
  uint32_t va = 0U;
  uint32_t vb = 0U;
  uint32_t vc = 0U;
  p = DecodeVarint32Ptr(p, limit, &va);
  if (p == nullptr) [[unlikely]] {
    return nullptr;
  }
  p = DecodeVarint32Ptr(p, limit, &vb);
  if (p == nullptr) [[unlikely]] {
    return nullptr;
  }
  p = DecodeVarint32Ptr(p, limit, &vc);
  if (p == nullptr) [[unlikely]] {
    return nullptr;
  }
  *a = va;
  *b = vb;
  *c = vc;
  return p;
}

// C3: Transactional `Slice*` cursor decoders — on failure, return
// `ErrorCode::kCorruption` (or `kInvalidArgument` on null pointer) and leave
// `*input` and `*out` completely unmodified.
[[nodiscard]] Status GetVarint32(Slice* input, uint32_t* out) noexcept;
[[nodiscard]] Status GetVarint64(Slice* input, uint64_t* out) noexcept;
[[nodiscard]] Status GetSignedVarint32(Slice* input, int32_t* out) noexcept;
[[nodiscard]] Status GetSignedVarint64(Slice* input, int64_t* out) noexcept;
[[nodiscard]] Status GetLengthPrefixedSlice(Slice* input, Slice* out) noexcept;

// Ergonomic `Result<T>` cursor readers.
[[nodiscard]] Result<uint32_t> ReadVarint32(Slice* input) noexcept;
[[nodiscard]] Result<uint64_t> ReadVarint64(Slice* input) noexcept;
[[nodiscard]] Result<int32_t> ReadSignedVarint32(Slice* input) noexcept;
[[nodiscard]] Result<int64_t> ReadSignedVarint64(Slice* input) noexcept;
[[nodiscard]] Result<Slice> ReadLengthPrefixedSlice(Slice* input) noexcept;

}  // namespace aether::common::varint

namespace aether::common {

using varint::DecodeTripleVarint32Ptr;
using varint::DecodeVarint32Ptr;
using varint::DecodeVarint64Ptr;
using varint::EncodeFixedVarint32;
using varint::EncodeSignedVarint32;
using varint::EncodeSignedVarint64;
using varint::EncodeVarint32;
using varint::EncodeVarint32Bounded;
using varint::EncodeVarint64;
using varint::EncodeVarint64Bounded;
using varint::GetLengthPrefixedSlice;
using varint::GetSignedVarint32;
using varint::GetSignedVarint64;
using varint::GetVarint32;
using varint::GetVarint64;
using varint::kMaxVarint32Bytes;
using varint::kMaxVarint64Bytes;
using varint::LengthPrefixedSliceBytes;
using varint::PutLengthPrefixedSlice;
using varint::PutSignedVarint32;
using varint::PutSignedVarint64;
using varint::PutVarint32;
using varint::PutVarint64;
using varint::ReadLengthPrefixedSlice;
using varint::ReadSignedVarint32;
using varint::ReadSignedVarint64;
using varint::ReadVarint32;
using varint::ReadVarint64;
using varint::SignedVarintLength32;
using varint::SignedVarintLength64;
using varint::TryPutLengthPrefixedSlice;
using varint::TryPutSignedVarint32;
using varint::TryPutSignedVarint64;
using varint::TryPutVarint32;
using varint::TryPutVarint64;
using varint::VarintLength32;
using varint::VarintLength64;
using varint::ZigZagDecode32;
using varint::ZigZagDecode64;
using varint::ZigZagEncode32;
using varint::ZigZagEncode64;

}  // namespace aether::common

namespace aether {

namespace varint = common::varint;
using common::kMaxVarint32Bytes;
using common::kMaxVarint64Bytes;
using common::ZigZagDecode32;
using common::ZigZagDecode64;
using common::ZigZagEncode32;
using common::ZigZagEncode64;

}  // namespace aether
