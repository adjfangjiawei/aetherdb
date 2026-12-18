#include "aether/common/rle_delta_codec.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

#include "aether/common/bit_stream.h"
#include "aether/common/crc32c.h"
#include "aether/common/varint.h"

namespace aether::common {
namespace {

constexpr uint8_t kDeltaVarintFallbackTag = 0xFFU;
// Max bytes flushed by a single RleEncoder::TryAdd transition:
// 10B group header + 128 * 10B ZigZag64 literals = 1290B.
constexpr std::size_t kMaxRleStepFlushBytes = 1300U;

[[nodiscard]] constexpr std::size_t NullBitmapByteCount(
    std::size_t num_rows) noexcept {
  return (num_rows + 7U) >> 3U;
}

// Overflow-free modular delta in (Z / 2^64 Z, +):
// Every pair (prev, cur) in int64_t x int64_t has a unique `mod_delta` in int64_t,
// and for any `min_mod <= mod_delta` (signed), `uint64_t(mod_delta) - uint64_t(min_mod)`
// equals the exact mathematical difference `mod_delta - min_mod` in [0, 2^64 - 1].
[[nodiscard]] constexpr int64_t ComputeModularDelta(int64_t prev,
                                                    int64_t cur) noexcept {
  return static_cast<int64_t>(static_cast<uint64_t>(cur) -
                              static_cast<uint64_t>(prev));
}

[[nodiscard]] constexpr int64_t ApplyModularDelta(
    int64_t prev, int64_t mod_delta, uint64_t residual = 0ULL) noexcept {
  return static_cast<int64_t>(static_cast<uint64_t>(prev) +
                              static_cast<uint64_t>(mod_delta) + residual);
}

[[nodiscard]] constexpr uint64_t ComputeUnsignedResidual(
    int64_t mod_delta, int64_t min_mod_delta) noexcept {
  return static_cast<uint64_t>(mod_delta) -
         static_cast<uint64_t>(min_mod_delta);
}

struct ParsedBlockEnvelope final {
  uint8_t flags{0U};
  uint32_t num_rows{0U};
  uint32_t non_null_count{0U};
  Slice null_bitmap{};
  Slice payload{};
};

[[nodiscard]] Result<ParsedBlockEnvelope> ParseAndVerifyEnvelope(
    Slice encoded,
    const char expected_magic[4],
    uint8_t allowed_flags_mask) noexcept {
  if (encoded.size() < kRleDeltaMinBlockBytes) [[unlikely]] {
    return Status::Corruption(
        "Truncated RLE/Delta block (< 16-byte minimum)");
  }

  if (std::memcmp(encoded.data(), expected_magic, 4U) != 0) [[unlikely]] {
    return Status::Corruption("Invalid magic header in RLE/Delta block");
  }

  // Verify CRC32C trailer before trusting header counts or varints.
  const std::size_t body_len = encoded.size() - kRleDeltaTrailerBytes;
  const Slice body_slice(encoded.data(), body_len);
  const uint32_t expected_crc = endian::LoadLE32(encoded.data() + body_len);
  if (!Crc32c::Verify(body_slice, expected_crc)) [[unlikely]] {
    return Status::ChecksumMismatch(
        "RLE/Delta block CRC32C checksum mismatch");
  }

  const uint8_t version = encoded[4];
  const uint8_t flags = encoded[5];
  const uint16_t reserved = endian::LoadLE16(encoded.data() + 6U);
  const uint32_t num_rows = endian::LoadLE32(encoded.data() + 8U);

  if (version != kRleDeltaCodecVersion) [[unlikely]] {
    return Status::Corruption("Unsupported RLE/Delta block version");
  }
  if ((flags & ~allowed_flags_mask) != 0U || reserved != 0U) [[unlikely]] {
    return Status::Corruption(
        "Non-zero reserved flags or header field in RLE/Delta block");
  }
  if (num_rows > kMaxCodecBlockValues) [[unlikely]] {
    return Status::Corruption(
        "RLE/Delta block num_rows exceeds kMaxCodecBlockValues (16M)");
  }

  ParsedBlockEnvelope env{};
  env.flags = flags;
  env.num_rows = num_rows;

  Slice cursor(encoded.data() + kRleDeltaHeaderBytes,
               body_len - kRleDeltaHeaderBytes);

  if ((flags & kCodecFlagHasNulls) != 0U) {
    if (num_rows == 0U) [[unlikely]] {
      return Status::Corruption(
          "RLE/Delta block sets kCodecFlagHasNulls with num_rows == 0");
    }
    const std::size_t bmap_bytes = NullBitmapByteCount(num_rows);
    if (cursor.size() < bmap_bytes) [[unlikely]] {
      return Status::Corruption("Truncated null bitmap in RLE/Delta block");
    }
    env.null_bitmap = Slice(cursor.data(), bmap_bytes);
    cursor.RemovePrefix(bmap_bytes);

    const uint32_t rem_bits = num_rows & 7U;
    if (rem_bits != 0U) {
      const uint8_t pad_mask =
          static_cast<uint8_t>(~((1U << rem_bits) - 1U) & 0xFFU);
      if ((env.null_bitmap[bmap_bytes - 1U] & pad_mask) != 0U) [[unlikely]] {
        return Status::Corruption(
            "Non-zero padding bits in RLE/Delta null bitmap");
      }
    }

    uint32_t null_count = 0U;
    std::size_t idx = 0U;
    while (idx + 8U <= bmap_bytes) {
      null_count += static_cast<uint32_t>(
          std::popcount(endian::LoadLE64(env.null_bitmap.data() + idx)));
      idx += 8U;
    }
    while (idx < bmap_bytes) {
      null_count += static_cast<uint32_t>(std::popcount(env.null_bitmap[idx]));
      ++idx;
    }
    if (null_count > num_rows) [[unlikely]] {
      return Status::Corruption("Corrupt null count in RLE/Delta block");
    }
    env.non_null_count = num_rows - null_count;
  } else {
    env.non_null_count = num_rows;
  }

  env.payload = cursor;
  return env;
}

[[nodiscard]] Status EmitBlockHeaderAndNullBitmap(
    const char magic[4],
    uint8_t flags,
    uint32_t num_rows,
    Slice null_bitmap_bytes,
    ByteBuffer* dst) noexcept {
  uint8_t hdr[kRleDeltaHeaderBytes];
  std::memcpy(hdr, magic, 4U);
  hdr[4] = kRleDeltaCodecVersion;
  hdr[5] = flags;
  endian::StoreLE16(hdr + 6U, 0U);
  endian::StoreLE32(hdr + 8U, num_rows);
  AETHER_RETURN_IF_ERROR(dst->TryAppend(hdr, kRleDeltaHeaderBytes));
  if (!null_bitmap_bytes.empty()) {
    AETHER_RETURN_IF_ERROR(dst->TryAppend(null_bitmap_bytes));
  }
  return Status::Ok();
}

[[nodiscard]] Status SealBlockWithCrc32c(ByteBuffer* dst) noexcept {
  const uint32_t crc = Crc32c::Compute(dst->AsSlice());
  uint8_t trailer[kRleDeltaTrailerBytes];
  endian::StoreLE32(trailer, crc);
  return dst->TryAppend(trailer, kRleDeltaTrailerBytes);
}

[[nodiscard]] Status BuildCompactNullBitmap(
    const std::vector<bool>* null_bitmap,
    std::size_t num_rows,
    std::vector<uint8_t>* out_bytes,
    std::size_t* out_null_count) noexcept {
  out_bytes->clear();
  *out_null_count = 0U;
  if (null_bitmap == nullptr || num_rows == 0U) {
    return Status::Ok();
  }
  if (null_bitmap->size() != num_rows) [[unlikely]] {
    return Status::InvalidArgument(
        "null_bitmap size does not match values size");
  }

  std::size_t nulls = 0U;
  for (std::size_t i = 0U; i < num_rows; ++i) {
    if ((*null_bitmap)[i]) {
      ++nulls;
    }
  }
  if (nulls == 0U) {
    return Status::Ok();
  }

  try {
    out_bytes->assign(NullBitmapByteCount(num_rows), 0U);
  } catch (...) {
    return Status::OutOfMemory("Failed to allocate packed null bitmap");
  }

  for (std::size_t i = 0U; i < num_rows; ++i) {
    if ((*null_bitmap)[i]) {
      (*out_bytes)[i >> 3U] |= static_cast<uint8_t>(1U << (i & 7U));
    }
  }
  *out_null_count = nulls;
  return Status::Ok();
}

[[nodiscard]] Status FlushRleLiteralGroup(
    ByteBuffer* dst,
    const std::array<int64_t, kRleMaxLiteralGroupSize>& lits,
    std::size_t* lit_count) noexcept {
  const std::size_t count = *lit_count;
  if (count == 0U) {
    return Status::Ok();
  }
  const uint64_t header = (static_cast<uint64_t>(count) << 1U) | 1ULL;
  AETHER_RETURN_IF_ERROR(varint::TryPutVarint64(dst, header));
  for (std::size_t i = 0U; i < count; ++i) {
    AETHER_RETURN_IF_ERROR(varint::TryPutSignedVarint64(dst, lits[i]));
  }
  *lit_count = 0U;
  return Status::Ok();
}

[[nodiscard]] Status EmitRleRunGroup(ByteBuffer* dst,
                                     int64_t value,
                                     std::size_t run_len) noexcept {
  const uint64_t header = (static_cast<uint64_t>(run_len) << 1U) | 0ULL;
  AETHER_RETURN_IF_ERROR(varint::TryPutVarint64(dst, header));
  return varint::TryPutSignedVarint64(dst, value);
}

// Encodes a contiguous/filtered non-null sequence of int64_t deltas into `dst`
// (starting from base `v_0` when `non_null.size() >= 1`).
[[nodiscard]] Status EncodeDeltaPayload(std::span<const int64_t> non_null,
                                        bool* out_constant_stride,
                                        ByteBuffer* dst) noexcept {
  *out_constant_stride = false;
  if (non_null.empty()) {
    return Status::Ok();
  }

  AETHER_RETURN_IF_ERROR(varint::TryPutSignedVarint64(dst, non_null[0]));
  if (non_null.size() == 1U) {
    return Status::Ok();
  }

  const std::size_t total_deltas = non_null.size() - 1U;
  const int64_t first_delta = ComputeModularDelta(non_null[0], non_null[1]);
  bool all_same_stride = true;
  for (std::size_t i = 2U; i < non_null.size(); ++i) {
    if (ComputeModularDelta(non_null[i - 1U], non_null[i]) != first_delta) {
      all_same_stride = false;
      break;
    }
  }

  if (all_same_stride) {
    *out_constant_stride = true;
    return varint::TryPutSignedVarint64(dst, first_delta);
  }

  std::array<int64_t, kDeltaMiniBlockSize> mod_deltas{};
  std::array<uint64_t, kDeltaMiniBlockSize> residuals{};

  std::size_t delta_idx = 0U;
  while (delta_idx < total_deltas) {
    const std::size_t mb_count =
        std::min<std::size_t>(kDeltaMiniBlockSize, total_deltas - delta_idx);

    int64_t min_mod = std::numeric_limits<int64_t>::max();
    std::size_t varint_fallback_bytes = 1U;  // 1B tag (0xFF)

    for (std::size_t j = 0U; j < mb_count; ++j) {
      const std::size_t src_i = delta_idx + j;
      const int64_t d =
          ComputeModularDelta(non_null[src_i], non_null[src_i + 1U]);
      mod_deltas[j] = d;
      if (d < min_mod) {
        min_mod = d;
      }
      varint_fallback_bytes += varint::SignedVarintLength64(d);
    }

    uint64_t max_res = 0ULL;
    for (std::size_t j = 0U; j < mb_count; ++j) {
      const uint64_t r = ComputeUnsignedResidual(mod_deltas[j], min_mod);
      residuals[j] = r;
      if (r > max_res) {
        max_res = r;
      }
    }

    const auto bw = static_cast<uint8_t>(std::bit_width(max_res));
    const std::size_t packed_res_bytes =
        (bw == 0U)
            ? 0U
            : static_cast<std::size_t>(
                  (static_cast<uint64_t>(mb_count) * bw + 7ULL) >> 3ULL);
    const std::size_t for_bytes =
        1U + varint::SignedVarintLength64(min_mod) + packed_res_bytes;

    if (for_bytes <= varint_fallback_bytes) {
      AETHER_RETURN_IF_ERROR(dst->TryAppend(&bw, 1U));
      AETHER_RETURN_IF_ERROR(varint::TryPutSignedVarint64(dst, min_mod));
      if (bw > 0U) {
        BitWriter writer(dst);
        for (std::size_t j = 0U; j < mb_count; ++j) {
          AETHER_RETURN_IF_ERROR(writer.TryWriteBits(residuals[j], bw));
        }
        AETHER_ASSIGN_OR_RETURN([[maybe_unused]] const Slice packed,
                                writer.TryFinish());
      }
    } else {
      const uint8_t fallback_tag = kDeltaVarintFallbackTag;
      AETHER_RETURN_IF_ERROR(dst->TryAppend(&fallback_tag, 1U));
      for (std::size_t j = 0U; j < mb_count; ++j) {
        AETHER_RETURN_IF_ERROR(varint::TryPutSignedVarint64(dst, mod_deltas[j]));
      }
    }

    delta_idx += mb_count;
  }

  return Status::Ok();
}

// =============================================================================
// Compile-Time Consteval Verification of Modular Delta Bijection (C3 / E1)
// =============================================================================
consteval bool VerifyModularDeltaBijection() noexcept {
  constexpr std::array<int64_t, 7> kExtremes = {
      std::numeric_limits<int64_t>::min(),
      std::numeric_limits<int64_t>::min() + 1,
      -1000000000000LL,
      -1LL,
      0LL,
      std::numeric_limits<int64_t>::max() - 1,
      std::numeric_limits<int64_t>::max(),
  };

  for (int64_t prev : kExtremes) {
    int64_t min_mod = std::numeric_limits<int64_t>::max();
    for (int64_t cur : kExtremes) {
      const int64_t d = ComputeModularDelta(prev, cur);
      if (d < min_mod) {
        min_mod = d;
      }
      if (ApplyModularDelta(prev, d, 0ULL) != cur) {
        return false;
      }
    }
    for (int64_t cur : kExtremes) {
      const int64_t d = ComputeModularDelta(prev, cur);
      const uint64_t res = ComputeUnsignedResidual(d, min_mod);
      if (ApplyModularDelta(prev, min_mod, res) != cur) {
        return false;
      }
    }
  }
  return true;
}

static_assert(VerifyModularDeltaBijection(),
              "DeltaVarintCodec modular int64_t bijection check failed");

}  // namespace

// =============================================================================
// RleEncoder Implementation
// =============================================================================

void RleEncoder::Reset() noexcept {
  payload_buf_.Clear();
  null_bitmap_bytes_.clear();
  lit_count_ = 0U;
  run_val_ = 0LL;
  run_len_ = 0U;
  num_rows_ = 0U;
  non_null_count_ = 0U;
  has_nulls_ = false;
}

Status RleEncoder::AppendNullBit(bool is_null) noexcept {
  if (!has_nulls_ && !is_null) [[likely]] {
    return Status::Ok();
  }
  const std::size_t req_bytes = NullBitmapByteCount(num_rows_ + 1U);
  try {
    if (!has_nulls_) {
      null_bitmap_bytes_.assign(req_bytes, 0U);
      has_nulls_ = true;
    } else if (null_bitmap_bytes_.size() < req_bytes) {
      if (null_bitmap_bytes_.size() == null_bitmap_bytes_.capacity()) {
        null_bitmap_bytes_.reserve(
            std::max<std::size_t>(16U, null_bitmap_bytes_.capacity() * 2U));
      }
      null_bitmap_bytes_.resize(req_bytes, 0U);
    }
  } catch (...) {
    return Status::OutOfMemory("RleEncoder failed to grow null bitmap");
  }

  if (is_null) {
    null_bitmap_bytes_[num_rows_ >> 3U] |=
        static_cast<uint8_t>(1U << (num_rows_ & 7U));
  }
  return Status::Ok();
}

Status RleEncoder::TryAdd(int64_t value) noexcept {
  if (num_rows_ >= kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "RleEncoder exceeded kMaxCodecBlockValues (16M rows)");
  }

  // Pre-reserve worst-case flush bytes before mutating state.
  AETHER_RETURN_IF_ERROR(
      payload_buf_.TryReserve(payload_buf_.size() + kMaxRleStepFlushBytes));
  AETHER_RETURN_IF_ERROR(AppendNullBit(/*is_null=*/false));

  if (run_len_ == 0U) {
    run_val_ = value;
    run_len_ = 1U;
  } else if (value == run_val_) {
    ++run_len_;
    if (run_len_ == kRleMinRunLength && lit_count_ > 0U) {
      AETHER_RETURN_IF_ERROR(
          FlushRleLiteralGroup(&payload_buf_, lit_buf_, &lit_count_));
    }
  } else {
    if (run_len_ >= kRleMinRunLength) {
      if (lit_count_ > 0U) {
        AETHER_RETURN_IF_ERROR(
            FlushRleLiteralGroup(&payload_buf_, lit_buf_, &lit_count_));
      }
      AETHER_RETURN_IF_ERROR(EmitRleRunGroup(&payload_buf_, run_val_, run_len_));
    } else {
      for (std::size_t i = 0U; i < run_len_; ++i) {
        lit_buf_[lit_count_++] = run_val_;
        if (lit_count_ == kRleMaxLiteralGroupSize) {
          AETHER_RETURN_IF_ERROR(
              FlushRleLiteralGroup(&payload_buf_, lit_buf_, &lit_count_));
        }
      }
    }
    run_val_ = value;
    run_len_ = 1U;
  }

  ++num_rows_;
  ++non_null_count_;
  return Status::Ok();
}

void RleEncoder::Add(int64_t value) {
  if (!TryAdd(value).ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status RleEncoder::TryAddNull() noexcept {
  if (num_rows_ >= kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "RleEncoder exceeded kMaxCodecBlockValues (16M rows)");
  }
  AETHER_RETURN_IF_ERROR(AppendNullBit(/*is_null=*/true));
  ++num_rows_;
  return Status::Ok();
}

void RleEncoder::AddNull() {
  if (!TryAddNull().ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status RleEncoder::TryAddOptional(std::optional<int64_t> value) noexcept {
  return value.has_value() ? TryAdd(*value) : TryAddNull();
}

void RleEncoder::AddOptional(std::optional<int64_t> value) {
  if (value.has_value()) {
    Add(*value);
  } else {
    AddNull();
  }
}

Status RleEncoder::Finish(ByteBuffer* out) const noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to RleEncoder::Finish");
  }
  if (out == &payload_buf_) [[unlikely]] {
    return Status::InvalidArgument(
        "RleEncoder::Finish output cannot alias internal payload buffer");
  }

  ByteBuffer staged;
  const std::size_t bmap_len =
      has_nulls_ ? NullBitmapByteCount(num_rows_) : 0U;
  AETHER_RETURN_IF_ERROR(staged.TryReserve(
      kRleDeltaHeaderBytes + bmap_len + payload_buf_.size() +
      kMaxRleStepFlushBytes + kRleDeltaTrailerBytes));

  const uint8_t flags = (has_nulls_ && num_rows_ > 0U) ? kCodecFlagHasNulls : 0U;
  const Slice bmap_slice =
      (flags != 0U) ? Slice(null_bitmap_bytes_.data(), bmap_len) : Slice{};

  AETHER_RETURN_IF_ERROR(EmitBlockHeaderAndNullBitmap(
      kRleCodecMagic, flags, static_cast<uint32_t>(num_rows_), bmap_slice, &staged));

  if (!payload_buf_.empty()) {
    AETHER_RETURN_IF_ERROR(staged.TryAppend(payload_buf_.AsSlice()));
  }

  // Flush non-destructive copies of active pending literal / run state.
  std::array<int64_t, kRleMaxLiteralGroupSize> tail_lits = lit_buf_;
  std::size_t tail_lit_count = lit_count_;
  if (run_len_ > 0U) {
    if (run_len_ >= kRleMinRunLength) {
      if (tail_lit_count > 0U) {
        AETHER_RETURN_IF_ERROR(
            FlushRleLiteralGroup(&staged, tail_lits, &tail_lit_count));
      }
      AETHER_RETURN_IF_ERROR(EmitRleRunGroup(&staged, run_val_, run_len_));
    } else {
      for (std::size_t i = 0U; i < run_len_; ++i) {
        tail_lits[tail_lit_count++] = run_val_;
        if (tail_lit_count == kRleMaxLiteralGroupSize) {
          AETHER_RETURN_IF_ERROR(
              FlushRleLiteralGroup(&staged, tail_lits, &tail_lit_count));
        }
      }
    }
  }
  if (tail_lit_count > 0U) {
    AETHER_RETURN_IF_ERROR(
        FlushRleLiteralGroup(&staged, tail_lits, &tail_lit_count));
  }

  AETHER_RETURN_IF_ERROR(SealBlockWithCrc32c(&staged));
  *out = std::move(staged);
  return Status::Ok();
}

Result<ByteBuffer> RleEncoder::Finish() const noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(Finish(&out));
  return out;
}

// =============================================================================
// RleDecoder & RleCodec Implementation
// =============================================================================

Result<RleDecoder> RleDecoder::Open(Slice encoded) noexcept {
  AETHER_ASSIGN_OR_RETURN(
      const ParsedBlockEnvelope env,
      ParseAndVerifyEnvelope(encoded, kRleCodecMagic, kCodecFlagHasNulls));

  if (env.non_null_count == 0U && !env.payload.empty()) [[unlikely]] {
    return Status::Corruption(
        "RleDecoder empty/all-NULL block contains unexpected payload bytes");
  }

  RleDecoder dec;
  dec.null_bitmap_slice_ = env.null_bitmap;
  dec.payload_base_ = env.payload;
  dec.value_cursor_ = env.payload;
  dec.num_rows_ = env.num_rows;
  dec.non_null_count_ = env.non_null_count;
  dec.has_nulls_ = (env.flags & kCodecFlagHasNulls) != 0U;
  return dec;
}

void RleDecoder::ResetCursor() noexcept {
  value_cursor_ = payload_base_;
  rows_read_ = 0U;
  non_null_read_ = 0U;
  group_remaining_ = 0U;
  active_rle_value_ = 0LL;
  active_group_is_rle_ = false;
}

bool RleDecoder::IsNullAtUnchecked(std::size_t row_idx) const noexcept {
  if (!has_nulls_) {
    return false;
  }
  return (null_bitmap_slice_[row_idx >> 3U] &
          static_cast<uint8_t>(1U << (row_idx & 7U))) != 0U;
}

Result<int64_t> RleDecoder::NextNonNullValue() noexcept {
  if (group_remaining_ == 0U) {
    uint64_t group_hdr = 0ULL;
    AETHER_RETURN_IF_ERROR(varint::GetVarint64(&value_cursor_, &group_hdr));
    const uint64_t count64 = group_hdr >> 1U;
    const std::size_t rem_non_null = non_null_count_ - non_null_read_;
    if (count64 == 0ULL || count64 > static_cast<uint64_t>(rem_non_null))
        [[unlikely]] {
      return Status::Corruption(
          "Corrupt RLE/literal group count in ARLE payload");
    }

    group_remaining_ = static_cast<std::size_t>(count64);
    active_group_is_rle_ = (group_hdr & 1ULL) == 0ULL;
    if (active_group_is_rle_) {
      AETHER_RETURN_IF_ERROR(
          varint::GetSignedVarint64(&value_cursor_, &active_rle_value_));
    }
  }

  int64_t val = 0LL;
  if (active_group_is_rle_) {
    val = active_rle_value_;
  } else {
    AETHER_RETURN_IF_ERROR(varint::GetSignedVarint64(&value_cursor_, &val));
  }

  --group_remaining_;
  ++non_null_read_;

  if (non_null_read_ == non_null_count_ && !value_cursor_.empty()) [[unlikely]] {
    return Status::Corruption(
        "Trailing unconsumed bytes after RLE payload completion");
  }
  return val;
}

Result<std::optional<int64_t>> RleDecoder::Next() noexcept {
  if (rows_read_ >= num_rows_) [[unlikely]] {
    return Status::EndOfFile("RleDecoder::Next reached end of block");
  }
  const std::size_t cur_row = rows_read_;
  if (IsNullAtUnchecked(cur_row)) {
    ++rows_read_;
    return std::optional<int64_t>{std::nullopt};
  }
  AETHER_ASSIGN_OR_RETURN(const int64_t val, NextNonNullValue());
  ++rows_read_;
  return std::optional<int64_t>{val};
}

Status RleDecoder::DecodeAll(std::vector<int64_t>* out_values,
                             std::vector<bool>* out_null_bitmap) noexcept {
  if (out_values == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null out_values passed to RleDecoder::DecodeAll");
  }

  ResetCursor();

  std::vector<int64_t> vals;
  std::vector<bool> nulls;
  try {
    vals.assign(num_rows_, 0LL);
    if (out_null_bitmap != nullptr) {
      nulls.assign(num_rows_, false);
    }
  } catch (...) {
    return Status::OutOfMemory("RleDecoder::DecodeAll allocation failed");
  }

  if (!has_nulls_) {
    std::size_t dst_idx = 0U;
    while (dst_idx < num_rows_) {
      uint64_t group_hdr = 0ULL;
      AETHER_RETURN_IF_ERROR(varint::GetVarint64(&value_cursor_, &group_hdr));
      const uint64_t count64 = group_hdr >> 1U;
      const std::size_t rem = num_rows_ - dst_idx;
      if (count64 == 0ULL || count64 > static_cast<uint64_t>(rem)) [[unlikely]] {
        return Status::Corruption("Corrupt RLE group count in RleDecoder");
      }
      const auto count = static_cast<std::size_t>(count64);
      if ((group_hdr & 1ULL) == 0ULL) {
        int64_t rle_val = 0LL;
        AETHER_RETURN_IF_ERROR(
            varint::GetSignedVarint64(&value_cursor_, &rle_val));
        std::fill_n(vals.data() + dst_idx, count, rle_val);
        dst_idx += count;
      } else {
        for (std::size_t i = 0U; i < count; ++i) {
          AETHER_RETURN_IF_ERROR(
              varint::GetSignedVarint64(&value_cursor_, &vals[dst_idx++]));
        }
      }
    }
    if (!value_cursor_.empty()) [[unlikely]] {
      return Status::Corruption(
          "Trailing unconsumed bytes in RleDecoder::DecodeAll");
    }
    rows_read_ = num_rows_;
    non_null_read_ = non_null_count_;
  } else {
    for (uint32_t r = 0U; r < num_rows_; ++r) {
      if (IsNullAtUnchecked(r)) {
        if (out_null_bitmap != nullptr) {
          nulls[r] = true;
        }
        ++rows_read_;
      } else {
        AETHER_ASSIGN_OR_RETURN(vals[r], NextNonNullValue());
        ++rows_read_;
      }
    }
  }

  out_values->swap(vals);
  if (out_null_bitmap != nullptr) {
    out_null_bitmap->swap(nulls);
  }
  return Status::Ok();
}

Status RleCodec::Encode(std::span<const int64_t> values,
                        ByteBuffer* out,
                        const std::vector<bool>* null_bitmap) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("Null ByteBuffer passed to RleCodec::Encode");
  }
  if (values.size() > kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "RleCodec::Encode input exceeds kMaxCodecBlockValues (16M)");
  }
  if (null_bitmap != nullptr && null_bitmap->size() != values.size())
      [[unlikely]] {
    return Status::InvalidArgument(
        "RleCodec::Encode null_bitmap size mismatches values size");
  }

  RleEncoder encoder;
  if (null_bitmap == nullptr) {
    for (const int64_t v : values) {
      AETHER_RETURN_IF_ERROR(encoder.TryAdd(v));
    }
  } else {
    for (std::size_t i = 0U; i < values.size(); ++i) {
      if ((*null_bitmap)[i]) {
        AETHER_RETURN_IF_ERROR(encoder.TryAddNull());
      } else {
        AETHER_RETURN_IF_ERROR(encoder.TryAdd(values[i]));
      }
    }
  }
  return encoder.Finish(out);
}

Result<ByteBuffer> RleCodec::Encode(
    std::span<const int64_t> values,
    const std::vector<bool>* null_bitmap) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(Encode(values, &out, null_bitmap));
  return out;
}

Status RleCodec::Decode(Slice encoded,
                        std::vector<int64_t>* out_values,
                        std::vector<bool>* out_null_bitmap) noexcept {
  AETHER_ASSIGN_OR_RETURN(RleDecoder decoder, RleDecoder::Open(encoded));
  return decoder.DecodeAll(out_values, out_null_bitmap);
}

Status RleCodec::EncodeUInt64(std::span<const uint64_t> values,
                              ByteBuffer* out,
                              const std::vector<bool>* null_bitmap) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to RleCodec::EncodeUInt64");
  }
  if (values.size() > kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "RleCodec::EncodeUInt64 input exceeds kMaxCodecBlockValues (16M)");
  }
  if (null_bitmap != nullptr && null_bitmap->size() != values.size())
      [[unlikely]] {
    return Status::InvalidArgument(
        "RleCodec::EncodeUInt64 null_bitmap size mismatches values size");
  }

  RleEncoder encoder;
  if (null_bitmap == nullptr) {
    for (const uint64_t u : values) {
      AETHER_RETURN_IF_ERROR(encoder.TryAdd(static_cast<int64_t>(u)));
    }
  } else {
    for (std::size_t i = 0U; i < values.size(); ++i) {
      if ((*null_bitmap)[i]) {
        AETHER_RETURN_IF_ERROR(encoder.TryAddNull());
      } else {
        AETHER_RETURN_IF_ERROR(encoder.TryAdd(static_cast<int64_t>(values[i])));
      }
    }
  }
  return encoder.Finish(out);
}

Status RleCodec::DecodeUInt64(Slice encoded,
                              std::vector<uint64_t>* out_values,
                              std::vector<bool>* out_null_bitmap) noexcept {
  if (out_values == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null out_values passed to RleCodec::DecodeUInt64");
  }
  std::vector<int64_t> signed_vals;
  AETHER_RETURN_IF_ERROR(Decode(encoded, &signed_vals, out_null_bitmap));

  std::vector<uint64_t> converted;
  try {
    converted.resize(signed_vals.size());
  } catch (...) {
    return Status::OutOfMemory("RleCodec::DecodeUInt64 allocation failed");
  }
  for (std::size_t i = 0U; i < signed_vals.size(); ++i) {
    converted[i] = static_cast<uint64_t>(signed_vals[i]);
  }
  out_values->swap(converted);
  return Status::Ok();
}

// =============================================================================
// DeltaVarintEncoder Implementation
// =============================================================================

void DeltaVarintEncoder::Reset() noexcept {
  non_null_values_.clear();
  null_bitmap_bytes_.clear();
  num_rows_ = 0U;
  has_nulls_ = false;
}

Status DeltaVarintEncoder::Reserve(std::size_t row_capacity) noexcept {
  const std::size_t clamped = std::min(row_capacity, kMaxCodecBlockValues);
  try {
    non_null_values_.reserve(clamped);
    if (has_nulls_) {
      null_bitmap_bytes_.reserve(NullBitmapByteCount(clamped));
    }
  } catch (...) {
    return Status::OutOfMemory("DeltaVarintEncoder::Reserve out of memory");
  }
  return Status::Ok();
}

Status DeltaVarintEncoder::AppendNullBit(bool is_null) noexcept {
  if (!has_nulls_ && !is_null) [[likely]] {
    return Status::Ok();
  }
  const std::size_t req_bytes = NullBitmapByteCount(num_rows_ + 1U);
  try {
    if (!has_nulls_) {
      null_bitmap_bytes_.assign(req_bytes, 0U);
      has_nulls_ = true;
    } else if (null_bitmap_bytes_.size() < req_bytes) {
      if (null_bitmap_bytes_.size() == null_bitmap_bytes_.capacity()) {
        null_bitmap_bytes_.reserve(
            std::max<std::size_t>(16U, null_bitmap_bytes_.capacity() * 2U));
      }
      null_bitmap_bytes_.resize(req_bytes, 0U);
    }
  } catch (...) {
    return Status::OutOfMemory(
        "DeltaVarintEncoder failed to grow null bitmap");
  }

  if (is_null) {
    null_bitmap_bytes_[num_rows_ >> 3U] |=
        static_cast<uint8_t>(1U << (num_rows_ & 7U));
  }
  return Status::Ok();
}

Status DeltaVarintEncoder::TryAdd(int64_t value) noexcept {
  if (num_rows_ >= kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "DeltaVarintEncoder exceeded kMaxCodecBlockValues (16M rows)");
  }
  try {
    if (non_null_values_.size() == non_null_values_.capacity()) {
      non_null_values_.reserve(
          std::max<std::size_t>(64U, non_null_values_.capacity() * 2U));
    }
  } catch (...) {
    return Status::OutOfMemory("DeltaVarintEncoder failed to grow value buffer");
  }

  AETHER_RETURN_IF_ERROR(AppendNullBit(/*is_null=*/false));
  non_null_values_.push_back(value);
  ++num_rows_;
  return Status::Ok();
}

void DeltaVarintEncoder::Add(int64_t value) {
  if (!TryAdd(value).ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status DeltaVarintEncoder::TryAddNull() noexcept {
  if (num_rows_ >= kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "DeltaVarintEncoder exceeded kMaxCodecBlockValues (16M rows)");
  }
  AETHER_RETURN_IF_ERROR(AppendNullBit(/*is_null=*/true));
  ++num_rows_;
  return Status::Ok();
}

void DeltaVarintEncoder::AddNull() {
  if (!TryAddNull().ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status DeltaVarintEncoder::TryAddOptional(std::optional<int64_t> value) noexcept {
  return value.has_value() ? TryAdd(*value) : TryAddNull();
}

void DeltaVarintEncoder::AddOptional(std::optional<int64_t> value) {
  if (value.has_value()) {
    Add(*value);
  } else {
    AddNull();
  }
}

Status DeltaVarintEncoder::Finish(ByteBuffer* out) const noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to DeltaVarintEncoder::Finish");
  }

  ByteBuffer payload;
  bool constant_stride = false;
  AETHER_RETURN_IF_ERROR(
      EncodeDeltaPayload(non_null_values_, &constant_stride, &payload));

  uint8_t flags = 0U;
  std::size_t bmap_len = 0U;
  if (has_nulls_ && num_rows_ > 0U) {
    flags |= kCodecFlagHasNulls;
    bmap_len = NullBitmapByteCount(num_rows_);
  }
  if (constant_stride) {
    flags |= kDeltaFlagConstantStride;
  }

  ByteBuffer staged;
  AETHER_RETURN_IF_ERROR(staged.TryReserve(
      kRleDeltaHeaderBytes + bmap_len + payload.size() + kRleDeltaTrailerBytes));

  const Slice bmap_slice =
      (bmap_len > 0U) ? Slice(null_bitmap_bytes_.data(), bmap_len) : Slice{};
  AETHER_RETURN_IF_ERROR(EmitBlockHeaderAndNullBitmap(
      kDeltaCodecMagic,
      flags,
      static_cast<uint32_t>(num_rows_),
      bmap_slice,
      &staged));

  if (!payload.empty()) {
    AETHER_RETURN_IF_ERROR(staged.TryAppend(payload.AsSlice()));
  }
  AETHER_RETURN_IF_ERROR(SealBlockWithCrc32c(&staged));
  *out = std::move(staged);
  return Status::Ok();
}

Result<ByteBuffer> DeltaVarintEncoder::Finish() const noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(Finish(&out));
  return out;
}

// =============================================================================
// DeltaVarintDecoder & DeltaVarintCodec Implementation
// =============================================================================

Result<DeltaVarintDecoder> DeltaVarintDecoder::Open(Slice encoded) noexcept {
  constexpr uint8_t kAllowedFlags =
      kCodecFlagHasNulls | kDeltaFlagConstantStride;
  AETHER_ASSIGN_OR_RETURN(
      const ParsedBlockEnvelope env,
      ParseAndVerifyEnvelope(encoded, kDeltaCodecMagic, kAllowedFlags));

  DeltaVarintDecoder dec;
  dec.null_bitmap_slice_ = env.null_bitmap;
  dec.num_rows_ = env.num_rows;
  dec.non_null_count_ = env.non_null_count;
  dec.has_nulls_ = (env.flags & kCodecFlagHasNulls) != 0U;
  dec.is_constant_stride_ = (env.flags & kDeltaFlagConstantStride) != 0U;

  Slice cursor = env.payload;
  if (dec.non_null_count_ == 0U) {
    if (dec.is_constant_stride_ || !cursor.empty()) [[unlikely]] {
      return Status::Corruption(
          "DeltaVarintDecoder empty/all-NULL block has non-empty payload or stride flag");
    }
    return dec;
  }

  AETHER_RETURN_IF_ERROR(varint::GetSignedVarint64(&cursor, &dec.base_value_));
  dec.prev_value_ = dec.base_value_;

  if (dec.non_null_count_ == 1U) {
    if (dec.is_constant_stride_ || !cursor.empty()) [[unlikely]] {
      return Status::Corruption(
          "DeltaVarintDecoder single-value block has trailing payload or stride flag");
    }
    return dec;
  }

  if (dec.is_constant_stride_) {
    AETHER_RETURN_IF_ERROR(
        varint::GetSignedVarint64(&cursor, &dec.constant_stride_));
    if (!cursor.empty()) [[unlikely]] {
      return Status::Corruption(
          "DeltaVarintDecoder constant-stride block has trailing bytes");
    }
    return dec;
  }

  if (cursor.empty()) [[unlikely]] {
    return Status::Corruption(
        "Truncated miniblock payload in DeltaVarintDecoder");
  }

  dec.payload_base_ = cursor;
  dec.value_cursor_ = cursor;
  return dec;
}

void DeltaVarintDecoder::ResetCursor() noexcept {
  value_cursor_ = payload_base_;
  rows_read_ = 0U;
  non_null_read_ = 0U;
  prev_value_ = base_value_;
  miniblock_pos_ = 0U;
  miniblock_len_ = 0U;
}

bool DeltaVarintDecoder::IsNullAtUnchecked(std::size_t row_idx) const noexcept {
  if (!has_nulls_) {
    return false;
  }
  return (null_bitmap_slice_[row_idx >> 3U] &
          static_cast<uint8_t>(1U << (row_idx & 7U))) != 0U;
}

Status DeltaVarintDecoder::DecodeNextMiniBlock() noexcept {
  const std::size_t rem_deltas = non_null_count_ - non_null_read_;
  const std::size_t mb_count =
      std::min<std::size_t>(kDeltaMiniBlockSize, rem_deltas);

  if (value_cursor_.empty()) [[unlikely]] {
    return Status::Corruption("Truncated miniblock tag in ADLT payload");
  }
  const uint8_t tag = value_cursor_[0];
  value_cursor_.RemovePrefix(1U);

  if (tag == 0U) {
    int64_t min_mod = 0LL;
    AETHER_RETURN_IF_ERROR(varint::GetSignedVarint64(&value_cursor_, &min_mod));
    int64_t cur = prev_value_;
    for (std::size_t j = 0U; j < mb_count; ++j) {
      cur = ApplyModularDelta(cur, min_mod, 0ULL);
      miniblock_buf_[j] = cur;
    }
    prev_value_ = cur;
  } else if (tag <= 64U) {
    int64_t min_mod = 0LL;
    AETHER_RETURN_IF_ERROR(varint::GetSignedVarint64(&value_cursor_, &min_mod));
    const uint64_t total_bits = static_cast<uint64_t>(mb_count) * tag;
    const auto packed_bytes = static_cast<std::size_t>((total_bits + 7ULL) >> 3ULL);
    if (value_cursor_.size() < packed_bytes) [[unlikely]] {
      return Status::Corruption(
          "Truncated bit-packed residual miniblock in ADLT payload");
    }

    const auto tail_used_bits = static_cast<uint32_t>(total_bits & 7ULL);
    if (tail_used_bits != 0U) {
      const auto pad_mask =
          static_cast<uint8_t>((1U << (8U - tail_used_bits)) - 1U);
      if ((value_cursor_[packed_bytes - 1U] & pad_mask) != 0U) [[unlikely]] {
        return Status::Corruption(
            "Non-zero trailing padding bits in ADLT bit-packed miniblock");
      }
    }

    BitReader reader(Slice(value_cursor_.data(), packed_bytes),
                     static_cast<std::size_t>(total_bits));
    int64_t cur = prev_value_;
    for (std::size_t j = 0U; j < mb_count; ++j) {
      AETHER_ASSIGN_OR_RETURN(const uint64_t res, reader.ReadBits(tag));
      cur = ApplyModularDelta(cur, min_mod, res);
      miniblock_buf_[j] = cur;
    }
    value_cursor_.RemovePrefix(packed_bytes);
    prev_value_ = cur;
  } else if (tag == kDeltaVarintFallbackTag) {
    int64_t cur = prev_value_;
    for (std::size_t j = 0U; j < mb_count; ++j) {
      int64_t d = 0LL;
      AETHER_RETURN_IF_ERROR(varint::GetSignedVarint64(&value_cursor_, &d));
      cur = ApplyModularDelta(cur, d, 0ULL);
      miniblock_buf_[j] = cur;
    }
    prev_value_ = cur;
  } else [[unlikely]] {
    return Status::Corruption("Invalid miniblock tag in ADLT payload");
  }

  if (rem_deltas == mb_count && !value_cursor_.empty()) [[unlikely]] {
    return Status::Corruption(
        "Trailing unconsumed bytes after final ADLT miniblock");
  }

  miniblock_pos_ = 0U;
  miniblock_len_ = static_cast<uint8_t>(mb_count);
  return Status::Ok();
}

Result<std::optional<int64_t>> DeltaVarintDecoder::Next() noexcept {
  if (rows_read_ >= num_rows_) [[unlikely]] {
    return Status::EndOfFile("DeltaVarintDecoder::Next reached end of block");
  }

  if (IsNullAtUnchecked(rows_read_)) {
    ++rows_read_;
    return std::optional<int64_t>{std::nullopt};
  }

  int64_t out_val = 0LL;
  if (non_null_read_ == 0U) {
    out_val = base_value_;
    prev_value_ = base_value_;
  } else if (is_constant_stride_) {
    prev_value_ = ApplyModularDelta(prev_value_, constant_stride_, 0ULL);
    out_val = prev_value_;
  } else {
    if (miniblock_pos_ >= miniblock_len_) {
      AETHER_RETURN_IF_ERROR(DecodeNextMiniBlock());
    }
    out_val = miniblock_buf_[miniblock_pos_++];
  }

  ++non_null_read_;
  ++rows_read_;
  return std::optional<int64_t>{out_val};
}

Status DeltaVarintDecoder::DecodeAll(
    std::vector<int64_t>* out_values,
    std::vector<bool>* out_null_bitmap) noexcept {
  if (out_values == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null out_values passed to DeltaVarintDecoder::DecodeAll");
  }

  ResetCursor();

  std::vector<int64_t> vals;
  std::vector<bool> nulls;
  try {
    vals.assign(num_rows_, 0LL);
    if (out_null_bitmap != nullptr) {
      nulls.assign(num_rows_, false);
    }
  } catch (...) {
    return Status::OutOfMemory(
        "DeltaVarintDecoder::DecodeAll allocation failed");
  }

  if (non_null_count_ == 0U) {
    if (has_nulls_ && out_null_bitmap != nullptr) {
      nulls.assign(num_rows_, true);
    }
    rows_read_ = num_rows_;
    out_values->swap(vals);
    if (out_null_bitmap != nullptr) {
      out_null_bitmap->swap(nulls);
    }
    return Status::Ok();
  }

  if (!has_nulls_) {
    vals[0] = base_value_;
    if (is_constant_stride_) {
      int64_t cur = base_value_;
      for (uint32_t i = 1U; i < num_rows_; ++i) {
        cur = ApplyModularDelta(cur, constant_stride_, 0ULL);
        vals[i] = cur;
      }
      prev_value_ = cur;
    } else {
      std::size_t dst_idx = 1U;
      while (dst_idx < num_rows_) {
        non_null_read_ = static_cast<uint32_t>(dst_idx);
        AETHER_RETURN_IF_ERROR(DecodeNextMiniBlock());
        std::memcpy(vals.data() + dst_idx,
                    miniblock_buf_.data(),
                    static_cast<std::size_t>(miniblock_len_) * sizeof(int64_t));
        dst_idx += miniblock_len_;
      }
      miniblock_pos_ = miniblock_len_;
    }
    rows_read_ = num_rows_;
    non_null_read_ = non_null_count_;
  } else {
    for (uint32_t r = 0U; r < num_rows_; ++r) {
      AETHER_ASSIGN_OR_RETURN(const std::optional<int64_t> item, Next());
      if (item.has_value()) {
        vals[r] = *item;
      } else if (out_null_bitmap != nullptr) {
        nulls[r] = true;
      }
    }
  }

  out_values->swap(vals);
  if (out_null_bitmap != nullptr) {
    out_null_bitmap->swap(nulls);
  }
  return Status::Ok();
}

Status DeltaVarintCodec::Encode(std::span<const int64_t> values,
                                ByteBuffer* out,
                                const std::vector<bool>* null_bitmap) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to DeltaVarintCodec::Encode");
  }
  if (values.size() > kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "DeltaVarintCodec::Encode input exceeds kMaxCodecBlockValues (16M)");
  }

  std::vector<uint8_t> packed_nulls;
  std::size_t null_count = 0U;
  AETHER_RETURN_IF_ERROR(BuildCompactNullBitmap(
      null_bitmap, values.size(), &packed_nulls, &null_count));

  ByteBuffer payload;
  bool constant_stride = false;

  if (null_count == 0U) {
    // Zero-copy direct span path when no NULLs exist.
    AETHER_RETURN_IF_ERROR(
        EncodeDeltaPayload(values, &constant_stride, &payload));
  } else {
    std::vector<int64_t> dense_non_null;
    try {
      dense_non_null.reserve(values.size() - null_count);
    } catch (...) {
      return Status::OutOfMemory(
          "DeltaVarintCodec::Encode failed to allocate non-null staging vector");
    }
    for (std::size_t i = 0U; i < values.size(); ++i) {
      if (!(*null_bitmap)[i]) {
        dense_non_null.push_back(values[i]);
      }
    }
    AETHER_RETURN_IF_ERROR(
        EncodeDeltaPayload(dense_non_null, &constant_stride, &payload));
  }

  uint8_t flags = 0U;
  if (!packed_nulls.empty()) {
    flags |= kCodecFlagHasNulls;
  }
  if (constant_stride) {
    flags |= kDeltaFlagConstantStride;
  }

  ByteBuffer staged;
  AETHER_RETURN_IF_ERROR(staged.TryReserve(
      kRleDeltaHeaderBytes + packed_nulls.size() + payload.size() +
      kRleDeltaTrailerBytes));

  AETHER_RETURN_IF_ERROR(EmitBlockHeaderAndNullBitmap(
      kDeltaCodecMagic,
      flags,
      static_cast<uint32_t>(values.size()),
      Slice(packed_nulls.data(), packed_nulls.size()),
      &staged));

  if (!payload.empty()) {
    AETHER_RETURN_IF_ERROR(staged.TryAppend(payload.AsSlice()));
  }
  AETHER_RETURN_IF_ERROR(SealBlockWithCrc32c(&staged));
  *out = std::move(staged);
  return Status::Ok();
}

Result<ByteBuffer> DeltaVarintCodec::Encode(
    std::span<const int64_t> values,
    const std::vector<bool>* null_bitmap) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(Encode(values, &out, null_bitmap));
  return out;
}

Status DeltaVarintCodec::Decode(Slice encoded,
                                std::vector<int64_t>* out_values,
                                std::vector<bool>* out_null_bitmap) noexcept {
  AETHER_ASSIGN_OR_RETURN(DeltaVarintDecoder decoder,
                          DeltaVarintDecoder::Open(encoded));
  return decoder.DecodeAll(out_values, out_null_bitmap);
}

Status DeltaVarintCodec::EncodeUInt64(
    std::span<const uint64_t> values,
    ByteBuffer* out,
    const std::vector<bool>* null_bitmap) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to DeltaVarintCodec::EncodeUInt64");
  }
  if (values.size() > kMaxCodecBlockValues) [[unlikely]] {
    return Status::OutOfRange(
        "DeltaVarintCodec::EncodeUInt64 input exceeds kMaxCodecBlockValues (16M)");
  }
  if (null_bitmap != nullptr && null_bitmap->size() != values.size())
      [[unlikely]] {
    return Status::InvalidArgument(
        "DeltaVarintCodec::EncodeUInt64 null_bitmap size mismatches values size");
  }

  DeltaVarintEncoder encoder;
  AETHER_RETURN_IF_ERROR(encoder.Reserve(values.size()));
  if (null_bitmap == nullptr) {
    for (const uint64_t u : values) {
      AETHER_RETURN_IF_ERROR(encoder.TryAdd(static_cast<int64_t>(u)));
    }
  } else {
    for (std::size_t i = 0U; i < values.size(); ++i) {
      if ((*null_bitmap)[i]) {
        AETHER_RETURN_IF_ERROR(encoder.TryAddNull());
      } else {
        AETHER_RETURN_IF_ERROR(encoder.TryAdd(static_cast<int64_t>(values[i])));
      }
    }
  }
  return encoder.Finish(out);
}

Status DeltaVarintCodec::DecodeUInt64(
    Slice encoded,
    std::vector<uint64_t>* out_values,
    std::vector<bool>* out_null_bitmap) noexcept {
  if (out_values == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null out_values passed to DeltaVarintCodec::DecodeUInt64");
  }
  std::vector<int64_t> signed_vals;
  AETHER_RETURN_IF_ERROR(Decode(encoded, &signed_vals, out_null_bitmap));

  std::vector<uint64_t> converted;
  try {
    converted.resize(signed_vals.size());
  } catch (...) {
    return Status::OutOfMemory(
        "DeltaVarintCodec::DecodeUInt64 allocation failed");
  }
  for (std::size_t i = 0U; i < signed_vals.size(); ++i) {
    converted[i] = static_cast<uint64_t>(signed_vals[i]);
  }
  out_values->swap(converted);
  return Status::Ok();
}

}  // namespace aether::common
