#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

// Binary Format Constants for "ARLE" (Hybrid RLE) & "ADLT" (Delta-Varint/FoR)
inline constexpr char kRleCodecMagic[4] = {'A', 'R', 'L', 'E'};
inline constexpr char kDeltaCodecMagic[4] = {'A', 'D', 'L', 'T'};
inline constexpr uint8_t kRleDeltaCodecVersion = 1U;

inline constexpr std::size_t kRleDeltaHeaderBytes = 12U;
inline constexpr std::size_t kRleDeltaTrailerBytes = 4U;
inline constexpr std::size_t kRleDeltaMinBlockBytes =
    kRleDeltaHeaderBytes + kRleDeltaTrailerBytes;

inline constexpr uint8_t kCodecFlagHasNulls = 0x01U;
inline constexpr uint8_t kDeltaFlagConstantStride = 0x02U;

inline constexpr std::size_t kRleMinRunLength = 4U;
inline constexpr std::size_t kRleMaxLiteralGroupSize = 128U;
inline constexpr std::size_t kDeltaMiniBlockSize = 128U;
inline constexpr std::size_t kMaxCodecBlockValues = 16U * 1024U * 1024U;

// =============================================================================
// Streaming Hybrid Run-Length + Literal-Group Encoder & Decoder ("ARLE")
// =============================================================================

class RleEncoder final {
 public:
  RleEncoder() noexcept = default;
  RleEncoder(const RleEncoder&) = delete;
  RleEncoder& operator=(const RleEncoder&) = delete;
  RleEncoder(RleEncoder&&) noexcept = default;
  RleEncoder& operator=(RleEncoder&&) noexcept = default;
  ~RleEncoder() noexcept = default;

  void Reset() noexcept;

  void Add(int64_t value);
  [[nodiscard]] Status TryAdd(int64_t value) noexcept;

  void AddNull();
  [[nodiscard]] Status TryAddNull() noexcept;

  void AddOptional(std::optional<int64_t> value);
  [[nodiscard]] Status TryAddOptional(std::optional<int64_t> value) noexcept;

  [[nodiscard]] constexpr std::size_t NumRows() const noexcept {
    return num_rows_;
  }
  [[nodiscard]] constexpr std::size_t NonNullCount() const noexcept {
    return non_null_count_;
  }
  [[nodiscard]] constexpr bool HasNulls() const noexcept { return has_nulls_; }

  [[nodiscard]] Status Finish(ByteBuffer* out) const noexcept;
  [[nodiscard]] Result<ByteBuffer> Finish() const noexcept;

 private:
  [[nodiscard]] Status AppendNullBit(bool is_null) noexcept;

  ByteBuffer payload_buf_{};
  std::vector<uint8_t> null_bitmap_bytes_{};
  std::array<int64_t, kRleMaxLiteralGroupSize> lit_buf_{};
  std::size_t lit_count_{0U};
  int64_t run_val_{0LL};
  std::size_t run_len_{0U};
  std::size_t num_rows_{0U};
  std::size_t non_null_count_{0U};
  bool has_nulls_{false};
};

class RleDecoder final {
 public:
  RleDecoder() noexcept = default;
  RleDecoder(const RleDecoder&) = default;
  RleDecoder& operator=(const RleDecoder&) = default;
  RleDecoder(RleDecoder&&) noexcept = default;
  RleDecoder& operator=(RleDecoder&&) noexcept = default;
  ~RleDecoder() noexcept = default;

  [[nodiscard]] static Result<RleDecoder> Open(Slice encoded) noexcept;

  void ResetCursor() noexcept;

  [[nodiscard]] constexpr bool HasNext() const noexcept {
    return rows_read_ < num_rows_;
  }
  [[nodiscard]] constexpr std::size_t NumRows() const noexcept {
    return num_rows_;
  }
  [[nodiscard]] constexpr std::size_t RowsRead() const noexcept {
    return rows_read_;
  }
  [[nodiscard]] constexpr std::size_t RemainingRows() const noexcept {
    return num_rows_ - rows_read_;
  }
  [[nodiscard]] constexpr std::size_t NonNullCount() const noexcept {
    return non_null_count_;
  }
  [[nodiscard]] constexpr bool HasNulls() const noexcept { return has_nulls_; }

  [[nodiscard]] Result<std::optional<int64_t>> Next() noexcept;

  [[nodiscard]] Status DecodeAll(
      std::vector<int64_t>* out_values,
      std::vector<bool>* out_null_bitmap = nullptr) noexcept;

 private:
  [[nodiscard]] bool IsNullAtUnchecked(std::size_t row_idx) const noexcept;
  [[nodiscard]] Result<int64_t> NextNonNullValue() noexcept;

  Slice null_bitmap_slice_{};
  Slice payload_base_{};
  Slice value_cursor_{};
  uint32_t num_rows_{0U};
  uint32_t non_null_count_{0U};
  uint32_t rows_read_{0U};
  uint32_t non_null_read_{0U};
  std::size_t group_remaining_{0U};
  int64_t active_rle_value_{0LL};
  bool active_group_is_rle_{false};
  bool has_nulls_{false};
};

class RleCodec final {
 public:
  RleCodec() = delete;

  [[nodiscard]] static Status Encode(
      std::span<const int64_t> values,
      ByteBuffer* out,
      const std::vector<bool>* null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Result<ByteBuffer> Encode(
      std::span<const int64_t> values,
      const std::vector<bool>* null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Status Decode(
      Slice encoded,
      std::vector<int64_t>* out_values,
      std::vector<bool>* out_null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Status EncodeUInt64(
      std::span<const uint64_t> values,
      ByteBuffer* out,
      const std::vector<bool>* null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Status DecodeUInt64(
      Slice encoded,
      std::vector<uint64_t>* out_values,
      std::vector<bool>* out_null_bitmap = nullptr) noexcept;
};

// =============================================================================
// Overflow-Safe Frame-of-Reference / Delta-Varint Codec ("ADLT")
// =============================================================================

class DeltaVarintEncoder final {
 public:
  DeltaVarintEncoder() noexcept = default;
  DeltaVarintEncoder(const DeltaVarintEncoder&) = delete;
  DeltaVarintEncoder& operator=(const DeltaVarintEncoder&) = delete;
  DeltaVarintEncoder(DeltaVarintEncoder&&) noexcept = default;
  DeltaVarintEncoder& operator=(DeltaVarintEncoder&&) noexcept = default;
  ~DeltaVarintEncoder() noexcept = default;

  void Reset() noexcept;
  [[nodiscard]] Status Reserve(std::size_t row_capacity) noexcept;

  void Add(int64_t value);
  [[nodiscard]] Status TryAdd(int64_t value) noexcept;

  void AddNull();
  [[nodiscard]] Status TryAddNull() noexcept;

  void AddOptional(std::optional<int64_t> value);
  [[nodiscard]] Status TryAddOptional(std::optional<int64_t> value) noexcept;

  [[nodiscard]] std::size_t NumRows() const noexcept { return num_rows_; }
  [[nodiscard]] std::size_t NonNullCount() const noexcept {
    return non_null_values_.size();
  }
  [[nodiscard]] constexpr bool HasNulls() const noexcept { return has_nulls_; }

  [[nodiscard]] Status Finish(ByteBuffer* out) const noexcept;
  [[nodiscard]] Result<ByteBuffer> Finish() const noexcept;

 private:
  [[nodiscard]] Status AppendNullBit(bool is_null) noexcept;

  std::vector<int64_t> non_null_values_{};
  std::vector<uint8_t> null_bitmap_bytes_{};
  std::size_t num_rows_{0U};
  bool has_nulls_{false};
};

class DeltaVarintDecoder final {
 public:
  DeltaVarintDecoder() noexcept = default;
  DeltaVarintDecoder(const DeltaVarintDecoder&) = default;
  DeltaVarintDecoder& operator=(const DeltaVarintDecoder&) = default;
  DeltaVarintDecoder(DeltaVarintDecoder&&) noexcept = default;
  DeltaVarintDecoder& operator=(DeltaVarintDecoder&&) noexcept = default;
  ~DeltaVarintDecoder() noexcept = default;

  [[nodiscard]] static Result<DeltaVarintDecoder> Open(Slice encoded) noexcept;

  void ResetCursor() noexcept;

  [[nodiscard]] constexpr bool HasNext() const noexcept {
    return rows_read_ < num_rows_;
  }
  [[nodiscard]] constexpr std::size_t NumRows() const noexcept {
    return num_rows_;
  }
  [[nodiscard]] constexpr std::size_t RowsRead() const noexcept {
    return rows_read_;
  }
  [[nodiscard]] constexpr std::size_t RemainingRows() const noexcept {
    return num_rows_ - rows_read_;
  }
  [[nodiscard]] constexpr std::size_t NonNullCount() const noexcept {
    return non_null_count_;
  }
  [[nodiscard]] constexpr bool HasNulls() const noexcept { return has_nulls_; }
  [[nodiscard]] constexpr bool IsConstantStride() const noexcept {
    return is_constant_stride_;
  }

  [[nodiscard]] Result<std::optional<int64_t>> Next() noexcept;

  [[nodiscard]] Status DecodeAll(
      std::vector<int64_t>* out_values,
      std::vector<bool>* out_null_bitmap = nullptr) noexcept;

 private:
  [[nodiscard]] bool IsNullAtUnchecked(std::size_t row_idx) const noexcept;
  [[nodiscard]] Status DecodeNextMiniBlock() noexcept;

  Slice null_bitmap_slice_{};
  Slice payload_base_{};
  Slice value_cursor_{};
  std::array<int64_t, kDeltaMiniBlockSize> miniblock_buf_{};
  uint32_t num_rows_{0U};
  uint32_t non_null_count_{0U};
  uint32_t rows_read_{0U};
  uint32_t non_null_read_{0U};
  int64_t base_value_{0LL};
  int64_t constant_stride_{0LL};
  int64_t prev_value_{0LL};
  uint8_t miniblock_pos_{0U};
  uint8_t miniblock_len_{0U};
  bool has_nulls_{false};
  bool is_constant_stride_{false};
};

class DeltaVarintCodec final {
 public:
  DeltaVarintCodec() = delete;

  [[nodiscard]] static Status Encode(
      std::span<const int64_t> values,
      ByteBuffer* out,
      const std::vector<bool>* null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Result<ByteBuffer> Encode(
      std::span<const int64_t> values,
      const std::vector<bool>* null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Status Decode(
      Slice encoded,
      std::vector<int64_t>* out_values,
      std::vector<bool>* out_null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Status EncodeUInt64(
      std::span<const uint64_t> values,
      ByteBuffer* out,
      const std::vector<bool>* null_bitmap = nullptr) noexcept;

  [[nodiscard]] static Status DecodeUInt64(
      Slice encoded,
      std::vector<uint64_t>* out_values,
      std::vector<bool>* out_null_bitmap = nullptr) noexcept;
};

}  // namespace aether::common

namespace aether {

using common::DeltaVarintCodec;
using common::DeltaVarintDecoder;
using common::DeltaVarintEncoder;
using common::kCodecFlagHasNulls;
using common::kDeltaCodecMagic;
using common::kDeltaFlagConstantStride;
using common::kDeltaMiniBlockSize;
using common::kMaxCodecBlockValues;
using common::kRleCodecMagic;
using common::kRleDeltaCodecVersion;
using common::kRleDeltaHeaderBytes;
using common::kRleDeltaMinBlockBytes;
using common::kRleDeltaTrailerBytes;
using common::kRleMaxLiteralGroupSize;
using common::kRleMinRunLength;
using common::RleCodec;
using common::RleDecoder;
using common::RleEncoder;

}  // namespace aether
