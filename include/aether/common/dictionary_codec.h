#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <vector>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

// Binary Format Constants for "ADIC" v1 Dictionary-Encoded Blocks
inline constexpr char kDictionaryMagic[4] = {'A', 'D', 'I', 'C'};
inline constexpr uint8_t kDictionaryFormatVersion = 1U;
inline constexpr std::size_t kDictionaryHeaderBytes = 16U;
inline constexpr std::size_t kDictionaryTrailerBytes = 4U;
inline constexpr std::size_t kDictionaryMinBlockBytes =
    kDictionaryHeaderBytes + kDictionaryTrailerBytes;

inline constexpr uint8_t kDictFlagHasNulls = 0x01U;
inline constexpr uint8_t kDictFlagRawFallback = 0x02U;
inline constexpr uint8_t kDictKnownFlagsMask =
    kDictFlagHasNulls | kDictFlagRawFallback;

inline constexpr std::size_t kMaxDictionaryRows =
    static_cast<std::size_t>(std::numeric_limits<uint32_t>::max());

// Exact bit-width in [0..32] required to address `dict_size` unique entries:
//   dict_size <= 1 -> 0 bits (constant / empty column)
//   dict_size >= 2 -> ceil(log2(dict_size)) == std::bit_width(dict_size - 1)
[[nodiscard]] constexpr uint8_t ComputeDictionaryBitWidth(
    std::size_t dict_size) noexcept {
  if (dict_size <= 1U) {
    return 0U;
  }
  const uint32_t max_code = static_cast<uint32_t>(
      (dict_size - 1U) > std::numeric_limits<uint32_t>::max()
          ? std::numeric_limits<uint32_t>::max()
          : (dict_size - 1U));
  return static_cast<uint8_t>(std::bit_width(max_code));
}

struct DictionaryEncoderOptions final {
  // When true, Finish() switches to compact length-prefixed kDictFlagRawFallback
  // layout if non-null row count >= raw_fallback_min_rows, cardinality ratio
  // exceeds raw_fallback_ratio, and raw fallback produces fewer bytes than
  // dictionary + bit-packed codes.
  bool enable_raw_fallback{false};
  double raw_fallback_ratio{0.85};
  std::size_t raw_fallback_min_rows{32U};
  std::size_t initial_row_capacity{0U};
};

class DictionaryEncoder final {
 public:
  DictionaryEncoder() noexcept = default;
  explicit DictionaryEncoder(const DictionaryEncoderOptions& options);

  DictionaryEncoder(const DictionaryEncoder&) = delete;
  DictionaryEncoder& operator=(const DictionaryEncoder&) = delete;
  DictionaryEncoder(DictionaryEncoder&&) noexcept = default;
  DictionaryEncoder& operator=(DictionaryEncoder&&) noexcept = default;
  ~DictionaryEncoder() noexcept = default;

  void Reset() noexcept;
  [[nodiscard]] Status ReserveRows(std::size_t row_capacity) noexcept;

  // Appends a non-null Slice value (note: empty Slice("") is a valid non-null
  // string distinct from AddNull()).
  void Add(Slice value);
  [[nodiscard]] Status TryAdd(Slice value) noexcept;

  // Appends a SQL NULL entry.
  void AddNull();
  [[nodiscard]] Status TryAddNull() noexcept;

  void AddOptional(std::optional<Slice> value);
  [[nodiscard]] Status TryAddOptional(std::optional<Slice> value) noexcept;

  [[nodiscard]] Status AddBatch(
      std::span<const std::optional<Slice>> values) noexcept;
  [[nodiscard]] Status AddBatch(std::span<const Slice> values) noexcept;

  // O(1) Telemetry & Exact Encoded Size Queries
  [[nodiscard]] constexpr std::size_t NumRows() const noexcept {
    return num_rows_;
  }
  [[nodiscard]] std::size_t NonNullCount() const noexcept {
    return non_null_codes_.size();
  }
  [[nodiscard]] std::size_t NullCount() const noexcept {
    return num_rows_ - non_null_codes_.size();
  }
  [[nodiscard]] std::size_t Cardinality() const noexcept {
    return dict_entries_.size();
  }
  [[nodiscard]] constexpr bool HasNulls() const noexcept { return has_nulls_; }
  [[nodiscard]] uint8_t BitWidth() const noexcept {
    return ComputeDictionaryBitWidth(dict_entries_.size());
  }

  [[nodiscard]] bool ShouldUseRawFallback() const noexcept;
  [[nodiscard]] std::size_t EstimatedDictionaryEncodedBytes() const noexcept;
  [[nodiscard]] std::size_t EstimatedRawFallbackBytes() const noexcept;
  [[nodiscard]] std::size_t EstimatedEncodedBytes() const noexcept;

  // Serializes the complete CRC32C-sealed "ADIC" v1 block into `out`.
  [[nodiscard]] Status Finish(ByteBuffer* out) const noexcept;
  [[nodiscard]] Result<ByteBuffer> Finish() const noexcept;

 private:
  static constexpr uint32_t kEmptyCode = std::numeric_limits<uint32_t>::max();

  struct DictEntryMeta final {
    std::size_t arena_offset{0U};
    std::size_t length{0U};
    std::size_t encoded_entry_bytes{0U};
  };

  struct HashSlot final {
    uint64_t hash{0ULL};
    uint32_t code{kEmptyCode};
    uint32_t psl{0U};
  };

  [[nodiscard]] Slice EntrySlice(const DictEntryMeta& meta) const noexcept {
    return Slice(dict_arena_.data() + meta.arena_offset, meta.length);
  }

  [[nodiscard]] bool LookupExistingCode(Slice value,
                                        uint64_t hash,
                                        uint32_t* out_code) const noexcept;
  [[nodiscard]] Status ReserveHashForOneMore() noexcept;
  void InsertHashSlotUnchecked(uint64_t hash, uint32_t code) noexcept;
  [[nodiscard]] Status EnsureValidityBitmapForNextRow(bool is_valid) noexcept;

  DictionaryEncoderOptions options_{};
  ByteBuffer dict_arena_{};
  std::vector<DictEntryMeta> dict_entries_{};
  std::vector<HashSlot> hash_slots_{};
  std::size_t hash_max_load_{0U};
  std::vector<uint32_t> non_null_codes_{};
  std::vector<uint8_t> validity_bitmap_{};
  std::size_t num_rows_{0U};
  std::size_t dict_payload_bytes_{0U};
  std::size_t raw_payload_bytes_{0U};
  bool has_nulls_{false};
};

class DictionaryDecoder final {
 public:
  DictionaryDecoder() noexcept = default;
  DictionaryDecoder(const DictionaryDecoder&) = default;
  DictionaryDecoder& operator=(const DictionaryDecoder&) = default;
  DictionaryDecoder(DictionaryDecoder&&) noexcept = default;
  DictionaryDecoder& operator=(DictionaryDecoder&&) noexcept = default;
  ~DictionaryDecoder() noexcept = default;

  // Validates magic, version, flags, CRC32C checksum, validity bitset,
  // dictionary/value varints, and code stream bounds.
  // All returned Slices borrow directly from `encoded_block` (zero copy).
  [[nodiscard]] static Result<DictionaryDecoder> Open(
      Slice encoded_block) noexcept;

  [[nodiscard]] constexpr std::size_t NumRows() const noexcept {
    return num_rows_;
  }
  [[nodiscard]] constexpr std::size_t NonNullCount() const noexcept {
    return non_null_count_;
  }
  [[nodiscard]] constexpr std::size_t NullCount() const noexcept {
    return num_rows_ - non_null_count_;
  }
  [[nodiscard]] constexpr std::size_t DictSize() const noexcept {
    return dict_size_;
  }
  [[nodiscard]] constexpr uint8_t BitWidth() const noexcept {
    return bit_width_;
  }
  [[nodiscard]] constexpr bool HasNulls() const noexcept { return has_nulls_; }
  [[nodiscard]] constexpr bool IsRawFallback() const noexcept {
    return is_raw_fallback_;
  }
  [[nodiscard]] constexpr bool IsConstantColumn() const noexcept {
    return !is_raw_fallback_ && dict_size_ == 1U && !has_nulls_;
  }

  [[nodiscard]] Result<bool> IsNullAt(std::size_t row_idx) const noexcept;
  [[nodiscard]] Result<Slice> DictEntry(uint32_t code) const noexcept;
  [[nodiscard]] Result<std::optional<uint32_t>> CodeAt(
      std::size_t row_idx) const noexcept;
  [[nodiscard]] Result<std::optional<Slice>> DecodeAt(
      std::size_t row_idx) const noexcept;

  [[nodiscard]] Status DecodeAll(
      std::vector<std::optional<Slice>>* out) const noexcept;
  [[nodiscard]] Result<std::vector<std::optional<Slice>>> DecodeAll()
      const noexcept;

  // Predicate Pushdown Helpers:
  // `FindCode` maps an equality target Slice to its integer dictionary code in
  // [0, DictSize()) without scanning row data (returns std::nullopt if absent
  // or if the block used kDictFlagRawFallback).
  [[nodiscard]] std::optional<uint32_t> FindCode(Slice target) const noexcept;

  // Appends all row indices in [0, NumRows()) whose non-null value equals `target`.
  [[nodiscard]] Status FilterEqual(
      Slice target, std::vector<uint32_t>* matching_row_indices) const noexcept;

 private:
  static constexpr uint32_t kEmptyCode = std::numeric_limits<uint32_t>::max();

  struct LookupSlot final {
    uint64_t hash{0ULL};
    uint32_t code{kEmptyCode};
    uint32_t psl{0U};
  };

  [[nodiscard]] bool IsRowValidUnchecked(std::size_t row_idx) const noexcept;
  [[nodiscard]] uint32_t Rank1BeforeRowUnchecked(
      std::size_t row_idx) const noexcept;
  [[nodiscard]] uint32_t ExtractCodeUnchecked(
      std::size_t non_null_idx) const noexcept;
  [[nodiscard]] Status BuildLookupIndex() noexcept;

  Slice block_{};
  Slice validity_bytes_{};
  Slice code_stream_{};
  std::vector<uint32_t> rank_checkpoints_{};
  std::vector<Slice> entries_{};
  std::vector<LookupSlot> lookup_table_{};
  uint32_t num_rows_{0U};
  uint32_t non_null_count_{0U};
  uint32_t dict_size_{0U};
  uint8_t bit_width_{0U};
  bool has_nulls_{false};
  bool is_raw_fallback_{false};
};

class DictionaryCodec final {
 public:
  DictionaryCodec() = delete;

  [[nodiscard]] static Status Encode(
      std::span<const std::optional<Slice>> rows,
      ByteBuffer* out,
      const DictionaryEncoderOptions& options = {}) noexcept;

  [[nodiscard]] static Status Encode(
      std::span<const Slice> non_null_rows,
      ByteBuffer* out,
      const DictionaryEncoderOptions& options = {}) noexcept;

  [[nodiscard]] static Status Decode(
      Slice encoded_block, std::vector<std::optional<Slice>>* out) noexcept;
};

}  // namespace aether::common

namespace aether {

using common::ComputeDictionaryBitWidth;
using common::DictionaryCodec;
using common::DictionaryDecoder;
using common::DictionaryEncoder;
using common::DictionaryEncoderOptions;
using common::kDictFlagHasNulls;
using common::kDictFlagRawFallback;
using common::kDictionaryFormatVersion;
using common::kDictionaryHeaderBytes;
using common::kDictionaryMagic;
using common::kDictionaryMinBlockBytes;
using common::kDictionaryTrailerBytes;
using common::kMaxDictionaryRows;

}  // namespace aether
