#include "aether/common/dictionary_codec.h"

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

#include "aether/common/bit_stream.h"
#include "aether/common/crc32c.h"
#include "aether/common/hashes.h"
#include "aether/common/varint.h"

namespace aether::common {
namespace {

constexpr std::size_t kMinHashTableCapacity = 16U;
constexpr std::size_t kLinearLookupThreshold = 16U;
constexpr std::size_t kRankCheckpointByteStride = 64U;  // 512 rows / checkpoint

[[nodiscard]] constexpr std::size_t ValidityByteLength(
    std::size_t num_rows) noexcept {
  return (num_rows + 7U) >> 3U;
}

[[nodiscard]] constexpr std::size_t PackedCodeStreamBytes(
    std::size_t non_null_count, uint8_t bit_width) noexcept {
  if (non_null_count == 0U || bit_width == 0U) {
    return 0U;
  }
  const uint64_t total_bits =
      static_cast<uint64_t>(non_null_count) * static_cast<uint64_t>(bit_width);
  return static_cast<std::size_t>((total_bits + 7ULL) >> 3ULL);
}

[[nodiscard]] constexpr std::size_t SaturatingAdd(std::size_t a,
                                                  std::size_t b) noexcept {
  if (a > std::numeric_limits<std::size_t>::max() - b) {
    return std::numeric_limits<std::size_t>::max();
  }
  return a + b;
}

[[nodiscard]] bool SliceIntersectsBuffer(Slice s,
                                         const ByteBuffer& buf) noexcept {
  if (s.empty() || buf.capacity() == 0U) {
    return false;
  }
  const auto s_addr = reinterpret_cast<uintptr_t>(s.data());
  const auto b_addr = reinterpret_cast<uintptr_t>(buf.data());
  return s_addr >= b_addr && (s_addr - b_addr) < buf.capacity();
}

// Single-load O(1) MSB-first code extractor matching BitWriter::TryWriteBits.
// Because bit_width <= 32 and (bit_offset & 7) <= 7, (bit_offset & 7) + bit_width <= 39,
// so every code resides completely inside an 8-byte window starting at byte_idx.
[[nodiscard]] constexpr uint32_t ExtractMsbPackedCode(
    const uint8_t* stream_data,
    std::size_t stream_size,
    uint64_t bit_offset,
    uint8_t bit_width) noexcept {
  if (bit_width == 0U) {
    return 0U;
  }
  const auto byte_idx = static_cast<std::size_t>(bit_offset >> 3ULL);
  const auto intra_bit = static_cast<uint32_t>(bit_offset & 7ULL);
  const std::size_t avail = stream_size - byte_idx;

  uint64_t window = 0ULL;
  if (!std::is_constant_evaluated() && avail >= 8U) [[likely]] {
    window = endian::LoadBE64(stream_data + byte_idx);
  } else {
    const std::size_t to_load = std::min<std::size_t>(avail, 8U);
    for (std::size_t i = 0U; i < to_load; ++i) {
      window |= static_cast<uint64_t>(stream_data[byte_idx + i])
                << (56U - static_cast<uint32_t>(i * 8U));
    }
  }

  const uint64_t aligned = window << intra_bit;
  return static_cast<uint32_t>(aligned >> (64U - bit_width));
}

// =============================================================================
// Compile-Time Invariant Verification (E2/E3 Power-of-2 BitWidth & Packing)
// =============================================================================
consteval bool VerifyDictionaryCodecCompileTimeInvariants() noexcept {
  if (ComputeDictionaryBitWidth(0U) != 0U ||
      ComputeDictionaryBitWidth(1U) != 0U ||
      ComputeDictionaryBitWidth(2U) != 1U ||
      ComputeDictionaryBitWidth(3U) != 2U ||
      ComputeDictionaryBitWidth(4U) != 2U ||
      ComputeDictionaryBitWidth(5U) != 3U ||
      ComputeDictionaryBitWidth(255U) != 8U ||
      ComputeDictionaryBitWidth(256U) != 8U ||
      ComputeDictionaryBitWidth(257U) != 9U ||
      ComputeDictionaryBitWidth(65535U) != 16U ||
      ComputeDictionaryBitWidth(65536U) != 16U ||
      ComputeDictionaryBitWidth(65537U) != 17U ||
      ComputeDictionaryBitWidth(0xFFFFFFFFULL) != 32U) {
    return false;
  }

  // Verify 3-bit MSB-first codes {5 (101), 2 (010), 6 (110)} -> {0xAB, 0x00}
  constexpr std::array<uint8_t, 2> kPacked3 = {0xABU, 0x00U};
  if (ExtractMsbPackedCode(kPacked3.data(), kPacked3.size(), 0ULL, 3U) != 5U ||
      ExtractMsbPackedCode(kPacked3.data(), kPacked3.size(), 3ULL, 3U) != 2U ||
      ExtractMsbPackedCode(kPacked3.data(), kPacked3.size(), 6ULL, 3U) != 6U) {
    return false;
  }

  // Verify 9-bit boundary codes {256 (1_00000000), 255 (0_11111111), 1 (0_00000001)}
  // Bits: 10000000 | 00111111 | 11000000 | 00100000 -> {0x80, 0x3F, 0xC0, 0x20}
  constexpr std::array<uint8_t, 4> kPacked9 = {0x80U, 0x3FU, 0xC0U, 0x20U};
  if (ExtractMsbPackedCode(kPacked9.data(), kPacked9.size(), 0ULL, 9U) != 256U ||
      ExtractMsbPackedCode(kPacked9.data(), kPacked9.size(), 9ULL, 9U) != 255U ||
      ExtractMsbPackedCode(kPacked9.data(), kPacked9.size(), 18ULL, 9U) != 1U) {
    return false;
  }

  return true;
}

static_assert(VerifyDictionaryCodecCompileTimeInvariants(),
              "DictionaryCodec compile-time bit-width / bit-extract check failed");

}  // namespace

// =============================================================================
// DictionaryEncoder Implementation
// =============================================================================

DictionaryEncoder::DictionaryEncoder(const DictionaryEncoderOptions& options)
    : options_(options) {
  if (options_.initial_row_capacity > 0U) {
    (void)ReserveRows(options_.initial_row_capacity);
  }
}

void DictionaryEncoder::Reset() noexcept {
  dict_arena_.Clear();
  dict_entries_.clear();
  if (!hash_slots_.empty()) {
    std::fill(hash_slots_.begin(), hash_slots_.end(), HashSlot{});
  }
  non_null_codes_.clear();
  validity_bitmap_.clear();
  num_rows_ = 0U;
  dict_payload_bytes_ = 0U;
  raw_payload_bytes_ = 0U;
  has_nulls_ = false;
}

Status DictionaryEncoder::ReserveRows(std::size_t row_capacity) noexcept {
  const std::size_t clamped = std::min(row_capacity, kMaxDictionaryRows);
  try {
    non_null_codes_.reserve(clamped);
    if (has_nulls_) {
      validity_bitmap_.reserve(ValidityByteLength(clamped));
    }
  } catch (...) {
    return Status::OutOfMemory("DictionaryEncoder::ReserveRows out of memory");
  }
  return Status::Ok();
}

bool DictionaryEncoder::LookupExistingCode(Slice value,
                                           uint64_t hash,
                                           uint32_t* out_code) const noexcept {
  if (hash_slots_.empty() || dict_entries_.empty()) {
    return false;
  }
  const std::size_t mask = hash_slots_.size() - 1U;
  std::size_t idx = static_cast<std::size_t>(hash) & mask;
  uint32_t dist = 0U;

  for (;;) {
    const HashSlot& slot = hash_slots_[idx];
    if (slot.code == kEmptyCode || dist > slot.psl) {
      return false;
    }
    if (slot.hash == hash && EntrySlice(dict_entries_[slot.code]) == value) {
      *out_code = slot.code;
      return true;
    }
    idx = (idx + 1U) & mask;
    ++dist;
  }
}

Status DictionaryEncoder::ReserveHashForOneMore() noexcept {
  if (dict_entries_.size() < hash_max_load_) [[likely]] {
    return Status::Ok();
  }

  std::size_t next_cap = hash_slots_.empty() ? kMinHashTableCapacity
                                             : (hash_slots_.size() << 1U);
  if (next_cap < kMinHashTableCapacity) [[unlikely]] {
    return Status::OutOfMemory("DictionaryEncoder hash table capacity overflow");
  }

  std::vector<HashSlot> new_slots;
  try {
    new_slots.assign(next_cap, HashSlot{});
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryEncoder failed to allocate Robin-Hood hash table");
  }

  const std::size_t mask = next_cap - 1U;
  for (const HashSlot& old_slot : hash_slots_) {
    if (old_slot.code == kEmptyCode) {
      continue;
    }
    HashSlot incoming{old_slot.hash, old_slot.code, 0U};
    std::size_t idx = static_cast<std::size_t>(incoming.hash) & mask;
    while (new_slots[idx].code != kEmptyCode) {
      if (incoming.psl > new_slots[idx].psl) {
        std::swap(incoming, new_slots[idx]);
      }
      idx = (idx + 1U) & mask;
      ++incoming.psl;
    }
    new_slots[idx] = incoming;
  }

  hash_slots_.swap(new_slots);
  hash_max_load_ = (next_cap * 3U) >> 2U;
  return Status::Ok();
}

void DictionaryEncoder::InsertHashSlotUnchecked(uint64_t hash,
                                                uint32_t code) noexcept {
  const std::size_t mask = hash_slots_.size() - 1U;
  HashSlot incoming{hash, code, 0U};
  std::size_t idx = static_cast<std::size_t>(hash) & mask;

  while (hash_slots_[idx].code != kEmptyCode) {
    if (incoming.psl > hash_slots_[idx].psl) {
      std::swap(incoming, hash_slots_[idx]);
    }
    idx = (idx + 1U) & mask;
    ++incoming.psl;
  }
  hash_slots_[idx] = incoming;
}

Status DictionaryEncoder::EnsureValidityBitmapForNextRow(
    bool is_valid) noexcept {
  if (!has_nulls_ && is_valid) [[likely]] {
    return Status::Ok();
  }

  const std::size_t next_row_idx = num_rows_;
  const std::size_t required_bytes = ValidityByteLength(next_row_idx + 1U);

  try {
    if (!has_nulls_) {
      // Lazy materialization: backfill [0 .. next_row_idx) to valid (1-bits).
      const std::size_t reserve_target = std::max(
          required_bytes, ValidityByteLength(non_null_codes_.capacity()));
      validity_bitmap_.reserve(reserve_target);
      validity_bitmap_.assign(required_bytes, 0U);
      const std::size_t full_bytes = next_row_idx >> 3U;
      if (full_bytes > 0U) {
        std::memset(validity_bitmap_.data(), 0xFF, full_bytes);
      }
      const uint32_t rem_bits = static_cast<uint32_t>(next_row_idx & 7U);
      if (rem_bits > 0U) {
        validity_bitmap_[full_bytes] =
            static_cast<uint8_t>((1U << rem_bits) - 1U);
      }
      has_nulls_ = true;
    } else if (validity_bitmap_.size() < required_bytes) {
      if (validity_bitmap_.size() == validity_bitmap_.capacity()) {
        validity_bitmap_.reserve(
            std::max<std::size_t>(16U, validity_bitmap_.capacity() * 2U));
      }
      validity_bitmap_.resize(required_bytes, 0U);
    }
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryEncoder failed to grow validity bitmap");
  }

  if (is_valid) {
    validity_bitmap_[next_row_idx >> 3U] |=
        static_cast<uint8_t>(1U << (next_row_idx & 7U));
  }
  return Status::Ok();
}

Status DictionaryEncoder::TryAdd(Slice value) noexcept {
  if (num_rows_ >= kMaxDictionaryRows) [[unlikely]] {
    return Status::OutOfRange(
        "DictionaryEncoder exceeded maximum uint32_t row capacity");
  }

  // Handle extreme case where caller passes a Slice pointing inside dict_arena_
  const bool aliases_arena = SliceIntersectsBuffer(value, dict_arena_);
  const std::size_t alias_offset =
      aliases_arena ? static_cast<std::size_t>(value.data() - dict_arena_.data())
                    : 0U;

  const uint64_t hash = XXHash64::Hash(value, 0ULL);
  uint32_t code = 0U;
  const bool found = LookupExistingCode(value, hash, &code);

  const std::size_t entry_encoded_len = varint::LengthPrefixedSliceBytes(value);
  if (raw_payload_bytes_ >
      std::numeric_limits<std::size_t>::max() - entry_encoded_len) [[unlikely]] {
    return Status::OutOfMemory("DictionaryEncoder payload byte count overflow");
  }

  // Stage all fallible reservations BEFORE mutating any container state so
  // OutOfMemory leaves DictionaryEncoder invariants 100% intact.
  try {
    if (non_null_codes_.size() == non_null_codes_.capacity()) {
      non_null_codes_.reserve(
          std::max<std::size_t>(64U, non_null_codes_.capacity() * 2U));
    }
    if (!found) {
      if (dict_entries_.size() >= static_cast<std::size_t>(kEmptyCode))
          [[unlikely]] {
        return Status::OutOfRange(
            "DictionaryEncoder exceeded maximum dictionary cardinality");
      }
      if (dict_entries_.size() == dict_entries_.capacity()) {
        dict_entries_.reserve(
            std::max<std::size_t>(32U, dict_entries_.capacity() * 2U));
      }
    }
    if (has_nulls_) {
      const std::size_t req_bitmap = ValidityByteLength(num_rows_ + 1U);
      if (req_bitmap > validity_bitmap_.capacity()) {
        validity_bitmap_.reserve(
            std::max<std::size_t>(16U, validity_bitmap_.capacity() * 2U));
      }
    }
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryEncoder failed to reserve metadata capacity");
  }

  if (!found) {
    if (dict_payload_bytes_ >
        std::numeric_limits<std::size_t>::max() - entry_encoded_len) [[unlikely]] {
      return Status::OutOfMemory(
          "DictionaryEncoder dictionary payload byte overflow");
    }
    AETHER_RETURN_IF_ERROR(ReserveHashForOneMore());
    if (value.size() >
        std::numeric_limits<std::size_t>::max() - dict_arena_.size()) [[unlikely]] {
      return Status::OutOfMemory("DictionaryEncoder arena size overflow");
    }
    AETHER_RETURN_IF_ERROR(
        dict_arena_.TryReserve(dict_arena_.size() + value.size()));
  }

  // All vector/buffer capacities are now guaranteed; execute state transition.
  AETHER_RETURN_IF_ERROR(EnsureValidityBitmapForNextRow(/*is_valid=*/true));

  if (!found) {
    const std::size_t arena_off = dict_arena_.size();
    if (!value.empty()) {
      const uint8_t* src_ptr =
          aliases_arena ? (dict_arena_.data() + alias_offset) : value.data();
      // TryReserve above guarantees TryAppend succeeds without allocating.
      AETHER_RETURN_IF_ERROR(dict_arena_.TryAppend(src_ptr, value.size()));
    }
    code = static_cast<uint32_t>(dict_entries_.size());
    dict_entries_.push_back(
        DictEntryMeta{arena_off, value.size(), entry_encoded_len});
    InsertHashSlotUnchecked(hash, code);
    dict_payload_bytes_ += entry_encoded_len;
  }

  non_null_codes_.push_back(code);
  raw_payload_bytes_ += entry_encoded_len;
  ++num_rows_;
  return Status::Ok();
}

void DictionaryEncoder::Add(Slice value) {
  const Status st = TryAdd(value);
  if (!st.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status DictionaryEncoder::TryAddNull() noexcept {
  if (num_rows_ >= kMaxDictionaryRows) [[unlikely]] {
    return Status::OutOfRange(
        "DictionaryEncoder exceeded maximum uint32_t row capacity");
  }
  AETHER_RETURN_IF_ERROR(EnsureValidityBitmapForNextRow(/*is_valid=*/false));
  ++num_rows_;
  return Status::Ok();
}

void DictionaryEncoder::AddNull() {
  const Status st = TryAddNull();
  if (!st.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status DictionaryEncoder::TryAddOptional(std::optional<Slice> value) noexcept {
  return value.has_value() ? TryAdd(*value) : TryAddNull();
}

void DictionaryEncoder::AddOptional(std::optional<Slice> value) {
  if (value.has_value()) {
    Add(*value);
  } else {
    AddNull();
  }
}

Status DictionaryEncoder::AddBatch(
    std::span<const std::optional<Slice>> values) noexcept {
  if (values.empty()) {
    return Status::Ok();
  }
  if (values.size() > kMaxDictionaryRows - num_rows_) [[unlikely]] {
    return Status::OutOfRange(
        "DictionaryEncoder::AddBatch exceeds maximum uint32_t row capacity");
  }
  AETHER_RETURN_IF_ERROR(ReserveRows(num_rows_ + values.size()));
  for (const std::optional<Slice>& v : values) {
    AETHER_RETURN_IF_ERROR(TryAddOptional(v));
  }
  return Status::Ok();
}

Status DictionaryEncoder::AddBatch(std::span<const Slice> values) noexcept {
  if (values.empty()) {
    return Status::Ok();
  }
  if (values.size() > kMaxDictionaryRows - num_rows_) [[unlikely]] {
    return Status::OutOfRange(
        "DictionaryEncoder::AddBatch exceeds maximum uint32_t row capacity");
  }
  AETHER_RETURN_IF_ERROR(ReserveRows(num_rows_ + values.size()));
  for (const Slice& v : values) {
    AETHER_RETURN_IF_ERROR(TryAdd(v));
  }
  return Status::Ok();
}

std::size_t DictionaryEncoder::EstimatedDictionaryEncodedBytes() const noexcept {
  const std::size_t validity_len =
      has_nulls_ ? ValidityByteLength(num_rows_) : 0U;
  const uint8_t bw = BitWidth();
  const std::size_t code_bytes =
      PackedCodeStreamBytes(non_null_codes_.size(), bw);
  return SaturatingAdd(
      SaturatingAdd(kDictionaryHeaderBytes + validity_len, dict_payload_bytes_),
      SaturatingAdd(code_bytes, kDictionaryTrailerBytes));
}

std::size_t DictionaryEncoder::EstimatedRawFallbackBytes() const noexcept {
  const std::size_t validity_len =
      has_nulls_ ? ValidityByteLength(num_rows_) : 0U;
  return SaturatingAdd(kDictionaryHeaderBytes + validity_len,
                       SaturatingAdd(raw_payload_bytes_, kDictionaryTrailerBytes));
}

bool DictionaryEncoder::ShouldUseRawFallback() const noexcept {
  if (!options_.enable_raw_fallback) {
    return false;
  }
  const std::size_t non_null = non_null_codes_.size();
  if (non_null == 0U || non_null < options_.raw_fallback_min_rows) {
    return false;
  }
  const double clamped_ratio =
      std::isnan(options_.raw_fallback_ratio)
          ? 1.0
          : std::clamp(options_.raw_fallback_ratio, 0.0, 1.0);
  if (static_cast<double>(dict_entries_.size()) <=
      static_cast<double>(non_null) * clamped_ratio) {
    return false;
  }
  return EstimatedRawFallbackBytes() < EstimatedDictionaryEncodedBytes();
}

std::size_t DictionaryEncoder::EstimatedEncodedBytes() const noexcept {
  return ShouldUseRawFallback() ? EstimatedRawFallbackBytes()
                                : EstimatedDictionaryEncodedBytes();
}

Status DictionaryEncoder::Finish(ByteBuffer* out) const noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to DictionaryEncoder::Finish");
  }
  if (out == &dict_arena_) [[unlikely]] {
    return Status::InvalidArgument(
        "DictionaryEncoder::Finish output cannot alias internal dict_arena_");
  }

  const bool use_raw_fallback = ShouldUseRawFallback();
  const std::size_t estimated_total = use_raw_fallback
                                          ? EstimatedRawFallbackBytes()
                                          : EstimatedDictionaryEncodedBytes();
  if (estimated_total == std::numeric_limits<std::size_t>::max()) [[unlikely]] {
    return Status::OutOfMemory(
        "DictionaryEncoder::Finish encoded block overflows size_t");
  }

  const bool direct_write = out->empty();
  ByteBuffer staged;
  ByteBuffer* const dst = direct_write ? out : &staged;
  const auto rollback_guard = [&]() noexcept {
    if (direct_write) {
      out->Clear();
    }
  };

  Status st = dst->TryReserve(estimated_total);
  if (!st.ok()) [[unlikely]] {
    rollback_guard();
    return st;
  }

  uint8_t flags = 0U;
  if (has_nulls_) {
    flags |= kDictFlagHasNulls;
  }
  if (use_raw_fallback) {
    flags |= kDictFlagRawFallback;
  }

  const uint32_t header_dict_size =
      use_raw_fallback ? 0U : static_cast<uint32_t>(dict_entries_.size());
  const uint8_t header_bit_width = use_raw_fallback ? 0U : BitWidth();

  uint8_t header[kDictionaryHeaderBytes];
  std::memcpy(header, kDictionaryMagic, 4U);
  header[4] = kDictionaryFormatVersion;
  header[5] = flags;
  header[6] = header_bit_width;
  header[7] = 0U;
  endian::StoreLE32(header + 8U, static_cast<uint32_t>(num_rows_));
  endian::StoreLE32(header + 12U, header_dict_size);

  st = dst->TryAppend(header, kDictionaryHeaderBytes);
  if (!st.ok()) [[unlikely]] {
    rollback_guard();
    return st;
  }

  if (has_nulls_ && num_rows_ > 0U) {
    const std::size_t expected_bmap = ValidityByteLength(num_rows_);
    st = dst->TryAppend(validity_bitmap_.data(), expected_bmap);
    if (!st.ok()) [[unlikely]] {
      rollback_guard();
      return st;
    }
  }

  if (use_raw_fallback) {
    for (const uint32_t code : non_null_codes_) {
      st = varint::TryPutLengthPrefixedSlice(dst, EntrySlice(dict_entries_[code]));
      if (!st.ok()) [[unlikely]] {
        rollback_guard();
        return st;
      }
    }
  } else {
    for (const DictEntryMeta& entry : dict_entries_) {
      st = varint::TryPutLengthPrefixedSlice(dst, EntrySlice(entry));
      if (!st.ok()) [[unlikely]] {
        rollback_guard();
        return st;
      }
    }

    if (header_bit_width > 0U && !non_null_codes_.empty()) {
      BitWriter bit_writer(dst);
      for (const uint32_t code : non_null_codes_) {
        st = bit_writer.TryWriteBits(static_cast<uint64_t>(code),
                                     header_bit_width);
        if (!st.ok()) [[unlikely]] {
          rollback_guard();
          return st;
        }
      }
      const Result<Slice> fin_res = bit_writer.TryFinish();
      if (!fin_res.ok()) [[unlikely]] {
        rollback_guard();
        return fin_res.status();
      }
    }
  }

  const uint32_t crc = Crc32c::Compute(dst->AsSlice());
  uint8_t trailer[kDictionaryTrailerBytes];
  endian::StoreLE32(trailer, crc);
  st = dst->TryAppend(trailer, kDictionaryTrailerBytes);
  if (!st.ok()) [[unlikely]] {
    rollback_guard();
    return st;
  }

  if (!direct_write) {
    *out = std::move(staged);
  }
  return Status::Ok();
}

Result<ByteBuffer> DictionaryEncoder::Finish() const noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(Finish(&out));
  return out;
}

// =============================================================================
// DictionaryDecoder Implementation
// =============================================================================

Result<DictionaryDecoder> DictionaryDecoder::Open(Slice encoded_block) noexcept {
  if (encoded_block.size() < kDictionaryMinBlockBytes) [[unlikely]] {
    return Status::Corruption(
        "Truncated DictionaryCodec block (< 20-byte minimum)");
  }

  if (std::memcmp(encoded_block.data(), kDictionaryMagic, 4U) != 0) [[unlikely]] {
    return Status::Corruption("Invalid DictionaryCodec magic (expected 'ADIC')");
  }

  // Verify end-to-end CRC32C before parsing any header lengths or varints.
  const std::size_t body_len = encoded_block.size() - kDictionaryTrailerBytes;
  const Slice body_slice(encoded_block.data(), body_len);
  const uint32_t expected_crc =
      endian::LoadLE32(encoded_block.data() + body_len);
  if (!Crc32c::Verify(body_slice, expected_crc)) [[unlikely]] {
    return Status::ChecksumMismatch(
        "DictionaryCodec block CRC32C checksum mismatch");
  }

  const uint8_t version = encoded_block[4];
  const uint8_t flags = encoded_block[5];
  const uint8_t bit_width = encoded_block[6];
  const uint8_t reserved = encoded_block[7];

  if (version != kDictionaryFormatVersion) [[unlikely]] {
    return Status::Corruption("Unsupported DictionaryCodec block version");
  }
  if ((flags & ~kDictKnownFlagsMask) != 0U || reserved != 0U) [[unlikely]] {
    return Status::Corruption(
        "Non-zero reserved flags or header byte in DictionaryCodec block");
  }
  if (bit_width > 32U) [[unlikely]] {
    return Status::Corruption(
        "DictionaryCodec bit_width exceeds maximum 32-bit code width");
  }

  const uint32_t num_rows = endian::LoadLE32(encoded_block.data() + 8U);
  const uint32_t dict_size = endian::LoadLE32(encoded_block.data() + 12U);
  const bool has_nulls = (flags & kDictFlagHasNulls) != 0U;
  const bool is_raw_fallback = (flags & kDictFlagRawFallback) != 0U;

  DictionaryDecoder decoder;
  decoder.block_ = encoded_block;
  decoder.num_rows_ = num_rows;
  decoder.dict_size_ = dict_size;
  decoder.bit_width_ = bit_width;
  decoder.has_nulls_ = has_nulls;
  decoder.is_raw_fallback_ = is_raw_fallback;

  Slice cursor(encoded_block.data() + kDictionaryHeaderBytes,
               body_len - kDictionaryHeaderBytes);

  if (has_nulls) {
    const std::size_t bmap_bytes = ValidityByteLength(num_rows);
    if (cursor.size() < bmap_bytes) [[unlikely]] {
      return Status::Corruption(
          "Truncated NULL validity bitmap in DictionaryCodec block");
    }
    decoder.validity_bytes_ = Slice(cursor.data(), bmap_bytes);
    cursor.RemovePrefix(bmap_bytes);

    // Reject non-zero unused high bits in the final validity byte.
    const uint32_t rem_bits = num_rows & 7U;
    if (rem_bits != 0U) {
      const uint8_t unused_mask =
          static_cast<uint8_t>(~((1U << rem_bits) - 1U) & 0xFFU);
      if ((decoder.validity_bytes_[bmap_bytes - 1U] & unused_mask) != 0U)
          [[unlikely]] {
        return Status::Corruption(
            "Non-zero trailing padding bits in DictionaryCodec validity bitmap");
      }
    }

    // Build 512-row cumulative rank checkpoints and exact non_null_count_.
    const std::size_t num_checkpoints =
        (bmap_bytes / kRankCheckpointByteStride) + 1U;
    try {
      decoder.rank_checkpoints_.reserve(num_checkpoints);
    } catch (...) {
      return Status::OutOfMemory(
          "DictionaryDecoder failed to allocate validity rank checkpoints");
    }

    uint32_t running_valid = 0U;
    std::size_t b_idx = 0U;
    while (b_idx < bmap_bytes) {
      if ((b_idx & (kRankCheckpointByteStride - 1U)) == 0U) {
        decoder.rank_checkpoints_.push_back(running_valid);
      }
      if (bmap_bytes - b_idx >= 8U) {
        running_valid += static_cast<uint32_t>(
            std::popcount(endian::LoadLE64(decoder.validity_bytes_.data() + b_idx)));
        b_idx += 8U;
      } else {
        running_valid +=
            static_cast<uint32_t>(std::popcount(decoder.validity_bytes_[b_idx]));
        ++b_idx;
      }
    }
    decoder.non_null_count_ = running_valid;
  } else {
    decoder.non_null_count_ = num_rows;
  }

  if (is_raw_fallback) {
    if (dict_size != 0U || bit_width != 0U) [[unlikely]] {
      return Status::Corruption(
          "DictionaryCodec raw-fallback block must have dict_size=0 and bit_width=0");
    }
    if (decoder.non_null_count_ > cursor.size()) [[unlikely]] {
      return Status::Corruption(
          "Truncated raw-fallback entries in DictionaryCodec block");
    }
    try {
      decoder.entries_.reserve(decoder.non_null_count_);
    } catch (...) {
      return Status::OutOfMemory(
          "DictionaryDecoder failed to allocate raw-fallback slice index");
    }
    for (uint32_t i = 0U; i < decoder.non_null_count_; ++i) {
      Slice val{};
      AETHER_RETURN_IF_ERROR(varint::GetLengthPrefixedSlice(&cursor, &val));
      decoder.entries_.push_back(val);
    }
    if (!cursor.empty()) [[unlikely]] {
      return Status::Corruption(
          "Trailing unconsumed bytes in DictionaryCodec raw-fallback block");
    }
    return decoder;
  }

  // Standard Dictionary-Encoded Mode
  if (decoder.non_null_count_ == 0U) {
    if (dict_size != 0U || bit_width != 0U || !cursor.empty()) [[unlikely]] {
      return Status::Corruption(
          "Empty/all-NULL DictionaryCodec block has non-zero dictionary or trailing bytes");
    }
    return decoder;
  }

  if (dict_size == 0U) [[unlikely]] {
    return Status::Corruption(
        "DictionaryCodec block has non-null rows but dict_size == 0");
  }
  const uint8_t expected_bw = ComputeDictionaryBitWidth(dict_size);
  if (bit_width != expected_bw) [[unlikely]] {
    return Status::Corruption(
        "DictionaryCodec header bit_width mismatches ComputeDictionaryBitWidth(dict_size)");
  }

  // Anti-OOM guard: every varint-prefixed dictionary entry requires >= 1 byte.
  if (dict_size > cursor.size()) [[unlikely]] {
    return Status::Corruption(
        "DictionaryCodec declared dict_size exceeds remaining block bytes");
  }

  try {
    decoder.entries_.reserve(dict_size);
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryDecoder failed to allocate dictionary offset table");
  }

  for (uint32_t i = 0U; i < dict_size; ++i) {
    Slice entry{};
    AETHER_RETURN_IF_ERROR(varint::GetLengthPrefixedSlice(&cursor, &entry));
    decoder.entries_.push_back(entry);
  }

  const std::size_t expected_code_bytes =
      PackedCodeStreamBytes(decoder.non_null_count_, bit_width);
  if (cursor.size() != expected_code_bytes) [[unlikely]] {
    return Status::Corruption(
        "DictionaryCodec bit-packed code stream byte length mismatch");
  }

  decoder.code_stream_ = cursor;

  if (bit_width > 0U && expected_code_bytes > 0U) {
    const uint64_t total_bits = static_cast<uint64_t>(decoder.non_null_count_) *
                                static_cast<uint64_t>(bit_width);
    const auto tail_used_bits = static_cast<uint32_t>(total_bits & 7ULL);
    if (tail_used_bits != 0U) {
      const uint8_t low_pad_mask =
          static_cast<uint8_t>((1U << (8U - tail_used_bits)) - 1U);
      if ((decoder.code_stream_[expected_code_bytes - 1U] & low_pad_mask) != 0U)
          [[unlikely]] {
        return Status::Corruption(
            "Non-zero trailing padding bits in DictionaryCodec code stream");
      }
    }

    // When dict_size is not an exact power of two, verify every packed code < dict_size.
    if (!std::has_single_bit(dict_size)) {
      const uint8_t* const c_data = decoder.code_stream_.data();
      const std::size_t c_size = decoder.code_stream_.size();
      uint64_t bit_pos = 0ULL;
      for (uint32_t i = 0U; i < decoder.non_null_count_; ++i) {
        const uint32_t code =
            ExtractMsbPackedCode(c_data, c_size, bit_pos, bit_width);
        if (code >= dict_size) [[unlikely]] {
          return Status::Corruption(
              "Out-of-range dictionary code (>= dict_size) in DictionaryCodec block");
        }
        bit_pos += bit_width;
      }
    }
  }

  if (dict_size > kLinearLookupThreshold) {
    AETHER_RETURN_IF_ERROR(decoder.BuildLookupIndex());
  }

  return decoder;
}

Status DictionaryDecoder::BuildLookupIndex() noexcept {
  const std::size_t needed =
      (static_cast<std::size_t>(dict_size_) * 4U + 2U) / 3U;
  const std::size_t cap = std::max(kMinHashTableCapacity, std::bit_ceil(needed));

  try {
    lookup_table_.assign(cap, LookupSlot{});
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryDecoder failed to allocate FindCode hash index");
  }

  const std::size_t mask = cap - 1U;
  for (uint32_t code = 0U; code < dict_size_; ++code) {
    const Slice entry = entries_[code];
    const uint64_t hash = XXHash64::Hash(entry, 0ULL);
    LookupSlot incoming{hash, code, 0U};
    std::size_t idx = static_cast<std::size_t>(hash) & mask;
    bool duplicate = false;

    while (lookup_table_[idx].code != kEmptyCode) {
      if (lookup_table_[idx].hash == hash &&
          entries_[lookup_table_[idx].code] == entry) {
        duplicate = true;
        break;
      }
      if (incoming.psl > lookup_table_[idx].psl) {
        std::swap(incoming, lookup_table_[idx]);
      }
      idx = (idx + 1U) & mask;
      ++incoming.psl;
    }

    if (!duplicate) {
      lookup_table_[idx] = incoming;
    }
  }
  return Status::Ok();
}

bool DictionaryDecoder::IsRowValidUnchecked(std::size_t row_idx) const noexcept {
  if (!has_nulls_) {
    return true;
  }
  return (validity_bytes_[row_idx >> 3U] &
          static_cast<uint8_t>(1U << (row_idx & 7U))) != 0U;
}

uint32_t DictionaryDecoder::Rank1BeforeRowUnchecked(
    std::size_t row_idx) const noexcept {
  if (!has_nulls_) {
    return static_cast<uint32_t>(row_idx);
  }
  const std::size_t target_byte = row_idx >> 3U;
  const std::size_t checkpoint_idx = target_byte >> 6U;
  uint32_t rank = rank_checkpoints_[checkpoint_idx];

  std::size_t cur_byte = checkpoint_idx << 6U;
  while (cur_byte + 8U <= target_byte) {
    rank += static_cast<uint32_t>(
        std::popcount(endian::LoadLE64(validity_bytes_.data() + cur_byte)));
    cur_byte += 8U;
  }
  while (cur_byte < target_byte) {
    rank += static_cast<uint32_t>(std::popcount(validity_bytes_[cur_byte]));
    ++cur_byte;
  }

  const auto intra_bit = static_cast<uint32_t>(row_idx & 7U);
  if (intra_bit > 0U) {
    const auto low_mask = static_cast<uint8_t>((1U << intra_bit) - 1U);
    rank += static_cast<uint32_t>(
        std::popcount(static_cast<uint8_t>(validity_bytes_[target_byte] & low_mask)));
  }
  return rank;
}

uint32_t DictionaryDecoder::ExtractCodeUnchecked(
    std::size_t non_null_idx) const noexcept {
  if (bit_width_ == 0U) {
    return 0U;
  }
  const uint64_t bit_offset =
      static_cast<uint64_t>(non_null_idx) * static_cast<uint64_t>(bit_width_);
  return ExtractMsbPackedCode(
      code_stream_.data(), code_stream_.size(), bit_offset, bit_width_);
}

Result<bool> DictionaryDecoder::IsNullAt(std::size_t row_idx) const noexcept {
  if (row_idx >= num_rows_) [[unlikely]] {
    return Status::OutOfRange("DictionaryDecoder::IsNullAt row_idx out of bounds");
  }
  return !IsRowValidUnchecked(row_idx);
}

Result<Slice> DictionaryDecoder::DictEntry(uint32_t code) const noexcept {
  if (is_raw_fallback_ || code >= dict_size_) [[unlikely]] {
    return Status::OutOfRange(
        "DictionaryDecoder::DictEntry code out of dictionary bounds");
  }
  return entries_[code];
}

Result<std::optional<uint32_t>> DictionaryDecoder::CodeAt(
    std::size_t row_idx) const noexcept {
  if (row_idx >= num_rows_) [[unlikely]] {
    return Status::OutOfRange("DictionaryDecoder::CodeAt row_idx out of bounds");
  }
  if (is_raw_fallback_) [[unlikely]] {
    return Status::InvalidArgument(
        "DictionaryDecoder::CodeAt unavailable on raw-fallback block");
  }
  if (!IsRowValidUnchecked(row_idx)) {
    return std::optional<uint32_t>{std::nullopt};
  }
  const uint32_t non_null_idx = Rank1BeforeRowUnchecked(row_idx);
  const uint32_t code = ExtractCodeUnchecked(non_null_idx);
  if (code >= dict_size_) [[unlikely]] {
    return Status::Corruption(
        "DictionaryDecoder::CodeAt extracted out-of-range dictionary code");
  }
  return std::optional<uint32_t>{code};
}

Result<std::optional<Slice>> DictionaryDecoder::DecodeAt(
    std::size_t row_idx) const noexcept {
  if (row_idx >= num_rows_) [[unlikely]] {
    return Status::OutOfRange(
        "DictionaryDecoder::DecodeAt row_idx out of bounds");
  }
  if (!IsRowValidUnchecked(row_idx)) {
    return std::optional<Slice>{std::nullopt};
  }

  const uint32_t non_null_idx = Rank1BeforeRowUnchecked(row_idx);
  if (is_raw_fallback_) {
    if (non_null_idx >= entries_.size()) [[unlikely]] {
      return Status::Corruption(
          "DictionaryDecoder::DecodeAt raw-fallback index out of bounds");
    }
    return std::optional<Slice>{entries_[non_null_idx]};
  }

  const uint32_t code = ExtractCodeUnchecked(non_null_idx);
  if (code >= dict_size_) [[unlikely]] {
    return Status::Corruption(
        "DictionaryDecoder::DecodeAt extracted out-of-range dictionary code");
  }
  return std::optional<Slice>{entries_[code]};
}

Status DictionaryDecoder::DecodeAll(
    std::vector<std::optional<Slice>>* out) const noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null output vector passed to DictionaryDecoder::DecodeAll");
  }

  std::vector<std::optional<Slice>> decoded;
  try {
    decoded.resize(num_rows_);
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryDecoder::DecodeAll failed to allocate output vector");
  }

  if (num_rows_ == 0U || non_null_count_ == 0U) {
    out->swap(decoded);
    return Status::Ok();
  }

  if (is_raw_fallback_) {
    std::size_t val_idx = 0U;
    for (uint32_t r = 0U; r < num_rows_; ++r) {
      if (IsRowValidUnchecked(r)) {
        decoded[r] = entries_[val_idx++];
      }
    }
    out->swap(decoded);
    return Status::Ok();
  }

  if (bit_width_ == 0U) {
    const Slice constant_val = entries_[0];
    if (!has_nulls_) {
      std::fill(decoded.begin(),
                decoded.end(),
                std::optional<Slice>{constant_val});
    } else {
      for (uint32_t r = 0U; r < num_rows_; ++r) {
        if (IsRowValidUnchecked(r)) {
          decoded[r] = constant_val;
        }
      }
    }
    out->swap(decoded);
    return Status::Ok();
  }

  BitReader reader(code_stream_,
                   static_cast<std::size_t>(non_null_count_) * bit_width_);
  if (!has_nulls_) {
    for (uint32_t r = 0U; r < num_rows_; ++r) {
      AETHER_ASSIGN_OR_RETURN(const uint64_t raw_code,
                              reader.ReadBits(bit_width_));
      const auto code = static_cast<uint32_t>(raw_code);
      if (code >= dict_size_) [[unlikely]] {
        return Status::Corruption(
            "DictionaryDecoder::DecodeAll encountered code >= dict_size");
      }
      decoded[r] = entries_[code];
    }
  } else {
    for (uint32_t r = 0U; r < num_rows_; ++r) {
      if (!IsRowValidUnchecked(r)) {
        continue;
      }
      AETHER_ASSIGN_OR_RETURN(const uint64_t raw_code,
                              reader.ReadBits(bit_width_));
      const auto code = static_cast<uint32_t>(raw_code);
      if (code >= dict_size_) [[unlikely]] {
        return Status::Corruption(
            "DictionaryDecoder::DecodeAll encountered code >= dict_size");
      }
      decoded[r] = entries_[code];
    }
  }

  out->swap(decoded);
  return Status::Ok();
}

Result<std::vector<std::optional<Slice>>> DictionaryDecoder::DecodeAll()
    const noexcept {
  std::vector<std::optional<Slice>> out;
  AETHER_RETURN_IF_ERROR(DecodeAll(&out));
  return out;
}

std::optional<uint32_t> DictionaryDecoder::FindCode(Slice target) const noexcept {
  if (is_raw_fallback_ || dict_size_ == 0U) {
    return std::nullopt;
  }

  if (lookup_table_.empty()) {
    for (uint32_t code = 0U; code < dict_size_; ++code) {
      if (entries_[code] == target) {
        return code;
      }
    }
    return std::nullopt;
  }

  const uint64_t hash = XXHash64::Hash(target, 0ULL);
  const std::size_t mask = lookup_table_.size() - 1U;
  std::size_t idx = static_cast<std::size_t>(hash) & mask;
  uint32_t dist = 0U;

  for (;;) {
    const LookupSlot& slot = lookup_table_[idx];
    if (slot.code == kEmptyCode || dist > slot.psl) {
      return std::nullopt;
    }
    if (slot.hash == hash && entries_[slot.code] == target) {
      return slot.code;
    }
    idx = (idx + 1U) & mask;
    ++dist;
  }
}

Status DictionaryDecoder::FilterEqual(
    Slice target, std::vector<uint32_t>* matching_row_indices) const noexcept {
  if (matching_row_indices == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null output vector passed to DictionaryDecoder::FilterEqual");
  }
  matching_row_indices->clear();

  if (non_null_count_ == 0U) {
    return Status::Ok();
  }

  try {
    if (is_raw_fallback_) {
      std::size_t val_idx = 0U;
      for (uint32_t r = 0U; r < num_rows_; ++r) {
        if (IsRowValidUnchecked(r) && entries_[val_idx++] == target) {
          matching_row_indices->push_back(r);
        }
      }
      return Status::Ok();
    }

    const std::optional<uint32_t> target_code = FindCode(target);
    if (!target_code.has_value()) {
      return Status::Ok();
    }
    const uint32_t match_code = *target_code;

    if (bit_width_ == 0U) {
      if (!has_nulls_) {
        matching_row_indices->resize(num_rows_);
        for (uint32_t r = 0U; r < num_rows_; ++r) {
          (*matching_row_indices)[r] = r;
        }
      } else {
        matching_row_indices->reserve(non_null_count_);
        for (uint32_t r = 0U; r < num_rows_; ++r) {
          if (IsRowValidUnchecked(r)) {
            matching_row_indices->push_back(r);
          }
        }
      }
      return Status::Ok();
    }

    BitReader reader(code_stream_,
                     static_cast<std::size_t>(non_null_count_) * bit_width_);
    for (uint32_t r = 0U; r < num_rows_; ++r) {
      if (!IsRowValidUnchecked(r)) {
        continue;
      }
      AETHER_ASSIGN_OR_RETURN(const uint64_t code, reader.ReadBits(bit_width_));
      if (static_cast<uint32_t>(code) == match_code) {
        matching_row_indices->push_back(r);
      }
    }
  } catch (...) {
    return Status::OutOfMemory(
        "DictionaryDecoder::FilterEqual failed to grow result vector");
  }

  return Status::Ok();
}

// =============================================================================
// DictionaryCodec Convenience Facade
// =============================================================================

Status DictionaryCodec::Encode(std::span<const std::optional<Slice>> rows,
                               ByteBuffer* out,
                               const DictionaryEncoderOptions& options) noexcept {
  DictionaryEncoderOptions effective = options;
  if (effective.initial_row_capacity == 0U) {
    effective.initial_row_capacity = rows.size();
  }
  DictionaryEncoder encoder(effective);
  AETHER_RETURN_IF_ERROR(encoder.AddBatch(rows));
  return encoder.Finish(out);
}

Status DictionaryCodec::Encode(std::span<const Slice> non_null_rows,
                               ByteBuffer* out,
                               const DictionaryEncoderOptions& options) noexcept {
  DictionaryEncoderOptions effective = options;
  if (effective.initial_row_capacity == 0U) {
    effective.initial_row_capacity = non_null_rows.size();
  }
  DictionaryEncoder encoder(effective);
  AETHER_RETURN_IF_ERROR(encoder.AddBatch(non_null_rows));
  return encoder.Finish(out);
}

Status DictionaryCodec::Decode(Slice encoded_block,
                               std::vector<std::optional<Slice>>* out) noexcept {
  AETHER_ASSIGN_OR_RETURN(const DictionaryDecoder decoder,
                          DictionaryDecoder::Open(encoded_block));
  return decoder.DecodeAll(out);
}

}  // namespace aether::common
