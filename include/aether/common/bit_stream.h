#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

// ============================================================================
// MSB-First 64-Bit Register-Buffered `BitWriter`
// ============================================================================

class BitWriter final {
 public:
  BitWriter() noexcept;
  explicit BitWriter(std::size_t initial_byte_capacity);
  explicit BitWriter(ByteBuffer* external_buf) noexcept;

  BitWriter(const BitWriter&) = delete;
  BitWriter& operator=(const BitWriter&) = delete;

  BitWriter(BitWriter&& other) noexcept;
  BitWriter& operator=(BitWriter&& other) noexcept;
  ~BitWriter() noexcept = default;

  void Reset() noexcept;
  void Reset(ByteBuffer* external_buf) noexcept;

  // Writes a single bit (true -> 1, false -> 0) into the MSB-first stream.
  void WriteBit(bool bit) { WriteBits(bit ? 1ULL : 0ULL, 1U); }

  // Writes the lowest `num_bits` (`0 <= num_bits <= 64`) of `value` from
  // bit `(num_bits - 1)` down to bit `0` in MSB-first byte/bit stream order.
  void WriteBits(uint64_t value, uint8_t num_bits);

  // Writes a `num_bits` (`1 <= num_bits <= 64`) two's-complement signed value.
  void WriteSignedBits(int64_t value, uint8_t num_bits) {
    WriteBits(static_cast<uint64_t>(value), num_bits);
  }

  [[nodiscard]] Status TryWriteBit(bool bit) noexcept {
    return TryWriteBits(bit ? 1ULL : 0ULL, 1U);
  }
  [[nodiscard]] Status TryWriteBits(uint64_t value, uint8_t num_bits) noexcept;
  [[nodiscard]] Status TryWriteSignedBits(int64_t value,
                                          uint8_t num_bits) noexcept;

  // Pads `0..7` bits (with `1`s if `pad_one`, else `0`s) up to next byte
  // boundary, advancing `TotalBitsWritten()` accordingly.
  void AlignToByte(bool pad_one = false);
  [[nodiscard]] Status TryAlignToByte(bool pad_one = false) noexcept;

  // Aligns to the next byte boundary (with zero-padding) and appends `bytes`.
  void WriteAlignedBytes(Slice bytes);
  [[nodiscard]] Status TryWriteAlignedBytes(Slice bytes) noexcept;

  // Materializes any partial trailing bytes (zero-padded in unused low bits of
  // the final byte without advancing `TotalBitsWritten()`) and returns the
  // completed byte `Slice` written since construction / `Reset()`.
  Slice Finish();
  [[nodiscard]] Result<Slice> TryFinish() noexcept;

  [[nodiscard]] constexpr std::size_t TotalBitsWritten() const noexcept {
    return total_bits_written_;
  }
  [[nodiscard]] constexpr std::size_t TotalBytesWritten() const noexcept {
    return (total_bits_written_ + 7U) >> 3U;
  }
  [[nodiscard]] constexpr uint8_t BufferedBits() const noexcept {
    return bits_in_buf_;
  }
  [[nodiscard]] constexpr bool IsByteAligned() const noexcept {
    return (total_bits_written_ & 7U) == 0U;
  }
  [[nodiscard]] const ByteBuffer& buffer() const noexcept { return *dst_; }

 private:
  void UnmaterializeTail() noexcept;

  ByteBuffer owned_buf_{};
  ByteBuffer* dst_{nullptr};
  std::size_t base_byte_offset_{0U};
  std::size_t total_bits_written_{0U};
  uint64_t bit_buf_{0ULL};
  uint8_t bits_in_buf_{0U};
  uint8_t materialized_tail_bytes_{0U};
};

// ============================================================================
// MSB-First 64-Bit Register-Cached Bounds-Checked `BitReader`
// ============================================================================

class BitReader final {
 public:
  constexpr BitReader() noexcept = default;
  explicit BitReader(Slice bytes) noexcept;
  BitReader(Slice bytes, std::size_t exact_total_bits) noexcept;

  constexpr BitReader(const BitReader&) noexcept = default;
  constexpr BitReader& operator=(const BitReader&) noexcept = default;
  constexpr BitReader(BitReader&&) noexcept = default;
  constexpr BitReader& operator=(BitReader&&) noexcept = default;
  ~BitReader() noexcept = default;

  [[nodiscard]] Result<bool> ReadBit() noexcept {
    if (bit_pos_ >= total_bits_) [[unlikely]] {
      return Status::EndOfFile("BitReader::ReadBit reached end of bit stream");
    }
    if (bits_in_buf_ > 0U) [[likely]] {
      const bool bit = (bit_buf_ >> 63U) != 0ULL;
      bit_buf_ <<= 1U;
      --bits_in_buf_;
      ++bit_pos_;
      return bit;
    }
    return ReadBitSlow();
  }

  [[nodiscard]] Result<uint64_t> ReadBits(uint8_t num_bits) noexcept {
    if (num_bits <= bits_in_buf_ && num_bits <= BitsRemaining()) [[likely]] {
      if (num_bits == 0U) {
        return uint64_t{0ULL};
      }
      if (num_bits == 64U) {
        const uint64_t out = bit_buf_;
        bit_buf_ = 0ULL;
        bits_in_buf_ = 0U;
        bit_pos_ += 64U;
        return out;
      }
      const uint64_t out = bit_buf_ >> (64U - num_bits);
      bit_buf_ <<= num_bits;
      bits_in_buf_ = static_cast<uint8_t>(bits_in_buf_ - num_bits);
      bit_pos_ += num_bits;
      return out;
    }
    return ReadBitsSlow(num_bits);
  }

  [[nodiscard]] Result<int64_t> ReadSignedBits(uint8_t num_bits) noexcept;

  // Non-consuming lookahead of `num_bits` (`0 <= num_bits <= 64`); returns
  // `ErrorCode::kEndOfFile` if fewer than `num_bits` remain.
  [[nodiscard]] Result<uint64_t> PeekBits(uint8_t num_bits) const noexcept {
    if (num_bits <= bits_in_buf_ && num_bits <= BitsRemaining()) [[likely]] {
      if (num_bits == 0U) {
        return uint64_t{0ULL};
      }
      return (num_bits == 64U) ? bit_buf_ : (bit_buf_ >> (64U - num_bits));
    }
    return PeekBitsSlow(num_bits);
  }

  // Non-consuming lookahead up to `min<size_t>(max_bits, BitsRemaining())`
  // (`0 <= max_bits <= 64`) for variable-width prefix decoders near stream end.
  [[nodiscard]] Result<uint64_t> PeekAvailableBits(
      uint8_t max_bits, uint8_t* out_avail_bits) const noexcept;

  [[nodiscard]] Status ConsumeBits(uint8_t num_bits) noexcept;

  [[nodiscard]] Status AlignToByte() noexcept;
  [[nodiscard]] Result<Slice> ReadAlignedBytes(std::size_t num_bytes) noexcept;

  [[nodiscard]] constexpr std::size_t BitPosition() const noexcept {
    return bit_pos_;
  }
  [[nodiscard]] constexpr std::size_t BitsRemaining() const noexcept {
    return total_bits_ - bit_pos_;
  }
  [[nodiscard]] constexpr std::size_t TotalBits() const noexcept {
    return total_bits_;
  }
  [[nodiscard]] constexpr bool Eof() const noexcept {
    return bit_pos_ >= total_bits_;
  }
  [[nodiscard]] constexpr bool IsByteAligned() const noexcept {
    return (bit_pos_ & 7U) == 0U;
  }
  [[nodiscard]] constexpr bool IsTruncatedSource() const noexcept {
    return truncated_source_;
  }

  [[nodiscard]] Status SeekToBit(std::size_t bit_offset) noexcept;

 private:
  void Refill() noexcept;
  [[nodiscard]] Result<bool> ReadBitSlow() noexcept;
  [[nodiscard]] Result<uint64_t> ReadBitsSlow(uint8_t num_bits) noexcept;
  [[nodiscard]] Result<uint64_t> PeekBitsSlow(uint8_t num_bits) const noexcept;

  const uint8_t* data_{nullptr};
  std::size_t byte_size_{0U};
  std::size_t total_bits_{0U};
  std::size_t bit_pos_{0U};
  std::size_t next_byte_idx_{0U};
  uint64_t bit_buf_{0ULL};
  uint8_t bits_in_buf_{0U};
  bool truncated_source_{false};
};

static_assert(std::is_trivially_copyable_v<BitReader>,
              "BitReader must be trivially copyable");

}  // namespace aether::common

namespace aether {

using common::BitReader;
using common::BitWriter;

}  // namespace aether
