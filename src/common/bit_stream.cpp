#include "aether/common/bit_stream.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <utility>

namespace aether::common {

namespace {

[[nodiscard]] constexpr std::size_t ComputePhysicalBits(
    std::size_t byte_size) noexcept {
  constexpr std::size_t kMaxSafeBytes =
      std::numeric_limits<std::size_t>::max() >> 3U;
  return (byte_size <= kMaxSafeBytes)
             ? (byte_size << 3U)
             : std::numeric_limits<std::size_t>::max();
}

[[nodiscard]] bool SliceAliasesByteBuffer(Slice s,
                                          const ByteBuffer& buf) noexcept {
  if (s.empty() || buf.capacity() == 0U) {
    return false;
  }
  const auto s_addr = reinterpret_cast<uintptr_t>(s.data());
  const auto b_addr = reinterpret_cast<uintptr_t>(buf.data());
  return s_addr >= b_addr && (s_addr - b_addr) < buf.capacity();
}

[[nodiscard]] constexpr int64_t SignExtendTo64(uint64_t raw,
                                               uint8_t num_bits) noexcept {
  if (num_bits >= 64U) {
    return static_cast<int64_t>(raw);
  }
  const uint32_t shift = 64U - static_cast<uint32_t>(num_bits);
  return static_cast<int64_t>(raw << shift) >> shift;
}

// ============================================================================
// Compile-Time `consteval` Verification of Register Split, Masking & Sign-Ext
// ============================================================================

struct ConstexprBitBuffer final {
  std::array<uint8_t, 256> bytes{};
  std::size_t byte_len{0U};
  std::size_t total_bits{0U};
  uint64_t bit_buf{0ULL};
  uint8_t bits_in_buf{0U};

  constexpr void Write(uint64_t value, uint8_t num_bits) noexcept {
    if (num_bits == 0U) {
      return;
    }
    const uint64_t masked = (num_bits == 64U)
                                ? value
                                : (value & ((uint64_t{1} << num_bits) - 1ULL));
    const uint32_t free_bits = 64U - static_cast<uint32_t>(bits_in_buf);
    if (num_bits < free_bits) {
      bit_buf |= (masked << (free_bits - num_bits));
      bits_in_buf = static_cast<uint8_t>(bits_in_buf + num_bits);
    } else if (num_bits == free_bits) {
      const uint64_t word = bit_buf | masked;
      for (std::size_t i = 0U; i < 8U; ++i) {
        bytes[byte_len++] =
            static_cast<uint8_t>((word >> ((7U - i) * 8U)) & 0xFFULL);
      }
      bit_buf = 0ULL;
      bits_in_buf = 0U;
    } else {
      const uint32_t rem = static_cast<uint32_t>(num_bits) - free_bits;
      const uint64_t word = bit_buf | (masked >> rem);
      for (std::size_t i = 0U; i < 8U; ++i) {
        bytes[byte_len++] =
            static_cast<uint8_t>((word >> ((7U - i) * 8U)) & 0xFFULL);
      }
      bit_buf = masked << (64U - rem);
      bits_in_buf = static_cast<uint8_t>(rem);
    }
    total_bits += num_bits;
  }

  constexpr void Finish() noexcept {
    const std::size_t tail = (static_cast<std::size_t>(bits_in_buf) + 7U) >> 3U;
    for (std::size_t i = 0U; i < tail; ++i) {
      bytes[byte_len++] =
          static_cast<uint8_t>((bit_buf >> ((7U - i) * 8U)) & 0xFFULL);
    }
  }
};

struct ConstexprBitReader final {
  const uint8_t* data{nullptr};
  std::size_t byte_size{0U};
  std::size_t total_bits{0U};
  std::size_t bit_pos{0U};
  std::size_t next_byte_idx{0U};
  uint64_t bit_buf{0ULL};
  uint8_t bits_in_buf{0U};

  constexpr void Refill() noexcept {
    if (bits_in_buf > 56U || next_byte_idx >= byte_size) {
      return;
    }
    if (byte_size - next_byte_idx >= 8U) {
      uint64_t raw = 0ULL;
      for (std::size_t i = 0U; i < 8U; ++i) {
        raw = (raw << 8U) | static_cast<uint64_t>(data[next_byte_idx + i]);
      }
      const uint32_t consume = (64U - static_cast<uint32_t>(bits_in_buf)) >> 3U;
      const uint64_t kept =
          (consume == 8U) ? raw : (raw & (~uint64_t{0} << ((8U - consume) * 8U)));
      bit_buf |= (bits_in_buf == 0U) ? kept : (kept >> bits_in_buf);
      next_byte_idx += consume;
      bits_in_buf = static_cast<uint8_t>(bits_in_buf + consume * 8U);
      return;
    }
    while (bits_in_buf <= 56U && next_byte_idx < byte_size) {
      bit_buf |= static_cast<uint64_t>(data[next_byte_idx++])
                 << (56U - bits_in_buf);
      bits_in_buf = static_cast<uint8_t>(bits_in_buf + 8U);
    }
  }

  constexpr bool Read(uint8_t num_bits, uint64_t* out) noexcept {
    if (num_bits > 64U || (total_bits - bit_pos) < num_bits) {
      return false;
    }
    if (num_bits == 0U) {
      *out = 0ULL;
      return true;
    }
    if (num_bits > bits_in_buf) {
      Refill();
    }
    if (num_bits <= bits_in_buf) {
      if (num_bits == 64U) {
        *out = bit_buf;
        bit_buf = 0ULL;
        bits_in_buf = 0U;
      } else {
        *out = bit_buf >> (64U - num_bits);
        bit_buf <<= num_bits;
        bits_in_buf = static_cast<uint8_t>(bits_in_buf - num_bits);
      }
      bit_pos += num_bits;
      return true;
    }
    const uint8_t hi_bits = bits_in_buf;
    const uint8_t lo_bits = static_cast<uint8_t>(num_bits - hi_bits);
    const uint64_t hi_part =
        (num_bits == 64U) ? bit_buf : (bit_buf >> (64U - num_bits));
    bit_buf = 0ULL;
    bits_in_buf = 0U;
    Refill();
    const uint64_t lo_part = bit_buf >> (64U - lo_bits);
    bit_buf <<= lo_bits;
    bits_in_buf = static_cast<uint8_t>(bits_in_buf - lo_bits);
    bit_pos += num_bits;
    *out = hi_part | lo_part;
    return true;
  }
};

consteval bool VerifyBitStreamInvariants() noexcept {
  // E1 & E2: Test every odd alignment `prefix_bits` in 0..63 followed by a full
  // 64-bit write, a garbage-masked 3-bit write, a 0-bit write, and a 61-bit
  // write, plus sub-byte EOF check (`E4`).
  constexpr uint64_t kMagic64 = 0xFEDCBA9876543210ULL;
  constexpr uint64_t kMagic61 = 0x1555AAAA5555AAAAULL;

  for (uint8_t prefix_bits = 0U; prefix_bits <= 63U; ++prefix_bits) {
    ConstexprBitBuffer w{};
    const uint64_t prefix_val =
        (prefix_bits == 0U)
            ? 0ULL
            : (0xA5A5A5A5A5A5A5A5ULL & ((uint64_t{1} << prefix_bits) - 1ULL));
    w.Write(0xFFFFFFFFFFFFFFFFULL, 0U);  // E2: 0-bit write is strict no-op.
    w.Write(prefix_val, prefix_bits);
    w.Write(kMagic64, 64U);              // E1: 64-bit cross-register split.
    w.Write(0xFFULL, 3U);                // E2: masks 0xFF -> 0b111 (7).
    w.Write(kMagic61, 61U);
    w.Finish();

    ConstexprBitReader r{w.bytes.data(), w.byte_len, w.total_bits};
    r.Refill();

    uint64_t v = 99ULL;
    if (!r.Read(0U, &v) || v != 0ULL) {
      return false;
    }
    if (!r.Read(prefix_bits, &v) || v != prefix_val) {
      return false;
    }
    if (!r.Read(64U, &v) || v != kMagic64) {
      return false;
    }
    if (!r.Read(3U, &v) || v != 0x07ULL) {
      return false;
    }
    if (!r.Read(61U, &v) || v != kMagic61) {
      return false;
    }
    // E4: Reading 1 bit past `exact_total_bits` fails even when padding bits
    // remain in the final byte!
    if (r.Read(1U, &v)) {
      return false;
    }
  }

  // C3: Verify two's-complement SignExtendTo64 across Gorilla buckets (7b, 9b,
  // 12b, 64b).
  if (SignExtendTo64(0x7FULL & static_cast<uint64_t>(-63LL), 7U) != -63LL ||
      SignExtendTo64(63ULL, 7U) != 63LL ||
      SignExtendTo64(0x1FFULL & static_cast<uint64_t>(-255LL), 9U) != -255LL ||
      SignExtendTo64(255ULL, 9U) != 255LL ||
      SignExtendTo64(0xFFFULL & static_cast<uint64_t>(-2047LL), 12U) !=
          -2047LL ||
      SignExtendTo64(2047ULL, 12U) != 2047LL ||
      SignExtendTo64(static_cast<uint64_t>(std::numeric_limits<int64_t>::min()),
                     64U) != std::numeric_limits<int64_t>::min() ||
      SignExtendTo64(static_cast<uint64_t>(std::numeric_limits<int64_t>::max()),
                     64U) != std::numeric_limits<int64_t>::max()) {
    return false;
  }

  return true;
}

static_assert(VerifyBitStreamInvariants(),
              "BitWriter / BitReader register invariants failed verification");

}  // namespace

// ============================================================================
// `BitWriter` Implementation
// ============================================================================

BitWriter::BitWriter() noexcept : dst_(&owned_buf_) {}

BitWriter::BitWriter(std::size_t initial_byte_capacity)
    : owned_buf_(initial_byte_capacity), dst_(&owned_buf_) {}

BitWriter::BitWriter(ByteBuffer* external_buf) noexcept
    : dst_(external_buf != nullptr ? external_buf : &owned_buf_),
      base_byte_offset_(dst_->size()) {}

BitWriter::BitWriter(BitWriter&& other) noexcept
    : owned_buf_(std::move(other.owned_buf_)),
      dst_((other.dst_ == &other.owned_buf_) ? &owned_buf_ : other.dst_),
      base_byte_offset_(other.base_byte_offset_),
      total_bits_written_(other.total_bits_written_),
      bit_buf_(other.bit_buf_),
      bits_in_buf_(other.bits_in_buf_),
      materialized_tail_bytes_(other.materialized_tail_bytes_) {
  other.dst_ = &other.owned_buf_;
  other.base_byte_offset_ = 0U;
  other.total_bits_written_ = 0U;
  other.bit_buf_ = 0ULL;
  other.bits_in_buf_ = 0U;
  other.materialized_tail_bytes_ = 0U;
}

BitWriter& BitWriter::operator=(BitWriter&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  const bool uses_owned = (other.dst_ == &other.owned_buf_);
  owned_buf_ = std::move(other.owned_buf_);
  dst_ = uses_owned ? &owned_buf_ : other.dst_;
  base_byte_offset_ = other.base_byte_offset_;
  total_bits_written_ = other.total_bits_written_;
  bit_buf_ = other.bit_buf_;
  bits_in_buf_ = other.bits_in_buf_;
  materialized_tail_bytes_ = other.materialized_tail_bytes_;

  other.dst_ = &other.owned_buf_;
  other.base_byte_offset_ = 0U;
  other.total_bits_written_ = 0U;
  other.bit_buf_ = 0ULL;
  other.bits_in_buf_ = 0U;
  other.materialized_tail_bytes_ = 0U;
  return *this;
}

void BitWriter::Reset() noexcept {
  if (dst_ == &owned_buf_) {
    owned_buf_.Clear();
    base_byte_offset_ = 0U;
  } else {
    dst_->Truncate(base_byte_offset_);
  }
  total_bits_written_ = 0U;
  bit_buf_ = 0ULL;
  bits_in_buf_ = 0U;
  materialized_tail_bytes_ = 0U;
}

void BitWriter::Reset(ByteBuffer* external_buf) noexcept {
  owned_buf_.Clear();
  dst_ = (external_buf != nullptr) ? external_buf : &owned_buf_;
  base_byte_offset_ = dst_->size();
  total_bits_written_ = 0U;
  bit_buf_ = 0ULL;
  bits_in_buf_ = 0U;
  materialized_tail_bytes_ = 0U;
}

void BitWriter::UnmaterializeTail() noexcept {
  if (materialized_tail_bytes_ > 0U) {
    dst_->Truncate(dst_->size() - materialized_tail_bytes_);
    materialized_tail_bytes_ = 0U;
  }
}

Status BitWriter::TryWriteBits(uint64_t value, uint8_t num_bits) noexcept {
  if (num_bits > 64U) [[unlikely]] {
    return Status::InvalidArgument(
        "BitWriter::TryWriteBits num_bits must be in range [0, 64]");
  }
  if (num_bits == 0U) {
    return Status::Ok();
  }

  UnmaterializeTail();

  const uint64_t masked =
      (num_bits == 64U) ? value : (value & ((uint64_t{1} << num_bits) - 1ULL));
  const uint32_t free_bits = 64U - static_cast<uint32_t>(bits_in_buf_);

  if (num_bits < free_bits) [[likely]] {
    bit_buf_ |= (masked << (free_bits - num_bits));
    bits_in_buf_ = static_cast<uint8_t>(bits_in_buf_ + num_bits);
    total_bits_written_ += num_bits;
    return Status::Ok();
  }

  if (num_bits == free_bits) {
    const uint64_t full_word = bit_buf_ | masked;
    uint8_t word_be[8];
    endian::StoreBE64(word_be, full_word);
    AETHER_RETURN_IF_ERROR(dst_->TryAppend(word_be, sizeof(word_be)));
    bit_buf_ = 0ULL;
    bits_in_buf_ = 0U;
    total_bits_written_ += num_bits;
    return Status::Ok();
  }

  const uint32_t rem_bits = static_cast<uint32_t>(num_bits) - free_bits;
  const uint64_t full_word = bit_buf_ | (masked >> rem_bits);
  uint8_t word_be[8];
  endian::StoreBE64(word_be, full_word);
  AETHER_RETURN_IF_ERROR(dst_->TryAppend(word_be, sizeof(word_be)));

  bit_buf_ = masked << (64U - rem_bits);
  bits_in_buf_ = static_cast<uint8_t>(rem_bits);
  total_bits_written_ += num_bits;
  return Status::Ok();
}

Status BitWriter::TryWriteSignedBits(int64_t value, uint8_t num_bits) noexcept {
  if (num_bits == 0U || num_bits > 64U) [[unlikely]] {
    return Status::InvalidArgument(
        "BitWriter::TryWriteSignedBits num_bits must be in range [1, 64]");
  }
  return TryWriteBits(static_cast<uint64_t>(value), num_bits);
}

void BitWriter::WriteBits(uint64_t value, uint8_t num_bits) {
  if (num_bits > 64U) [[unlikely]] {
    num_bits = 64U;
  }
  const Status st = TryWriteBits(value, num_bits);
  if (!st.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status BitWriter::TryAlignToByte(bool pad_one) noexcept {
  const uint8_t rem =
      static_cast<uint8_t>((8U - (total_bits_written_ & 7U)) & 7U);
  if (rem == 0U) {
    return Status::Ok();
  }
  const uint64_t pad_bits = pad_one ? ((uint64_t{1} << rem) - 1ULL) : 0ULL;
  return TryWriteBits(pad_bits, rem);
}

void BitWriter::AlignToByte(bool pad_one) {
  const Status st = TryAlignToByte(pad_one);
  if (!st.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Status BitWriter::TryWriteAlignedBytes(Slice bytes) noexcept {
  const bool aliased = SliceAliasesByteBuffer(bytes, *dst_);
  const std::size_t alias_offset =
      aliased ? static_cast<std::size_t>(bytes.data() - dst_->data()) : 0U;

  AETHER_RETURN_IF_ERROR(TryAlignToByte(false));
  UnmaterializeTail();

  const std::size_t buffered_whole_bytes =
      static_cast<std::size_t>(bits_in_buf_ >> 3U);
  if (bytes.size() > (std::numeric_limits<std::size_t>::max() >> 3U) ||
      total_bits_written_ >
          std::numeric_limits<std::size_t>::max() - (bytes.size() << 3U))
      [[unlikely]] {
    return Status::OutOfMemory("BitWriter bit count overflow");
  }

  const std::size_t total_needed =
      dst_->size() + buffered_whole_bytes + bytes.size();
  AETHER_RETURN_IF_ERROR(dst_->TryReserve(total_needed));

  if (buffered_whole_bytes > 0U) {
    uint8_t word_be[8];
    endian::StoreBE64(word_be, bit_buf_);
    AETHER_RETURN_IF_ERROR(dst_->TryAppend(word_be, buffered_whole_bytes));
    bit_buf_ = 0ULL;
    bits_in_buf_ = 0U;
  }

  if (!bytes.empty()) {
    const uint8_t* src = aliased ? (dst_->data() + alias_offset) : bytes.data();
    AETHER_RETURN_IF_ERROR(dst_->TryAppend(src, bytes.size()));
    total_bits_written_ += (bytes.size() << 3U);
  }
  return Status::Ok();
}

void BitWriter::WriteAlignedBytes(Slice bytes) {
  const Status st = TryWriteAlignedBytes(bytes);
  if (!st.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
}

Result<Slice> BitWriter::TryFinish() noexcept {
  if (bits_in_buf_ > 0U && materialized_tail_bytes_ == 0U) {
    const auto tail_bytes = static_cast<uint8_t>((bits_in_buf_ + 7U) >> 3U);
    uint8_t word_be[8];
    endian::StoreBE64(word_be, bit_buf_);
    AETHER_RETURN_IF_ERROR(dst_->TryAppend(word_be, tail_bytes));
    materialized_tail_bytes_ = tail_bytes;
  }
  return Slice(dst_->data() + base_byte_offset_,
               dst_->size() - base_byte_offset_);
}

Slice BitWriter::Finish() {
  Result<Slice> res = TryFinish();
  if (!res.ok()) [[unlikely]] {
    throw std::bad_alloc();
  }
  return res.value();
}

// ============================================================================
// `BitReader` Implementation
// ============================================================================

BitReader::BitReader(Slice bytes) noexcept
    : data_(bytes.data()),
      byte_size_(bytes.size()),
      total_bits_(ComputePhysicalBits(bytes.size())) {
  Refill();
}

BitReader::BitReader(Slice bytes, std::size_t exact_total_bits) noexcept
    : data_(bytes.data()), byte_size_(bytes.size()) {
  const std::size_t physical_bits = ComputePhysicalBits(bytes.size());
  if (exact_total_bits > physical_bits) {
    total_bits_ = physical_bits;
    truncated_source_ = true;
  } else {
    total_bits_ = exact_total_bits;
    truncated_source_ = false;
  }
  Refill();
}

void BitReader::Refill() noexcept {
  if (bits_in_buf_ > 56U || next_byte_idx_ >= byte_size_) {
    return;
  }

  const std::size_t avail_bytes = byte_size_ - next_byte_idx_;
  if (avail_bytes >= 8U) [[likely]] {
    const uint64_t raw = endian::LoadBE64(data_ + next_byte_idx_);
    const uint32_t consume_bytes =
        (64U - static_cast<uint32_t>(bits_in_buf_)) >> 3U;
    const uint64_t kept =
        (consume_bytes == 8U)
            ? raw
            : (raw & (~uint64_t{0} << ((8U - consume_bytes) * 8U)));
    bit_buf_ |= (bits_in_buf_ == 0U) ? kept : (kept >> bits_in_buf_);
    next_byte_idx_ += consume_bytes;
    bits_in_buf_ = static_cast<uint8_t>(bits_in_buf_ + consume_bytes * 8U);
    return;
  }

  while (bits_in_buf_ <= 56U && next_byte_idx_ < byte_size_) {
    const uint64_t b = data_[next_byte_idx_++];
    bit_buf_ |= (b << (56U - bits_in_buf_));
    bits_in_buf_ = static_cast<uint8_t>(bits_in_buf_ + 8U);
  }
}

Result<bool> BitReader::ReadBitSlow() noexcept {
  if (bit_pos_ >= total_bits_) [[unlikely]] {
    return Status::EndOfFile("BitReader::ReadBit reached end of bit stream");
  }
  Refill();
  const bool bit = (bit_buf_ >> 63U) != 0ULL;
  bit_buf_ <<= 1U;
  --bits_in_buf_;
  ++bit_pos_;
  return bit;
}

Result<uint64_t> BitReader::ReadBitsSlow(uint8_t num_bits) noexcept {
  if (num_bits > 64U) [[unlikely]] {
    return Status::InvalidArgument(
        "BitReader::ReadBits num_bits must be in range [0, 64]");
  }
  if (num_bits == 0U) {
    return uint64_t{0ULL};
  }
  if (BitsRemaining() < num_bits) [[unlikely]] {
    return Status::EndOfFile("BitReader::ReadBits reached end of bit stream");
  }

  Refill();
  if (num_bits <= bits_in_buf_) [[likely]] {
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

  // Cross-register split (`57 <= bits_in_buf_ <= 63` and `bits_in_buf_ <
  // num_bits <= 64`).
  const uint8_t hi_bits = bits_in_buf_;
  const uint8_t lo_bits = static_cast<uint8_t>(num_bits - hi_bits);
  const uint64_t hi_part =
      (num_bits == 64U) ? bit_buf_ : (bit_buf_ >> (64U - num_bits));

  bit_buf_ = 0ULL;
  bits_in_buf_ = 0U;
  Refill();

  const uint64_t lo_part = bit_buf_ >> (64U - lo_bits);
  bit_buf_ <<= lo_bits;
  bits_in_buf_ = static_cast<uint8_t>(bits_in_buf_ - lo_bits);
  bit_pos_ += num_bits;
  return hi_part | lo_part;
}

Result<int64_t> BitReader::ReadSignedBits(uint8_t num_bits) noexcept {
  if (num_bits == 0U || num_bits > 64U) [[unlikely]] {
    return Status::InvalidArgument(
        "BitReader::ReadSignedBits num_bits must be in range [1, 64]");
  }
  AETHER_ASSIGN_OR_RETURN(const uint64_t raw, ReadBits(num_bits));
  return SignExtendTo64(raw, num_bits);
}

Result<uint64_t> BitReader::PeekBitsSlow(uint8_t num_bits) const noexcept {
  if (num_bits > 64U) [[unlikely]] {
    return Status::InvalidArgument(
        "BitReader::PeekBits num_bits must be in range [0, 64]");
  }
  if (num_bits == 0U) {
    return uint64_t{0ULL};
  }
  if (BitsRemaining() < num_bits) [[unlikely]] {
    return Status::EndOfFile("BitReader::PeekBits reached end of bit stream");
  }
  BitReader shadow(*this);
  return shadow.ReadBits(num_bits);
}

Result<uint64_t> BitReader::PeekAvailableBits(
    uint8_t max_bits, uint8_t* out_avail_bits) const noexcept {
  if (max_bits > 64U || out_avail_bits == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "BitReader::PeekAvailableBits invalid arguments");
  }
  const std::size_t rem = BitsRemaining();
  const auto avail = static_cast<uint8_t>(
      std::min<std::size_t>(static_cast<std::size_t>(max_bits), rem));
  *out_avail_bits = avail;
  if (avail == 0U) {
    return uint64_t{0ULL};
  }
  return PeekBits(avail);
}

Status BitReader::ConsumeBits(uint8_t num_bits) noexcept {
  if (num_bits > 64U) [[unlikely]] {
    return Status::InvalidArgument(
        "BitReader::ConsumeBits num_bits must be in range [0, 64]");
  }
  if (num_bits == 0U) {
    return Status::Ok();
  }
  AETHER_ASSIGN_OR_RETURN([[maybe_unused]] const uint64_t discarded,
                          ReadBits(num_bits));
  return Status::Ok();
}

Status BitReader::AlignToByte() noexcept {
  const auto rem = static_cast<uint8_t>((8U - (bit_pos_ & 7U)) & 7U);
  if (rem == 0U) {
    return Status::Ok();
  }
  if (BitsRemaining() < rem) [[unlikely]] {
    return Status::EndOfFile(
        "BitReader::AlignToByte reached end of bit stream before byte boundary");
  }
  return ConsumeBits(rem);
}

Result<Slice> BitReader::ReadAlignedBytes(std::size_t num_bytes) noexcept {
  BitReader shadow(*this);
  AETHER_RETURN_IF_ERROR(shadow.AlignToByte());

  if (num_bytes > (shadow.BitsRemaining() >> 3U)) [[unlikely]] {
    return Status::EndOfFile(
        "BitReader::ReadAlignedBytes exceeds remaining stream bytes");
  }

  const std::size_t cur_byte_offset = shadow.bit_pos_ >> 3U;
  const Slice chunk(shadow.data_ + cur_byte_offset, num_bytes);

  const std::size_t next_offset = cur_byte_offset + num_bytes;
  shadow.bit_pos_ = next_offset << 3U;
  shadow.next_byte_idx_ = next_offset;
  shadow.bit_buf_ = 0ULL;
  shadow.bits_in_buf_ = 0U;
  shadow.Refill();

  *this = shadow;
  return chunk;
}

Status BitReader::SeekToBit(std::size_t bit_offset) noexcept {
  if (bit_offset > total_bits_) [[unlikely]] {
    return Status::OutOfRange(
        "BitReader::SeekToBit offset exceeds total stream bits");
  }

  bit_pos_ = bit_offset;
  bit_buf_ = 0ULL;
  bits_in_buf_ = 0U;

  if (bit_offset == total_bits_) {
    next_byte_idx_ = (total_bits_ + 7U) >> 3U;
    return Status::Ok();
  }

  next_byte_idx_ = bit_offset >> 3U;
  Refill();

  const auto intra_byte_skip = static_cast<uint8_t>(bit_offset & 7U);
  if (intra_byte_skip > 0U) {
    bit_buf_ <<= intra_byte_skip;
    bits_in_buf_ = static_cast<uint8_t>(bits_in_buf_ - intra_byte_skip);
  }
  return Status::Ok();
}

}  // namespace aether::common
