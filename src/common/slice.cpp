#include "aether/common/slice.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <ostream>
#include <string>
#include <string_view>

namespace aether::common {

namespace {

constexpr std::size_t kMaxByteBufferCapacity =
    std::numeric_limits<std::size_t>::max() / 2U;

constexpr char kHexDigitsLower[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                      '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

constexpr char kHexDigitsUpper[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                      '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

constexpr std::array<uint8_t, 256> BuildHexDecodeTable() noexcept {
  std::array<uint8_t, 256> table{};
  for (auto& entry : table) {
    entry = 0xFFU;
  }
  for (uint8_t c = '0'; c <= '9'; ++c) {
    table[c] = static_cast<uint8_t>(c - '0');
  }
  for (uint8_t c = 'a'; c <= 'f'; ++c) {
    table[c] = static_cast<uint8_t>(10U + (c - 'a'));
  }
  for (uint8_t c = 'A'; c <= 'F'; ++c) {
    table[c] = static_cast<uint8_t>(10U + (c - 'A'));
  }
  return table;
}

constexpr std::array<uint8_t, 256> kHexDecodeTable = BuildHexDecodeTable();

[[nodiscard]] bool PointerInRange(const void* ptr, const uint8_t* begin,
                                  std::size_t span_bytes) noexcept {
  if (ptr == nullptr || span_bytes == 0U) {
    return false;
  }
  const auto addr = reinterpret_cast<std::uintptr_t>(ptr);
  const auto base = reinterpret_cast<std::uintptr_t>(begin);
  return addr >= base && (addr - base) < span_bytes;
}

}  // namespace

std::size_t Slice::SharedPrefixLength(Slice other) const noexcept {
  const std::size_t min_len = (size_ < other.size_) ? size_ : other.size_;
  std::size_t offset = 0U;

  while (min_len - offset >= sizeof(uint64_t)) {
    const uint64_t lhs_word = endian::LoadBE64(data_ + offset);
    const uint64_t rhs_word = endian::LoadBE64(other.data_ + offset);
    const uint64_t diff = lhs_word ^ rhs_word;
    if (diff != 0ULL) {
      return offset + static_cast<std::size_t>(std::countl_zero(diff) >> 3U);
    }
    offset += sizeof(uint64_t);
  }

  while (offset < min_len && data_[offset] == other.data_[offset]) {
    ++offset;
  }
  return offset;
}

std::string Slice::ToHex(bool uppercase) const {
  if (size_ == 0U) {
    return {};
  }
  const char* alphabet = uppercase ? kHexDigitsUpper : kHexDigitsLower;
  std::string out(size_ * 2U, '\0');
  for (std::size_t i = 0U; i < size_; ++i) {
    const uint8_t b = data_[i];
    out[i * 2U] = alphabet[b >> 4U];
    out[i * 2U + 1U] = alphabet[b & 0x0FU];
  }
  return out;
}

Result<ByteBuffer> Slice::FromHex(std::string_view hex, bool allow_0x_prefix) {
  if (allow_0x_prefix && hex.size() >= 2U && hex[0] == '0' &&
      (hex[1] == 'x' || hex[1] == 'X')) {
    hex.remove_prefix(2U);
  }

  if ((hex.size() & 1U) != 0U) {
    return Status::InvalidArgument(
        "Hex string must contain an even number of hex digits");
  }

  const std::size_t byte_len = hex.size() >> 1U;
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(out.TryReserve(byte_len));

  uint8_t* dst = out.WriteUninitialized(byte_len);
  for (std::size_t i = 0U; i < byte_len; ++i) {
    const uint8_t hi =
        kHexDecodeTable[static_cast<unsigned char>(hex[i * 2U])];
    const uint8_t lo =
        kHexDecodeTable[static_cast<unsigned char>(hex[i * 2U + 1U])];
    if ((hi | lo) == 0xFFU) [[unlikely]] {
      return Status::InvalidArgument("Invalid non-hexadecimal character");
    }
    dst[i] = static_cast<uint8_t>((hi << 4U) | lo);
  }
  return out;
}

std::ostream& operator<<(std::ostream& os, const Slice& slice) {
  return os.write(slice.char_data(),
                  static_cast<std::streamsize>(slice.size()));
}

namespace endian {

namespace {

[[nodiscard]] Status ValidateCursor(const Slice* input,
                                    std::size_t needed) noexcept {
  if (input == nullptr) [[unlikely]] {
    return Status::InvalidArgument("Null Slice cursor passed to endian::Read");
  }
  if (input->size() < needed) [[unlikely]] {
    return Status::Corruption(
        "Truncated binary buffer in endian cursor deserialization");
  }
  return Status::Ok();
}

}  // namespace

Result<uint8_t> ReadU8(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint8_t)));
  const uint8_t val = LoadU8(input->data());
  input->RemovePrefix(sizeof(uint8_t));
  return val;
}

Result<int8_t> ReadI8(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(int8_t)));
  const int8_t val = LoadI8(input->data());
  input->RemovePrefix(sizeof(int8_t));
  return val;
}

Result<uint16_t> ReadLE16(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint16_t)));
  const uint16_t val = LoadLE16(input->data());
  input->RemovePrefix(sizeof(uint16_t));
  return val;
}

Result<uint32_t> ReadLE32(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint32_t)));
  const uint32_t val = LoadLE32(input->data());
  input->RemovePrefix(sizeof(uint32_t));
  return val;
}

Result<uint64_t> ReadLE64(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint64_t)));
  const uint64_t val = LoadLE64(input->data());
  input->RemovePrefix(sizeof(uint64_t));
  return val;
}

Result<int16_t> ReadILE16(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint16_t raw, ReadLE16(input));
  return static_cast<int16_t>(raw);
}

Result<int32_t> ReadILE32(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint32_t raw, ReadLE32(input));
  return static_cast<int32_t>(raw);
}

Result<int64_t> ReadILE64(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint64_t raw, ReadLE64(input));
  return static_cast<int64_t>(raw);
}

Result<uint16_t> ReadBE16(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint16_t)));
  const uint16_t val = LoadBE16(input->data());
  input->RemovePrefix(sizeof(uint16_t));
  return val;
}

Result<uint32_t> ReadBE32(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint32_t)));
  const uint32_t val = LoadBE32(input->data());
  input->RemovePrefix(sizeof(uint32_t));
  return val;
}

Result<uint64_t> ReadBE64(Slice* input) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, sizeof(uint64_t)));
  const uint64_t val = LoadBE64(input->data());
  input->RemovePrefix(sizeof(uint64_t));
  return val;
}

Result<int16_t> ReadIBE16(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint16_t raw, ReadBE16(input));
  return static_cast<int16_t>(raw);
}

Result<int32_t> ReadIBE32(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint32_t raw, ReadBE32(input));
  return static_cast<int32_t>(raw);
}

Result<int64_t> ReadIBE64(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint64_t raw, ReadBE64(input));
  return static_cast<int64_t>(raw);
}

Result<float> ReadLEFloat(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint32_t bits, ReadLE32(input));
  return std::bit_cast<float>(bits);
}

Result<double> ReadLEDouble(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint64_t bits, ReadLE64(input));
  return std::bit_cast<double>(bits);
}

Result<float> ReadBEFloat(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint32_t bits, ReadBE32(input));
  return std::bit_cast<float>(bits);
}

Result<double> ReadBEDouble(Slice* input) noexcept {
  AETHER_ASSIGN_OR_RETURN(const uint64_t bits, ReadBE64(input));
  return std::bit_cast<double>(bits);
}

Result<Slice> ReadBytes(Slice* input, std::size_t n) noexcept {
  AETHER_RETURN_IF_ERROR(ValidateCursor(input, n));
  const Slice chunk(input->data(), n);
  input->RemovePrefix(n);
  return chunk;
}

Result<std::string_view> ReadCString(Slice* input) noexcept {
  if (input == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null Slice cursor passed to endian::ReadCString");
  }
  const std::size_t nul_pos = input->FindByte(0U);
  if (nul_pos == Slice::npos) [[unlikely]] {
    return Status::Corruption("Unterminated C-string in binary frame");
  }
  const std::string_view result(input->char_data(), nul_pos);
  input->RemovePrefix(nul_pos + 1U);
  return result;
}

}  // namespace endian

ByteBuffer::ByteBuffer(std::size_t initial_capacity) : data_(inline_storage_) {
  if (initial_capacity > kInlineCapacity) {
    Reserve(initial_capacity);
  }
}

ByteBuffer::ByteBuffer(Slice initial_data) : data_(inline_storage_) {
  if (!initial_data.empty()) {
    Append(initial_data.data(), initial_data.size());
  }
}

ByteBuffer::ByteBuffer(const void* data, std::size_t size)
    : data_(inline_storage_) {
  if (data != nullptr && size > 0U) {
    Append(data, size);
  }
}

ByteBuffer::ByteBuffer(const ByteBuffer& other) : data_(inline_storage_) {
  if (other.size_ > 0U) {
    Append(other.data_, other.size_);
  }
}

ByteBuffer& ByteBuffer::operator=(const ByteBuffer& other) {
  if (this == &other) {
    return *this;
  }
  if (other.size_ <= capacity_) {
    if (other.size_ > 0U) {
      std::memcpy(data_, other.data_, other.size_);
    }
    size_ = other.size_;
    return *this;
  }

  uint8_t* fresh = new uint8_t[other.size_];
  std::memcpy(fresh, other.data_, other.size_);
  if (!IsInline()) {
    delete[] data_;
  }
  data_ = fresh;
  size_ = other.size_;
  capacity_ = other.size_;
  return *this;
}

ByteBuffer::ByteBuffer(ByteBuffer&& other) noexcept : data_(inline_storage_) {
  if (other.IsInline()) {
    if (other.size_ > 0U) {
      std::memcpy(inline_storage_, other.inline_storage_, other.size_);
    }
    size_ = other.size_;
    capacity_ = kInlineCapacity;
    other.size_ = 0U;
  } else {
    data_ = other.data_;
    size_ = other.size_;
    capacity_ = other.capacity_;
    other.data_ = other.inline_storage_;
    other.size_ = 0U;
    other.capacity_ = kInlineCapacity;
  }
}

ByteBuffer& ByteBuffer::operator=(ByteBuffer&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  if (!IsInline()) {
    delete[] data_;
  }
  if (other.IsInline()) {
    data_ = inline_storage_;
    capacity_ = kInlineCapacity;
    size_ = other.size_;
    if (size_ > 0U) {
      std::memcpy(inline_storage_, other.inline_storage_, size_);
    }
    other.size_ = 0U;
  } else {
    data_ = other.data_;
    size_ = other.size_;
    capacity_ = other.capacity_;
    other.data_ = other.inline_storage_;
    other.size_ = 0U;
    other.capacity_ = kInlineCapacity;
  }
  return *this;
}

std::size_t ByteBuffer::ComputeNextCapacity(std::size_t current_cap,
                                            std::size_t required) noexcept {
  if (required <= kInlineCapacity) {
    return kInlineCapacity;
  }
  if (current_cap > kMaxByteBufferCapacity / 2U) {
    return std::max(required, kMaxByteBufferCapacity);
  }
  const std::size_t doubled = current_cap * 2U;
  return (doubled >= required) ? doubled : required;
}

Status ByteBuffer::TryReserve(std::size_t min_capacity) noexcept {
  if (min_capacity <= capacity_) {
    return Status::Ok();
  }
  if (min_capacity > kMaxByteBufferCapacity) [[unlikely]] {
    return Status::OutOfMemory("ByteBuffer requested capacity exceeds maximum");
  }
  const std::size_t new_cap = ComputeNextCapacity(capacity_, min_capacity);
  uint8_t* fresh = new (std::nothrow) uint8_t[new_cap];
  if (fresh == nullptr) [[unlikely]] {
    return Status::OutOfMemory("ByteBuffer heap allocation failed");
  }
  if (size_ > 0U) {
    std::memcpy(fresh, data_, size_);
  }
  if (!IsInline()) {
    delete[] data_;
  }
  data_ = fresh;
  capacity_ = new_cap;
  return Status::Ok();
}

void ByteBuffer::Reserve(std::size_t min_capacity) {
  if (min_capacity <= capacity_) {
    return;
  }
  const std::size_t new_cap = ComputeNextCapacity(capacity_, min_capacity);
  uint8_t* fresh = new uint8_t[new_cap];
  if (size_ > 0U) {
    std::memcpy(fresh, data_, size_);
  }
  if (!IsInline()) {
    delete[] data_;
  }
  data_ = fresh;
  capacity_ = new_cap;
}

void ByteBuffer::ShrinkToFit() noexcept {
  if (IsInline() || size_ == capacity_) {
    return;
  }
  if (size_ <= kInlineCapacity) {
    uint8_t* old_heap = data_;
    if (size_ > 0U) {
      std::memcpy(inline_storage_, old_heap, size_);
    }
    delete[] old_heap;
    data_ = inline_storage_;
    capacity_ = kInlineCapacity;
    return;
  }
  uint8_t* compact = new (std::nothrow) uint8_t[size_];
  if (compact == nullptr) {
    return;
  }
  std::memcpy(compact, data_, size_);
  delete[] data_;
  data_ = compact;
  capacity_ = size_;
}

Status ByteBuffer::TryResize(std::size_t new_size, uint8_t fill) noexcept {
  if (new_size <= size_) {
    size_ = new_size;
    return Status::Ok();
  }
  AETHER_RETURN_IF_ERROR(TryReserve(new_size));
  std::memset(data_ + size_, fill, new_size - size_);
  size_ = new_size;
  return Status::Ok();
}

void ByteBuffer::Resize(std::size_t new_size, uint8_t fill) {
  if (new_size <= size_) {
    size_ = new_size;
    return;
  }
  Reserve(new_size);
  std::memset(data_ + size_, fill, new_size - size_);
  size_ = new_size;
}

uint8_t* ByteBuffer::WriteUninitialized(std::size_t count) {
  if (count == 0U) {
    return data_ + size_;
  }
  if (count > kMaxByteBufferCapacity - size_) [[unlikely]] {
    throw std::bad_alloc();
  }
  Reserve(size_ + count);
  uint8_t* slot = data_ + size_;
  size_ += count;
  return slot;
}

Status ByteBuffer::TryAppend(const void* src, std::size_t len) noexcept {
  if (len == 0U || src == nullptr) {
    return (len == 0U)
               ? Status::Ok()
               : Status::InvalidArgument("Null source with non-zero length");
  }
  if (len > kMaxByteBufferCapacity - size_) [[unlikely]] {
    return Status::OutOfMemory("ByteBuffer append overflows maximum capacity");
  }

  const std::size_t required = size_ + len;
  const bool aliased = PointerInRange(src, data_, capacity_);

  if (required <= capacity_) [[likely]] {
    if (aliased) [[unlikely]] {
      std::memmove(data_ + size_, src, len);
    } else {
      std::memcpy(data_ + size_, src, len);
    }
    size_ = required;
    return Status::Ok();
  }

  const std::size_t alias_offset =
      aliased ? static_cast<std::size_t>(
                    reinterpret_cast<std::uintptr_t>(src) -
                    reinterpret_cast<std::uintptr_t>(data_))
              : 0U;

  const std::size_t new_cap = ComputeNextCapacity(capacity_, required);
  uint8_t* fresh = new (std::nothrow) uint8_t[new_cap];
  if (fresh == nullptr) [[unlikely]] {
    return Status::OutOfMemory("ByteBuffer reallocation failed during append");
  }

  if (size_ > 0U) {
    std::memcpy(fresh, data_, size_);
  }
  if (aliased) {
    std::memcpy(fresh + size_, static_cast<const uint8_t*>(src), len);
    (void)alias_offset;
  } else {
    std::memcpy(fresh + size_, src, len);
  }

  if (!IsInline()) {
    delete[] data_;
  }
  data_ = fresh;
  size_ = required;
  capacity_ = new_cap;
  return Status::Ok();
}

void ByteBuffer::Append(const void* src, std::size_t len) {
  if (len == 0U || src == nullptr) {
    return;
  }
  if (len > kMaxByteBufferCapacity - size_) [[unlikely]] {
    throw std::bad_alloc();
  }

  const std::size_t required = size_ + len;
  const bool aliased = PointerInRange(src, data_, capacity_);

  if (required <= capacity_) [[likely]] {
    if (aliased) [[unlikely]] {
      std::memmove(data_ + size_, src, len);
    } else {
      std::memcpy(data_ + size_, src, len);
    }
    size_ = required;
    return;
  }

  const std::size_t new_cap = ComputeNextCapacity(capacity_, required);
  uint8_t* fresh = new uint8_t[new_cap];
  if (size_ > 0U) {
    std::memcpy(fresh, data_, size_);
  }
  // Copy from src (which remains live until delete[] data_ below) before
  // releasing the old heap buffer so self-aliased Append is 100% safe.
  std::memcpy(fresh + size_, src, len);

  if (!IsInline()) {
    delete[] data_;
  }
  data_ = fresh;
  size_ = required;
  capacity_ = new_cap;
}

void ByteBuffer::AppendFill(uint8_t byte, std::size_t count) {
  if (count == 0U) {
    return;
  }
  if (count > kMaxByteBufferCapacity - size_) [[unlikely]] {
    throw std::bad_alloc();
  }
  Reserve(size_ + count);
  std::memset(data_ + size_, byte, count);
  size_ += count;
}

void ByteBuffer::Swap(ByteBuffer& other) noexcept {
  if (this == &other) {
    return;
  }

  const bool this_inline = IsInline();
  const bool other_inline = other.IsInline();

  if (!this_inline && !other_inline) {
    std::swap(data_, other.data_);
    std::swap(size_, other.size_);
    std::swap(capacity_, other.capacity_);
    return;
  }

  if (this_inline && other_inline) {
    uint8_t tmp[kInlineCapacity];
    if (size_ > 0U) {
      std::memcpy(tmp, inline_storage_, size_);
    }
    if (other.size_ > 0U) {
      std::memcpy(inline_storage_, other.inline_storage_, other.size_);
    }
    if (size_ > 0U) {
      std::memcpy(other.inline_storage_, tmp, size_);
    }
    std::swap(size_, other.size_);
    return;
  }

  if (this_inline) {
    // this is inline, other is heap
    uint8_t* heap_ptr = other.data_;
    const std::size_t heap_size = other.size_;
    const std::size_t heap_cap = other.capacity_;

    if (size_ > 0U) {
      std::memcpy(other.inline_storage_, inline_storage_, size_);
    }
    other.data_ = other.inline_storage_;
    other.size_ = size_;
    other.capacity_ = kInlineCapacity;

    data_ = heap_ptr;
    size_ = heap_size;
    capacity_ = heap_cap;
  } else {
    // this is heap, other is inline
    other.Swap(*this);
  }
}

}  // namespace aether::common
