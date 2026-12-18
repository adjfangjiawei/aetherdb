#pragma once

#include <bit>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iosfwd>
#include <span>
#include <string>
#include <string_view>

#include "aether/common/status.h"

namespace aether::common {

class ByteBuffer;

class Slice final {
 public:
  static constexpr std::size_t npos = static_cast<std::size_t>(-1);

  constexpr Slice() noexcept = default;

  constexpr Slice(std::nullptr_t) noexcept
      : data_(&kEmptyByte), size_(0U) {}

  constexpr Slice(std::nullptr_t, std::size_t /*size*/) noexcept
      : data_(&kEmptyByte), size_(0U) {}

  constexpr Slice(const uint8_t* data, std::size_t size) noexcept
      : data_(data != nullptr ? data : &kEmptyByte),
        size_(data != nullptr ? size : 0U) {}

  Slice(const char* data, std::size_t size) noexcept
      : data_(data != nullptr ? reinterpret_cast<const uint8_t*>(data)
                              : &kEmptyByte),
        size_(data != nullptr ? size : 0U) {}

  Slice(const void* data, std::size_t size) noexcept
      : data_(data != nullptr ? static_cast<const uint8_t*>(data)
                              : &kEmptyByte),
        size_(data != nullptr ? size : 0U) {}

  Slice(const char* cstr) noexcept
      : data_(cstr != nullptr ? reinterpret_cast<const uint8_t*>(cstr)
                              : &kEmptyByte),
        size_(cstr != nullptr ? std::char_traits<char>::length(cstr) : 0U) {}

  Slice(std::string_view sv) noexcept
      : data_(sv.data() != nullptr ? reinterpret_cast<const uint8_t*>(sv.data())
                                   : &kEmptyByte),
        size_(sv.size()) {}

  Slice(const std::string& str) noexcept
      : data_(reinterpret_cast<const uint8_t*>(str.data())),
        size_(str.size()) {}

  Slice(std::span<const uint8_t> sp) noexcept
      : data_(sp.data() != nullptr ? sp.data() : &kEmptyByte),
        size_(sp.size()) {}

  Slice(std::span<const std::byte> sp) noexcept
      : data_(sp.data() != nullptr ? reinterpret_cast<const uint8_t*>(sp.data())
                                   : &kEmptyByte),
        size_(sp.size()) {}

  inline Slice(const ByteBuffer& buf) noexcept;

  [[nodiscard]] constexpr const uint8_t* data() const noexcept { return data_; }
  [[nodiscard]] const char* char_data() const noexcept {
    return reinterpret_cast<const char*>(data_);
  }
  [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }
  [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0U; }

  [[nodiscard]] constexpr const uint8_t* begin() const noexcept {
    return data_;
  }
  [[nodiscard]] constexpr const uint8_t* end() const noexcept {
    return data_ + size_;
  }
  [[nodiscard]] constexpr const uint8_t* cbegin() const noexcept {
    return data_;
  }
  [[nodiscard]] constexpr const uint8_t* cend() const noexcept {
    return data_ + size_;
  }

  [[nodiscard]] constexpr uint8_t front() const noexcept { return data_[0]; }
  [[nodiscard]] constexpr uint8_t back() const noexcept {
    return data_[size_ - 1U];
  }

  [[nodiscard]] constexpr uint8_t operator[](std::size_t index) const noexcept {
    return data_[index];
  }

  [[nodiscard]] Result<uint8_t> At(std::size_t index) const noexcept {
    if (index >= size_) [[unlikely]] {
      return Status::OutOfRange("Slice::At index out of bounds");
    }
    return data_[index];
  }

  constexpr void Clear() noexcept {
    data_ = &kEmptyByte;
    size_ = 0U;
  }

  constexpr void RemovePrefix(std::size_t n) noexcept {
    const std::size_t step = (n <= size_) ? n : size_;
    data_ += step;
    size_ -= step;
  }

  constexpr void RemoveSuffix(std::size_t n) noexcept {
    size_ = (n <= size_) ? (size_ - n) : 0U;
  }

  [[nodiscard]] bool ConsumePrefix(Slice prefix) noexcept {
    if (!StartsWith(prefix)) {
      return false;
    }
    RemovePrefix(prefix.size_);
    return true;
  }

  [[nodiscard]] bool ConsumeSuffix(Slice suffix) noexcept {
    if (!EndsWith(suffix)) {
      return false;
    }
    RemoveSuffix(suffix.size_);
    return true;
  }

  [[nodiscard]] constexpr Slice SubSlice(std::size_t offset,
                                         std::size_t len = npos) const noexcept {
    if (offset >= size_) {
      return Slice{};
    }
    const std::size_t avail = size_ - offset;
    const std::size_t actual = (len < avail) ? len : avail;
    return Slice(data_ + offset, actual);
  }

  [[nodiscard]] Result<Slice> CheckedSubSlice(
      std::size_t offset, std::size_t len) const noexcept {
    if (offset > size_ || len > (size_ - offset)) [[unlikely]] {
      return Status::OutOfRange("Slice::CheckedSubSlice range out of bounds");
    }
    return Slice(data_ + offset, len);
  }

  [[nodiscard]] bool StartsWith(Slice prefix) const noexcept {
    return size_ >= prefix.size_ &&
           (prefix.size_ == 0U ||
            std::memcmp(data_, prefix.data_, prefix.size_) == 0);
  }

  [[nodiscard]] bool EndsWith(Slice suffix) const noexcept {
    return size_ >= suffix.size_ &&
           (suffix.size_ == 0U ||
            std::memcmp(data_ + (size_ - suffix.size_), suffix.data_,
                        suffix.size_) == 0);
  }

  [[nodiscard]] std::size_t SharedPrefixLength(Slice other) const noexcept;

  [[nodiscard]] std::size_t FindByte(
      uint8_t target, std::size_t start_offset = 0U) const noexcept {
    if (start_offset >= size_) {
      return npos;
    }
    const void* found =
        std::memchr(data_ + start_offset, target, size_ - start_offset);
    if (found == nullptr) {
      return npos;
    }
    return static_cast<std::size_t>(static_cast<const uint8_t*>(found) - data_);
  }

  [[nodiscard]] int Compare(Slice other) const noexcept {
    const std::size_t min_len = (size_ < other.size_) ? size_ : other.size_;
    if (min_len > 0U) {
      const int cmp = std::memcmp(data_, other.data_, min_len);
      if (cmp != 0) {
        return cmp;
      }
    }
    if (size_ < other.size_) {
      return -1;
    }
    if (size_ > other.size_) {
      return 1;
    }
    return 0;
  }

  [[nodiscard]] std::span<const uint8_t> AsSpan() const noexcept {
    return std::span<const uint8_t>(data_, size_);
  }

  [[nodiscard]] std::string_view ToStringView() const noexcept {
    return std::string_view(reinterpret_cast<const char*>(data_), size_);
  }

  [[nodiscard]] std::string ToString() const {
    return std::string(reinterpret_cast<const char*>(data_), size_);
  }

  [[nodiscard]] std::string ToHex(bool uppercase = false) const;

  [[nodiscard]] static Result<ByteBuffer> FromHex(
      std::string_view hex, bool allow_0x_prefix = true);

  [[nodiscard]] friend bool operator==(const Slice& lhs,
                                       const Slice& rhs) noexcept {
    return lhs.size_ == rhs.size_ &&
           (lhs.size_ == 0U || std::memcmp(lhs.data_, rhs.data_, lhs.size_) == 0);
  }

  [[nodiscard]] friend std::strong_ordering operator<=>(
      const Slice& lhs, const Slice& rhs) noexcept {
    const int cmp = lhs.Compare(rhs);
    if (cmp < 0) {
      return std::strong_ordering::less;
    }
    if (cmp > 0) {
      return std::strong_ordering::greater;
    }
    return std::strong_ordering::equal;
  }

  friend std::ostream& operator<<(std::ostream& os, const Slice& slice);

 private:
  static inline constexpr uint8_t kEmptyByte = 0U;

  const uint8_t* data_{&kEmptyByte};
  std::size_t size_{0U};
};

namespace endian {

[[nodiscard]] constexpr uint16_t ByteSwap16(uint16_t v) noexcept {
#if defined(__clang__) || defined(__GNUC__)
  return __builtin_bswap16(v);
#else
  return static_cast<uint16_t>((v << 8U) | (v >> 8U));
#endif
}

[[nodiscard]] constexpr uint32_t ByteSwap32(uint32_t v) noexcept {
#if defined(__clang__) || defined(__GNUC__)
  return __builtin_bswap32(v);
#else
  return ((v & 0x000000FFU) << 24U) | ((v & 0x0000FF00U) << 8U) |
         ((v & 0x00FF0000U) >> 8U) | ((v & 0xFF000000U) >> 24U);
#endif
}

[[nodiscard]] constexpr uint64_t ByteSwap64(uint64_t v) noexcept {
#if defined(__clang__) || defined(__GNUC__)
  return __builtin_bswap64(v);
#else
  return ((v & 0x00000000000000FFULL) << 56U) |
         ((v & 0x000000000000FF00ULL) << 40U) |
         ((v & 0x0000000000FF0000ULL) << 24U) |
         ((v & 0x00000000FF000000ULL) << 8U) |
         ((v & 0x000000FF00000000ULL) >> 8U) |
         ((v & 0x0000FF0000000000ULL) >> 24U) |
         ((v & 0x00FF000000000000ULL) >> 40U) |
         ((v & 0xFF00000000000000ULL) >> 56U);
#endif
}

[[nodiscard]] constexpr uint16_t HostToLE16(uint16_t v) noexcept {
  if constexpr (std::endian::native == std::endian::little) {
    return v;
  } else {
    return ByteSwap16(v);
  }
}

[[nodiscard]] constexpr uint32_t HostToLE32(uint32_t v) noexcept {
  if constexpr (std::endian::native == std::endian::little) {
    return v;
  } else {
    return ByteSwap32(v);
  }
}

[[nodiscard]] constexpr uint64_t HostToLE64(uint64_t v) noexcept {
  if constexpr (std::endian::native == std::endian::little) {
    return v;
  } else {
    return ByteSwap64(v);
  }
}

[[nodiscard]] constexpr uint16_t LE16ToHost(uint16_t v) noexcept {
  return HostToLE16(v);
}

[[nodiscard]] constexpr uint32_t LE32ToHost(uint32_t v) noexcept {
  return HostToLE32(v);
}

[[nodiscard]] constexpr uint64_t LE64ToHost(uint64_t v) noexcept {
  return HostToLE64(v);
}

[[nodiscard]] constexpr uint16_t HostToBE16(uint16_t v) noexcept {
  if constexpr (std::endian::native == std::endian::big) {
    return v;
  } else {
    return ByteSwap16(v);
  }
}

[[nodiscard]] constexpr uint32_t HostToBE32(uint32_t v) noexcept {
  if constexpr (std::endian::native == std::endian::big) {
    return v;
  } else {
    return ByteSwap32(v);
  }
}

[[nodiscard]] constexpr uint64_t HostToBE64(uint64_t v) noexcept {
  if constexpr (std::endian::native == std::endian::big) {
    return v;
  } else {
    return ByteSwap64(v);
  }
}

[[nodiscard]] constexpr uint16_t BE16ToHost(uint16_t v) noexcept {
  return HostToBE16(v);
}

[[nodiscard]] constexpr uint32_t BE32ToHost(uint32_t v) noexcept {
  return HostToBE32(v);
}

[[nodiscard]] constexpr uint64_t BE64ToHost(uint64_t v) noexcept {
  return HostToBE64(v);
}

// Unaligned-safe fixed-integer and IEEE-754 loads
[[nodiscard]] inline uint8_t LoadU8(const void* src) noexcept {
  uint8_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return raw;
}

[[nodiscard]] inline int8_t LoadI8(const void* src) noexcept {
  int8_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return raw;
}

[[nodiscard]] inline uint16_t LoadLE16(const void* src) noexcept {
  uint16_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return LE16ToHost(raw);
}

[[nodiscard]] inline uint32_t LoadLE32(const void* src) noexcept {
  uint32_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return LE32ToHost(raw);
}

[[nodiscard]] inline uint64_t LoadLE64(const void* src) noexcept {
  uint64_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return LE64ToHost(raw);
}

[[nodiscard]] inline int16_t LoadILE16(const void* src) noexcept {
  return static_cast<int16_t>(LoadLE16(src));
}

[[nodiscard]] inline int32_t LoadILE32(const void* src) noexcept {
  return static_cast<int32_t>(LoadLE32(src));
}

[[nodiscard]] inline int64_t LoadILE64(const void* src) noexcept {
  return static_cast<int64_t>(LoadLE64(src));
}

[[nodiscard]] inline uint16_t LoadBE16(const void* src) noexcept {
  uint16_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return BE16ToHost(raw);
}

[[nodiscard]] inline uint32_t LoadBE32(const void* src) noexcept {
  uint32_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return BE32ToHost(raw);
}

[[nodiscard]] inline uint64_t LoadBE64(const void* src) noexcept {
  uint64_t raw = 0;
  std::memcpy(&raw, src, sizeof(raw));
  return BE64ToHost(raw);
}

[[nodiscard]] inline int16_t LoadIBE16(const void* src) noexcept {
  return static_cast<int16_t>(LoadBE16(src));
}

[[nodiscard]] inline int32_t LoadIBE32(const void* src) noexcept {
  return static_cast<int32_t>(LoadBE32(src));
}

[[nodiscard]] inline int64_t LoadIBE64(const void* src) noexcept {
  return static_cast<int64_t>(LoadBE64(src));
}

[[nodiscard]] inline float LoadLEFloat(const void* src) noexcept {
  return std::bit_cast<float>(LoadLE32(src));
}

[[nodiscard]] inline double LoadLEDouble(const void* src) noexcept {
  return std::bit_cast<double>(LoadLE64(src));
}

[[nodiscard]] inline float LoadBEFloat(const void* src) noexcept {
  return std::bit_cast<float>(LoadBE32(src));
}

[[nodiscard]] inline double LoadBEDouble(const void* src) noexcept {
  return std::bit_cast<double>(LoadBE64(src));
}

// Unaligned-safe fixed-integer and IEEE-754 stores
inline void StoreU8(void* dst, uint8_t v) noexcept {
  std::memcpy(dst, &v, sizeof(v));
}

inline void StoreI8(void* dst, int8_t v) noexcept {
  std::memcpy(dst, &v, sizeof(v));
}

inline void StoreLE16(void* dst, uint16_t v) noexcept {
  const uint16_t raw = HostToLE16(v);
  std::memcpy(dst, &raw, sizeof(raw));
}

inline void StoreLE32(void* dst, uint32_t v) noexcept {
  const uint32_t raw = HostToLE32(v);
  std::memcpy(dst, &raw, sizeof(raw));
}

inline void StoreLE64(void* dst, uint64_t v) noexcept {
  const uint64_t raw = HostToLE64(v);
  std::memcpy(dst, &raw, sizeof(raw));
}

inline void StoreILE16(void* dst, int16_t v) noexcept {
  StoreLE16(dst, static_cast<uint16_t>(v));
}

inline void StoreILE32(void* dst, int32_t v) noexcept {
  StoreLE32(dst, static_cast<uint32_t>(v));
}

inline void StoreILE64(void* dst, int64_t v) noexcept {
  StoreLE64(dst, static_cast<uint64_t>(v));
}

inline void StoreBE16(void* dst, uint16_t v) noexcept {
  const uint16_t raw = HostToBE16(v);
  std::memcpy(dst, &raw, sizeof(raw));
}

inline void StoreBE32(void* dst, uint32_t v) noexcept {
  const uint32_t raw = HostToBE32(v);
  std::memcpy(dst, &raw, sizeof(raw));
}

inline void StoreBE64(void* dst, uint64_t v) noexcept {
  const uint64_t raw = HostToBE64(v);
  std::memcpy(dst, &raw, sizeof(raw));
}

inline void StoreIBE16(void* dst, int16_t v) noexcept {
  StoreBE16(dst, static_cast<uint16_t>(v));
}

inline void StoreIBE32(void* dst, int32_t v) noexcept {
  StoreBE32(dst, static_cast<uint32_t>(v));
}

inline void StoreIBE64(void* dst, int64_t v) noexcept {
  StoreBE64(dst, static_cast<uint64_t>(v));
}

inline void StoreLEFloat(void* dst, float v) noexcept {
  StoreLE32(dst, std::bit_cast<uint32_t>(v));
}

inline void StoreLEDouble(void* dst, double v) noexcept {
  StoreLE64(dst, std::bit_cast<uint64_t>(v));
}

inline void StoreBEFloat(void* dst, float v) noexcept {
  StoreBE32(dst, std::bit_cast<uint32_t>(v));
}

inline void StoreBEDouble(void* dst, double v) noexcept {
  StoreBE64(dst, std::bit_cast<uint64_t>(v));
}

// Bounds-checked atomic Slice cursor consumers
[[nodiscard]] Result<uint8_t> ReadU8(Slice* input) noexcept;
[[nodiscard]] Result<int8_t> ReadI8(Slice* input) noexcept;
[[nodiscard]] Result<uint16_t> ReadLE16(Slice* input) noexcept;
[[nodiscard]] Result<uint32_t> ReadLE32(Slice* input) noexcept;
[[nodiscard]] Result<uint64_t> ReadLE64(Slice* input) noexcept;
[[nodiscard]] Result<int16_t> ReadILE16(Slice* input) noexcept;
[[nodiscard]] Result<int32_t> ReadILE32(Slice* input) noexcept;
[[nodiscard]] Result<int64_t> ReadILE64(Slice* input) noexcept;
[[nodiscard]] Result<uint16_t> ReadBE16(Slice* input) noexcept;
[[nodiscard]] Result<uint32_t> ReadBE32(Slice* input) noexcept;
[[nodiscard]] Result<uint64_t> ReadBE64(Slice* input) noexcept;
[[nodiscard]] Result<int16_t> ReadIBE16(Slice* input) noexcept;
[[nodiscard]] Result<int32_t> ReadIBE32(Slice* input) noexcept;
[[nodiscard]] Result<int64_t> ReadIBE64(Slice* input) noexcept;
[[nodiscard]] Result<float> ReadLEFloat(Slice* input) noexcept;
[[nodiscard]] Result<double> ReadLEDouble(Slice* input) noexcept;
[[nodiscard]] Result<float> ReadBEFloat(Slice* input) noexcept;
[[nodiscard]] Result<double> ReadBEDouble(Slice* input) noexcept;
[[nodiscard]] Result<Slice> ReadBytes(Slice* input, std::size_t n) noexcept;
[[nodiscard]] Result<std::string_view> ReadCString(Slice* input) noexcept;

}  // namespace endian

class ByteBuffer final {
 public:
  static constexpr std::size_t kInlineCapacity = 32U;

  ByteBuffer() noexcept : data_(inline_storage_) {}

  explicit ByteBuffer(std::size_t initial_capacity);
  explicit ByteBuffer(Slice initial_data);
  ByteBuffer(const void* data, std::size_t size);

  ByteBuffer(const ByteBuffer& other);
  ByteBuffer& operator=(const ByteBuffer& other);

  ByteBuffer(ByteBuffer&& other) noexcept;
  ByteBuffer& operator=(ByteBuffer&& other) noexcept;

  ~ByteBuffer() noexcept {
    if (!IsInline()) {
      delete[] data_;
    }
  }

  [[nodiscard]] bool IsInline() const noexcept {
    return data_ == inline_storage_;
  }

  [[nodiscard]] uint8_t* data() noexcept { return data_; }
  [[nodiscard]] const uint8_t* data() const noexcept { return data_; }
  [[nodiscard]] char* char_data() noexcept {
    return reinterpret_cast<char*>(data_);
  }
  [[nodiscard]] const char* char_data() const noexcept {
    return reinterpret_cast<const char*>(data_);
  }

  [[nodiscard]] std::size_t size() const noexcept { return size_; }
  [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }

  [[nodiscard]] uint8_t* begin() noexcept { return data_; }
  [[nodiscard]] uint8_t* end() noexcept { return data_ + size_; }
  [[nodiscard]] const uint8_t* begin() const noexcept { return data_; }
  [[nodiscard]] const uint8_t* end() const noexcept { return data_ + size_; }
  [[nodiscard]] const uint8_t* cbegin() const noexcept { return data_; }
  [[nodiscard]] const uint8_t* cend() const noexcept { return data_ + size_; }

  [[nodiscard]] uint8_t& operator[](std::size_t index) noexcept {
    return data_[index];
  }
  [[nodiscard]] const uint8_t& operator[](std::size_t index) const noexcept {
    return data_[index];
  }

  [[nodiscard]] Result<uint8_t> At(std::size_t index) const noexcept {
    if (index >= size_) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::At index out of bounds");
    }
    return data_[index];
  }

  void Clear() noexcept { size_ = 0U; }

  void Reset() noexcept {
    if (!IsInline()) {
      delete[] data_;
      data_ = inline_storage_;
      capacity_ = kInlineCapacity;
    }
    size_ = 0U;
  }

  void ShrinkToFit() noexcept;

  [[nodiscard]] Status TryReserve(std::size_t min_capacity) noexcept;
  void Reserve(std::size_t min_capacity);

  [[nodiscard]] Status TryResize(std::size_t new_size,
                                 uint8_t fill = 0U) noexcept;
  void Resize(std::size_t new_size, uint8_t fill = 0U);

  void Truncate(std::size_t new_size) noexcept {
    if (new_size < size_) {
      size_ = new_size;
    }
  }

  void ConsumePrefix(std::size_t n) noexcept {
    if (n == 0U) {
      return;
    }
    if (n >= size_) {
      size_ = 0U;
      return;
    }
    std::memmove(data_, data_ + n, size_ - n);
    size_ -= n;
  }

  uint8_t* WriteUninitialized(std::size_t count);

  [[nodiscard]] Status TryAppend(const void* src, std::size_t len) noexcept;
  [[nodiscard]] Status TryAppend(Slice s) noexcept {
    return TryAppend(s.data(), s.size());
  }

  void Append(const void* src, std::size_t len);
  void Append(Slice s) { Append(s.data(), s.size()); }

  void AppendByte(uint8_t b) {
    if (size_ < capacity_) [[likely]] {
      data_[size_++] = b;
      return;
    }
    Append(&b, 1U);
  }

  void AppendFill(uint8_t byte, std::size_t count);

  [[nodiscard]] Status Overwrite(std::size_t offset, Slice src) noexcept {
    if (offset > size_ || src.size() > (size_ - offset)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::Overwrite range out of bounds");
    }
    if (!src.empty()) {
      std::memmove(data_ + offset, src.data(), src.size());
    }
    return Status::Ok();
  }

  // Fixed-width endian append operations
  void AppendLE16(uint16_t v) {
    uint8_t tmp[2];
    endian::StoreLE16(tmp, v);
    Append(tmp, sizeof(tmp));
  }

  void AppendLE32(uint32_t v) {
    uint8_t tmp[4];
    endian::StoreLE32(tmp, v);
    Append(tmp, sizeof(tmp));
  }

  void AppendLE64(uint64_t v) {
    uint8_t tmp[8];
    endian::StoreLE64(tmp, v);
    Append(tmp, sizeof(tmp));
  }

  void AppendBE16(uint16_t v) {
    uint8_t tmp[2];
    endian::StoreBE16(tmp, v);
    Append(tmp, sizeof(tmp));
  }

  void AppendBE32(uint32_t v) {
    uint8_t tmp[4];
    endian::StoreBE32(tmp, v);
    Append(tmp, sizeof(tmp));
  }

  void AppendBE64(uint64_t v) {
    uint8_t tmp[8];
    endian::StoreBE64(tmp, v);
    Append(tmp, sizeof(tmp));
  }

  void AppendLEFloat(float v) { AppendLE32(std::bit_cast<uint32_t>(v)); }
  void AppendLEDouble(double v) { AppendLE64(std::bit_cast<uint64_t>(v)); }
  void AppendBEFloat(float v) { AppendBE32(std::bit_cast<uint32_t>(v)); }
  void AppendBEDouble(double v) { AppendBE64(std::bit_cast<uint64_t>(v)); }

  // Fixed-width endian in-place patchers (e.g., frame length backpatching)
  [[nodiscard]] Status PatchLE16(std::size_t offset, uint16_t v) noexcept {
    if (offset > size_ || (size_ - offset) < sizeof(uint16_t)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::PatchLE16 offset out of bounds");
    }
    endian::StoreLE16(data_ + offset, v);
    return Status::Ok();
  }

  [[nodiscard]] Status PatchLE32(std::size_t offset, uint32_t v) noexcept {
    if (offset > size_ || (size_ - offset) < sizeof(uint32_t)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::PatchLE32 offset out of bounds");
    }
    endian::StoreLE32(data_ + offset, v);
    return Status::Ok();
  }

  [[nodiscard]] Status PatchLE64(std::size_t offset, uint64_t v) noexcept {
    if (offset > size_ || (size_ - offset) < sizeof(uint64_t)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::PatchLE64 offset out of bounds");
    }
    endian::StoreLE64(data_ + offset, v);
    return Status::Ok();
  }

  [[nodiscard]] Status PatchBE16(std::size_t offset, uint16_t v) noexcept {
    if (offset > size_ || (size_ - offset) < sizeof(uint16_t)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::PatchBE16 offset out of bounds");
    }
    endian::StoreBE16(data_ + offset, v);
    return Status::Ok();
  }

  [[nodiscard]] Status PatchBE32(std::size_t offset, uint32_t v) noexcept {
    if (offset > size_ || (size_ - offset) < sizeof(uint32_t)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::PatchBE32 offset out of bounds");
    }
    endian::StoreBE32(data_ + offset, v);
    return Status::Ok();
  }

  [[nodiscard]] Status PatchBE64(std::size_t offset, uint64_t v) noexcept {
    if (offset > size_ || (size_ - offset) < sizeof(uint64_t)) [[unlikely]] {
      return Status::OutOfRange("ByteBuffer::PatchBE64 offset out of bounds");
    }
    endian::StoreBE64(data_ + offset, v);
    return Status::Ok();
  }

  [[nodiscard]] Slice AsSlice() const noexcept { return Slice(data_, size_); }

  [[nodiscard]] std::span<const uint8_t> AsSpan() const noexcept {
    return std::span<const uint8_t>(data_, size_);
  }

  [[nodiscard]] std::span<uint8_t> AsWritableSpan() noexcept {
    return std::span<uint8_t>(data_, size_);
  }

  [[nodiscard]] std::string_view ToStringView() const noexcept {
    return std::string_view(reinterpret_cast<const char*>(data_), size_);
  }

  [[nodiscard]] std::string ToString() const {
    return std::string(reinterpret_cast<const char*>(data_), size_);
  }

  [[nodiscard]] std::string ToHex(bool uppercase = false) const {
    return AsSlice().ToHex(uppercase);
  }

  void Swap(ByteBuffer& other) noexcept;

  [[nodiscard]] friend bool operator==(const ByteBuffer& lhs,
                                       const ByteBuffer& rhs) noexcept {
    return lhs.AsSlice() == rhs.AsSlice();
  }

  [[nodiscard]] friend std::strong_ordering operator<=>(
      const ByteBuffer& lhs, const ByteBuffer& rhs) noexcept {
    return lhs.AsSlice() <=> rhs.AsSlice();
  }

  [[nodiscard]] friend bool operator==(const ByteBuffer& lhs,
                                       Slice rhs) noexcept {
    return lhs.AsSlice() == rhs;
  }

  [[nodiscard]] friend std::strong_ordering operator<=>(
      const ByteBuffer& lhs, Slice rhs) noexcept {
    return lhs.AsSlice() <=> rhs;
  }

 private:
  [[nodiscard]] static std::size_t ComputeNextCapacity(
      std::size_t current_cap, std::size_t required) noexcept;

  uint8_t* data_;
  std::size_t size_{0U};
  std::size_t capacity_{kInlineCapacity};
  alignas(8) uint8_t inline_storage_[kInlineCapacity]{};
};

inline Slice::Slice(const ByteBuffer& buf) noexcept
    : data_(buf.data()), size_(buf.size()) {}

}  // namespace aether::common

namespace aether {

using common::ByteBuffer;
using common::Slice;
namespace endian = common::endian;

}  // namespace aether
