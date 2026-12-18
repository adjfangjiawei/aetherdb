#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <utility>
#include <vector>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

inline constexpr std::size_t kWalBlockAlignment = 4096U;
inline constexpr std::size_t kPageSizeAlignment = 8192U;
inline constexpr std::size_t kMaxAlignedBufferBytes =
    std::numeric_limits<std::size_t>::max() - 65536U;

[[nodiscard]] constexpr bool IsValidPosixAlignment(
    std::size_t alignment) noexcept {
  return alignment >= sizeof(void*) && (alignment & (alignment - 1U)) == 0U;
}

class AlignedBuffer final {
 public:
  constexpr AlignedBuffer() noexcept = default;

  [[nodiscard]] static Result<AlignedBuffer> Allocate(
      std::size_t size, std::size_t alignment = kPageSizeAlignment,
      bool zero_init = true) noexcept;

  AlignedBuffer(const AlignedBuffer&) = delete;
  AlignedBuffer& operator=(const AlignedBuffer&) = delete;

  AlignedBuffer(AlignedBuffer&& other) noexcept;
  AlignedBuffer& operator=(AlignedBuffer&& other) noexcept;

  ~AlignedBuffer() noexcept;

  [[nodiscard]] Result<AlignedBuffer> Clone() const noexcept;

  [[nodiscard]] uint8_t* data() noexcept { return data_; }
  [[nodiscard]] const uint8_t* data() const noexcept { return data_; }

  [[nodiscard]] char* char_data() noexcept {
    return reinterpret_cast<char*>(data_);
  }

  [[nodiscard]] const char* char_data() const noexcept {
    return reinterpret_cast<const char*>(data_);
  }

  [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }

  [[nodiscard]] constexpr std::size_t capacity() const noexcept {
    return capacity_;
  }

  [[nodiscard]] constexpr std::size_t alignment() const noexcept {
    return alignment_;
  }

  [[nodiscard]] constexpr bool valid() const noexcept {
    return data_ != nullptr;
  }

  [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0U; }

  [[nodiscard]] explicit constexpr operator bool() const noexcept {
    return valid();
  }

  void Zero() noexcept;

  [[nodiscard]] Slice AsSlice() const noexcept { return Slice(data_, size_); }

  [[nodiscard]] std::span<uint8_t> AsSpan() noexcept {
    return std::span<uint8_t>(data_, size_);
  }

  [[nodiscard]] std::span<const uint8_t> AsSpan() const noexcept {
    return std::span<const uint8_t>(data_, size_);
  }

  [[nodiscard]] std::span<const uint8_t> AsConstSpan() const noexcept {
    return std::span<const uint8_t>(data_, size_);
  }

  [[nodiscard]] uint8_t* Release() noexcept;

  void Reset() noexcept;

  void Swap(AlignedBuffer& other) noexcept;

 private:
  AlignedBuffer(uint8_t* data, std::size_t size, std::size_t capacity,
                std::size_t alignment) noexcept
      : data_(data),
        size_(size),
        capacity_(capacity),
        alignment_(alignment) {}

  uint8_t* data_{nullptr};
  std::size_t size_{0U};
  std::size_t capacity_{0U};
  std::size_t alignment_{kPageSizeAlignment};
};

struct AlignedBufferPoolConfig {
  std::size_t buffer_size = kPageSizeAlignment;
  std::size_t alignment = kPageSizeAlignment;
  std::size_t max_cached_free = 64U;
  std::size_t max_in_use_limit = 0U;
};

struct AlignedBufferPoolStats final {
  std::size_t buffer_size{0U};
  std::size_t alignment{0U};
  std::size_t in_use_count{0U};
  std::size_t peak_in_use_count{0U};
  std::size_t cached_free_count{0U};
  std::size_t total_allocated_count{0U};
  std::size_t max_cached_free{0U};
  std::size_t max_in_use_limit{0U};
  std::size_t cache_hit_count{0U};
  std::size_t cache_miss_count{0U};
  std::size_t os_alloc_count{0U};
  std::size_t os_free_count{0U};
};

namespace detail {
struct AlignedBufferPoolState;
}  // namespace detail

class AlignedBufferPool;

class PooledAlignedBuffer final {
 public:
  PooledAlignedBuffer() noexcept = default;

  PooledAlignedBuffer(const PooledAlignedBuffer&) = delete;
  PooledAlignedBuffer& operator=(const PooledAlignedBuffer&) = delete;

  PooledAlignedBuffer(PooledAlignedBuffer&& other) noexcept;
  PooledAlignedBuffer& operator=(PooledAlignedBuffer&& other) noexcept;

  ~PooledAlignedBuffer() noexcept;

  [[nodiscard]] uint8_t* data() noexcept { return buffer_.data(); }
  [[nodiscard]] const uint8_t* data() const noexcept { return buffer_.data(); }

  [[nodiscard]] char* char_data() noexcept { return buffer_.char_data(); }
  [[nodiscard]] const char* char_data() const noexcept {
    return buffer_.char_data();
  }

  [[nodiscard]] std::size_t size() const noexcept { return buffer_.size(); }

  [[nodiscard]] std::size_t capacity() const noexcept {
    return buffer_.capacity();
  }

  [[nodiscard]] std::size_t alignment() const noexcept {
    return buffer_.alignment();
  }

  [[nodiscard]] bool valid() const noexcept { return buffer_.valid(); }

  [[nodiscard]] bool empty() const noexcept { return buffer_.empty(); }

  [[nodiscard]] explicit operator bool() const noexcept {
    return buffer_.valid();
  }

  void Zero() noexcept { buffer_.Zero(); }

  [[nodiscard]] Slice AsSlice() const noexcept { return buffer_.AsSlice(); }

  [[nodiscard]] std::span<uint8_t> AsSpan() noexcept {
    return buffer_.AsSpan();
  }

  [[nodiscard]] std::span<const uint8_t> AsSpan() const noexcept {
    return buffer_.AsSpan();
  }

  [[nodiscard]] std::span<const uint8_t> AsConstSpan() const noexcept {
    return buffer_.AsConstSpan();
  }

  [[nodiscard]] AlignedBuffer& buffer() noexcept { return buffer_; }
  [[nodiscard]] const AlignedBuffer& buffer() const noexcept { return buffer_; }

  void Reset() noexcept;

  [[nodiscard]] AlignedBuffer Detach() noexcept;

  void Swap(PooledAlignedBuffer& other) noexcept;

 private:
  friend class AlignedBufferPool;

  PooledAlignedBuffer(
      AlignedBuffer&& buffer,
      std::shared_ptr<detail::AlignedBufferPoolState> state) noexcept;

  AlignedBuffer buffer_{};
  std::shared_ptr<detail::AlignedBufferPoolState> state_{};
};

class AlignedBufferPool final {
 public:
  explicit AlignedBufferPool(std::size_t buffer_size,
                             std::size_t alignment = kPageSizeAlignment,
                             std::size_t max_cached_free = 64U,
                             std::size_t max_in_use_limit = 0U);

  explicit AlignedBufferPool(const AlignedBufferPoolConfig& config);

  AlignedBufferPool(const AlignedBufferPool&) = delete;
  AlignedBufferPool& operator=(const AlignedBufferPool&) = delete;
  AlignedBufferPool(AlignedBufferPool&&) = delete;
  AlignedBufferPool& operator=(AlignedBufferPool&&) = delete;

  ~AlignedBufferPool() noexcept;

  [[nodiscard]] Result<PooledAlignedBuffer> Acquire(
      bool zero_init = false) noexcept;

  Status Prewarm(std::size_t count) noexcept;

  void TrimFreeList(std::size_t target_free = 0U) noexcept;

  void SetMaxCachedFree(std::size_t max_cached_free) noexcept;

  [[nodiscard]] bool IsValid() const noexcept;
  [[nodiscard]] const Status& config_status() const noexcept;

  [[nodiscard]] std::size_t BufferSize() const noexcept;
  [[nodiscard]] std::size_t Alignment() const noexcept;
  [[nodiscard]] std::size_t MaxCachedFree() const noexcept;
  [[nodiscard]] std::size_t MaxInUseLimit() const noexcept;

  [[nodiscard]] std::size_t InUseCount() const noexcept;
  [[nodiscard]] std::size_t PeakInUseCount() const noexcept;
  [[nodiscard]] std::size_t CachedFreeCount() const noexcept;
  [[nodiscard]] std::size_t TotalAllocatedCount() const noexcept;
  [[nodiscard]] std::size_t CacheHitCount() const noexcept;
  [[nodiscard]] std::size_t CacheMissCount() const noexcept;

  [[nodiscard]] AlignedBufferPoolStats GetStats() const noexcept;

 private:
  std::shared_ptr<detail::AlignedBufferPoolState> state_;
};

}  // namespace aether::common

namespace aether {

using common::AlignedBuffer;
using common::AlignedBufferPool;
using common::AlignedBufferPoolConfig;
using common::AlignedBufferPoolStats;
using common::IsValidPosixAlignment;
using common::kMaxAlignedBufferBytes;
using common::kPageSizeAlignment;
using common::kWalBlockAlignment;
using common::PooledAlignedBuffer;

}  // namespace aether
