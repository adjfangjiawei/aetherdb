#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "aether/common/aligned_buffer.h"

#include <stdlib.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace aether::common {

namespace {

constexpr std::size_t kInitialFreeListReserveCap = 4096U;

[[nodiscard]] constexpr bool AlignUpChecked(std::size_t value,
                                            std::size_t alignment,
                                            std::size_t* out) noexcept {
  const std::size_t mask = alignment - 1U;
  if (value > (std::numeric_limits<std::size_t>::max() - mask)) [[unlikely]] {
    return false;
  }
  *out = (value + mask) & ~mask;
  return true;
}

}  // namespace

// ============================================================================
// AlignedBuffer Implementation
// ============================================================================

Result<AlignedBuffer> AlignedBuffer::Allocate(std::size_t size,
                                              std::size_t alignment,
                                              bool zero_init) noexcept {
  if (!IsValidPosixAlignment(alignment)) [[unlikely]] {
    return Status::InvalidArgument(
        "AlignedBuffer::Allocate requires power-of-2 alignment >= sizeof(void*)");
  }

  if (size == 0U) {
    return AlignedBuffer(nullptr, 0U, 0U, alignment);
  }

  if (size > kMaxAlignedBufferBytes) [[unlikely]] {
    return Status::OutOfMemory(
        "AlignedBuffer::Allocate requested size exceeds maximum limit");
  }

  const std::size_t round_quantum =
      std::min<std::size_t>(alignment, kPageSizeAlignment);
  std::size_t alloc_bytes = size;
  if (!AlignUpChecked(size, round_quantum, &alloc_bytes)) [[unlikely]] {
    return Status::OutOfMemory(
        "AlignedBuffer::Allocate rounded capacity overflows size_t");
  }

  void* raw_ptr = nullptr;
  const int rc = ::posix_memalign(&raw_ptr, alignment, alloc_bytes);
  if (rc != 0 || raw_ptr == nullptr) [[unlikely]] {
    if (rc == ENOMEM || rc == 0) {
      return Status::OutOfMemory(
          "AlignedBuffer::Allocate posix_memalign failed: out of memory");
    }
    if (rc == EINVAL) {
      return Status::InvalidArgument(
          "AlignedBuffer::Allocate posix_memalign rejected alignment");
    }
    return Status::FromErrno(rc, "posix_memalign");
  }

  if (zero_init) {
    std::memset(raw_ptr, 0, alloc_bytes);
  }

  return AlignedBuffer(static_cast<uint8_t*>(raw_ptr), size, alloc_bytes,
                       alignment);
}

AlignedBuffer::AlignedBuffer(AlignedBuffer&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0U)),
      capacity_(std::exchange(other.capacity_, 0U)),
      alignment_(other.alignment_) {}

AlignedBuffer& AlignedBuffer::operator=(AlignedBuffer&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  if (data_ != nullptr) {
    std::free(data_);
  }
  data_ = std::exchange(other.data_, nullptr);
  size_ = std::exchange(other.size_, 0U);
  capacity_ = std::exchange(other.capacity_, 0U);
  alignment_ = other.alignment_;
  return *this;
}

AlignedBuffer::~AlignedBuffer() noexcept {
  if (data_ != nullptr) {
    std::free(data_);
  }
}

Result<AlignedBuffer> AlignedBuffer::Clone() const noexcept {
  if (data_ == nullptr || size_ == 0U) {
    return AlignedBuffer(nullptr, 0U, 0U, alignment_);
  }
  AETHER_ASSIGN_OR_RETURN(AlignedBuffer copy,
                          Allocate(size_, alignment_, false));
  std::memcpy(copy.data_, data_, size_);
  if (copy.capacity_ > size_) {
    std::memset(copy.data_ + size_, 0, copy.capacity_ - size_);
  }
  return copy;
}

void AlignedBuffer::Zero() noexcept {
  if (data_ != nullptr && capacity_ > 0U) {
    std::memset(data_, 0, capacity_);
  }
}

uint8_t* AlignedBuffer::Release() noexcept {
  uint8_t* const released = std::exchange(data_, nullptr);
  size_ = 0U;
  capacity_ = 0U;
  return released;
}

void AlignedBuffer::Reset() noexcept {
  if (data_ != nullptr) {
    std::free(data_);
    data_ = nullptr;
  }
  size_ = 0U;
  capacity_ = 0U;
}

void AlignedBuffer::Swap(AlignedBuffer& other) noexcept {
  if (this == &other) {
    return;
  }
  std::swap(data_, other.data_);
  std::swap(size_, other.size_);
  std::swap(capacity_, other.capacity_);
  std::swap(alignment_, other.alignment_);
}

// ============================================================================
// detail::AlignedBufferPoolState
// ============================================================================

namespace detail {

struct AlignedBufferPoolState final {
  Status config_status{Status::Ok()};
  std::size_t buffer_size{0U};
  std::size_t alignment{kPageSizeAlignment};
  std::size_t max_in_use_limit{0U};

  mutable std::mutex mutex{};
  std::vector<AlignedBuffer> free_list{};
  std::size_t max_cached_free{64U};
  std::atomic<bool> closed{false};

  std::atomic<std::size_t> in_use_count{0U};
  std::atomic<std::size_t> peak_in_use_count{0U};
  std::atomic<std::size_t> cached_free_count{0U};
  std::atomic<std::size_t> total_allocated_count{0U};
  std::atomic<std::size_t> cache_hits{0U};
  std::atomic<std::size_t> cache_misses{0U};
  std::atomic<std::size_t> os_allocs{0U};
  std::atomic<std::size_t> os_frees{0U};

  explicit AlignedBufferPoolState(const AlignedBufferPoolConfig& cfg) noexcept
      : buffer_size(cfg.buffer_size),
        alignment(cfg.alignment),
        max_in_use_limit(cfg.max_in_use_limit),
        max_cached_free(cfg.max_cached_free) {
    if (cfg.buffer_size == 0U || cfg.buffer_size > kMaxAlignedBufferBytes) {
      config_status = Status::InvalidArgument(
          "AlignedBufferPool requires non-zero buffer_size within bounds");
      return;
    }
    if (!IsValidPosixAlignment(cfg.alignment)) {
      config_status = Status::InvalidArgument(
          "AlignedBufferPool requires power-of-2 alignment >= sizeof(void*)");
      return;
    }

    const std::size_t initial_reserve =
        std::min<std::size_t>(cfg.max_cached_free, kInitialFreeListReserveCap);
    if (initial_reserve > 0U) {
      try {
        free_list.reserve(initial_reserve);
      } catch (...) {
        // Non-fatal: dynamic growth on ReturnBuffer falls back safely on OOM.
      }
    }
  }

  void ObservePeakInUse(std::size_t current_in_use) noexcept {
    std::size_t prev_peak = peak_in_use_count.load(std::memory_order_relaxed);
    while (current_in_use > prev_peak &&
           !peak_in_use_count.compare_exchange_weak(
               prev_peak, current_in_use, std::memory_order_relaxed,
               std::memory_order_relaxed)) {
    }
  }

  void ReturnBuffer(AlignedBuffer&& buf) noexcept {
    if (!buf.valid()) {
      return;
    }

    if (closed.load(std::memory_order_acquire)) {
      in_use_count.fetch_sub(1U, std::memory_order_relaxed);
      total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
      os_frees.fetch_add(1U, std::memory_order_relaxed);
      buf.Reset();
      return;
    }

    AlignedBuffer to_free_outside{};
    {
      std::lock_guard lock(mutex);
      in_use_count.fetch_sub(1U, std::memory_order_relaxed);

      bool cached = false;
      if (!closed.load(std::memory_order_relaxed) &&
          free_list.size() < max_cached_free) {
        if (free_list.size() == free_list.capacity()) {
          const std::size_t next_cap = std::min<std::size_t>(
              max_cached_free,
              std::max<std::size_t>(16U, free_list.capacity() * 2U));
          try {
            free_list.reserve(next_cap);
          } catch (...) {
          }
        }
        if (free_list.size() < free_list.capacity()) {
          free_list.push_back(std::move(buf));
          cached_free_count.store(free_list.size(), std::memory_order_relaxed);
          cached = true;
        }
      }

      if (!cached) {
        total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
        os_frees.fetch_add(1U, std::memory_order_relaxed);
        to_free_outside = std::move(buf);
      }
    }
    to_free_outside.Reset();
  }

  void DetachAccounting() noexcept {
    std::lock_guard lock(mutex);
    in_use_count.fetch_sub(1U, std::memory_order_relaxed);
    total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
  }

  void Shutdown() noexcept {
    std::vector<AlignedBuffer> drained{};
    {
      std::lock_guard lock(mutex);
      closed.store(true, std::memory_order_release);
      drained.swap(free_list);
      const std::size_t n = drained.size();
      cached_free_count.store(0U, std::memory_order_relaxed);
      if (n > 0U) {
        total_allocated_count.fetch_sub(n, std::memory_order_relaxed);
        os_frees.fetch_add(n, std::memory_order_relaxed);
      }
    }
    drained.clear();
  }
};

}  // namespace detail

// ============================================================================
// PooledAlignedBuffer Implementation
// ============================================================================

PooledAlignedBuffer::PooledAlignedBuffer(
    AlignedBuffer&& buffer,
    std::shared_ptr<detail::AlignedBufferPoolState> state) noexcept
    : buffer_(std::move(buffer)), state_(std::move(state)) {}

PooledAlignedBuffer::PooledAlignedBuffer(PooledAlignedBuffer&& other) noexcept
    : buffer_(std::move(other.buffer_)), state_(std::move(other.state_)) {}

PooledAlignedBuffer& PooledAlignedBuffer::operator=(
    PooledAlignedBuffer&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  Reset();
  buffer_ = std::move(other.buffer_);
  state_ = std::move(other.state_);
  return *this;
}

PooledAlignedBuffer::~PooledAlignedBuffer() noexcept {
  Reset();
}

void PooledAlignedBuffer::Reset() noexcept {
  if (state_ != nullptr && buffer_.valid()) {
    std::shared_ptr<detail::AlignedBufferPoolState> pool_state =
        std::move(state_);
    AlignedBuffer buf = std::move(buffer_);
    pool_state->ReturnBuffer(std::move(buf));
  } else {
    state_.reset();
    buffer_.Reset();
  }
}

AlignedBuffer PooledAlignedBuffer::Detach() noexcept {
  if (state_ != nullptr && buffer_.valid()) {
    state_->DetachAccounting();
  }
  state_.reset();
  return std::move(buffer_);
}

void PooledAlignedBuffer::Swap(PooledAlignedBuffer& other) noexcept {
  if (this == &other) {
    return;
  }
  buffer_.Swap(other.buffer_);
  state_.swap(other.state_);
}

// ============================================================================
// AlignedBufferPool Implementation
// ============================================================================

AlignedBufferPool::AlignedBufferPool(std::size_t buffer_size,
                                     std::size_t alignment,
                                     std::size_t max_cached_free,
                                     std::size_t max_in_use_limit)
    : AlignedBufferPool(AlignedBufferPoolConfig{
          .buffer_size = buffer_size,
          .alignment = alignment,
          .max_cached_free = max_cached_free,
          .max_in_use_limit = max_in_use_limit,
      }) {}

AlignedBufferPool::AlignedBufferPool(const AlignedBufferPoolConfig& config)
    : state_(std::make_shared<detail::AlignedBufferPoolState>(config)) {}

AlignedBufferPool::~AlignedBufferPool() noexcept {
  if (state_ != nullptr) {
    state_->Shutdown();
  }
}

Result<PooledAlignedBuffer> AlignedBufferPool::Acquire(
    bool zero_init) noexcept {
  if (!state_->config_status.ok()) [[unlikely]] {
    return state_->config_status;
  }

  AlignedBuffer cached_buf{};
  bool hit = false;
  std::size_t new_in_use = 0U;

  {
    std::lock_guard lock(state_->mutex);
    if (state_->closed.load(std::memory_order_relaxed)) [[unlikely]] {
      return Status::Cancelled("AlignedBufferPool is closed");
    }

    const std::size_t cur_in_use =
        state_->in_use_count.load(std::memory_order_relaxed);
    if (state_->max_in_use_limit != 0U &&
        cur_in_use >= state_->max_in_use_limit) [[unlikely]] {
      return Status::OutOfMemory(
          "AlignedBufferPool reached max_in_use_limit capacity");
    }

    if (!state_->free_list.empty()) [[likely]] {
      cached_buf = std::move(state_->free_list.back());
      state_->free_list.pop_back();
      state_->cached_free_count.store(state_->free_list.size(),
                                      std::memory_order_relaxed);
      new_in_use = cur_in_use + 1U;
      state_->in_use_count.store(new_in_use, std::memory_order_relaxed);
      state_->cache_hits.fetch_add(1U, std::memory_order_relaxed);
      hit = true;
    } else {
      const std::size_t cur_total =
          state_->total_allocated_count.load(std::memory_order_relaxed);
      if (state_->max_in_use_limit != 0U &&
          cur_total >= state_->max_in_use_limit) [[unlikely]] {
        return Status::OutOfMemory(
            "AlignedBufferPool total_allocated reached max_in_use_limit");
      }
      new_in_use = cur_in_use + 1U;
      state_->in_use_count.store(new_in_use, std::memory_order_relaxed);
      state_->total_allocated_count.store(cur_total + 1U,
                                          std::memory_order_relaxed);
      state_->cache_misses.fetch_add(1U, std::memory_order_relaxed);
    }
  }

  state_->ObservePeakInUse(new_in_use);

  if (hit) {
    // E5: Zero recycled frame outside mutex when zero_init == true.
    if (zero_init) {
      cached_buf.Zero();
    }
    return PooledAlignedBuffer(std::move(cached_buf), state_);
  }

  // C1: Allocate and zero-initialize outside mutex so page faults do not
  // serialize concurrent pool consumers.
  Result<AlignedBuffer> alloc_res = AlignedBuffer::Allocate(
      state_->buffer_size, state_->alignment, zero_init);
  if (!alloc_res.ok()) [[unlikely]] {
    std::lock_guard lock(state_->mutex);
    state_->in_use_count.fetch_sub(1U, std::memory_order_relaxed);
    state_->total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
    return alloc_res.status();
  }

  state_->os_allocs.fetch_add(1U, std::memory_order_relaxed);
  return PooledAlignedBuffer(std::move(alloc_res).value(), state_);
}

Status AlignedBufferPool::Prewarm(std::size_t count) noexcept {
  if (!state_->config_status.ok()) [[unlikely]] {
    return state_->config_status;
  }
  if (count == 0U) {
    return Status::Ok();
  }

  while (true) {
    {
      std::lock_guard lock(state_->mutex);
      if (state_->closed.load(std::memory_order_relaxed)) [[unlikely]] {
        return Status::Cancelled("AlignedBufferPool is closed");
      }
      const std::size_t target_cached =
          std::min<std::size_t>(count, state_->max_cached_free);
      if (state_->free_list.size() >= target_cached) {
        return Status::Ok();
      }
      const std::size_t cur_total =
          state_->total_allocated_count.load(std::memory_order_relaxed);
      if (state_->max_in_use_limit != 0U &&
          cur_total >= state_->max_in_use_limit) {
        return Status::Ok();
      }
      state_->total_allocated_count.store(cur_total + 1U,
                                          std::memory_order_relaxed);
    }

    Result<AlignedBuffer> alloc_res = AlignedBuffer::Allocate(
        state_->buffer_size, state_->alignment, true);
    if (!alloc_res.ok()) [[unlikely]] {
      std::lock_guard lock(state_->mutex);
      state_->total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
      return alloc_res.status();
    }
    state_->os_allocs.fetch_add(1U, std::memory_order_relaxed);

    AlignedBuffer discard_outside{};
    bool stored = false;
    bool reserve_oom = false;
    {
      std::lock_guard lock(state_->mutex);
      const std::size_t target_cached =
          std::min<std::size_t>(count, state_->max_cached_free);
      if (!state_->closed.load(std::memory_order_relaxed) &&
          state_->free_list.size() < target_cached) {
        try {
          if (state_->free_list.size() == state_->free_list.capacity()) {
            state_->free_list.reserve(
                std::max<std::size_t>(target_cached,
                                      state_->free_list.capacity() * 2U));
          }
          state_->free_list.push_back(std::move(alloc_res).value());
          state_->cached_free_count.store(state_->free_list.size(),
                                          std::memory_order_relaxed);
          stored = true;
        } catch (...) {
          reserve_oom = true;
        }
      }
      if (!stored) {
        state_->total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
        state_->os_frees.fetch_add(1U, std::memory_order_relaxed);
        discard_outside = std::move(alloc_res).value();
      }
    }
    if (!stored) {
      discard_outside.Reset();
      if (reserve_oom) [[unlikely]] {
        return Status::OutOfMemory(
            "AlignedBufferPool::Prewarm failed to reserve free_list capacity");
      }
      return Status::Ok();
    }
  }
}

void AlignedBufferPool::TrimFreeList(std::size_t target_free) noexcept {
  std::vector<AlignedBuffer> evicted{};
  {
    std::lock_guard lock(state_->mutex);
    if (state_->free_list.size() <= target_free) {
      return;
    }
    const std::size_t to_evict = state_->free_list.size() - target_free;
    try {
      evicted.reserve(to_evict);
      while (state_->free_list.size() > target_free) {
        evicted.push_back(std::move(state_->free_list.back()));
        state_->free_list.pop_back();
      }
    } catch (...) {
      while (state_->free_list.size() > target_free) {
        state_->free_list.pop_back();
        state_->total_allocated_count.fetch_sub(1U, std::memory_order_relaxed);
        state_->os_frees.fetch_add(1U, std::memory_order_relaxed);
      }
      state_->cached_free_count.store(state_->free_list.size(),
                                      std::memory_order_relaxed);
      return;
    }
    const std::size_t removed = evicted.size();
    state_->cached_free_count.store(state_->free_list.size(),
                                    std::memory_order_relaxed);
    state_->total_allocated_count.fetch_sub(removed,
                                            std::memory_order_relaxed);
    state_->os_frees.fetch_add(removed, std::memory_order_relaxed);
  }
  evicted.clear();
}

void AlignedBufferPool::SetMaxCachedFree(std::size_t max_cached_free) noexcept {
  {
    std::lock_guard lock(state_->mutex);
    state_->max_cached_free = max_cached_free;
  }
  TrimFreeList(max_cached_free);
}

bool AlignedBufferPool::IsValid() const noexcept {
  return state_->config_status.ok();
}

const Status& AlignedBufferPool::config_status() const noexcept {
  return state_->config_status;
}

std::size_t AlignedBufferPool::BufferSize() const noexcept {
  return state_->buffer_size;
}

std::size_t AlignedBufferPool::Alignment() const noexcept {
  return state_->alignment;
}

std::size_t AlignedBufferPool::MaxCachedFree() const noexcept {
  std::lock_guard lock(state_->mutex);
  return state_->max_cached_free;
}

std::size_t AlignedBufferPool::MaxInUseLimit() const noexcept {
  return state_->max_in_use_limit;
}

std::size_t AlignedBufferPool::InUseCount() const noexcept {
  return state_->in_use_count.load(std::memory_order_relaxed);
}

std::size_t AlignedBufferPool::PeakInUseCount() const noexcept {
  return state_->peak_in_use_count.load(std::memory_order_relaxed);
}

std::size_t AlignedBufferPool::CachedFreeCount() const noexcept {
  return state_->cached_free_count.load(std::memory_order_relaxed);
}

std::size_t AlignedBufferPool::TotalAllocatedCount() const noexcept {
  return state_->total_allocated_count.load(std::memory_order_relaxed);
}

std::size_t AlignedBufferPool::CacheHitCount() const noexcept {
  return state_->cache_hits.load(std::memory_order_relaxed);
}

std::size_t AlignedBufferPool::CacheMissCount() const noexcept {
  return state_->cache_misses.load(std::memory_order_relaxed);
}

AlignedBufferPoolStats AlignedBufferPool::GetStats() const noexcept {
  std::lock_guard lock(state_->mutex);
  const std::size_t cur_in_use =
      state_->in_use_count.load(std::memory_order_relaxed);
  const std::size_t peak =
      std::max(cur_in_use,
               state_->peak_in_use_count.load(std::memory_order_relaxed));
  return AlignedBufferPoolStats{
      .buffer_size = state_->buffer_size,
      .alignment = state_->alignment,
      .in_use_count = cur_in_use,
      .peak_in_use_count = peak,
      .cached_free_count = state_->free_list.size(),
      .total_allocated_count =
          state_->total_allocated_count.load(std::memory_order_relaxed),
      .max_cached_free = state_->max_cached_free,
      .max_in_use_limit = state_->max_in_use_limit,
      .cache_hit_count = state_->cache_hits.load(std::memory_order_relaxed),
      .cache_miss_count = state_->cache_misses.load(std::memory_order_relaxed),
      .os_alloc_count = state_->os_allocs.load(std::memory_order_relaxed),
      .os_free_count = state_->os_frees.load(std::memory_order_relaxed),
  };
}

}  // namespace aether::common
