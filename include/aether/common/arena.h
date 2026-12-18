#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

struct ArenaOptions {
  std::size_t initial_block_size = 4096U;
  std::size_t max_block_size = 1024U * 1024U;
  std::size_t memory_limit_bytes = 0U;
};

struct ArenaStats final {
  std::size_t bytes_allocated{0U};
  std::size_t bytes_used_with_padding{0U};
  std::size_t bytes_reserved{0U};
  std::size_t system_footprint_bytes{0U};
  std::size_t peak_bytes_allocated{0U};
  std::size_t peak_bytes_reserved{0U};
  std::size_t normal_block_count{0U};
  std::size_t oversized_block_count{0U};
  std::size_t destructor_count{0U};
  std::size_t current_target_block_size{0U};
  std::size_t next_block_size{0U};
  std::size_t memory_limit_bytes{0U};
};

class ArenaAllocator;

class ArenaCheckpoint final {
 public:
  constexpr ArenaCheckpoint() noexcept = default;

  [[nodiscard]] constexpr bool IsValid() const noexcept {
    return owner_ != nullptr && epoch_ != 0ULL;
  }

 private:
  friend class ArenaAllocator;

  const ArenaAllocator* owner_{nullptr};
  uint64_t epoch_{0ULL};
  void* normal_head_{nullptr};
  void* active_block_{nullptr};
  uint8_t* active_cursor_{nullptr};
  void* standby_block_{nullptr};
  uint8_t* standby_cursor_{nullptr};
  void* oversized_head_{nullptr};
  void* destructor_tail_{nullptr};
  const uint8_t* empty_cstr_ptr_{nullptr};
  std::size_t current_target_block_size_{0U};
  std::size_t next_block_size_{0U};
  std::size_t bytes_allocated_{0U};
  std::size_t bytes_used_{0U};
  std::size_t bytes_reserved_{0U};
  std::size_t system_footprint_bytes_{0U};
  std::size_t normal_block_count_{0U};
  std::size_t oversized_block_count_{0U};
  std::size_t destructor_count_{0U};
};

class ArenaAllocator final {
 public:
  static constexpr std::size_t kDefaultAlignment = 8U;
  static constexpr std::size_t kCacheLineAlignment = 64U;
  static constexpr std::size_t kDefaultInitialBlockSize = 4096U;
  static constexpr std::size_t kDefaultMaxBlockSize = 1024U * 1024U;
  static constexpr std::size_t kMinBlockSize = 16U;
  static constexpr std::size_t kMaxAllocationBytes =
      std::numeric_limits<std::size_t>::max() - 4096U;

  ArenaAllocator() noexcept;
  explicit ArenaAllocator(const ArenaOptions& options) noexcept;
  explicit ArenaAllocator(std::size_t initial_block_size,
                          std::size_t max_block_size = kDefaultMaxBlockSize,
                          std::size_t memory_limit_bytes = 0U) noexcept;

  ArenaAllocator(const ArenaAllocator&) = delete;
  ArenaAllocator& operator=(const ArenaAllocator&) = delete;

  ArenaAllocator(ArenaAllocator&& other) noexcept;
  ArenaAllocator& operator=(ArenaAllocator&& other) noexcept;

  ~ArenaAllocator() noexcept;

  [[nodiscard]] uint8_t* Allocate(std::size_t bytes) noexcept {
    if (CanUseFastPath(bytes, kDefaultAlignment)) [[likely]] {
      uint8_t* const ptr = TryBumpInActiveBlock(bytes, kDefaultAlignment);
      if (ptr != nullptr) [[likely]] {
        return ptr;
      }
    }
    Result<uint8_t*> res = TryAllocateSlow(bytes, kDefaultAlignment);
    return res.ok() ? res.value() : nullptr;
  }

  [[nodiscard]] Result<uint8_t*> TryAllocate(
      std::size_t bytes, std::size_t alignment = kDefaultAlignment) noexcept {
    if (CanUseFastPath(bytes, alignment)) [[likely]] {
      uint8_t* const ptr = TryBumpInActiveBlock(bytes, alignment);
      if (ptr != nullptr) [[likely]] {
        return ptr;
      }
    }
    return TryAllocateSlow(bytes, alignment);
  }

  [[nodiscard]] uint8_t* AllocateAligned(
      std::size_t bytes,
      std::size_t alignment = kCacheLineAlignment) noexcept {
    if (CanUseFastPath(bytes, alignment)) [[likely]] {
      uint8_t* const ptr = TryBumpInActiveBlock(bytes, alignment);
      if (ptr != nullptr) [[likely]] {
        return ptr;
      }
    }
    Result<uint8_t*> res = TryAllocateSlow(bytes, alignment);
    return res.ok() ? res.value() : nullptr;
  }

  [[nodiscard]] uint8_t* AllocateZeroed(
      std::size_t bytes, std::size_t alignment = kDefaultAlignment) noexcept;

  [[nodiscard]] Result<uint8_t*> TryAllocateZeroed(
      std::size_t bytes, std::size_t alignment = kDefaultAlignment) noexcept;

  [[nodiscard]] Slice CopySlice(Slice src) noexcept;
  [[nodiscard]] Result<Slice> TryCopySlice(Slice src) noexcept;

  [[nodiscard]] std::string_view CopyString(std::string_view src) noexcept;
  [[nodiscard]] Result<std::string_view> TryCopyString(
      std::string_view src) noexcept;

  template <typename T, typename... Args>
  [[nodiscard]] T* Create(Args&&... args) noexcept(
      std::is_nothrow_constructible_v<T, Args...>) {
    static_assert(!std::is_void_v<T> && !std::is_reference_v<T>,
                  "ArenaAllocator::Create<T> requires a complete object type");
    Result<T*> res = TryCreate<T>(std::forward<Args>(args)...);
    return res.ok() ? res.value() : nullptr;
  }

  template <typename T, typename... Args>
  [[nodiscard]] Result<T*> TryCreate(Args&&... args) noexcept(
      std::is_nothrow_constructible_v<T, Args...>) {
    static_assert(
        !std::is_void_v<T> && !std::is_reference_v<T>,
        "ArenaAllocator::TryCreate<T> requires a complete object type");

    if constexpr (std::is_trivially_destructible_v<T>) {
      if constexpr (std::is_nothrow_constructible_v<T, Args...>) {
        AETHER_ASSIGN_OR_RETURN(uint8_t * mem,
                                TryAllocate(sizeof(T), alignof(T)));
        return ::new (static_cast<void*>(mem)) T(std::forward<Args>(args)...);
      } else {
        const ArenaCheckpoint pre_ckpt = SaveCheckpoint();
        AETHER_ASSIGN_OR_RETURN(uint8_t * mem,
                                TryAllocate(sizeof(T), alignof(T)));
        const PostAllocSnapshot post_snap = CapturePostAllocSnapshot();
        try {
          return ::new (static_cast<void*>(mem))
              T(std::forward<Args>(args)...);
        } catch (...) {
          RollbackFailedConstruction(pre_ckpt, post_snap, sizeof(T));
          throw;
        }
      }
    } else {
      const ArenaCheckpoint pre_ckpt = SaveCheckpoint();
      AETHER_ASSIGN_OR_RETURN(uint8_t * obj_mem,
                              TryAllocate(sizeof(T), alignof(T)));
      uint8_t* const dtor_mem =
          AllocateMetadata(sizeof(DestructorEntry), alignof(DestructorEntry));
      if (dtor_mem == nullptr) [[unlikely]] {
        RewindTo(pre_ckpt);
        return Status::OutOfMemory(
            "ArenaAllocator failed to allocate DestructorEntry metadata");
      }

      if constexpr (std::is_nothrow_constructible_v<T, Args...>) {
        T* const obj =
            ::new (static_cast<void*>(obj_mem)) T(std::forward<Args>(args)...);
        RegisterDestructorAt(
            dtor_mem, &DestroySingleObject<T>,
            const_cast<void*>(static_cast<const volatile void*>(obj)));
        return obj;
      } else {
        const PostAllocSnapshot post_snap = CapturePostAllocSnapshot();
        T* obj = nullptr;
        try {
          obj = ::new (static_cast<void*>(obj_mem))
              T(std::forward<Args>(args)...);
        } catch (...) {
          RollbackFailedConstruction(pre_ckpt, post_snap, sizeof(T));
          throw;
        }
        RegisterDestructorAt(
            dtor_mem, &DestroySingleObject<T>,
            const_cast<void*>(static_cast<const volatile void*>(obj)));
        return obj;
      }
    }
  }

  template <typename T>
  [[nodiscard]] std::span<T> AllocateArray(std::size_t count) noexcept(
      std::is_nothrow_default_constructible_v<T>) {
    static_assert(
        !std::is_void_v<T> && !std::is_reference_v<T>,
        "ArenaAllocator::AllocateArray<T> requires a complete object type");
    Result<std::span<T>> res = TryAllocateArray<T>(count);
    return res.ok() ? res.value() : std::span<T>{};
  }

  template <typename T>
  [[nodiscard]] Result<std::span<T>> TryAllocateArray(
      std::size_t count) noexcept(std::is_nothrow_default_constructible_v<T>) {
    static_assert(
        !std::is_void_v<T> && !std::is_reference_v<T>,
        "ArenaAllocator::TryAllocateArray<T> requires a complete object type");

    if (count == 0U) {
      AETHER_ASSIGN_OR_RETURN(uint8_t * zero_ptr, TryAllocate(0U, alignof(T)));
      return std::span<T>(reinterpret_cast<T*>(zero_ptr), 0U);
    }
    if (count > (kMaxAllocationBytes / sizeof(T))) [[unlikely]] {
      return Status::OutOfMemory(
          "ArenaAllocator::TryAllocateArray count * sizeof(T) overflows");
    }

    const std::size_t total_bytes = count * sizeof(T);
    const ArenaCheckpoint pre_ckpt = SaveCheckpoint();
    AETHER_ASSIGN_OR_RETURN(uint8_t * raw_mem,
                            TryAllocate(total_bytes, alignof(T)));

    using MutableT = std::remove_cv_t<T>;
    if constexpr (std::is_trivially_destructible_v<T>) {
      auto* const arr = reinterpret_cast<MutableT*>(raw_mem);
      if constexpr (std::is_nothrow_default_constructible_v<T>) {
        for (std::size_t i = 0U; i < count; ++i) {
          ::new (static_cast<void*>(arr + i)) MutableT();
        }
        return std::span<T>(reinterpret_cast<T*>(arr), count);
      } else {
        const PostAllocSnapshot post_snap = CapturePostAllocSnapshot();
        try {
          for (std::size_t i = 0U; i < count; ++i) {
            ::new (static_cast<void*>(arr + i)) MutableT();
          }
          return std::span<T>(reinterpret_cast<T*>(arr), count);
        } catch (...) {
          RollbackFailedConstruction(pre_ckpt, post_snap, total_bytes);
          throw;
        }
      }
    } else {
      uint8_t* const rec_mem = AllocateMetadata(
          sizeof(ArrayDestructorRecord<MutableT>),
          alignof(ArrayDestructorRecord<MutableT>));
      uint8_t* const dtor_mem =
          (rec_mem != nullptr)
              ? AllocateMetadata(sizeof(DestructorEntry),
                                 alignof(DestructorEntry))
              : nullptr;
      if (rec_mem == nullptr || dtor_mem == nullptr) [[unlikely]] {
        RewindTo(pre_ckpt);
        return Status::OutOfMemory(
            "ArenaAllocator failed to allocate array destructor metadata");
      }

      auto* const arr = reinterpret_cast<MutableT*>(raw_mem);
      if constexpr (std::is_nothrow_default_constructible_v<T>) {
        for (std::size_t i = 0U; i < count; ++i) {
          ::new (static_cast<void*>(arr + i)) MutableT();
        }
      } else {
        const PostAllocSnapshot post_snap = CapturePostAllocSnapshot();
        std::size_t constructed = 0U;
        try {
          for (; constructed < count; ++constructed) {
            ::new (static_cast<void*>(arr + constructed)) MutableT();
          }
        } catch (...) {
          while (constructed > 0U) {
            --constructed;
            arr[constructed].~MutableT();
          }
          RollbackFailedConstruction(pre_ckpt, post_snap, total_bytes);
          throw;
        }
      }

      auto* const rec = ::new (static_cast<void*>(rec_mem))
          ArrayDestructorRecord<MutableT>{arr, count};
      RegisterDestructorAt(dtor_mem, &DestroyObjectArray<MutableT>, rec);
      return std::span<T>(reinterpret_cast<T*>(arr), count);
    }
  }

  void Reset(bool retain_largest_block = true) noexcept;

  [[nodiscard]] ArenaCheckpoint SaveCheckpoint() const noexcept;
  void RewindTo(const ArenaCheckpoint& checkpoint) noexcept;

  void Swap(ArenaAllocator& other) noexcept;

  [[nodiscard]] std::size_t BytesAllocated() const noexcept {
    return bytes_allocated_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t BytesUsedWithPadding() const noexcept {
    return bytes_used_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t BytesReserved() const noexcept {
    return bytes_reserved_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t SystemFootprintBytes() const noexcept {
    return system_footprint_bytes_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t BlockCount() const noexcept {
    return NormalBlockCount() + OversizedBlockCount();
  }

  [[nodiscard]] std::size_t NormalBlockCount() const noexcept {
    return normal_block_count_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t OversizedBlockCount() const noexcept {
    return oversized_block_count_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t DestructorCount() const noexcept {
    return destructor_count_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] std::size_t CurrentTargetBlockSize() const noexcept {
    return current_target_block_size_;
  }

  [[nodiscard]] std::size_t NextBlockSize() const noexcept {
    return next_block_size_;
  }

  [[nodiscard]] std::size_t MemoryLimitBytes() const noexcept {
    return options_.memory_limit_bytes;
  }

  [[nodiscard]] std::size_t RemainingBudgetBytes() const noexcept {
    if (options_.memory_limit_bytes == 0U) {
      return std::numeric_limits<std::size_t>::max();
    }
    const std::size_t used = bytes_allocated_.load(std::memory_order_relaxed);
    return (used < options_.memory_limit_bytes)
               ? (options_.memory_limit_bytes - used)
               : 0U;
  }

  [[nodiscard]] const ArenaOptions& options() const noexcept {
    return options_;
  }

  [[nodiscard]] ArenaStats GetStats() const noexcept;

 private:
  struct alignas(kCacheLineAlignment) NormalBlock final {
    NormalBlock* next{nullptr};
    uint8_t* cursor{nullptr};
    uint8_t* end{nullptr};
    std::size_t capacity{0U};
    std::size_t raw_alloc_bytes{0U};
    uint8_t reserved_pad[24]{};

    [[nodiscard]] uint8_t* PayloadBegin() noexcept {
      return reinterpret_cast<uint8_t*>(this + 1);
    }

    [[nodiscard]] const uint8_t* PayloadBegin() const noexcept {
      return reinterpret_cast<const uint8_t*>(this + 1);
    }

    [[nodiscard]] std::size_t Remaining() const noexcept {
      return static_cast<std::size_t>(end - cursor);
    }
  };
  static_assert(sizeof(NormalBlock) == kCacheLineAlignment,
                "NormalBlock header must occupy exactly one 64B cache line");
  static_assert(alignof(NormalBlock) == kCacheLineAlignment,
                "NormalBlock header must be 64B cache-line aligned");

  struct alignas(8) OversizedBlock final {
    OversizedBlock* next{nullptr};
    void* raw_allocation{nullptr};
    std::size_t capacity{0U};
    std::size_t raw_alloc_bytes{0U};
  };

  using DestructorFn = void (*)(void*) noexcept;

  struct alignas(8) DestructorEntry final {
    DestructorFn destroy{nullptr};
    void* obj{nullptr};
    DestructorEntry* prev{nullptr};
  };

  template <typename T>
  struct alignas(8) ArrayDestructorRecord final {
    T* data{nullptr};
    std::size_t count{0U};
  };

  struct PostAllocSnapshot final {
    NormalBlock* normal_head{nullptr};
    NormalBlock* active_block{nullptr};
    uint8_t* active_cursor{nullptr};
    NormalBlock* standby_block{nullptr};
    uint8_t* standby_cursor{nullptr};
    OversizedBlock* oversized_head{nullptr};
    DestructorEntry* destructor_tail{nullptr};
  };

  template <typename T>
  static void DestroySingleObject(void* ptr) noexcept {
    using MutableT = std::remove_cv_t<T>;
    static_cast<MutableT*>(ptr)->~MutableT();
  }

  template <typename T>
  static void DestroyObjectArray(void* ptr) noexcept {
    auto* const rec = static_cast<ArrayDestructorRecord<T>*>(ptr);
    std::size_t idx = rec->count;
    while (idx > 0U) {
      --idx;
      rec->data[idx].~T();
    }
  }

  [[nodiscard]] static constexpr bool IsPowerOfTwo(
      std::size_t alignment) noexcept {
    return alignment != 0U && (alignment & (alignment - 1U)) == 0U;
  }

  [[nodiscard]] bool CanUseFastPath(std::size_t bytes,
                                    std::size_t alignment) const noexcept {
    if (!IsPowerOfTwo(alignment) || alignment > kCacheLineAlignment ||
        bytes == 0U || active_block_ == nullptr) [[unlikely]] {
      return false;
    }
    if (bytes > (current_target_block_size_ >> 1U)) [[unlikely]] {
      return false;
    }
    const std::size_t limit = options_.memory_limit_bytes;
    if (limit != 0U) [[unlikely]] {
      const std::size_t cur_alloc =
          bytes_allocated_.load(std::memory_order_relaxed);
      if (cur_alloc > limit || bytes > (limit - cur_alloc)) [[unlikely]] {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] uint8_t* TryBumpInActiveBlock(std::size_t bytes,
                                              std::size_t alignment) noexcept {
    const uintptr_t cur_addr =
        reinterpret_cast<uintptr_t>(active_block_->cursor);
    const uintptr_t end_addr = reinterpret_cast<uintptr_t>(active_block_->end);
    const uintptr_t mask = static_cast<uintptr_t>(alignment - 1U);
    if (cur_addr > (std::numeric_limits<uintptr_t>::max() - mask)) [[unlikely]] {
      return nullptr;
    }
    const uintptr_t aligned_addr = (cur_addr + mask) & ~mask;
    if (aligned_addr > end_addr ||
        bytes > static_cast<std::size_t>(end_addr - aligned_addr)) [[unlikely]] {
      return nullptr;
    }
    const std::size_t physical_consumed =
        static_cast<std::size_t>(aligned_addr - cur_addr) + bytes;
    active_block_->cursor = reinterpret_cast<uint8_t*>(aligned_addr + bytes);
    RecordAllocationBytes(bytes, physical_consumed);
    return reinterpret_cast<uint8_t*>(aligned_addr);
  }

  void RecordAllocationBytes(std::size_t user_bytes,
                             std::size_t physical_bytes) noexcept {
    if (user_bytes > 0U) {
      const std::size_t next_alloc =
          bytes_allocated_.load(std::memory_order_relaxed) + user_bytes;
      bytes_allocated_.store(next_alloc, std::memory_order_relaxed);
      if (next_alloc > peak_bytes_allocated_.load(std::memory_order_relaxed)) {
        peak_bytes_allocated_.store(next_alloc, std::memory_order_relaxed);
      }
    }
    if (physical_bytes > 0U) {
      const std::size_t next_used =
          bytes_used_.load(std::memory_order_relaxed) + physical_bytes;
      bytes_used_.store(next_used, std::memory_order_relaxed);
    }
  }

  [[nodiscard]] Result<uint8_t*> TryAllocateSlow(
      std::size_t bytes, std::size_t alignment) noexcept;

  [[nodiscard]] Result<uint8_t*> TryAllocateInternal(
      std::size_t physical_bytes, std::size_t alignment,
      std::size_t user_bytes_charged) noexcept;

  [[nodiscard]] uint8_t* AllocateMetadata(std::size_t bytes,
                                          std::size_t alignment) noexcept;

  void RegisterDestructorAt(uint8_t* entry_mem, DestructorFn fn,
                            void* obj) noexcept;

  [[nodiscard]] PostAllocSnapshot CapturePostAllocSnapshot() const noexcept;

  void RollbackFailedConstruction(const ArenaCheckpoint& pre_ckpt,
                                  const PostAllocSnapshot& post_snap,
                                  std::size_t charged_user_bytes) noexcept;

  [[nodiscard]] static NormalBlock* AllocateNormalBlock(
      std::size_t payload_capacity) noexcept;
  static void FreeNormalBlock(NormalBlock* block) noexcept;

  [[nodiscard]] static OversizedBlock* AllocateOversizedBlock(
      std::size_t payload_bytes, std::size_t alignment) noexcept;
  static void FreeOversizedBlock(OversizedBlock* block) noexcept;

  [[nodiscard]] static ArenaOptions NormalizeOptions(
      const ArenaOptions& raw) noexcept;
  [[nodiscard]] static std::size_t ComputeNextBlockSize(
      std::size_t current_cap, std::size_t max_cap) noexcept;

  void StealFrom(ArenaAllocator&& other) noexcept;

  ArenaOptions options_{};
  NormalBlock* normal_head_{nullptr};
  NormalBlock* active_block_{nullptr};
  NormalBlock* standby_block_{nullptr};
  OversizedBlock* oversized_head_{nullptr};
  DestructorEntry* destructor_tail_{nullptr};
  const uint8_t* empty_cstr_ptr_{nullptr};
  std::size_t current_target_block_size_{kDefaultInitialBlockSize};
  std::size_t next_block_size_{kDefaultInitialBlockSize};
  uint64_t epoch_{1ULL};

  std::atomic<std::size_t> bytes_allocated_{0U};
  std::atomic<std::size_t> bytes_used_{0U};
  std::atomic<std::size_t> bytes_reserved_{0U};
  std::atomic<std::size_t> system_footprint_bytes_{0U};
  std::atomic<std::size_t> peak_bytes_allocated_{0U};
  std::atomic<std::size_t> peak_bytes_reserved_{0U};
  std::atomic<std::size_t> normal_block_count_{0U};
  std::atomic<std::size_t> oversized_block_count_{0U};
  std::atomic<std::size_t> destructor_count_{0U};
};

class ScopedArenaMark final {
 public:
  explicit ScopedArenaMark(ArenaAllocator& arena) noexcept
      : arena_(&arena), checkpoint_(arena.SaveCheckpoint()) {}

  ScopedArenaMark(const ScopedArenaMark&) = delete;
  ScopedArenaMark& operator=(const ScopedArenaMark&) = delete;
  ScopedArenaMark(ScopedArenaMark&&) = delete;
  ScopedArenaMark& operator=(ScopedArenaMark&&) = delete;

  ~ScopedArenaMark() noexcept {
    if (!committed_ && arena_ != nullptr) {
      arena_->RewindTo(checkpoint_);
    }
  }

  void Commit() noexcept { committed_ = true; }

  void RewindNow() noexcept {
    if (arena_ != nullptr) {
      arena_->RewindTo(checkpoint_);
    }
  }

 private:
  ArenaAllocator* arena_{nullptr};
  ArenaCheckpoint checkpoint_{};
  bool committed_{false};
};

template <typename T>
class StlArenaAllocator {
 public:
  using value_type = T;
  using is_always_equal = std::false_type;

  explicit constexpr StlArenaAllocator(ArenaAllocator& arena) noexcept
      : arena_(&arena) {}

  explicit constexpr StlArenaAllocator(ArenaAllocator* arena) noexcept
      : arena_(arena) {}

  template <typename U>
  constexpr StlArenaAllocator(const StlArenaAllocator<U>& other) noexcept
      : arena_(other.arena()) {}

  [[nodiscard]] T* allocate(std::size_t n) {
    static_assert(!std::is_void_v<T>, "StlArenaAllocator<T> requires non-void T");
    if (arena_ == nullptr ||
        n > (ArenaAllocator::kMaxAllocationBytes / sizeof(T))) [[unlikely]] {
      throw std::bad_alloc();
    }
    Result<uint8_t*> res = arena_->TryAllocate(n * sizeof(T), alignof(T));
    if (!res.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
    return reinterpret_cast<T*>(res.value());
  }

  void deallocate(T* /*ptr*/, std::size_t /*n*/) noexcept {}

  [[nodiscard]] constexpr ArenaAllocator* arena() const noexcept {
    return arena_;
  }

  template <typename U>
  [[nodiscard]] constexpr bool operator==(
      const StlArenaAllocator<U>& rhs) const noexcept {
    return arena_ == rhs.arena();
  }

 private:
  ArenaAllocator* arena_{nullptr};
};

}  // namespace aether::common

namespace aether {

using common::ArenaAllocator;
using common::ArenaCheckpoint;
using common::ArenaOptions;
using common::ArenaStats;
using common::ScopedArenaMark;
using common::StlArenaAllocator;

}  // namespace aether
