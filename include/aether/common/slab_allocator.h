#pragma once

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

namespace detail {

#if !defined(NDEBUG) || defined(__SANITIZE_ADDRESS__)
inline constexpr bool kDefaultPoisonFreedSlots = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(memory_sanitizer)
inline constexpr bool kDefaultPoisonFreedSlots = true;
#else
inline constexpr bool kDefaultPoisonFreedSlots = false;
#endif
#else
inline constexpr bool kDefaultPoisonFreedSlots = false;
#endif

}  // namespace detail

struct SlabConfig {
  std::size_t slot_size = 64U;
  std::size_t slot_alignment = alignof(std::max_align_t);
  std::size_t slots_per_slab = 256U;
  std::size_t max_cached_empty_slabs = 2U;
  std::size_t max_total_slots = 0U;
  bool poison_freed_slots = detail::kDefaultPoisonFreedSlots;
};

struct SlabStats final {
  std::size_t active_slots{0U};
  std::size_t peak_active_slots{0U};
  std::size_t total_capacity_slots{0U};
  std::size_t partial_slab_count{0U};
  std::size_t full_slab_count{0U};
  std::size_t empty_slab_count{0U};
  std::size_t total_slab_count{0U};
  std::size_t slot_size{0U};
  std::size_t requested_slot_size{0U};
  std::size_t slot_alignment{0U};
  std::size_t slots_per_slab{0U};
  std::size_t slab_footprint_bytes{0U};
  std::size_t total_footprint_bytes{0U};
  std::size_t total_allocations{0U};
  std::size_t total_deallocations{0U};
  std::size_t os_slab_allocations{0U};
  std::size_t os_slab_frees{0U};
  std::size_t max_total_slots{0U};
};

class ConcurrentSlabAllocator;

template <typename T, typename BackingAllocator>
class ObjectSlabPool;

class SlabAllocator final {
 public:
  static constexpr uint64_t kSlabMagic = 0xAE7451AB51AB0001ULL;
  static constexpr uint64_t kSlabRetiredMagic = 0xDEAD51AB51AB0000ULL;
  static constexpr uint32_t kInvalidSlotIndex =
      std::numeric_limits<uint32_t>::max();
  static constexpr uint8_t kFreedSlotPoisonByte = 0xDDU;
  static constexpr std::size_t kCacheLineBytes = 64U;
  static constexpr std::size_t kMaxSlotsPerSlab = 1U << 22U;
  static constexpr std::size_t kMaxSlabBytes =
      std::numeric_limits<std::size_t>::max() / 4U;

  explicit SlabAllocator(const SlabConfig& config = SlabConfig{}) noexcept;
  explicit SlabAllocator(
      std::size_t slot_size, std::size_t slots_per_slab = 256U,
      std::size_t slot_alignment = alignof(std::max_align_t)) noexcept;

  SlabAllocator(const SlabAllocator&) = delete;
  SlabAllocator& operator=(const SlabAllocator&) = delete;

  SlabAllocator(SlabAllocator&& other) noexcept;
  SlabAllocator& operator=(SlabAllocator&& other) noexcept;

  ~SlabAllocator() noexcept;

  [[nodiscard]] Result<void*> TryAllocate() noexcept;

  [[nodiscard]] void* Allocate() noexcept {
    Result<void*> res = TryAllocate();
    return res.ok() ? res.value() : nullptr;
  }

  Status CheckedDeallocate(void* ptr) noexcept;

  void Deallocate(void* ptr) noexcept {
    if (ptr == nullptr) {
      return;
    }
    (void)CheckedDeallocate(ptr);
  }

  [[nodiscard]] bool Owns(const void* ptr) const noexcept;
  [[nodiscard]] bool IsLiveSlot(const void* ptr) const noexcept;

  void ShrinkToFit() noexcept;
  void Reset() noexcept;
  void Swap(SlabAllocator& other) noexcept;

  Status ValidateInvariants() const noexcept;

  [[nodiscard]] std::size_t ActiveSlots() const noexcept {
    return active_slots_;
  }

  [[nodiscard]] std::size_t TotalCapacitySlots() const noexcept {
    return SlabCount() * slots_per_slab_;
  }

  [[nodiscard]] std::size_t SlabCount() const noexcept {
    return partial_slabs_.count + full_slabs_.count + empty_slabs_.count;
  }

  [[nodiscard]] std::size_t EmptySlabCount() const noexcept {
    return empty_slabs_.count;
  }

  [[nodiscard]] std::size_t PartialSlabCount() const noexcept {
    return partial_slabs_.count;
  }

  [[nodiscard]] std::size_t FullSlabCount() const noexcept {
    return full_slabs_.count;
  }

  [[nodiscard]] std::size_t SlotSize() const noexcept { return slot_stride_; }

  [[nodiscard]] std::size_t RequestedSlotSize() const noexcept {
    return requested_slot_size_;
  }

  [[nodiscard]] std::size_t SlotAlignment() const noexcept {
    return effective_alignment_;
  }

  [[nodiscard]] std::size_t SlotsPerSlab() const noexcept {
    return slots_per_slab_;
  }

  [[nodiscard]] std::size_t SlabFootprintBytes() const noexcept {
    return slab_footprint_bytes_;
  }

  [[nodiscard]] std::size_t MaxTotalSlots() const noexcept {
    return config_.max_total_slots;
  }

  [[nodiscard]] bool HasLeaks() const noexcept { return active_slots_ > 0U; }

  [[nodiscard]] const SlabConfig& config() const noexcept { return config_; }

  [[nodiscard]] SlabStats GetStats() const noexcept;

 private:
  friend class ConcurrentSlabAllocator;
  template <typename T, typename BackingAllocator>
  friend class ObjectSlabPool;

  enum class SlabState : uint8_t {
    kEmpty = 0,
    kPartial = 1,
    kFull = 2,
  };

  struct alignas(kCacheLineBytes) SlabHeader final {
    uint64_t magic{kSlabMagic};
    SlabAllocator* owner{nullptr};
    SlabHeader* prev{nullptr};
    SlabHeader* next{nullptr};
    uint8_t* slots_base{nullptr};
    uint32_t in_use_count{0U};
    uint32_t free_head{kInvalidSlotIndex};
    uint32_t initialized_slots{0U};
    uint32_t owner_shard{0U};
    SlabState state{SlabState::kEmpty};
    uint8_t reserved[7]{};

    [[nodiscard]] uint64_t* OccupancyWords() noexcept {
      return reinterpret_cast<uint64_t*>(this + 1);
    }

    [[nodiscard]] const uint64_t* OccupancyWords() const noexcept {
      return reinterpret_cast<const uint64_t*>(this + 1);
    }
  };
  static_assert(sizeof(SlabHeader) == kCacheLineBytes,
                "SlabHeader must occupy exactly one 64B cache line");
  static_assert(alignof(SlabHeader) == kCacheLineBytes,
                "SlabHeader must be 64B cache-line aligned");

  struct SlabList final {
    SlabHeader* head{nullptr};
    SlabHeader* tail{nullptr};
    std::size_t count{0U};

    [[nodiscard]] constexpr bool empty() const noexcept { return count == 0U; }
    void PushFront(SlabHeader* slab) noexcept;
    void PushBack(SlabHeader* slab) noexcept;
    void Remove(SlabHeader* slab) noexcept;
    [[nodiscard]] SlabHeader* PopFront() noexcept;
    void Clear() noexcept {
      head = nullptr;
      tail = nullptr;
      count = 0U;
    }
  };

  struct DirectoryBucket final {
    uintptr_t granule{0U};
    uintptr_t base_addr{0U};
    SlabHeader* slab{nullptr};
  };

  struct SlabDirectory final {
    DirectoryBucket* buckets{nullptr};
    std::size_t capacity{0U};
    std::size_t size{0U};

    [[nodiscard]] bool ReserveForInsert(std::size_t additional_entries) noexcept;
    void Insert(uintptr_t granule, uintptr_t base_addr,
                SlabHeader* slab) noexcept;
    void Remove(uintptr_t granule, SlabHeader* slab) noexcept;
    [[nodiscard]] SlabHeader* Find(uintptr_t granule, uintptr_t addr,
                                   std::size_t slab_bytes) const noexcept;
    void Reset() noexcept;
  };

  struct SlabLifecycleHooks final {
    using HookFn = void (*)(void* ctx, uintptr_t base_addr,
                            std::size_t slab_bytes,
                            uint32_t shard_id) noexcept;
    using QuotaAcquireFn = bool (*)(void* ctx) noexcept;
    using QuotaReleaseFn = void (*)(void* ctx) noexcept;

    void* ctx{nullptr};
    HookFn on_slab_created{nullptr};
    HookFn on_slab_destroyed{nullptr};
    QuotaAcquireFn try_retain_empty_slab{nullptr};
    QuotaReleaseFn on_empty_slab_released{nullptr};
  };

  using PrePoisonDestroyFn = void (*)(void* slot_ptr);

  void ConfigureShardBinding(uint32_t shard_id,
                             const SlabLifecycleHooks& hooks) noexcept {
    owner_shard_id_ = shard_id;
    lifecycle_hooks_ = hooks;
  }

  Status DeallocateWithDestructor(void* ptr, PrePoisonDestroyFn destroy_fn);

  [[nodiscard]] SlabHeader* LookupOwnedSlab(const void* ptr,
                                            uint32_t* out_slot_idx) const noexcept;
  void FinishSlotRecycle(SlabHeader* slab, uint32_t slot_idx,
                         uint8_t* slot_ptr) noexcept;

  [[nodiscard]] SlabHeader* AllocateNewSlabPage() noexcept;
  void DestroySlabPage(SlabHeader* slab) noexcept;
  void RegisterSlabInDirectory(SlabHeader* slab) noexcept;
  void UnregisterSlabFromDirectory(SlabHeader* slab) noexcept;
  void ReleaseAllSlabs() noexcept;
  void UpdateSlabOwnerPointers() noexcept;
  void StealFrom(SlabAllocator&& other) noexcept;

  SlabConfig config_{};
  std::size_t requested_slot_size_{0U};
  std::size_t effective_alignment_{alignof(std::max_align_t)};
  std::size_t slot_stride_{0U};
  std::size_t slots_per_slab_{256U};
  std::size_t bitset_words_{0U};
  std::size_t slots_offset_{0U};
  std::size_t slab_footprint_bytes_{0U};
  unsigned int granule_shift_{12U};
  bool layout_valid_{false};

  uint32_t owner_shard_id_{0U};
  SlabLifecycleHooks lifecycle_hooks_{};

  SlabList partial_slabs_{};
  SlabList full_slabs_{};
  SlabList empty_slabs_{};
  SlabDirectory directory_{};

  std::size_t active_slots_{0U};
  std::size_t peak_active_slots_{0U};
  std::size_t total_allocations_{0U};
  std::size_t total_deallocations_{0U};
  std::size_t os_slab_allocations_{0U};
  std::size_t os_slab_frees_{0U};
};

class ConcurrentSlabAllocator final {
 public:
  static constexpr std::size_t kDefaultShardCount = 8U;
  static constexpr std::size_t kMaxShardCount = 128U;
  static constexpr std::size_t kDirectoryStripeCount = 16U;

  explicit ConcurrentSlabAllocator(
      const SlabConfig& config = SlabConfig{},
      std::size_t num_shards = kDefaultShardCount);

  explicit ConcurrentSlabAllocator(
      std::size_t slot_size, std::size_t slots_per_slab = 256U,
      std::size_t num_shards = kDefaultShardCount);

  ConcurrentSlabAllocator(const ConcurrentSlabAllocator&) = delete;
  ConcurrentSlabAllocator& operator=(const ConcurrentSlabAllocator&) = delete;
  ConcurrentSlabAllocator(ConcurrentSlabAllocator&&) = delete;
  ConcurrentSlabAllocator& operator=(ConcurrentSlabAllocator&&) = delete;

  ~ConcurrentSlabAllocator() noexcept;

  [[nodiscard]] Result<void*> TryAllocate() noexcept;

  [[nodiscard]] void* Allocate() noexcept {
    Result<void*> res = TryAllocate();
    return res.ok() ? res.value() : nullptr;
  }

  Status CheckedDeallocate(void* ptr) noexcept;

  void Deallocate(void* ptr) noexcept {
    if (ptr == nullptr) {
      return;
    }
    (void)CheckedDeallocate(ptr);
  }

  [[nodiscard]] bool Owns(const void* ptr) const noexcept;
  [[nodiscard]] bool IsLiveSlot(const void* ptr) const noexcept;

  void ShrinkToFit() noexcept;
  Status ValidateInvariants() const noexcept;

  [[nodiscard]] std::size_t ActiveSlots() const noexcept;
  [[nodiscard]] std::size_t TotalCapacitySlots() const noexcept;
  [[nodiscard]] std::size_t SlabCount() const noexcept;
  [[nodiscard]] std::size_t EmptySlabCount() const noexcept;

  [[nodiscard]] std::size_t SlotSize() const noexcept { return slot_stride_; }

  [[nodiscard]] std::size_t RequestedSlotSize() const noexcept {
    return requested_slot_size_;
  }

  [[nodiscard]] std::size_t SlotAlignment() const noexcept {
    return slot_alignment_;
  }

  [[nodiscard]] std::size_t SlotsPerSlab() const noexcept {
    return slots_per_slab_;
  }

  [[nodiscard]] std::size_t ShardCount() const noexcept {
    return shards_.size();
  }

  [[nodiscard]] std::size_t MaxTotalSlots() const noexcept {
    return config_.max_total_slots;
  }

  [[nodiscard]] bool HasLeaks() const noexcept { return ActiveSlots() > 0U; }

  [[nodiscard]] const SlabConfig& config() const noexcept { return config_; }

  [[nodiscard]] SlabStats GetStats() const noexcept;

 private:
  template <typename T, typename BackingAllocator>
  friend class ObjectSlabPool;

  using PrePoisonDestroyFn = SlabAllocator::PrePoisonDestroyFn;

  struct alignas(SlabAllocator::kCacheLineBytes) Shard final {
    mutable std::mutex mutex{};
    SlabAllocator allocator;

    explicit Shard(const SlabConfig& shard_cfg) noexcept
        : allocator(shard_cfg) {}
  };

  struct ShardRouteEntry final {
    uintptr_t granule{0U};
    uintptr_t base_addr{0U};
    std::size_t slab_bytes{0U};
    uint32_t shard_id{0U};
    bool occupied{false};
  };

  struct alignas(SlabAllocator::kCacheLineBytes) DirectoryStripe final {
    mutable std::shared_mutex mutex{};
    std::vector<ShardRouteEntry> buckets{};
    std::size_t size{0U};

    void Insert(uintptr_t granule, uintptr_t base_addr, std::size_t slab_bytes,
                uint32_t shard_id) noexcept;
    void Remove(uintptr_t granule, uintptr_t base_addr) noexcept;
    [[nodiscard]] bool FindShard(uintptr_t granule, uintptr_t addr,
                                 uint32_t* out_shard_id) const noexcept;
  };

  Status DeallocateWithDestructor(void* ptr, PrePoisonDestroyFn destroy_fn);

  [[nodiscard]] bool TryAcquireGlobalSlotQuota() noexcept;
  void ReleaseGlobalSlotQuota() noexcept;
  void ObservePeakActive(std::size_t candidate) noexcept;

  [[nodiscard]] std::size_t SelectAffineShardIndex() const noexcept;
  [[nodiscard]] bool ResolveOwningShard(const void* ptr,
                                        uint32_t* out_shard_id) const noexcept;

  static void OnShardSlabCreated(void* ctx, uintptr_t base_addr,
                                 std::size_t slab_bytes,
                                 uint32_t shard_id) noexcept;
  static void OnShardSlabDestroyed(void* ctx, uintptr_t base_addr,
                                   std::size_t slab_bytes,
                                   uint32_t shard_id) noexcept;
  static bool TryRetainEmptySlabGlobal(void* ctx) noexcept;
  static void OnEmptySlabReleasedGlobal(void* ctx) noexcept;

  [[nodiscard]] static constexpr std::size_t StripeIndexForGranule(
      uintptr_t granule) noexcept {
    uint64_t z = static_cast<uint64_t>(granule) * 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    return static_cast<std::size_t>(z >> 60U) & (kDirectoryStripeCount - 1U);
  }

  SlabConfig config_{};
  std::size_t requested_slot_size_{0U};
  std::size_t slot_stride_{0U};
  std::size_t slot_alignment_{alignof(std::max_align_t)};
  std::size_t slots_per_slab_{256U};
  unsigned int granule_shift_{12U};

  std::vector<std::unique_ptr<Shard>> shards_{};
  DirectoryStripe directory_stripes_[kDirectoryStripeCount]{};

  std::atomic<std::size_t> global_active_slots_{0U};
  std::atomic<std::size_t> peak_global_active_slots_{0U};
  std::atomic<std::size_t> global_empty_slabs_{0U};
};

template <typename T, typename BackingAllocator = SlabAllocator>
class ObjectSlabPool final {
  static_assert(!std::is_void_v<T> && !std::is_reference_v<T>,
                "ObjectSlabPool<T> requires a complete object type");
  static_assert(std::is_same_v<BackingAllocator, SlabAllocator> ||
                    std::is_same_v<BackingAllocator, ConcurrentSlabAllocator>,
                "ObjectSlabPool BackingAllocator must be SlabAllocator or "
                "ConcurrentSlabAllocator");

 public:
  using value_type = T;
  using allocator_type = BackingAllocator;

  explicit ObjectSlabPool(std::size_t slots_per_slab = 256U,
                          std::size_t max_cached_empty_slabs = 2U,
                          std::size_t max_total_slots = 0U)
      : allocator_(MakePoolConfig(SlabConfig{
            .slot_size = sizeof(T),
            .slot_alignment = alignof(T),
            .slots_per_slab = slots_per_slab,
            .max_cached_empty_slabs = max_cached_empty_slabs,
            .max_total_slots = max_total_slots,
        })) {}

  explicit ObjectSlabPool(const SlabConfig& base_config)
      : allocator_(MakePoolConfig(base_config)) {}

  ObjectSlabPool(const SlabConfig& base_config, std::size_t num_shards)
    requires std::is_same_v<BackingAllocator, ConcurrentSlabAllocator>
      : allocator_(MakePoolConfig(base_config), num_shards) {}

  template <typename... Args>
  [[nodiscard]] Result<T*> Create(Args&&... args) noexcept(
      std::is_nothrow_constructible_v<T, Args...>) {
    static_assert(std::is_constructible_v<T, Args...>,
                  "T must be constructible from Args...");
    AETHER_ASSIGN_OR_RETURN(void* raw_slot, allocator_.TryAllocate());
    if constexpr (std::is_nothrow_constructible_v<T, Args...>) {
      return ::new (raw_slot) T(std::forward<Args>(args)...);
    } else {
      try {
        return ::new (raw_slot) T(std::forward<Args>(args)...);
      } catch (...) {
        allocator_.Deallocate(raw_slot);
        throw;
      }
    }
  }

  template <typename... Args>
  [[nodiscard]] T* CreateOrNull(Args&&... args) noexcept(
      std::is_nothrow_constructible_v<T, Args...>) {
    Result<T*> res = Create(std::forward<Args>(args)...);
    return res.ok() ? res.value() : nullptr;
  }

  Status CheckedDestroy(T* obj) noexcept(std::is_nothrow_destructible_v<T>) {
    if (obj == nullptr) [[unlikely]] {
      return Status::InvalidArgument(
          "ObjectSlabPool::CheckedDestroy received null pointer");
    }
    void* const raw_ptr =
        const_cast<void*>(static_cast<const volatile void*>(obj));
    if constexpr (std::is_trivially_destructible_v<T>) {
      return allocator_.CheckedDeallocate(raw_ptr);
    } else {
      return allocator_.DeallocateWithDestructor(raw_ptr, &InvokeDestructor);
    }
  }

  void Destroy(T* obj) noexcept(std::is_nothrow_destructible_v<T>) {
    if (obj == nullptr) {
      return;
    }
    (void)CheckedDestroy(obj);
  }

  [[nodiscard]] bool Owns(const T* obj) const noexcept {
    return allocator_.Owns(static_cast<const void*>(obj));
  }

  [[nodiscard]] bool IsLive(const T* obj) const noexcept {
    return allocator_.IsLiveSlot(static_cast<const void*>(obj));
  }

  void ShrinkToFit() noexcept { allocator_.ShrinkToFit(); }

  Status ValidateInvariants() const noexcept {
    return allocator_.ValidateInvariants();
  }

  [[nodiscard]] std::size_t ActiveSlots() const noexcept {
    return allocator_.ActiveSlots();
  }

  [[nodiscard]] std::size_t TotalCapacitySlots() const noexcept {
    return allocator_.TotalCapacitySlots();
  }

  [[nodiscard]] std::size_t SlabCount() const noexcept {
    return allocator_.SlabCount();
  }

  [[nodiscard]] std::size_t EmptySlabCount() const noexcept {
    return allocator_.EmptySlabCount();
  }

  [[nodiscard]] std::size_t SlotSize() const noexcept {
    return allocator_.SlotSize();
  }

  [[nodiscard]] bool HasLeaks() const noexcept { return allocator_.HasLeaks(); }

  [[nodiscard]] SlabStats GetStats() const noexcept {
    return allocator_.GetStats();
  }

  [[nodiscard]] BackingAllocator& underlying() noexcept { return allocator_; }

  [[nodiscard]] const BackingAllocator& underlying() const noexcept {
    return allocator_;
  }

 private:
  static void InvokeDestructor(void* slot_ptr) {
    using MutableT = std::remove_cv_t<T>;
    static_cast<MutableT*>(slot_ptr)->~MutableT();
  }

  [[nodiscard]] static constexpr SlabConfig MakePoolConfig(
      SlabConfig cfg) noexcept {
    if (cfg.slot_size < sizeof(T)) {
      cfg.slot_size = sizeof(T);
    }
    const std::size_t min_align =
        alignof(T) > alignof(std::max_align_t)
            ? alignof(T)
            : alignof(std::max_align_t);
    if (cfg.slot_alignment < min_align) {
      cfg.slot_alignment = min_align;
    }
    return cfg;
  }

  BackingAllocator allocator_;
};

template <typename T>
using ConcurrentObjectSlabPool = ObjectSlabPool<T, ConcurrentSlabAllocator>;

}  // namespace aether::common

namespace aether {

using common::ConcurrentObjectSlabPool;
using common::ConcurrentSlabAllocator;
using common::ObjectSlabPool;
using common::SlabAllocator;
using common::SlabConfig;
using common::SlabStats;

}  // namespace aether
