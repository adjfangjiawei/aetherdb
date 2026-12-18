#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "aether/common/slab_allocator.h"

#include <stdlib.h>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace aether::common {

namespace {

constexpr std::size_t kInitialDirectoryCapacity = 16U;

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

[[nodiscard]] constexpr std::size_t HashGranule(uintptr_t granule) noexcept {
  uint64_t z = static_cast<uint64_t>(granule) + 0x9E3779B97F4A7C15ULL;
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return static_cast<std::size_t>(z ^ (z >> 31U));
}

[[nodiscard]] std::size_t ThreadAffinitySeed() noexcept {
  thread_local const std::size_t kSeed = []() noexcept {
    uint64_t h = static_cast<uint64_t>(
        std::hash<std::thread::id>{}(std::this_thread::get_id()));
    h ^= 0xD6E8FEB86659FD93ULL;
    h = (h ^ (h >> 32U)) * 0xD6E8FEB86659FD93ULL;
    h = (h ^ (h >> 32U)) * 0xD6E8FEB86659FD93ULL;
    return static_cast<std::size_t>(h ^ (h >> 32U));
  }();
  return kSeed;
}

}  // namespace

// ============================================================================
// SlabAllocator::SlabList
// ============================================================================

void SlabAllocator::SlabList::PushFront(SlabHeader* slab) noexcept {
  slab->prev = nullptr;
  slab->next = head;
  if (head != nullptr) {
    head->prev = slab;
  } else {
    tail = slab;
  }
  head = slab;
  ++count;
}

void SlabAllocator::SlabList::PushBack(SlabHeader* slab) noexcept {
  slab->next = nullptr;
  slab->prev = tail;
  if (tail != nullptr) {
    tail->next = slab;
  } else {
    head = slab;
  }
  tail = slab;
  ++count;
}

void SlabAllocator::SlabList::Remove(SlabHeader* slab) noexcept {
  if (slab->prev != nullptr) {
    slab->prev->next = slab->next;
  } else {
    head = slab->next;
  }
  if (slab->next != nullptr) {
    slab->next->prev = slab->prev;
  } else {
    tail = slab->prev;
  }
  slab->prev = nullptr;
  slab->next = nullptr;
  --count;
}

SlabAllocator::SlabHeader* SlabAllocator::SlabList::PopFront() noexcept {
  SlabHeader* const first = head;
  if (first == nullptr) {
    return nullptr;
  }
  Remove(first);
  return first;
}

// ============================================================================
// SlabAllocator::SlabDirectory (Open-Addressed with Knuth Algorithm R Deletion)
// ============================================================================

bool SlabAllocator::SlabDirectory::ReserveForInsert(
    std::size_t additional_entries) noexcept {
  if (additional_entries >
      (std::numeric_limits<std::size_t>::max() - size)) [[unlikely]] {
    return false;
  }
  const std::size_t needed = size + additional_entries;
  if (capacity > 0U && needed <= ((capacity * 5U) / 8U)) [[likely]] {
    return true;
  }

  std::size_t new_cap =
      (capacity == 0U) ? kInitialDirectoryCapacity : (capacity << 1U);
  while (((new_cap * 5U) / 8U) < needed) {
    if (new_cap > (std::numeric_limits<std::size_t>::max() >> 1U))
        [[unlikely]] {
      return false;
    }
    new_cap <<= 1U;
  }

  auto* const fresh = new (std::nothrow) DirectoryBucket[new_cap]{};
  if (fresh == nullptr) [[unlikely]] {
    return false;
  }

  const std::size_t mask = new_cap - 1U;
  for (std::size_t i = 0U; i < capacity; ++i) {
    const DirectoryBucket& old_b = buckets[i];
    if (old_b.slab == nullptr) {
      continue;
    }
    std::size_t slot = HashGranule(old_b.granule) & mask;
    while (fresh[slot].slab != nullptr) {
      slot = (slot + 1U) & mask;
    }
    fresh[slot] = old_b;
  }

  delete[] buckets;
  buckets = fresh;
  capacity = new_cap;
  return true;
}

void SlabAllocator::SlabDirectory::Insert(uintptr_t granule,
                                          uintptr_t base_addr,
                                          SlabHeader* slab) noexcept {
  const std::size_t mask = capacity - 1U;
  std::size_t slot = HashGranule(granule) & mask;
  while (buckets[slot].slab != nullptr) {
    if (buckets[slot].granule == granule && buckets[slot].slab == slab) {
      return;
    }
    slot = (slot + 1U) & mask;
  }
  buckets[slot] = DirectoryBucket{
      .granule = granule,
      .base_addr = base_addr,
      .slab = slab,
  };
  ++size;
}

void SlabAllocator::SlabDirectory::Remove(uintptr_t granule,
                                          SlabHeader* slab) noexcept {
  if (capacity == 0U || buckets == nullptr) {
    return;
  }
  const std::size_t mask = capacity - 1U;
  std::size_t slot = HashGranule(granule) & mask;
  while (buckets[slot].slab != nullptr) {
    if (buckets[slot].granule == granule && buckets[slot].slab == slab) {
      break;
    }
    slot = (slot + 1U) & mask;
  }
  if (buckets[slot].slab == nullptr) {
    return;
  }

  // Knuth Algorithm R cyclic backward-shift deletion (zero tombstones).
  std::size_t hole = slot;
  std::size_t cur = (hole + 1U) & mask;
  while (buckets[cur].slab != nullptr) {
    const std::size_t natural = HashGranule(buckets[cur].granule) & mask;
    if (((hole - natural) & mask) >= ((cur - natural) & mask)) {
      buckets[hole] = buckets[cur];
      hole = cur;
    }
    cur = (cur + 1U) & mask;
  }
  buckets[hole] = DirectoryBucket{};
  --size;
}

SlabAllocator::SlabHeader* SlabAllocator::SlabDirectory::Find(
    uintptr_t granule, uintptr_t addr, std::size_t slab_bytes) const noexcept {
  if (capacity == 0U || buckets == nullptr) {
    return nullptr;
  }
  const std::size_t mask = capacity - 1U;
  std::size_t slot = HashGranule(granule) & mask;
  while (buckets[slot].slab != nullptr) {
    const DirectoryBucket& b = buckets[slot];
    if (b.granule == granule && addr >= b.base_addr &&
        (addr - b.base_addr) < slab_bytes) {
      return b.slab;
    }
    slot = (slot + 1U) & mask;
  }
  return nullptr;
}

void SlabAllocator::SlabDirectory::Reset() noexcept {
  delete[] buckets;
  buckets = nullptr;
  capacity = 0U;
  size = 0U;
}

// ============================================================================
// SlabAllocator Lifecycle & Configuration
// ============================================================================

SlabAllocator::SlabAllocator(const SlabConfig& config) noexcept
    : config_(config), requested_slot_size_(config.slot_size) {
  std::size_t norm_align = config.slot_alignment;
  if (norm_align == 0U) {
    norm_align = alignof(std::max_align_t);
  }
  if (!std::has_single_bit(norm_align)) {
    const std::size_t max_pow2 =
        (std::numeric_limits<std::size_t>::max() >> 1U) + 1U;
    if (norm_align > max_pow2) [[unlikely]] {
      layout_valid_ = false;
      return;
    }
    norm_align = std::bit_ceil(norm_align);
  }
  effective_alignment_ = norm_align;
  config_.slot_alignment = effective_alignment_;

  // E1: Round small slot_size up to max(slot_size, sizeof(uint32_t)) and
  // effective_alignment_ so intrusive free-list indices always fit safely.
  const std::size_t min_slot_bytes =
      std::max<std::size_t>(config.slot_size, sizeof(uint32_t));
  if (!AlignUpChecked(min_slot_bytes, effective_alignment_, &slot_stride_))
      [[unlikely]] {
    layout_valid_ = false;
    return;
  }

  std::size_t norm_slots = config.slots_per_slab;
  if (norm_slots == 0U) {
    norm_slots = 256U;
  }
  if (norm_slots >= static_cast<std::size_t>(kInvalidSlotIndex)) [[unlikely]] {
    layout_valid_ = false;
    return;
  }
  slots_per_slab_ = norm_slots;
  config_.slots_per_slab = slots_per_slab_;

  bitset_words_ = (slots_per_slab_ + 63U) / 64U;
  if (bitset_words_ >
      ((kMaxSlabBytes - sizeof(SlabHeader)) / sizeof(uint64_t))) [[unlikely]] {
    layout_valid_ = false;
    return;
  }

  const std::size_t header_and_bitset =
      sizeof(SlabHeader) + (bitset_words_ * sizeof(uint64_t));
  const std::size_t base_align =
      std::max<std::size_t>(effective_alignment_, alignof(uint32_t));
  if (!AlignUpChecked(header_and_bitset, base_align, &slots_offset_))
      [[unlikely]] {
    layout_valid_ = false;
    return;
  }

  if (slots_per_slab_ > ((kMaxSlabBytes - slots_offset_) / slot_stride_))
      [[unlikely]] {
    layout_valid_ = false;
    return;
  }

  slab_footprint_bytes_ = slots_offset_ + (slots_per_slab_ * slot_stride_);
  const std::size_t granule_bytes = std::bit_ceil(
      std::max<std::size_t>(slab_footprint_bytes_, kCacheLineBytes));
  granule_shift_ = static_cast<unsigned int>(std::countr_zero(granule_bytes));
  layout_valid_ = true;
}

SlabAllocator::SlabAllocator(std::size_t slot_size, std::size_t slots_per_slab,
                             std::size_t slot_alignment) noexcept
    : SlabAllocator(SlabConfig{
          .slot_size = slot_size,
          .slot_alignment = slot_alignment,
          .slots_per_slab = slots_per_slab,
      }) {}

SlabAllocator::SlabAllocator(SlabAllocator&& other) noexcept {
  StealFrom(std::move(other));
}

SlabAllocator& SlabAllocator::operator=(SlabAllocator&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  ReleaseAllSlabs();
  StealFrom(std::move(other));
  return *this;
}

SlabAllocator::~SlabAllocator() noexcept {
  ReleaseAllSlabs();
}

void SlabAllocator::UpdateSlabOwnerPointers() noexcept {
  for (SlabHeader* cur = partial_slabs_.head; cur != nullptr; cur = cur->next) {
    cur->owner = this;
  }
  for (SlabHeader* cur = full_slabs_.head; cur != nullptr; cur = cur->next) {
    cur->owner = this;
  }
  for (SlabHeader* cur = empty_slabs_.head; cur != nullptr; cur = cur->next) {
    cur->owner = this;
  }
}

void SlabAllocator::StealFrom(SlabAllocator&& other) noexcept {
  config_ = other.config_;
  requested_slot_size_ = other.requested_slot_size_;
  effective_alignment_ = other.effective_alignment_;
  slot_stride_ = other.slot_stride_;
  slots_per_slab_ = other.slots_per_slab_;
  bitset_words_ = other.bitset_words_;
  slots_offset_ = other.slots_offset_;
  slab_footprint_bytes_ = other.slab_footprint_bytes_;
  granule_shift_ = other.granule_shift_;
  layout_valid_ = other.layout_valid_;

  owner_shard_id_ = other.owner_shard_id_;
  lifecycle_hooks_ = std::exchange(other.lifecycle_hooks_, SlabLifecycleHooks{});

  partial_slabs_ = other.partial_slabs_;
  full_slabs_ = other.full_slabs_;
  empty_slabs_ = other.empty_slabs_;
  other.partial_slabs_.Clear();
  other.full_slabs_.Clear();
  other.empty_slabs_.Clear();

  directory_ = other.directory_;
  other.directory_.buckets = nullptr;
  other.directory_.capacity = 0U;
  other.directory_.size = 0U;

  active_slots_ = std::exchange(other.active_slots_, 0U);
  peak_active_slots_ = std::exchange(other.peak_active_slots_, 0U);
  total_allocations_ = std::exchange(other.total_allocations_, 0U);
  total_deallocations_ = std::exchange(other.total_deallocations_, 0U);
  os_slab_allocations_ = std::exchange(other.os_slab_allocations_, 0U);
  os_slab_frees_ = std::exchange(other.os_slab_frees_, 0U);

  UpdateSlabOwnerPointers();
}

// ============================================================================
// SlabAllocator SlabPage Management & Directory Registration
// ============================================================================

void SlabAllocator::RegisterSlabInDirectory(SlabHeader* slab) noexcept {
  const uintptr_t base = reinterpret_cast<uintptr_t>(slab);
  const uintptr_t last = base + (slab_footprint_bytes_ - 1U);
  const uintptr_t g0 = base >> granule_shift_;
  const uintptr_t g1 = last >> granule_shift_;
  directory_.Insert(g0, base, slab);
  if (g1 != g0) {
    directory_.Insert(g1, base, slab);
  }
}

void SlabAllocator::UnregisterSlabFromDirectory(SlabHeader* slab) noexcept {
  const uintptr_t base = reinterpret_cast<uintptr_t>(slab);
  const uintptr_t last = base + (slab_footprint_bytes_ - 1U);
  const uintptr_t g0 = base >> granule_shift_;
  const uintptr_t g1 = last >> granule_shift_;
  directory_.Remove(g0, slab);
  if (g1 != g0) {
    directory_.Remove(g1, slab);
  }
}

SlabAllocator::SlabHeader* SlabAllocator::AllocateNewSlabPage() noexcept {
  if (!directory_.ReserveForInsert(2U)) [[unlikely]] {
    return nullptr;
  }

  const std::size_t posix_align =
      std::max<std::size_t>(effective_alignment_, kCacheLineBytes);
  void* raw_mem = nullptr;
  const int rc =
      ::posix_memalign(&raw_mem, posix_align, slab_footprint_bytes_);
  if (rc != 0 || raw_mem == nullptr) [[unlikely]] {
    return nullptr;
  }

  auto* const slab = ::new (raw_mem) SlabHeader{};
  slab->magic = kSlabMagic;
  slab->owner = this;
  slab->slots_base = static_cast<uint8_t*>(raw_mem) + slots_offset_;
  slab->in_use_count = 0U;
  slab->free_head = kInvalidSlotIndex;
  slab->initialized_slots = 0U;
  slab->owner_shard = owner_shard_id_;
  slab->state = SlabState::kEmpty;

  std::memset(slab->OccupancyWords(), 0, bitset_words_ * sizeof(uint64_t));

  RegisterSlabInDirectory(slab);
  ++os_slab_allocations_;

  if (lifecycle_hooks_.on_slab_created != nullptr) {
    lifecycle_hooks_.on_slab_created(lifecycle_hooks_.ctx,
                                     reinterpret_cast<uintptr_t>(slab),
                                     slab_footprint_bytes_, owner_shard_id_);
  }

  return slab;
}

void SlabAllocator::DestroySlabPage(SlabHeader* slab) noexcept {
  if (slab == nullptr) {
    return;
  }
  const uintptr_t base_addr = reinterpret_cast<uintptr_t>(slab);
  if (lifecycle_hooks_.on_slab_destroyed != nullptr) {
    lifecycle_hooks_.on_slab_destroyed(
        lifecycle_hooks_.ctx, base_addr, slab_footprint_bytes_,
        owner_shard_id_);
  }
  UnregisterSlabFromDirectory(slab);
  slab->magic = kSlabRetiredMagic;
  slab->owner = nullptr;
  slab->~SlabHeader();
  std::free(slab);
  ++os_slab_frees_;
}

void SlabAllocator::ReleaseAllSlabs() noexcept {
  const auto free_list_slabs = [this](SlabList& list) noexcept {
    SlabHeader* cur = list.head;
    list.Clear();
    while (cur != nullptr) {
      SlabHeader* const next = cur->next;
      if (lifecycle_hooks_.on_slab_destroyed != nullptr) {
        lifecycle_hooks_.on_slab_destroyed(
            lifecycle_hooks_.ctx, reinterpret_cast<uintptr_t>(cur),
            slab_footprint_bytes_, owner_shard_id_);
      }
      cur->magic = kSlabRetiredMagic;
      cur->owner = nullptr;
      cur->~SlabHeader();
      std::free(cur);
      ++os_slab_frees_;
      cur = next;
    }
  };

  free_list_slabs(partial_slabs_);
  free_list_slabs(full_slabs_);
  free_list_slabs(empty_slabs_);
  directory_.Reset();
  active_slots_ = 0U;
}

// ============================================================================
// SlabAllocator Core O(1) Allocation & Deallocation
// ============================================================================

Result<void*> SlabAllocator::TryAllocate() noexcept {
  if (!layout_valid_) [[unlikely]] {
    return Status::InvalidArgument(
        "SlabAllocator configuration produced invalid slab layout");
  }
  if (config_.max_total_slots != 0U &&
      active_slots_ >= config_.max_total_slots) [[unlikely]] {
    return Status::OutOfMemory(
        "SlabAllocator reached configured max_total_slots capacity");
  }

  SlabHeader* slab = partial_slabs_.head;
  bool from_partial = (slab != nullptr);
  if (!from_partial) {
    slab = empty_slabs_.PopFront();
    if (slab != nullptr) {
      if (lifecycle_hooks_.on_empty_slab_released != nullptr) {
        lifecycle_hooks_.on_empty_slab_released(lifecycle_hooks_.ctx);
      }
    } else {
      slab = AllocateNewSlabPage();
      if (slab == nullptr) [[unlikely]] {
        return Status::OutOfMemory(
            "SlabAllocator failed to allocate backing SlabPage");
      }
    }
  }

  uint32_t slot_idx = kInvalidSlotIndex;
  uint8_t* slot_ptr = nullptr;
  if (slab->free_head != kInvalidSlotIndex) [[likely]] {
    slot_idx = slab->free_head;
    slot_ptr =
        slab->slots_base + (static_cast<std::size_t>(slot_idx) * slot_stride_);
    slab->free_head = endian::LoadLE32(slot_ptr);
  } else {
    slot_idx = slab->initialized_slots++;
    slot_ptr =
        slab->slots_base + (static_cast<std::size_t>(slot_idx) * slot_stride_);
  }

  uint64_t* const occ = slab->OccupancyWords();
  occ[slot_idx >> 6U] |= (1ULL << (slot_idx & 63U));
  ++slab->in_use_count;

  if (slab->in_use_count == slots_per_slab_) {
    if (from_partial) {
      partial_slabs_.Remove(slab);
    }
    slab->state = SlabState::kFull;
    full_slabs_.PushFront(slab);
  } else if (!from_partial) {
    slab->state = SlabState::kPartial;
    partial_slabs_.PushFront(slab);
  }

  ++active_slots_;
  if (active_slots_ > peak_active_slots_) {
    peak_active_slots_ = active_slots_;
  }
  ++total_allocations_;
  return static_cast<void*>(slot_ptr);
}

SlabAllocator::SlabHeader* SlabAllocator::LookupOwnedSlab(
    const void* ptr, uint32_t* out_slot_idx) const noexcept {
  if (ptr == nullptr || !layout_valid_) [[unlikely]] {
    return nullptr;
  }

  const uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
  const uintptr_t granule = addr >> granule_shift_;
  SlabHeader* const slab =
      directory_.Find(granule, addr, slab_footprint_bytes_);
  if (slab == nullptr) [[unlikely]] {
    return nullptr;
  }
  if (slab->magic != kSlabMagic || slab->owner != this) [[unlikely]] {
    return nullptr;
  }

  const uintptr_t slots_start = reinterpret_cast<uintptr_t>(slab->slots_base);
  if (addr < slots_start) [[unlikely]] {
    return nullptr;
  }
  const std::size_t rel_offset = static_cast<std::size_t>(addr - slots_start);
  if ((rel_offset % slot_stride_) != 0U) [[unlikely]] {
    return nullptr;
  }
  const std::size_t idx = rel_offset / slot_stride_;
  if (idx >= slots_per_slab_) [[unlikely]] {
    return nullptr;
  }

  *out_slot_idx = static_cast<uint32_t>(idx);
  return slab;
}

void SlabAllocator::FinishSlotRecycle(SlabHeader* slab, uint32_t slot_idx,
                                      uint8_t* slot_ptr) noexcept {
  if (config_.poison_freed_slots) {
    std::memset(slot_ptr, static_cast<int>(kFreedSlotPoisonByte), slot_stride_);
  }
  endian::StoreLE32(slot_ptr, slab->free_head);
  slab->free_head = slot_idx;

  const SlabState prev_state = slab->state;
  --slab->in_use_count;
  --active_slots_;
  ++total_deallocations_;

  const auto recycle_or_free_drained_slab = [this](SlabHeader* s) noexcept {
    const bool retain =
        (lifecycle_hooks_.try_retain_empty_slab != nullptr)
            ? lifecycle_hooks_.try_retain_empty_slab(lifecycle_hooks_.ctx)
            : (empty_slabs_.count < config_.max_cached_empty_slabs);
    if (retain) {
      s->free_head = kInvalidSlotIndex;
      s->initialized_slots = 0U;
      s->state = SlabState::kEmpty;
      empty_slabs_.PushFront(s);
    } else {
      DestroySlabPage(s);
    }
  };

  if (prev_state == SlabState::kFull) {
    full_slabs_.Remove(slab);
    if (slab->in_use_count == 0U) {
      recycle_or_free_drained_slab(slab);
    } else {
      slab->state = SlabState::kPartial;
      partial_slabs_.PushFront(slab);
    }
  } else if (slab->in_use_count == 0U) {
    partial_slabs_.Remove(slab);
    recycle_or_free_drained_slab(slab);
  }
}

Status SlabAllocator::DeallocateWithDestructor(void* ptr,
                                               PrePoisonDestroyFn destroy_fn) {
  if (ptr == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "SlabAllocator::CheckedDeallocate received null pointer");
  }

  uint32_t slot_idx = kInvalidSlotIndex;
  SlabHeader* const slab = LookupOwnedSlab(ptr, &slot_idx);
  if (slab == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Pointer is misaligned or does not belong to this SlabAllocator");
  }

  uint64_t* const occ = slab->OccupancyWords();
  const uint64_t bit_mask = 1ULL << (slot_idx & 63U);
  uint64_t& occ_word = occ[slot_idx >> 6U];
  if ((occ_word & bit_mask) == 0ULL) [[unlikely]] {
    return Status::InvalidArgument(
        "Double-free or unallocated slot detected by SlabAllocator bitset");
  }

  occ_word &= ~bit_mask;
  auto* const slot_ptr = static_cast<uint8_t*>(ptr);

  if (destroy_fn != nullptr) {
    try {
      destroy_fn(ptr);
    } catch (...) {
      FinishSlotRecycle(slab, slot_idx, slot_ptr);
      throw;
    }
  }

  FinishSlotRecycle(slab, slot_idx, slot_ptr);
  return Status::Ok();
}

Status SlabAllocator::CheckedDeallocate(void* ptr) noexcept {
  return DeallocateWithDestructor(ptr, nullptr);
}

bool SlabAllocator::Owns(const void* ptr) const noexcept {
  uint32_t dummy_idx = 0U;
  return LookupOwnedSlab(ptr, &dummy_idx) != nullptr;
}

bool SlabAllocator::IsLiveSlot(const void* ptr) const noexcept {
  uint32_t slot_idx = 0U;
  const SlabHeader* const slab = LookupOwnedSlab(ptr, &slot_idx);
  if (slab == nullptr) {
    return false;
  }
  const uint64_t word = slab->OccupancyWords()[slot_idx >> 6U];
  return (word & (1ULL << (slot_idx & 63U))) != 0ULL;
}

void SlabAllocator::ShrinkToFit() noexcept {
  while (SlabHeader* const slab = empty_slabs_.PopFront()) {
    if (lifecycle_hooks_.on_empty_slab_released != nullptr) {
      lifecycle_hooks_.on_empty_slab_released(lifecycle_hooks_.ctx);
    }
    DestroySlabPage(slab);
  }
}

void SlabAllocator::Reset() noexcept {
  const auto drain_to_empty = [this](SlabList& src) noexcept {
    while (SlabHeader* const slab = src.PopFront()) {
      std::memset(slab->OccupancyWords(), 0,
                  bitset_words_ * sizeof(uint64_t));
      slab->in_use_count = 0U;
      slab->free_head = kInvalidSlotIndex;
      slab->initialized_slots = 0U;
      const bool retain =
          (lifecycle_hooks_.try_retain_empty_slab != nullptr)
              ? lifecycle_hooks_.try_retain_empty_slab(lifecycle_hooks_.ctx)
              : (empty_slabs_.count < config_.max_cached_empty_slabs);
      if (retain) {
        slab->state = SlabState::kEmpty;
        empty_slabs_.PushBack(slab);
      } else {
        DestroySlabPage(slab);
      }
    }
  };

  drain_to_empty(partial_slabs_);
  drain_to_empty(full_slabs_);
  if (lifecycle_hooks_.try_retain_empty_slab == nullptr) {
    while (empty_slabs_.count > config_.max_cached_empty_slabs) {
      SlabHeader* const excess = empty_slabs_.PopFront();
      DestroySlabPage(excess);
    }
  }
  active_slots_ = 0U;
}

void SlabAllocator::Swap(SlabAllocator& other) noexcept {
  if (this == &other) {
    return;
  }
  std::swap(config_, other.config_);
  std::swap(requested_slot_size_, other.requested_slot_size_);
  std::swap(effective_alignment_, other.effective_alignment_);
  std::swap(slot_stride_, other.slot_stride_);
  std::swap(slots_per_slab_, other.slots_per_slab_);
  std::swap(bitset_words_, other.bitset_words_);
  std::swap(slots_offset_, other.slots_offset_);
  std::swap(slab_footprint_bytes_, other.slab_footprint_bytes_);
  std::swap(granule_shift_, other.granule_shift_);
  std::swap(layout_valid_, other.layout_valid_);
  std::swap(owner_shard_id_, other.owner_shard_id_);
  std::swap(lifecycle_hooks_, other.lifecycle_hooks_);
  std::swap(partial_slabs_, other.partial_slabs_);
  std::swap(full_slabs_, other.full_slabs_);
  std::swap(empty_slabs_, other.empty_slabs_);
  std::swap(directory_, other.directory_);
  std::swap(active_slots_, other.active_slots_);
  std::swap(peak_active_slots_, other.peak_active_slots_);
  std::swap(total_allocations_, other.total_allocations_);
  std::swap(total_deallocations_, other.total_deallocations_);
  std::swap(os_slab_allocations_, other.os_slab_allocations_);
  std::swap(os_slab_frees_, other.os_slab_frees_);

  UpdateSlabOwnerPointers();
  other.UpdateSlabOwnerPointers();
}

Status SlabAllocator::ValidateInvariants() const noexcept {
  if (!layout_valid_) {
    return Status::Corruption("SlabAllocator layout_valid_ is false");
  }

  std::size_t observed_active = 0U;

  const auto check_list = [this, &observed_active](
                              const SlabList& list,
                              SlabState expected_state) noexcept -> Status {
    std::size_t observed_nodes = 0U;
    const SlabHeader* prev = nullptr;
    for (const SlabHeader* cur = list.head; cur != nullptr; cur = cur->next) {
      if (cur->magic != kSlabMagic) {
        return Status::Corruption("SlabHeader magic cookie mismatch");
      }
      if (cur->owner != this) {
        return Status::Corruption("SlabHeader owner pointer mismatch");
      }
      if (cur->prev != prev) {
        return Status::Corruption("SlabList doubly-linked prev pointer broken");
      }
      if (cur->state != expected_state) {
        return Status::Corruption("SlabHeader state mismatches containing list");
      }
      if (expected_state == SlabState::kEmpty && cur->in_use_count != 0U) {
        return Status::Corruption("Non-zero in_use_count on empty slab");
      }
      if (expected_state == SlabState::kPartial &&
          (cur->in_use_count == 0U || cur->in_use_count >= slots_per_slab_)) {
        return Status::Corruption("Invalid in_use_count on partial slab");
      }
      if (expected_state == SlabState::kFull &&
          cur->in_use_count != slots_per_slab_) {
        return Status::Corruption("Invalid in_use_count on full slab");
      }

      std::size_t bit_popcount = 0U;
      const uint64_t* const occ = cur->OccupancyWords();
      for (std::size_t w = 0U; w < bitset_words_; ++w) {
        bit_popcount += static_cast<std::size_t>(std::popcount(occ[w]));
      }
      if (bit_popcount != cur->in_use_count) {
        return Status::Corruption(
            "Slab occupancy bitset popcount mismatches in_use_count");
      }

      observed_active += cur->in_use_count;
      prev = cur;
      ++observed_nodes;
    }
    if (prev != list.tail || observed_nodes != list.count) {
      return Status::Corruption("SlabList tail or count mismatch");
    }
    return Status::Ok();
  };

  AETHER_RETURN_IF_ERROR(check_list(partial_slabs_, SlabState::kPartial));
  AETHER_RETURN_IF_ERROR(check_list(full_slabs_, SlabState::kFull));
  AETHER_RETURN_IF_ERROR(check_list(empty_slabs_, SlabState::kEmpty));

  if (observed_active != active_slots_) {
    return Status::Corruption(
        "Sum of slab in_use_count mismatches SlabAllocator::active_slots_");
  }
  if (config_.max_total_slots != 0U &&
      active_slots_ > config_.max_total_slots) {
    return Status::Corruption(
        "SlabAllocator active_slots_ exceeds max_total_slots");
  }
  return Status::Ok();
}

SlabStats SlabAllocator::GetStats() const noexcept {
  const std::size_t total_slabs = SlabCount();
  return SlabStats{
      .active_slots = active_slots_,
      .peak_active_slots = peak_active_slots_,
      .total_capacity_slots = total_slabs * slots_per_slab_,
      .partial_slab_count = partial_slabs_.count,
      .full_slab_count = full_slabs_.count,
      .empty_slab_count = empty_slabs_.count,
      .total_slab_count = total_slabs,
      .slot_size = slot_stride_,
      .requested_slot_size = requested_slot_size_,
      .slot_alignment = effective_alignment_,
      .slots_per_slab = slots_per_slab_,
      .slab_footprint_bytes = slab_footprint_bytes_,
      .total_footprint_bytes = total_slabs * slab_footprint_bytes_,
      .total_allocations = total_allocations_,
      .total_deallocations = total_deallocations_,
      .os_slab_allocations = os_slab_allocations_,
      .os_slab_frees = os_slab_frees_,
      .max_total_slots = config_.max_total_slots,
  };
}

// ============================================================================
// ConcurrentSlabAllocator::DirectoryStripe
// ============================================================================

void ConcurrentSlabAllocator::DirectoryStripe::Insert(
    uintptr_t granule, uintptr_t base_addr, std::size_t slab_bytes,
    uint32_t shard_id) noexcept {
  std::unique_lock lock(mutex);
  if (buckets.empty() || ((size + 1U) * 8U) > (buckets.size() * 5U)) {
    const std::size_t new_cap =
        buckets.empty() ? kInitialDirectoryCapacity : (buckets.size() << 1U);
    std::vector<ShardRouteEntry> fresh(new_cap);
    const std::size_t new_mask = new_cap - 1U;
    for (const ShardRouteEntry& old_e : buckets) {
      if (!old_e.occupied) {
        continue;
      }
      std::size_t slot = HashGranule(old_e.granule) & new_mask;
      while (fresh[slot].occupied) {
        slot = (slot + 1U) & new_mask;
      }
      fresh[slot] = old_e;
    }
    buckets.swap(fresh);
  }

  const std::size_t mask = buckets.size() - 1U;
  std::size_t slot = HashGranule(granule) & mask;
  while (buckets[slot].occupied) {
    if (buckets[slot].granule == granule &&
        buckets[slot].base_addr == base_addr) {
      buckets[slot].shard_id = shard_id;
      buckets[slot].slab_bytes = slab_bytes;
      return;
    }
    slot = (slot + 1U) & mask;
  }

  buckets[slot] = ShardRouteEntry{
      .granule = granule,
      .base_addr = base_addr,
      .slab_bytes = slab_bytes,
      .shard_id = shard_id,
      .occupied = true,
  };
  ++size;
}

void ConcurrentSlabAllocator::DirectoryStripe::Remove(
    uintptr_t granule, uintptr_t base_addr) noexcept {
  std::unique_lock lock(mutex);
  if (buckets.empty()) {
    return;
  }

  const std::size_t mask = buckets.size() - 1U;
  std::size_t slot = HashGranule(granule) & mask;
  while (buckets[slot].occupied) {
    if (buckets[slot].granule == granule &&
        buckets[slot].base_addr == base_addr) {
      break;
    }
    slot = (slot + 1U) & mask;
  }
  if (!buckets[slot].occupied) {
    return;
  }

  std::size_t hole = slot;
  std::size_t cur = (hole + 1U) & mask;
  while (buckets[cur].occupied) {
    const std::size_t natural = HashGranule(buckets[cur].granule) & mask;
    if (((hole - natural) & mask) >= ((cur - natural) & mask)) {
      buckets[hole] = buckets[cur];
      hole = cur;
    }
    cur = (cur + 1U) & mask;
  }
  buckets[hole] = ShardRouteEntry{};
  --size;
}

bool ConcurrentSlabAllocator::DirectoryStripe::FindShard(
    uintptr_t granule, uintptr_t addr, uint32_t* out_shard_id) const noexcept {
  std::shared_lock lock(mutex);
  if (buckets.empty()) {
    return false;
  }
  const std::size_t mask = buckets.size() - 1U;
  std::size_t slot = HashGranule(granule) & mask;
  while (buckets[slot].occupied) {
    const ShardRouteEntry& e = buckets[slot];
    if (e.granule == granule && addr >= e.base_addr &&
        (addr - e.base_addr) < e.slab_bytes) {
      *out_shard_id = e.shard_id;
      return true;
    }
    slot = (slot + 1U) & mask;
  }
  return false;
}

// ============================================================================
// ConcurrentSlabAllocator Implementation
// ============================================================================

ConcurrentSlabAllocator::ConcurrentSlabAllocator(const SlabConfig& config,
                                                 std::size_t num_shards)
    : config_(config), requested_slot_size_(config.slot_size) {
  const std::size_t shard_count =
      std::clamp<std::size_t>(num_shards, 1U, kMaxShardCount);

  SlabConfig shard_cfg = config;
  shard_cfg.max_total_slots = 0U;
  shard_cfg.max_cached_empty_slabs = config.max_cached_empty_slabs;

  shards_.reserve(shard_count);
  const SlabAllocator::SlabLifecycleHooks hooks{
      .ctx = this,
      .on_slab_created = &ConcurrentSlabAllocator::OnShardSlabCreated,
      .on_slab_destroyed = &ConcurrentSlabAllocator::OnShardSlabDestroyed,
      .try_retain_empty_slab =
          &ConcurrentSlabAllocator::TryRetainEmptySlabGlobal,
      .on_empty_slab_released =
          &ConcurrentSlabAllocator::OnEmptySlabReleasedGlobal,
  };

  for (std::size_t i = 0U; i < shard_count; ++i) {
    auto shard = std::make_unique<Shard>(shard_cfg);
    if (i == 0U) {
      slot_stride_ = shard->allocator.SlotSize();
      slot_alignment_ = shard->allocator.SlotAlignment();
      slots_per_slab_ = shard->allocator.SlotsPerSlab();
      granule_shift_ = shard->allocator.granule_shift_;
      config_.slot_alignment = slot_alignment_;
      config_.slots_per_slab = slots_per_slab_;
    }
    shard->allocator.ConfigureShardBinding(static_cast<uint32_t>(i), hooks);
    shards_.push_back(std::move(shard));
  }
}

ConcurrentSlabAllocator::ConcurrentSlabAllocator(std::size_t slot_size,
                                                 std::size_t slots_per_slab,
                                                 std::size_t num_shards)
    : ConcurrentSlabAllocator(
          SlabConfig{
              .slot_size = slot_size,
              .slots_per_slab = slots_per_slab,
          },
          num_shards) {}

ConcurrentSlabAllocator::~ConcurrentSlabAllocator() noexcept {
  const SlabAllocator::SlabLifecycleHooks empty_hooks{};
  for (std::size_t i = 0U; i < shards_.size(); ++i) {
    shards_[i]->allocator.ConfigureShardBinding(static_cast<uint32_t>(i),
                                                empty_hooks);
  }
  shards_.clear();
}

void ConcurrentSlabAllocator::OnShardSlabCreated(void* ctx, uintptr_t base_addr,
                                                 std::size_t slab_bytes,
                                                 uint32_t shard_id) noexcept {
  auto* const self = static_cast<ConcurrentSlabAllocator*>(ctx);
  const uintptr_t g0 = base_addr >> self->granule_shift_;
  const uintptr_t g1 = (base_addr + (slab_bytes - 1U)) >> self->granule_shift_;
  self->directory_stripes_[StripeIndexForGranule(g0)].Insert(
      g0, base_addr, slab_bytes, shard_id);
  if (g1 != g0) {
    self->directory_stripes_[StripeIndexForGranule(g1)].Insert(
        g1, base_addr, slab_bytes, shard_id);
  }
}

void ConcurrentSlabAllocator::OnShardSlabDestroyed(
    void* ctx, uintptr_t base_addr, std::size_t slab_bytes,
    uint32_t /*shard_id*/) noexcept {
  auto* const self = static_cast<ConcurrentSlabAllocator*>(ctx);
  const uintptr_t g0 = base_addr >> self->granule_shift_;
  const uintptr_t g1 = (base_addr + (slab_bytes - 1U)) >> self->granule_shift_;
  self->directory_stripes_[StripeIndexForGranule(g0)].Remove(g0, base_addr);
  if (g1 != g0) {
    self->directory_stripes_[StripeIndexForGranule(g1)].Remove(g1, base_addr);
  }
}

bool ConcurrentSlabAllocator::TryRetainEmptySlabGlobal(void* ctx) noexcept {
  auto* const self = static_cast<ConcurrentSlabAllocator*>(ctx);
  const std::size_t max_empty = self->config_.max_cached_empty_slabs;
  if (max_empty == 0U) {
    return false;
  }
  std::size_t cur = self->global_empty_slabs_.load(std::memory_order_relaxed);
  while (cur < max_empty) {
    if (self->global_empty_slabs_.compare_exchange_weak(
            cur, cur + 1U, std::memory_order_acquire,
            std::memory_order_relaxed)) {
      return true;
    }
  }
  return false;
}

void ConcurrentSlabAllocator::OnEmptySlabReleasedGlobal(void* ctx) noexcept {
  auto* const self = static_cast<ConcurrentSlabAllocator*>(ctx);
  self->global_empty_slabs_.fetch_sub(1U, std::memory_order_release);
}

bool ConcurrentSlabAllocator::TryAcquireGlobalSlotQuota() noexcept {
  const std::size_t limit = config_.max_total_slots;
  if (limit == 0U) {
    global_active_slots_.fetch_add(1U, std::memory_order_relaxed);
    return true;
  }

  std::size_t cur = global_active_slots_.load(std::memory_order_relaxed);
  while (cur < limit) {
    if (global_active_slots_.compare_exchange_weak(
            cur, cur + 1U, std::memory_order_acquire,
            std::memory_order_relaxed)) {
      return true;
    }
  }
  return false;
}

void ConcurrentSlabAllocator::ReleaseGlobalSlotQuota() noexcept {
  global_active_slots_.fetch_sub(1U, std::memory_order_release);
}

void ConcurrentSlabAllocator::ObservePeakActive(
    std::size_t candidate) noexcept {
  std::size_t prev_peak =
      peak_global_active_slots_.load(std::memory_order_relaxed);
  while (candidate > prev_peak &&
         !peak_global_active_slots_.compare_exchange_weak(
             prev_peak, candidate, std::memory_order_relaxed,
             std::memory_order_relaxed)) {
  }
}

std::size_t ConcurrentSlabAllocator::SelectAffineShardIndex() const noexcept {
  return ThreadAffinitySeed() % shards_.size();
}

bool ConcurrentSlabAllocator::ResolveOwningShard(
    const void* ptr, uint32_t* out_shard_id) const noexcept {
  if (ptr == nullptr) [[unlikely]] {
    return false;
  }
  const uintptr_t addr = reinterpret_cast<uintptr_t>(ptr);
  const uintptr_t granule = addr >> granule_shift_;
  return directory_stripes_[StripeIndexForGranule(granule)].FindShard(
      granule, addr, out_shard_id);
}

Result<void*> ConcurrentSlabAllocator::TryAllocate() noexcept {
  if (!TryAcquireGlobalSlotQuota()) [[unlikely]] {
    return Status::OutOfMemory(
        "ConcurrentSlabAllocator reached configured max_total_slots capacity");
  }

  const std::size_t shard_count = shards_.size();
  const std::size_t affine_idx = SelectAffineShardIndex();

  for (std::size_t probe = 0U; probe < shard_count; ++probe) {
    Shard& shard = *shards_[(affine_idx + probe) % shard_count];
    std::unique_lock lock(shard.mutex, std::try_to_lock);
    if (!lock.owns_lock()) {
      continue;
    }
    Result<void*> res = shard.allocator.TryAllocate();
    if (!res.ok()) [[unlikely]] {
      ReleaseGlobalSlotQuota();
      return res;
    }
    ObservePeakActive(global_active_slots_.load(std::memory_order_relaxed));
    return res;
  }

  Shard& fallback_shard = *shards_[affine_idx];
  std::unique_lock lock(fallback_shard.mutex);
  Result<void*> res = fallback_shard.allocator.TryAllocate();
  if (!res.ok()) [[unlikely]] {
    ReleaseGlobalSlotQuota();
    return res;
  }
  ObservePeakActive(global_active_slots_.load(std::memory_order_relaxed));
  return res;
}

Status ConcurrentSlabAllocator::DeallocateWithDestructor(
    void* ptr, PrePoisonDestroyFn destroy_fn) {
  if (ptr == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "ConcurrentSlabAllocator::CheckedDeallocate received null pointer");
  }

  uint32_t shard_id = 0U;
  if (!ResolveOwningShard(ptr, &shard_id) || shard_id >= shards_.size())
      [[unlikely]] {
    return Status::InvalidArgument(
        "Pointer does not belong to this ConcurrentSlabAllocator");
  }

  Shard& shard = *shards_[shard_id];
  Status status;
  {
    std::unique_lock lock(shard.mutex);
    try {
      status = shard.allocator.DeallocateWithDestructor(ptr, destroy_fn);
    } catch (...) {
      // DeallocateWithDestructor only invokes destroy_fn after clearing the
      // occupancy bit and finishes slot recycling before rethrowing.
      ReleaseGlobalSlotQuota();
      throw;
    }
  }

  if (status.ok()) [[likely]] {
    ReleaseGlobalSlotQuota();
  }
  return status;
}

Status ConcurrentSlabAllocator::CheckedDeallocate(void* ptr) noexcept {
  return DeallocateWithDestructor(ptr, nullptr);
}

bool ConcurrentSlabAllocator::Owns(const void* ptr) const noexcept {
  uint32_t shard_id = 0U;
  if (!ResolveOwningShard(ptr, &shard_id) || shard_id >= shards_.size()) {
    return false;
  }
  const Shard& shard = *shards_[shard_id];
  std::lock_guard lock(shard.mutex);
  return shard.allocator.Owns(ptr);
}

bool ConcurrentSlabAllocator::IsLiveSlot(const void* ptr) const noexcept {
  uint32_t shard_id = 0U;
  if (!ResolveOwningShard(ptr, &shard_id) || shard_id >= shards_.size()) {
    return false;
  }
  const Shard& shard = *shards_[shard_id];
  std::lock_guard lock(shard.mutex);
  return shard.allocator.IsLiveSlot(ptr);
}

void ConcurrentSlabAllocator::ShrinkToFit() noexcept {
  for (const auto& shard : shards_) {
    std::lock_guard lock(shard->mutex);
    shard->allocator.ShrinkToFit();
  }
}

Status ConcurrentSlabAllocator::ValidateInvariants() const noexcept {
  std::size_t sum_active = 0U;
  for (const auto& shard : shards_) {
    std::lock_guard lock(shard->mutex);
    AETHER_RETURN_IF_ERROR(shard->allocator.ValidateInvariants());
    sum_active += shard->allocator.ActiveSlots();
  }
  if (config_.max_total_slots != 0U && sum_active > config_.max_total_slots) {
    return Status::Corruption(
        "ConcurrentSlabAllocator active slots exceed max_total_slots");
  }
  return Status::Ok();
}

std::size_t ConcurrentSlabAllocator::ActiveSlots() const noexcept {
  return global_active_slots_.load(std::memory_order_relaxed);
}

std::size_t ConcurrentSlabAllocator::TotalCapacitySlots() const noexcept {
  return SlabCount() * slots_per_slab_;
}

std::size_t ConcurrentSlabAllocator::SlabCount() const noexcept {
  std::size_t total = 0U;
  for (const auto& shard : shards_) {
    std::lock_guard lock(shard->mutex);
    total += shard->allocator.SlabCount();
  }
  return total;
}

std::size_t ConcurrentSlabAllocator::EmptySlabCount() const noexcept {
  return global_empty_slabs_.load(std::memory_order_relaxed);
}

SlabStats ConcurrentSlabAllocator::GetStats() const noexcept {
  SlabStats agg{};
  agg.slot_size = slot_stride_;
  agg.requested_slot_size = requested_slot_size_;
  agg.slot_alignment = slot_alignment_;
  agg.slots_per_slab = slots_per_slab_;
  agg.max_total_slots = config_.max_total_slots;
  agg.peak_active_slots =
      peak_global_active_slots_.load(std::memory_order_relaxed);

  for (const auto& shard : shards_) {
    std::lock_guard lock(shard->mutex);
    const SlabStats s = shard->allocator.GetStats();
    agg.active_slots += s.active_slots;
    agg.total_capacity_slots += s.total_capacity_slots;
    agg.partial_slab_count += s.partial_slab_count;
    agg.full_slab_count += s.full_slab_count;
    agg.empty_slab_count += s.empty_slab_count;
    agg.total_slab_count += s.total_slab_count;
    agg.slab_footprint_bytes = s.slab_footprint_bytes;
    agg.total_footprint_bytes += s.total_footprint_bytes;
    agg.total_allocations += s.total_allocations;
    agg.total_deallocations += s.total_deallocations;
    agg.os_slab_allocations += s.os_slab_allocations;
    agg.os_slab_frees += s.os_slab_frees;
  }

  if (agg.active_slots > agg.peak_active_slots) {
    agg.peak_active_slots = agg.active_slots;
  }
  return agg;
}

}  // namespace aether::common
