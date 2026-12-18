#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "aether/common/arena.h"

#include <stdlib.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace aether::common {

namespace {

constexpr std::size_t kTrailingGuardBytes = 8U;
constexpr std::size_t kMinStandbyRemainingBytes = 64U;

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

[[nodiscard]] uint8_t* TryBumpInBlock(uint8_t*& cursor_ref,
                                      const uint8_t* block_end,
                                      std::size_t bytes,
                                      std::size_t alignment,
                                      std::size_t* out_physical_bytes) noexcept {
  const uintptr_t cur_addr = reinterpret_cast<uintptr_t>(cursor_ref);
  const uintptr_t end_addr = reinterpret_cast<uintptr_t>(block_end);
  const uintptr_t mask = static_cast<uintptr_t>(alignment - 1U);
  if (cur_addr > (std::numeric_limits<uintptr_t>::max() - mask)) [[unlikely]] {
    return nullptr;
  }
  const uintptr_t aligned_addr = (cur_addr + mask) & ~mask;
  if (aligned_addr > end_addr ||
      bytes > static_cast<std::size_t>(end_addr - aligned_addr)) {
    return nullptr;
  }
  *out_physical_bytes =
      static_cast<std::size_t>(aligned_addr - cur_addr) + bytes;
  cursor_ref = reinterpret_cast<uint8_t*>(aligned_addr + bytes);
  return reinterpret_cast<uint8_t*>(aligned_addr);
}

}  // namespace

ArenaOptions ArenaAllocator::NormalizeOptions(const ArenaOptions& raw) noexcept {
  ArenaOptions normalized = raw;
  if (normalized.initial_block_size == 0U) {
    normalized.initial_block_size = kDefaultInitialBlockSize;
  } else if (normalized.initial_block_size < kMinBlockSize) {
    normalized.initial_block_size = kMinBlockSize;
  } else if (normalized.initial_block_size > kMaxAllocationBytes) {
    normalized.initial_block_size = kMaxAllocationBytes;
  }

  if (normalized.max_block_size == 0U) {
    normalized.max_block_size =
        std::max(normalized.initial_block_size, kDefaultMaxBlockSize);
  } else if (normalized.max_block_size < normalized.initial_block_size) {
    normalized.max_block_size = normalized.initial_block_size;
  } else if (normalized.max_block_size > kMaxAllocationBytes) {
    normalized.max_block_size = kMaxAllocationBytes;
  }

  return normalized;
}

std::size_t ArenaAllocator::ComputeNextBlockSize(
    std::size_t current_cap, std::size_t max_cap) noexcept {
  if (current_cap >= max_cap) {
    return max_cap;
  }
  if (current_cap > (max_cap >> 1U)) {
    return max_cap;
  }
  return current_cap << 1U;
}

ArenaAllocator::ArenaAllocator() noexcept
    : ArenaAllocator(ArenaOptions{}) {}

ArenaAllocator::ArenaAllocator(const ArenaOptions& options) noexcept
    : options_(NormalizeOptions(options)),
      current_target_block_size_(options_.initial_block_size),
      next_block_size_(options_.initial_block_size) {}

ArenaAllocator::ArenaAllocator(std::size_t initial_block_size,
                               std::size_t max_block_size,
                               std::size_t memory_limit_bytes) noexcept
    : ArenaAllocator(ArenaOptions{
          .initial_block_size = initial_block_size,
          .max_block_size = max_block_size,
          .memory_limit_bytes = memory_limit_bytes,
      }) {}

ArenaAllocator::ArenaAllocator(ArenaAllocator&& other) noexcept {
  StealFrom(std::move(other));
}

ArenaAllocator& ArenaAllocator::operator=(ArenaAllocator&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  Reset(false);
  StealFrom(std::move(other));
  return *this;
}

ArenaAllocator::~ArenaAllocator() noexcept {
  Reset(false);
}

void ArenaAllocator::StealFrom(ArenaAllocator&& other) noexcept {
  options_ = other.options_;
  normal_head_ = std::exchange(other.normal_head_, nullptr);
  active_block_ = std::exchange(other.active_block_, nullptr);
  standby_block_ = std::exchange(other.standby_block_, nullptr);
  oversized_head_ = std::exchange(other.oversized_head_, nullptr);
  destructor_tail_ = std::exchange(other.destructor_tail_, nullptr);
  empty_cstr_ptr_ = std::exchange(other.empty_cstr_ptr_, nullptr);
  current_target_block_size_ = other.current_target_block_size_;
  next_block_size_ = other.next_block_size_;
  epoch_ = other.epoch_;

  other.current_target_block_size_ = other.options_.initial_block_size;
  other.next_block_size_ = other.options_.initial_block_size;
  ++other.epoch_;

  bytes_allocated_.store(
      other.bytes_allocated_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  bytes_used_.store(other.bytes_used_.exchange(0U, std::memory_order_relaxed),
                    std::memory_order_relaxed);
  bytes_reserved_.store(
      other.bytes_reserved_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  system_footprint_bytes_.store(
      other.system_footprint_bytes_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  peak_bytes_allocated_.store(
      other.peak_bytes_allocated_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  peak_bytes_reserved_.store(
      other.peak_bytes_reserved_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  normal_block_count_.store(
      other.normal_block_count_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  oversized_block_count_.store(
      other.oversized_block_count_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
  destructor_count_.store(
      other.destructor_count_.exchange(0U, std::memory_order_relaxed),
      std::memory_order_relaxed);
}

ArenaAllocator::NormalBlock* ArenaAllocator::AllocateNormalBlock(
    std::size_t payload_capacity) noexcept {
  if (payload_capacity > kMaxAllocationBytes) [[unlikely]] {
    return nullptr;
  }
  const std::size_t header_plus_guard =
      sizeof(NormalBlock) + kTrailingGuardBytes;
  if (payload_capacity >
      (std::numeric_limits<std::size_t>::max() - header_plus_guard))
      [[unlikely]] {
    return nullptr;
  }
  const std::size_t raw_bytes = header_plus_guard + payload_capacity;

  void* raw_mem = nullptr;
  const int rc = ::posix_memalign(&raw_mem, kCacheLineAlignment, raw_bytes);
  if (rc != 0 || raw_mem == nullptr) [[unlikely]] {
    return nullptr;
  }

  auto* const block = ::new (raw_mem) NormalBlock{};
  block->cursor = block->PayloadBegin();
  block->end = block->PayloadBegin() + payload_capacity;
  block->capacity = payload_capacity;
  block->raw_alloc_bytes = raw_bytes;
  return block;
}

void ArenaAllocator::FreeNormalBlock(NormalBlock* block) noexcept {
  if (block == nullptr) {
    return;
  }
  block->~NormalBlock();
  std::free(block);
}

ArenaAllocator::OversizedBlock* ArenaAllocator::AllocateOversizedBlock(
    std::size_t payload_bytes, std::size_t alignment) noexcept {
  if (payload_bytes > kMaxAllocationBytes || !IsPowerOfTwo(alignment))
      [[unlikely]] {
    return nullptr;
  }

  const std::size_t effective_payload =
      (payload_bytes == 0U) ? 1U : payload_bytes;
  std::size_t meta_offset = 0U;
  if (!AlignUpChecked(effective_payload, alignof(OversizedBlock), &meta_offset))
      [[unlikely]] {
    return nullptr;
  }
  if (meta_offset >
      (std::numeric_limits<std::size_t>::max() - sizeof(OversizedBlock)))
      [[unlikely]] {
    return nullptr;
  }
  const std::size_t raw_bytes = meta_offset + sizeof(OversizedBlock);
  const std::size_t posix_align =
      std::max<std::size_t>(alignment, kCacheLineAlignment);

  void* raw_mem = nullptr;
  const int rc = ::posix_memalign(&raw_mem, posix_align, raw_bytes);
  if (rc != 0 || raw_mem == nullptr) [[unlikely]] {
    return nullptr;
  }

  auto* const meta_addr = static_cast<uint8_t*>(raw_mem) + meta_offset;
  auto* const block = ::new (static_cast<void*>(meta_addr)) OversizedBlock{};
  block->raw_allocation = raw_mem;
  block->capacity = payload_bytes;
  block->raw_alloc_bytes = raw_bytes;
  return block;
}

void ArenaAllocator::FreeOversizedBlock(OversizedBlock* block) noexcept {
  if (block == nullptr) {
    return;
  }
  void* const raw = block->raw_allocation;
  block->~OversizedBlock();
  std::free(raw);
}

Result<uint8_t*> ArenaAllocator::TryAllocateSlow(
    std::size_t bytes, std::size_t alignment) noexcept {
  if (!IsPowerOfTwo(alignment)) [[unlikely]] {
    return Status::InvalidArgument(
        "ArenaAllocator alignment must be a non-zero power of 2");
  }
  if (bytes > kMaxAllocationBytes) [[unlikely]] {
    return Status::OutOfMemory(
        "ArenaAllocator requested size exceeds maximum allocation limit");
  }

  const std::size_t limit = options_.memory_limit_bytes;
  if (limit != 0U) {
    const std::size_t cur_alloc =
        bytes_allocated_.load(std::memory_order_relaxed);
    if (cur_alloc > limit || bytes > (limit - cur_alloc)) [[unlikely]] {
      return Status::OutOfMemory(
          "ArenaAllocator allocation exceeds configured memory_limit_bytes");
    }
  }

  return TryAllocateInternal(bytes, alignment, bytes);
}

Result<uint8_t*> ArenaAllocator::TryAllocateInternal(
    std::size_t physical_bytes, std::size_t alignment,
    std::size_t user_bytes_charged) noexcept {
  // E1: Zero-byte allocation returns a valid non-null aligned pointer inside
  // the arena without advancing the bump cursor or charging payload bytes.
  if (physical_bytes == 0U) {
    if (alignment <= kCacheLineAlignment) {
      if (active_block_ != nullptr) {
        std::size_t dummy_phys = 0U;
        uint8_t* tmp_cursor = active_block_->cursor;
        uint8_t* const ptr =
            TryBumpInBlock(tmp_cursor, active_block_->end, 0U, alignment,
                           &dummy_phys);
        if (ptr != nullptr) {
          RecordAllocationBytes(user_bytes_charged, 0U);
          return ptr;
        }
      }
      if (standby_block_ != nullptr) {
        std::size_t dummy_phys = 0U;
        uint8_t* tmp_cursor = standby_block_->cursor;
        uint8_t* const ptr =
            TryBumpInBlock(tmp_cursor, standby_block_->end, 0U, alignment,
                           &dummy_phys);
        if (ptr != nullptr) {
          RecordAllocationBytes(user_bytes_charged, 0U);
          return ptr;
        }
      }

      const std::size_t target_cap = next_block_size_;
      NormalBlock* const fresh = AllocateNormalBlock(target_cap);
      if (fresh == nullptr) [[unlikely]] {
        return Status::OutOfMemory(
            "ArenaAllocator failed to allocate initial normal block");
      }

      NormalBlock* const prev_active = active_block_;
      if (prev_active != nullptr &&
          prev_active->Remaining() >= kMinStandbyRemainingBytes &&
          (standby_block_ == nullptr ||
           prev_active->Remaining() > standby_block_->Remaining())) {
        standby_block_ = prev_active;
      }

      fresh->next = normal_head_;
      normal_head_ = fresh;
      active_block_ = fresh;
      current_target_block_size_ = target_cap;
      next_block_size_ =
          ComputeNextBlockSize(target_cap, options_.max_block_size);

      normal_block_count_.fetch_add(1U, std::memory_order_relaxed);
      const std::size_t next_res =
          bytes_reserved_.load(std::memory_order_relaxed) + fresh->capacity;
      bytes_reserved_.store(next_res, std::memory_order_relaxed);
      if (next_res > peak_bytes_reserved_.load(std::memory_order_relaxed)) {
        peak_bytes_reserved_.store(next_res, std::memory_order_relaxed);
      }
      system_footprint_bytes_.fetch_add(fresh->raw_alloc_bytes,
                                        std::memory_order_relaxed);
      RecordAllocationBytes(user_bytes_charged, 0U);
      return fresh->PayloadBegin();
    }

    OversizedBlock* const ov = AllocateOversizedBlock(0U, alignment);
    if (ov == nullptr) [[unlikely]] {
      return Status::OutOfMemory(
          "ArenaAllocator failed to allocate over-aligned zero-size block");
    }
    ov->next = oversized_head_;
    oversized_head_ = ov;
    oversized_block_count_.fetch_add(1U, std::memory_order_relaxed);
    system_footprint_bytes_.fetch_add(ov->raw_alloc_bytes,
                                      std::memory_order_relaxed);
    RecordAllocationBytes(user_bytes_charged, 0U);
    return static_cast<uint8_t*>(ov->raw_allocation);
  }

  // C1: Oversized (> current_target_block_size / 2) or over-aligned (> 64B)
  // requests bypass normal blocks via an exact-sized OversizedBlock while
  // preserving active_block_'s remaining space for subsequent small requests.
  const bool use_oversized =
      (alignment > kCacheLineAlignment) ||
      (physical_bytes > (current_target_block_size_ >> 1U));

  if (use_oversized) {
    OversizedBlock* const ov =
        AllocateOversizedBlock(physical_bytes, alignment);
    if (ov == nullptr) [[unlikely]] {
      return Status::OutOfMemory(
          "ArenaAllocator failed to allocate oversized block");
    }
    ov->next = oversized_head_;
    oversized_head_ = ov;
    oversized_block_count_.fetch_add(1U, std::memory_order_relaxed);

    const std::size_t next_res =
        bytes_reserved_.load(std::memory_order_relaxed) + ov->capacity;
    bytes_reserved_.store(next_res, std::memory_order_relaxed);
    if (next_res > peak_bytes_reserved_.load(std::memory_order_relaxed)) {
      peak_bytes_reserved_.store(next_res, std::memory_order_relaxed);
    }
    system_footprint_bytes_.fetch_add(ov->raw_alloc_bytes,
                                      std::memory_order_relaxed);
    RecordAllocationBytes(user_bytes_charged, physical_bytes);
    return static_cast<uint8_t*>(ov->raw_allocation);
  }

  // Normal path Attempt 1: Active block.
  if (active_block_ != nullptr) {
    std::size_t phys_consumed = 0U;
    uint8_t* const ptr =
        TryBumpInBlock(active_block_->cursor, active_block_->end,
                       physical_bytes, alignment, &phys_consumed);
    if (ptr != nullptr) {
      RecordAllocationBytes(user_bytes_charged, phys_consumed);
      return ptr;
    }
  }

  // Normal path Attempt 2: Standby tail block from a prior rollover.
  if (standby_block_ != nullptr) {
    std::size_t phys_consumed = 0U;
    uint8_t* const ptr =
        TryBumpInBlock(standby_block_->cursor, standby_block_->end,
                       physical_bytes, alignment, &phys_consumed);
    if (ptr != nullptr) {
      if (standby_block_->Remaining() < kMinStandbyRemainingBytes) {
        standby_block_ = nullptr;
      } else if (active_block_ != nullptr &&
                 standby_block_->Remaining() > active_block_->Remaining()) {
        std::swap(active_block_, standby_block_);
      }
      RecordAllocationBytes(user_bytes_charged, phys_consumed);
      return ptr;
    }
  }

  // Normal path Attempt 3: Allocate next geometrically scaled NormalBlock.
  const std::size_t block_cap = std::max(next_block_size_, physical_bytes);
  NormalBlock* const fresh = AllocateNormalBlock(block_cap);
  if (fresh == nullptr) [[unlikely]] {
    return Status::OutOfMemory(
        "ArenaAllocator failed to allocate normal block");
  }

  NormalBlock* const prev_active = active_block_;
  if (prev_active != nullptr &&
      prev_active->Remaining() >= kMinStandbyRemainingBytes &&
      (standby_block_ == nullptr ||
       prev_active->Remaining() > standby_block_->Remaining())) {
    standby_block_ = prev_active;
  }

  fresh->next = normal_head_;
  normal_head_ = fresh;
  active_block_ = fresh;
  current_target_block_size_ = block_cap;
  next_block_size_ = ComputeNextBlockSize(block_cap, options_.max_block_size);

  normal_block_count_.fetch_add(1U, std::memory_order_relaxed);
  const std::size_t next_res =
      bytes_reserved_.load(std::memory_order_relaxed) + fresh->capacity;
  bytes_reserved_.store(next_res, std::memory_order_relaxed);
  if (next_res > peak_bytes_reserved_.load(std::memory_order_relaxed)) {
    peak_bytes_reserved_.store(next_res, std::memory_order_relaxed);
  }
  system_footprint_bytes_.fetch_add(fresh->raw_alloc_bytes,
                                    std::memory_order_relaxed);

  // PayloadBegin() is guaranteed 64-byte aligned and alignment <= 64.
  uint8_t* const ptr = fresh->PayloadBegin();
  fresh->cursor = ptr + physical_bytes;
  RecordAllocationBytes(user_bytes_charged, physical_bytes);
  return ptr;
}

uint8_t* ArenaAllocator::AllocateMetadata(std::size_t bytes,
                                          std::size_t alignment) noexcept {
  if (CanUseFastPath(bytes, alignment)) [[likely]] {
    const uintptr_t cur_addr =
        reinterpret_cast<uintptr_t>(active_block_->cursor);
    const uintptr_t end_addr = reinterpret_cast<uintptr_t>(active_block_->end);
    const uintptr_t mask = static_cast<uintptr_t>(alignment - 1U);
    if (cur_addr <= (std::numeric_limits<uintptr_t>::max() - mask)) [[likely]] {
      const uintptr_t aligned_addr = (cur_addr + mask) & ~mask;
      if (aligned_addr <= end_addr &&
          bytes <= static_cast<std::size_t>(end_addr - aligned_addr))
          [[likely]] {
        const std::size_t phys_consumed =
            static_cast<std::size_t>(aligned_addr - cur_addr) + bytes;
        active_block_->cursor =
            reinterpret_cast<uint8_t*>(aligned_addr + bytes);
        RecordAllocationBytes(0U, phys_consumed);
        return reinterpret_cast<uint8_t*>(aligned_addr);
      }
    }
  }
  Result<uint8_t*> res = TryAllocateInternal(bytes, alignment, 0U);
  return res.ok() ? res.value() : nullptr;
}

void ArenaAllocator::RegisterDestructorAt(uint8_t* entry_mem, DestructorFn fn,
                                          void* obj) noexcept {
  auto* const entry = ::new (static_cast<void*>(entry_mem)) DestructorEntry{
      .destroy = fn,
      .obj = obj,
      .prev = destructor_tail_,
  };
  destructor_tail_ = entry;
  destructor_count_.fetch_add(1U, std::memory_order_relaxed);
}

ArenaAllocator::PostAllocSnapshot ArenaAllocator::CapturePostAllocSnapshot()
    const noexcept {
  return PostAllocSnapshot{
      .normal_head = normal_head_,
      .active_block = active_block_,
      .active_cursor = active_block_ != nullptr ? active_block_->cursor : nullptr,
      .standby_block = standby_block_,
      .standby_cursor =
          standby_block_ != nullptr ? standby_block_->cursor : nullptr,
      .oversized_head = oversized_head_,
      .destructor_tail = destructor_tail_,
  };
}

void ArenaAllocator::RollbackFailedConstruction(
    const ArenaCheckpoint& pre_ckpt, const PostAllocSnapshot& post_snap,
    std::size_t charged_user_bytes) noexcept {
  const bool no_nested_mutations =
      (normal_head_ == post_snap.normal_head) &&
      (active_block_ == post_snap.active_block) &&
      ((active_block_ == nullptr) ||
       (active_block_->cursor == post_snap.active_cursor)) &&
      (standby_block_ == post_snap.standby_block) &&
      ((standby_block_ == nullptr) ||
       (standby_block_->cursor == post_snap.standby_cursor)) &&
      (oversized_head_ == post_snap.oversized_head) &&
      (destructor_tail_ == post_snap.destructor_tail);

  if (no_nested_mutations) {
    RewindTo(pre_ckpt);
    return;
  }

  // A re-entrant constructor allocated nested objects inside this arena before
  // throwing; preserve nested allocations so their destructors remain safe,
  // while uncharging the outer failed object's user payload bytes.
  const std::size_t cur_alloc =
      bytes_allocated_.load(std::memory_order_relaxed);
  bytes_allocated_.store(
      cur_alloc >= charged_user_bytes ? (cur_alloc - charged_user_bytes) : 0U,
      std::memory_order_relaxed);
}

uint8_t* ArenaAllocator::AllocateZeroed(std::size_t bytes,
                                        std::size_t alignment) noexcept {
  Result<uint8_t*> res = TryAllocateZeroed(bytes, alignment);
  return res.ok() ? res.value() : nullptr;
}

Result<uint8_t*> ArenaAllocator::TryAllocateZeroed(
    std::size_t bytes, std::size_t alignment) noexcept {
  AETHER_ASSIGN_OR_RETURN(uint8_t * ptr, TryAllocate(bytes, alignment));
  if (bytes > 0U) {
    std::memset(ptr, 0, bytes);
  }
  return ptr;
}

Result<Slice> ArenaAllocator::TryCopySlice(Slice src) noexcept {
  if (src.empty()) {
    if (empty_cstr_ptr_ != nullptr) [[likely]] {
      return Slice(empty_cstr_ptr_, 0U);
    }
    AETHER_ASSIGN_OR_RETURN(uint8_t * nul_slot,
                            TryAllocateInternal(1U, 1U, 0U));
    nul_slot[0] = 0U;
    empty_cstr_ptr_ = nul_slot;
    return Slice(nul_slot, 0U);
  }

  if (src.size() > (kMaxAllocationBytes - 1U)) [[unlikely]] {
    return Status::OutOfMemory(
        "ArenaAllocator::TryCopySlice source length overflows maximum size");
  }

  const std::size_t limit = options_.memory_limit_bytes;
  if (limit != 0U) {
    const std::size_t cur_alloc =
        bytes_allocated_.load(std::memory_order_relaxed);
    if (cur_alloc > limit || src.size() > (limit - cur_alloc)) [[unlikely]] {
      return Status::OutOfMemory(
          "ArenaAllocator::TryCopySlice exceeds configured memory_limit_bytes");
    }
  }

  const std::size_t physical_bytes = src.size() + 1U;
  uint8_t* dst = nullptr;
  if (active_block_ != nullptr &&
      physical_bytes <= (current_target_block_size_ >> 1U) &&
      active_block_->Remaining() >= physical_bytes) [[likely]] {
    dst = active_block_->cursor;
    active_block_->cursor += physical_bytes;
    RecordAllocationBytes(src.size(), physical_bytes);
  } else {
    AETHER_ASSIGN_OR_RETURN(
        dst, TryAllocateInternal(physical_bytes, 1U, src.size()));
  }

  std::memcpy(dst, src.data(), src.size());
  dst[src.size()] = 0U;
  return Slice(dst, src.size());
}

Slice ArenaAllocator::CopySlice(Slice src) noexcept {
  Result<Slice> res = TryCopySlice(src);
  return res.ok() ? res.value() : Slice{};
}

Result<std::string_view> ArenaAllocator::TryCopyString(
    std::string_view src) noexcept {
  AETHER_ASSIGN_OR_RETURN(Slice copied, TryCopySlice(Slice(src)));
  return copied.ToStringView();
}

std::string_view ArenaAllocator::CopyString(std::string_view src) noexcept {
  Result<std::string_view> res = TryCopyString(src);
  return res.ok() ? res.value() : std::string_view{};
}

void ArenaAllocator::Reset(bool retain_largest_block) noexcept {
  ++epoch_;
  empty_cstr_ptr_ = nullptr;
  standby_block_ = nullptr;

  DestructorEntry* dtor = std::exchange(destructor_tail_, nullptr);
  destructor_count_.store(0U, std::memory_order_relaxed);
  while (dtor != nullptr) {
    DestructorEntry* const prev = dtor->prev;
    dtor->destroy(dtor->obj);
    dtor = prev;
  }

  OversizedBlock* ov = std::exchange(oversized_head_, nullptr);
  oversized_block_count_.store(0U, std::memory_order_relaxed);
  while (ov != nullptr) {
    OversizedBlock* const next = ov->next;
    FreeOversizedBlock(ov);
    ov = next;
  }

  if (!retain_largest_block || normal_head_ == nullptr) {
    NormalBlock* nb = std::exchange(normal_head_, nullptr);
    active_block_ = nullptr;
    while (nb != nullptr) {
      NormalBlock* const next = nb->next;
      FreeNormalBlock(nb);
      nb = next;
    }
    normal_block_count_.store(0U, std::memory_order_relaxed);
    bytes_reserved_.store(0U, std::memory_order_relaxed);
    system_footprint_bytes_.store(0U, std::memory_order_relaxed);
    current_target_block_size_ = options_.initial_block_size;
    next_block_size_ = options_.initial_block_size;
  } else {
    NormalBlock* best = normal_head_;
    for (NormalBlock* cur = normal_head_->next; cur != nullptr;
         cur = cur->next) {
      if (cur->capacity > best->capacity) {
        best = cur;
      }
    }

    NormalBlock* cur = normal_head_;
    while (cur != nullptr) {
      NormalBlock* const next = cur->next;
      if (cur != best) {
        FreeNormalBlock(cur);
      }
      cur = next;
    }

    best->next = nullptr;
    best->cursor = best->PayloadBegin();
    best->end = best->PayloadBegin() + best->capacity;

    normal_head_ = best;
    active_block_ = best;
    normal_block_count_.store(1U, std::memory_order_relaxed);
    bytes_reserved_.store(best->capacity, std::memory_order_relaxed);
    system_footprint_bytes_.store(best->raw_alloc_bytes,
                                  std::memory_order_relaxed);
    current_target_block_size_ = best->capacity;
    next_block_size_ =
        ComputeNextBlockSize(best->capacity, options_.max_block_size);
  }

  bytes_allocated_.store(0U, std::memory_order_relaxed);
  bytes_used_.store(0U, std::memory_order_relaxed);
}

ArenaCheckpoint ArenaAllocator::SaveCheckpoint() const noexcept {
  ArenaCheckpoint ckpt;
  ckpt.owner_ = this;
  ckpt.epoch_ = epoch_;
  ckpt.normal_head_ = normal_head_;
  ckpt.active_block_ = active_block_;
  ckpt.active_cursor_ =
      (active_block_ != nullptr) ? active_block_->cursor : nullptr;
  ckpt.standby_block_ = standby_block_;
  ckpt.standby_cursor_ =
      (standby_block_ != nullptr) ? standby_block_->cursor : nullptr;
  ckpt.oversized_head_ = oversized_head_;
  ckpt.destructor_tail_ = destructor_tail_;
  ckpt.empty_cstr_ptr_ = empty_cstr_ptr_;
  ckpt.current_target_block_size_ = current_target_block_size_;
  ckpt.next_block_size_ = next_block_size_;
  ckpt.bytes_allocated_ = bytes_allocated_.load(std::memory_order_relaxed);
  ckpt.bytes_used_ = bytes_used_.load(std::memory_order_relaxed);
  ckpt.bytes_reserved_ = bytes_reserved_.load(std::memory_order_relaxed);
  ckpt.system_footprint_bytes_ =
      system_footprint_bytes_.load(std::memory_order_relaxed);
  ckpt.normal_block_count_ =
      normal_block_count_.load(std::memory_order_relaxed);
  ckpt.oversized_block_count_ =
      oversized_block_count_.load(std::memory_order_relaxed);
  ckpt.destructor_count_ = destructor_count_.load(std::memory_order_relaxed);
  return ckpt;
}

void ArenaAllocator::RewindTo(const ArenaCheckpoint& checkpoint) noexcept {
  if (checkpoint.owner_ != this || checkpoint.epoch_ != epoch_) [[unlikely]] {
    return;
  }

  auto* const target_dtor =
      static_cast<DestructorEntry*>(checkpoint.destructor_tail_);
  while (destructor_tail_ != nullptr && destructor_tail_ != target_dtor) {
    DestructorEntry* const entry = destructor_tail_;
    destructor_tail_ = entry->prev;
    entry->destroy(entry->obj);
  }

  auto* const target_ov =
      static_cast<OversizedBlock*>(checkpoint.oversized_head_);
  while (oversized_head_ != nullptr && oversized_head_ != target_ov) {
    OversizedBlock* const victim = oversized_head_;
    oversized_head_ = victim->next;
    FreeOversizedBlock(victim);
  }

  auto* const target_nb = static_cast<NormalBlock*>(checkpoint.normal_head_);
  while (normal_head_ != nullptr && normal_head_ != target_nb) {
    NormalBlock* const victim = normal_head_;
    normal_head_ = victim->next;
    FreeNormalBlock(victim);
  }

  active_block_ = static_cast<NormalBlock*>(checkpoint.active_block_);
  if (active_block_ != nullptr) {
    active_block_->cursor = checkpoint.active_cursor_;
  }
  standby_block_ = static_cast<NormalBlock*>(checkpoint.standby_block_);
  if (standby_block_ != nullptr) {
    standby_block_->cursor = checkpoint.standby_cursor_;
  }
  empty_cstr_ptr_ = checkpoint.empty_cstr_ptr_;
  current_target_block_size_ = checkpoint.current_target_block_size_;
  next_block_size_ = checkpoint.next_block_size_;

  bytes_allocated_.store(checkpoint.bytes_allocated_,
                         std::memory_order_relaxed);
  bytes_used_.store(checkpoint.bytes_used_, std::memory_order_relaxed);
  bytes_reserved_.store(checkpoint.bytes_reserved_, std::memory_order_relaxed);
  system_footprint_bytes_.store(checkpoint.system_footprint_bytes_,
                                std::memory_order_relaxed);
  normal_block_count_.store(checkpoint.normal_block_count_,
                            std::memory_order_relaxed);
  oversized_block_count_.store(checkpoint.oversized_block_count_,
                               std::memory_order_relaxed);
  destructor_count_.store(checkpoint.destructor_count_,
                          std::memory_order_relaxed);
}

void ArenaAllocator::Swap(ArenaAllocator& other) noexcept {
  if (this == &other) {
    return;
  }

  std::swap(options_, other.options_);
  std::swap(normal_head_, other.normal_head_);
  std::swap(active_block_, other.active_block_);
  std::swap(standby_block_, other.standby_block_);
  std::swap(oversized_head_, other.oversized_head_);
  std::swap(destructor_tail_, other.destructor_tail_);
  std::swap(empty_cstr_ptr_, other.empty_cstr_ptr_);
  std::swap(current_target_block_size_, other.current_target_block_size_);
  std::swap(next_block_size_, other.next_block_size_);
  ++epoch_;
  ++other.epoch_;

  const auto swap_atomic = [](std::atomic<std::size_t>& a,
                              std::atomic<std::size_t>& b) noexcept {
    const std::size_t va = a.load(std::memory_order_relaxed);
    const std::size_t vb = b.load(std::memory_order_relaxed);
    a.store(vb, std::memory_order_relaxed);
    b.store(va, std::memory_order_relaxed);
  };

  swap_atomic(bytes_allocated_, other.bytes_allocated_);
  swap_atomic(bytes_used_, other.bytes_used_);
  swap_atomic(bytes_reserved_, other.bytes_reserved_);
  swap_atomic(system_footprint_bytes_, other.system_footprint_bytes_);
  swap_atomic(peak_bytes_allocated_, other.peak_bytes_allocated_);
  swap_atomic(peak_bytes_reserved_, other.peak_bytes_reserved_);
  swap_atomic(normal_block_count_, other.normal_block_count_);
  swap_atomic(oversized_block_count_, other.oversized_block_count_);
  swap_atomic(destructor_count_, other.destructor_count_);
}

ArenaStats ArenaAllocator::GetStats() const noexcept {
  return ArenaStats{
      .bytes_allocated = bytes_allocated_.load(std::memory_order_relaxed),
      .bytes_used_with_padding = bytes_used_.load(std::memory_order_relaxed),
      .bytes_reserved = bytes_reserved_.load(std::memory_order_relaxed),
      .system_footprint_bytes =
          system_footprint_bytes_.load(std::memory_order_relaxed),
      .peak_bytes_allocated =
          peak_bytes_allocated_.load(std::memory_order_relaxed),
      .peak_bytes_reserved =
          peak_bytes_reserved_.load(std::memory_order_relaxed),
      .normal_block_count = normal_block_count_.load(std::memory_order_relaxed),
      .oversized_block_count =
          oversized_block_count_.load(std::memory_order_relaxed),
      .destructor_count = destructor_count_.load(std::memory_order_relaxed),
      .current_target_block_size = current_target_block_size_,
      .next_block_size = next_block_size_,
      .memory_limit_bytes = options_.memory_limit_bytes,
  };
}

}  // namespace aether::common
