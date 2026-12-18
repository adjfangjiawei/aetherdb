#pragma once

#include <atomic>
#include <bit>
#include <climits>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <new>
#include <span>
#include <type_traits>

#include "aether/common/aligned_buffer.h"
#include "aether/common/status.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::pager {

using SpaceId = uint32_t;
using PageNo = uint32_t;
using PageId = uint64_t;

inline constexpr SpaceId kCatalogSpaceId = 0U;
inline constexpr SpaceId kInvalidSpaceId = std::numeric_limits<SpaceId>::max();
inline constexpr SpaceId kTempSpillSpaceId = kInvalidSpaceId - 1U;
inline constexpr PageNo kInvalidPageNo = std::numeric_limits<PageNo>::max();
inline constexpr PageId kInvalidPageId = std::numeric_limits<PageId>::max();

inline constexpr std::size_t kPageSize = 8192U;
inline constexpr std::size_t kPageHeaderSize = 32U;

static_assert(CHAR_BIT == 8 && std::is_same_v<uint8_t, unsigned char>);
static_assert(sizeof(SpaceId) == 4U && sizeof(PageNo) == 4U && sizeof(PageId) == 8U);
static_assert(sizeof(wal::LSN) == 8U && std::is_unsigned_v<wal::LSN>);
static_assert(kInvalidPageId == wal::kInvalidWalPageId);
static_assert(std::has_single_bit(kPageSize) && kPageSize == common::kPageSizeAlignment);
static_assert(kPageSize - kPageHeaderSize == 8160U);
static_assert(kPageSize <= std::numeric_limits<uint16_t>::max());

// Composition preserves every component bit, including sentinels. Validate
// the components separately before treating a value as a physical address.
[[nodiscard]] constexpr PageId MakePageId(SpaceId space_id, PageNo page_no) noexcept {
  return (static_cast<PageId>(space_id) << 32U) | static_cast<PageId>(page_no);
}

[[nodiscard]] constexpr SpaceId GetSpaceId(PageId id) noexcept {
  return static_cast<SpaceId>(id >> 32U);
}

[[nodiscard]] constexpr PageNo GetPageNo(PageId id) noexcept {
  return static_cast<PageNo>(id & 0xFFFFFFFFULL);
}

[[nodiscard]] constexpr bool IsValidPageId(PageId id) noexcept {
  return GetSpaceId(id) != kInvalidSpaceId && GetPageNo(id) != kInvalidPageNo;
}

static_assert(MakePageId(kInvalidSpaceId, kInvalidPageNo) == kInvalidPageId);
static_assert(MakePageId(kCatalogSpaceId, 0U) == 0U && IsValidPageId(0U));

// Value ordering includes flags. Physical index ties use (page_id, slot_id).
// Persist the three fields individually because native RID may have tail padding.
struct RID final {
  PageId page_id{kInvalidPageId};
  uint16_t slot_id{std::numeric_limits<uint16_t>::max()};
  uint16_t flags{0U};

  [[nodiscard]] constexpr bool IsValid() const noexcept {
    return IsValidPageId(page_id) && slot_id != std::numeric_limits<uint16_t>::max();
  }

  [[nodiscard]] constexpr auto operator<=>(const RID&) const noexcept = default;
};

static_assert(std::is_aggregate_v<RID> && std::is_standard_layout_v<RID> &&
              std::is_trivially_copyable_v<RID>);

enum class PageType : uint16_t {
  kInvalid = 0,
  kFileHeader = 1,
  kFreeList = 2,
  kFsm = 3,
  kHeap = 4,
  kOverflow = 5,
  kBTreeMeta = 6,
  kBTreeInternal = 7,
  kBTreeLeaf = 8,
  kTempRun = 9,
};

enum PageFlags : uint16_t {
  kPageFlagNone = 0x0000,
  kPageFlagAllVisible = 0x0001,
  kPageFlagLeaf = 0x0002,
  kPageFlagRoot = 0x0004,
  kPageFlagHasOverflow = 0x0008,
};

static_assert(sizeof(PageType) == 2U && sizeof(PageFlags) == 2U);
static_assert(static_cast<uint16_t>(PageType::kInvalid) == 0U &&
              static_cast<uint16_t>(PageType::kFileHeader) == 1U &&
              static_cast<uint16_t>(PageType::kFreeList) == 2U &&
              static_cast<uint16_t>(PageType::kFsm) == 3U &&
              static_cast<uint16_t>(PageType::kHeap) == 4U &&
              static_cast<uint16_t>(PageType::kOverflow) == 5U &&
              static_cast<uint16_t>(PageType::kBTreeMeta) == 6U &&
              static_cast<uint16_t>(PageType::kBTreeInternal) == 7U &&
              static_cast<uint16_t>(PageType::kBTreeLeaf) == 8U &&
              static_cast<uint16_t>(PageType::kTempRun) == 9U);
static_assert(kPageFlagNone == 0U && kPageFlagAllVisible == 1U &&
              kPageFlagLeaf == 2U && kPageFlagRoot == 4U && kPageFlagHasOverflow == 8U);

// The frame exposes the common header directly. Its ten unsigned fields
// cover the entire little-endian wire image without internal or tail padding.
struct alignas(8) PageHeader final {
  uint32_t checksum{0U};  // Raw CRC32C over [4, kPageSize).
  SpaceId space_id{0U};
  PageNo page_no{0U};
  uint16_t page_type{static_cast<uint16_t>(PageType::kInvalid)};
  uint16_t flags{kPageFlagNone};
  wal::LSN page_lsn{wal::kInvalidLSN};
  uint16_t slot_count{0U};
  uint16_t free_space_offset{0U};
  uint16_t fragmented_free_bytes{0U};
  uint16_t reserved{0U};

  [[nodiscard]] constexpr bool IsAllVisible() const noexcept {
    return (flags & kPageFlagAllVisible) != 0U;
  }

  constexpr void SetAllVisible() noexcept {
    flags = static_cast<uint16_t>(flags | kPageFlagAllVisible);
  }

  constexpr void ClearAllVisible() noexcept {
    flags = static_cast<uint16_t>(flags & ~static_cast<uint32_t>(kPageFlagAllVisible));
  }
};

static_assert(std::endian::native == std::endian::little);
static_assert(std::is_standard_layout_v<PageHeader> &&
              std::is_trivially_copyable_v<PageHeader> &&
              std::is_trivially_destructible_v<PageHeader>);
static_assert(sizeof(PageHeader) == kPageHeaderSize && alignof(PageHeader) == 8U);
static_assert(kPageHeaderSize % alignof(PageHeader) == 0U);
static_assert(offsetof(PageHeader, checksum) == 0U);
static_assert(offsetof(PageHeader, space_id) == 4U);
static_assert(offsetof(PageHeader, page_no) == 8U);
static_assert(offsetof(PageHeader, page_type) == 12U);
static_assert(offsetof(PageHeader, flags) == 14U);
static_assert(offsetof(PageHeader, page_lsn) == 16U);
static_assert(offsetof(PageHeader, slot_count) == 24U);
static_assert(offsetof(PageHeader, free_space_offset) == 26U);
static_assert(offsetof(PageHeader, fragmented_free_bytes) == 28U);
static_assert(offsetof(PageHeader, reserved) == 30U);
static_assert(offsetof(PageHeader, reserved) + sizeof(PageHeader::reserved) == kPageHeaderSize);
static_assert(kPageSize - sizeof(PageHeader::checksum) == 8188U);

enum class PageImageState : uint8_t {
  kInitialized,
  kAllZero,
};

// Level 3, nonrecursive. A queued writer closes shared admission until the
// writer queue drains. Progress requires finite holds and scheduled owners.
// Release all page latches before blocking on a transaction lock. Quiesce all
// users, including parked callers, before destroying or reclaiming the frame.
class PageLatch final {
 public:
  PageLatch() noexcept = default;
  PageLatch(const PageLatch&) = delete;
  PageLatch& operator=(const PageLatch&) = delete;
  PageLatch(PageLatch&&) = delete;
  PageLatch& operator=(PageLatch&&) = delete;
  ~PageLatch() noexcept;

  void RLatch() noexcept;
  // One attempt, suitable for reverse sibling traversal with key re-seek.
  [[nodiscard]] bool TryRLatch() noexcept;
  void RUnlatch() noexcept;

  void WLatch() noexcept;
  [[nodiscard]] bool TryWLatch() noexcept;
  void WUnlatch() noexcept;

  // Requires one shared hold. On failure retain it. Release it before a
  // blocking exclusive restart. Downgrade leaves exactly one shared hold.
  [[nodiscard]] bool TryUpgradeLatch() noexcept;
  void DowngradeLatch() noexcept;

 private:
  static constexpr uint32_t kPending = uint32_t{1} << 31U;
  static constexpr uint32_t kExclusive = uint32_t{1} << 30U;
  static constexpr uint32_t kReaders = kExclusive - 1U;
  static_assert((kPending & kExclusive) == 0U &&
                ((kPending | kExclusive) & kReaders) == 0U &&
                (kPending | kExclusive | kReaders) == std::numeric_limits<uint32_t>::max());
  static_assert(std::atomic<uint32_t>::is_always_lock_free &&
                std::atomic<uint64_t>::is_always_lock_free);

  [[nodiscard]] static constexpr bool CanRead(uint32_t state) noexcept {
    // Either high bit or a saturated low field prohibits increment.
    return state < kReaders;
  }

  void QueueWriter() noexcept;

  // All changes to state_ are RMWs, preserving release sequences between
  // holders. Only contended blocking writers participate in the ticket queue.
  std::atomic<uint32_t> state_{0U};
  std::atomic<uint64_t> next_writer_{0U};
  std::atomic<uint64_t> serving_writer_{0U};
};

class BufferPoolManager;

// Only Data()[0, kPageSize) is persistent. A pin protects the mapping, and
// the latch protects image access. Keep pointers within both lifetimes.
// Private initialization and loading require exclusive frame ownership.
class Page final {
 public:
  Page() noexcept;
  Page(const Page&) = delete;
  Page& operator=(const Page&) = delete;
  Page(Page&&) = delete;
  Page& operator=(Page&&) = delete;
  ~Page() noexcept;

  [[nodiscard]] uint8_t* Data() noexcept { return data_; }
  [[nodiscard]] const uint8_t* Data() const noexcept { return data_; }

  [[nodiscard]] PageHeader* Header() noexcept {
    return std::launder(reinterpret_cast<PageHeader*>(data_));
  }
  [[nodiscard]] const PageHeader* ConstHeader() const noexcept {
    return std::launder(reinterpret_cast<const PageHeader*>(data_));
  }

  [[nodiscard]] uint8_t* Payload() noexcept { return data_ + kPageHeaderSize; }
  [[nodiscard]] const uint8_t* Payload() const noexcept { return data_ + kPageHeaderSize; }
  [[nodiscard]] PageLatch& Latch() noexcept { return latch_; }

  // Read this metadata under buffer-pool synchronization or private ownership.
  // A page latch alone does not protect pin changes or writeback accounting.
  [[nodiscard]] PageId GetPageId() const noexcept { return page_id_; }
  [[nodiscard]] uint32_t GetPinCount() const noexcept { return pin_count_; }
  [[nodiscard]] bool IsDirty() const noexcept { return is_dirty_; }
  [[nodiscard]] wal::LSN GetRecLsn() const noexcept { return rec_lsn_; }

  // Reset only after retiring the mapping, pins, dirty obligations and I/O.
  // InitHeader clears the entire payload and preserves a private allocation pin.
  // Finish the type-specific image before sealing it for storage.
  void ResetMemory() noexcept;
  [[nodiscard]] Status InitHeader(PageId id, PageType type) noexcept;
  void SealChecksum() noexcept;

  // The pointer must address a stable, readable kPageSize-byte image. Neither
  // verifier requires alignment. Existing allocations require strict verification.
  [[nodiscard]] static Status VerifyChecksum(const uint8_t* raw_page,
                                             PageId expected_id) noexcept;

  // Only the allocation owner can authorize a zero extent as fresh storage.
  // This observation alone cannot distinguish extension from an erased page.
  [[nodiscard]] static Result<PageImageState> ClassifyImage(
      std::span<const uint8_t> image, PageId expected_id) noexcept;

  // Readers hold at least shared ownership. Writers clear the bit before
  // exposing a heap mutation. Vacuum establishes the evidence for setting it.
  [[nodiscard]] bool IsAllVisible() const noexcept { return ConstHeader()->IsAllVisible(); }
  void SetAllVisible() noexcept { Header()->SetAllVisible(); }
  void ClearAllVisible() noexcept { Header()->ClearAllVisible(); }

 private:
  friend class BufferPoolManager;

  alignas(64) uint8_t data_[kPageSize]{};
  PageLatch latch_{};
  PageId page_id_{kInvalidPageId};
  uint32_t pin_count_{0U};
  bool is_dirty_{false};
  wal::LSN rec_lsn_{wal::kInvalidLSN};  // First still-unpersisted change.
};

static_assert(alignof(Page) >= 64U && kPageSize % 64U == 0U);
static_assert(!std::is_copy_constructible_v<Page> && !std::is_move_constructible_v<Page>);
static_assert(!std::is_copy_constructible_v<PageLatch> &&
              !std::is_move_constructible_v<PageLatch>);

}  // namespace aether::pager

namespace std {

template <>
struct hash<aether::pager::RID> {
  [[nodiscard]] constexpr size_t operator()(const aether::pager::RID& rid) const noexcept {
    // Mix logical fields only, with the slot and flags in disjoint lanes.
    const uint64_t auxiliary = (static_cast<uint64_t>(rid.slot_id) << 16U) | rid.flags;
    uint64_t value = rid.page_id + (auxiliary + 1U) * 0x9E3779B97F4A7C15ULL;
    value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
    value ^= value >> 31U;
    if constexpr (numeric_limits<size_t>::digits < 64) {
      value ^= value >> 32U;
    }
    return static_cast<size_t>(value);
  }
};

}  // namespace std
