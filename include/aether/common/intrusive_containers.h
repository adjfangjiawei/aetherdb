#pragma once

#include <bit>
#include <cassert>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <limits>
#include <new>
#include <type_traits>
#include <utility>
#include <vector>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

struct DefaultTag {};

namespace detail {

struct SentinelInitTag {};

struct alignas(16) RobinHoodPtrSlot final {
  void* ptr{nullptr};
  uint32_t hash_tag{0U};
  uint32_t psl{0U};
};
static_assert(sizeof(RobinHoodPtrSlot) == 16U,
              "RobinHoodPtrSlot must be 16 bytes (4 slots per cache line)");

[[nodiscard]] uint64_t MixHash64(std::size_t raw_hash) noexcept;

[[nodiscard]] constexpr uint32_t ExtractHashTag(uint64_t mixed_hash) noexcept {
  return static_cast<uint32_t>(mixed_hash >> 32U);
}

[[nodiscard]] bool ComputeRobinHoodCapacity(std::size_t requested_elements,
                                            std::size_t* out_capacity,
                                            std::size_t* out_max_load) noexcept;

[[nodiscard]] std::size_t NormalizeChainedBucketCount(
    std::size_t requested_buckets) noexcept;

[[nodiscard]] void* AllocateCacheAlignedZeroed(std::size_t count,
                                               std::size_t elem_size) noexcept;

void FreeCacheAligned(void* ptr) noexcept;

void CompactRobinHoodPtrSlots(RobinHoodPtrSlot* slots,
                              std::size_t capacity_mask,
                              std::size_t erase_idx) noexcept;

Status ValidateRobinHoodPtrSlots(const RobinHoodPtrSlot* slots,
                                 std::size_t capacity,
                                 std::size_t expected_size,
                                 std::size_t max_load) noexcept;

template <typename Key>
struct AutoKeyExtractor {
  template <typename T>
    requires requires(const T& obj) {
      { obj.key() } -> std::convertible_to<Key>;
    }
  [[nodiscard]] constexpr decltype(auto) operator()(
      const T& obj) const noexcept(noexcept(obj.key())) {
    return obj.key();
  }

  template <typename T>
    requires(!requires(const T& obj) {
              { obj.key() } -> std::convertible_to<Key>;
            } &&
            requires(const T& obj) {
              { obj.GetKey() } -> std::convertible_to<Key>;
            })
  [[nodiscard]] constexpr decltype(auto) operator()(
      const T& obj) const noexcept(noexcept(obj.GetKey())) {
    return obj.GetKey();
  }

  template <typename T>
    requires(!requires(const T& obj) {
              { obj.key() } -> std::convertible_to<Key>;
            } &&
            !requires(const T& obj) {
              { obj.GetKey() } -> std::convertible_to<Key>;
            } &&
            requires(const T& obj) {
              { obj.key } -> std::convertible_to<Key>;
            })
  [[nodiscard]] constexpr const auto& operator()(const T& obj) const noexcept {
    return obj.key;
  }

  template <typename T>
    requires(!requires(const T& obj) {
              { obj.key() } -> std::convertible_to<Key>;
            } &&
            !requires(const T& obj) {
              { obj.GetKey() } -> std::convertible_to<Key>;
            } &&
            !requires(const T& obj) {
              { obj.key } -> std::convertible_to<Key>;
            } &&
            requires(const T& obj) {
              { obj.id } -> std::convertible_to<Key>;
            })
  [[nodiscard]] constexpr const auto& operator()(const T& obj) const noexcept {
    return obj.id;
  }
};

template <typename KeyExtractor, typename T, typename Key>
concept CanExtractKey = requires(const KeyExtractor& ext, const T& obj) {
  { ext(obj) } -> std::convertible_to<Key>;
};

template <typename T, typename KeyExtractor>
using ExtractedKeyT = std::remove_cvref_t<
    std::invoke_result_t<const KeyExtractor&, const T&>>;

}  // namespace detail

// ============================================================================
// IntrusiveListHook<Tag, kAutoUnlink> & AutoUnlinkHook<Tag>
// ============================================================================

template <typename T, typename Tag>
class IntrusiveList;

template <typename Tag = DefaultTag, bool kAutoUnlink = false>
class IntrusiveListHook {
 public:
  constexpr IntrusiveListHook() noexcept = default;

  IntrusiveListHook(const IntrusiveListHook&) = delete;
  IntrusiveListHook& operator=(const IntrusiveListHook&) = delete;
  IntrusiveListHook(IntrusiveListHook&&) = delete;
  IntrusiveListHook& operator=(IntrusiveListHook&&) = delete;

  ~IntrusiveListHook() noexcept { assert(!IsLinked()); }

  [[nodiscard]] constexpr bool IsLinked() const noexcept {
    return prev_ != nullptr && prev_ != this;
  }

 private:
  template <typename U, typename UTag>
  friend class IntrusiveList;
  friend class IntrusiveListHook<Tag, true>;

  explicit constexpr IntrusiveListHook(detail::SentinelInitTag) noexcept
      : prev_(this), next_(this) {}

  IntrusiveListHook* prev_{nullptr};
  IntrusiveListHook* next_{nullptr};
};

template <typename Tag>
class IntrusiveListHook<Tag, true> : public IntrusiveListHook<Tag, false> {
 public:
  constexpr IntrusiveListHook() noexcept = default;

  IntrusiveListHook(const IntrusiveListHook&) = delete;
  IntrusiveListHook& operator=(const IntrusiveListHook&) = delete;
  IntrusiveListHook(IntrusiveListHook&&) = delete;
  IntrusiveListHook& operator=(IntrusiveListHook&&) = delete;

  ~IntrusiveListHook() noexcept { Unlink(); }

  void Unlink() noexcept {
    if (!this->IsLinked()) {
      return;
    }
    this->prev_->next_ = this->next_;
    this->next_->prev_ = this->prev_;
    this->prev_ = nullptr;
    this->next_ = nullptr;
    if (owner_size_ != nullptr) {
      --(*owner_size_);
      owner_size_ = nullptr;
    }
  }

 private:
  template <typename U, typename UTag>
  friend class IntrusiveList;

  std::size_t* owner_size_{nullptr};
};

template <typename Tag = DefaultTag>
using AutoUnlinkHook = IntrusiveListHook<Tag, true>;

// ============================================================================
// IntrusiveList<T, Tag> — Zero-Allocation Circular Sentinel Doubly-Linked List
// ============================================================================

template <typename T, typename Tag = DefaultTag>
class IntrusiveList final {
  static_assert(std::is_base_of_v<IntrusiveListHook<Tag, false>, T>,
                "T must publicly inherit from IntrusiveListHook<Tag> or "
                "AutoUnlinkHook<Tag>");

  using BaseHook = IntrusiveListHook<Tag, false>;
  using AutoHook = IntrusiveListHook<Tag, true>;
  static constexpr bool kUsesAutoUnlink = std::is_base_of_v<AutoHook, T>;

 public:
  using value_type = T;
  using pointer = T*;
  using const_pointer = const T*;
  using reference = T&;
  using const_reference = const T&;
  using size_type = std::size_t;
  using difference_type = std::ptrdiff_t;

  template <bool kIsConst>
  class IteratorImpl final {
   public:
    using iterator_category = std::bidirectional_iterator_tag;
    using value_type = T;
    using difference_type = std::ptrdiff_t;
    using pointer = std::conditional_t<kIsConst, const T*, T*>;
    using reference = std::conditional_t<kIsConst, const T&, T&>;
    using HookPtr = std::conditional_t<kIsConst, const BaseHook*, BaseHook*>;

    constexpr IteratorImpl() noexcept = default;
    explicit constexpr IteratorImpl(HookPtr cur) noexcept : cur_(cur) {}

    template <bool kOtherConst>
      requires(kIsConst && !kOtherConst)
    constexpr IteratorImpl(const IteratorImpl<kOtherConst>& other) noexcept
        : cur_(other.cur_) {}

    [[nodiscard]] constexpr reference operator*() const noexcept {
      return *FromHook(cur_);
    }

    [[nodiscard]] constexpr pointer operator->() const noexcept {
      return FromHook(cur_);
    }

    constexpr IteratorImpl& operator++() noexcept {
      cur_ = cur_->next_;
      return *this;
    }

    constexpr IteratorImpl operator++(int) noexcept {
      IteratorImpl copy(*this);
      cur_ = cur_->next_;
      return copy;
    }

    constexpr IteratorImpl& operator--() noexcept {
      cur_ = cur_->prev_;
      return *this;
    }

    constexpr IteratorImpl operator--(int) noexcept {
      IteratorImpl copy(*this);
      cur_ = cur_->prev_;
      return copy;
    }

    template <bool kOtherConst>
    [[nodiscard]] constexpr bool operator==(
        const IteratorImpl<kOtherConst>& rhs) const noexcept {
      return cur_ == rhs.cur_;
    }

   private:
    friend class IntrusiveList;
    template <bool>
    friend class IteratorImpl;

    HookPtr cur_{nullptr};
  };

  using iterator = IteratorImpl<false>;
  using const_iterator = IteratorImpl<true>;
  using reverse_iterator = std::reverse_iterator<iterator>;
  using const_reverse_iterator = std::reverse_iterator<const_iterator>;

  constexpr IntrusiveList() noexcept : sentinel_(detail::SentinelInitTag{}) {}

  IntrusiveList(const IntrusiveList&) = delete;
  IntrusiveList& operator=(const IntrusiveList&) = delete;

  IntrusiveList(IntrusiveList&& other) noexcept
      : sentinel_(detail::SentinelInitTag{}) {
    MoveFrom(std::move(other));
  }

  IntrusiveList& operator=(IntrusiveList&& other) noexcept {
    if (this == &other) {
      return *this;
    }
    Clear();
    MoveFrom(std::move(other));
    return *this;
  }

  ~IntrusiveList() noexcept { Clear(); }

  [[nodiscard]] constexpr bool empty() const noexcept {
    return sentinel_.next_ == &sentinel_;
  }

  [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }

  [[nodiscard]] T* Front() noexcept {
    return empty() ? nullptr : FromHook(sentinel_.next_);
  }

  [[nodiscard]] const T* Front() const noexcept {
    return empty() ? nullptr : FromHook(sentinel_.next_);
  }

  [[nodiscard]] T* Back() noexcept {
    return empty() ? nullptr : FromHook(sentinel_.prev_);
  }

  [[nodiscard]] const T* Back() const noexcept {
    return empty() ? nullptr : FromHook(sentinel_.prev_);
  }

  bool PushFront(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return false;
    }
    BaseHook* const hook = ToHook(node);
    if (hook->IsLinked()) [[unlikely]] {
      return false;
    }
    LinkBetween(&sentinel_, sentinel_.next_, hook);
    BindOwnerSize(node, &size_);
    ++size_;
    return true;
  }

  bool PushBack(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return false;
    }
    BaseHook* const hook = ToHook(node);
    if (hook->IsLinked()) [[unlikely]] {
      return false;
    }
    LinkBetween(sentinel_.prev_, &sentinel_, hook);
    BindOwnerSize(node, &size_);
    ++size_;
    return true;
  }

  Status TryPushFront(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return Status::InvalidArgument("IntrusiveList::TryPushFront null node");
    }
    if (!PushFront(node)) [[unlikely]] {
      return Status::AlreadyExists(
          "IntrusiveList::TryPushFront node is already linked");
    }
    return Status::Ok();
  }

  Status TryPushBack(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return Status::InvalidArgument("IntrusiveList::TryPushBack null node");
    }
    if (!PushBack(node)) [[unlikely]] {
      return Status::AlreadyExists(
          "IntrusiveList::TryPushBack node is already linked");
    }
    return Status::Ok();
  }

  T* PopFront() noexcept {
    if (empty()) {
      return nullptr;
    }
    T* const node = FromHook(sentinel_.next_);
    UnlinkHook(ToHook(node), node);
    --size_;
    return node;
  }

  T* PopBack() noexcept {
    if (empty()) {
      return nullptr;
    }
    T* const node = FromHook(sentinel_.prev_);
    UnlinkHook(ToHook(node), node);
    --size_;
    return node;
  }

  bool InsertBefore(T* pos, T* node) noexcept {
    if (pos == nullptr || node == nullptr || pos == node) [[unlikely]] {
      return false;
    }
    BaseHook* const pos_hook = ToHook(pos);
    BaseHook* const node_hook = ToHook(node);
    if (!pos_hook->IsLinked() || node_hook->IsLinked()) [[unlikely]] {
      return false;
    }
    LinkBetween(pos_hook->prev_, pos_hook, node_hook);
    BindOwnerSize(node, &size_);
    ++size_;
    return true;
  }

  bool InsertAfter(T* pos, T* node) noexcept {
    if (pos == nullptr || node == nullptr || pos == node) [[unlikely]] {
      return false;
    }
    BaseHook* const pos_hook = ToHook(pos);
    BaseHook* const node_hook = ToHook(node);
    if (!pos_hook->IsLinked() || node_hook->IsLinked()) [[unlikely]] {
      return false;
    }
    LinkBetween(pos_hook, pos_hook->next_, node_hook);
    BindOwnerSize(node, &size_);
    ++size_;
    return true;
  }

  bool Remove(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return false;
    }
    BaseHook* const hook = ToHook(node);
    if (!hook->IsLinked()) {
      return false;
    }
    UnlinkHook(hook, node);
    --size_;
    return true;
  }

  void MoveToFront(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return;
    }
    BaseHook* const hook = ToHook(node);
    if (!hook->IsLinked()) {
      LinkBetween(&sentinel_, sentinel_.next_, hook);
      BindOwnerSize(node, &size_);
      ++size_;
      return;
    }
    if (sentinel_.next_ == hook) {
      return;
    }
    hook->prev_->next_ = hook->next_;
    hook->next_->prev_ = hook->prev_;
    LinkBetween(&sentinel_, sentinel_.next_, hook);
  }

  void MoveToBack(T* node) noexcept {
    if (node == nullptr) [[unlikely]] {
      return;
    }
    BaseHook* const hook = ToHook(node);
    if (!hook->IsLinked()) {
      LinkBetween(sentinel_.prev_, &sentinel_, hook);
      BindOwnerSize(node, &size_);
      ++size_;
      return;
    }
    if (sentinel_.prev_ == hook) {
      return;
    }
    hook->prev_->next_ = hook->next_;
    hook->next_->prev_ = hook->prev_;
    LinkBetween(sentinel_.prev_, &sentinel_, hook);
  }

  iterator Erase(iterator it) noexcept {
    BaseHook* const cur = it.cur_;
    if (cur == nullptr || cur == &sentinel_) [[unlikely]] {
      return end();
    }
    BaseHook* const next_hook = cur->next_;
    T* const node = FromHook(cur);
    UnlinkHook(cur, node);
    --size_;
    return iterator(next_hook);
  }

  void Clear() noexcept {
    BaseHook* cur = sentinel_.next_;
    while (cur != &sentinel_) {
      BaseHook* const next = cur->next_;
      T* const node = FromHook(cur);
      cur->prev_ = nullptr;
      cur->next_ = nullptr;
      BindOwnerSize(node, nullptr);
      cur = next;
    }
    sentinel_.prev_ = &sentinel_;
    sentinel_.next_ = &sentinel_;
    size_ = 0U;
  }

  void SpliceBack(IntrusiveList& other) noexcept {
    if (this == &other || other.empty()) {
      return;
    }
    if constexpr (kUsesAutoUnlink) {
      for (T& elem : other) {
        BindOwnerSize(&elem, &size_);
      }
    }
    BaseHook* const first = other.sentinel_.next_;
    BaseHook* const last = other.sentinel_.prev_;
    BaseHook* const old_tail = sentinel_.prev_;

    old_tail->next_ = first;
    first->prev_ = old_tail;
    last->next_ = &sentinel_;
    sentinel_.prev_ = last;
    size_ += other.size_;

    other.sentinel_.prev_ = &other.sentinel_;
    other.sentinel_.next_ = &other.sentinel_;
    other.size_ = 0U;
  }

  void SpliceFront(IntrusiveList& other) noexcept {
    if (this == &other || other.empty()) {
      return;
    }
    if constexpr (kUsesAutoUnlink) {
      for (T& elem : other) {
        BindOwnerSize(&elem, &size_);
      }
    }
    BaseHook* const first = other.sentinel_.next_;
    BaseHook* const last = other.sentinel_.prev_;
    BaseHook* const old_head = sentinel_.next_;

    sentinel_.next_ = first;
    first->prev_ = &sentinel_;
    last->next_ = old_head;
    old_head->prev_ = last;
    size_ += other.size_;

    other.sentinel_.prev_ = &other.sentinel_;
    other.sentinel_.next_ = &other.sentinel_;
    other.size_ = 0U;
  }

  void Swap(IntrusiveList& other) noexcept {
    if (this == &other) {
      return;
    }

    const bool this_empty = empty();
    const bool other_empty = other.empty();

    if (this_empty && other_empty) {
      return;
    }

    if (this_empty) {
      MoveFrom(std::move(other));
      return;
    }

    if (other_empty) {
      other.MoveFrom(std::move(*this));
      return;
    }

    BaseHook* const this_first = sentinel_.next_;
    BaseHook* const this_last = sentinel_.prev_;
    BaseHook* const other_first = other.sentinel_.next_;
    BaseHook* const other_last = other.sentinel_.prev_;

    sentinel_.next_ = other_first;
    sentinel_.prev_ = other_last;
    other_first->prev_ = &sentinel_;
    other_last->next_ = &sentinel_;

    other.sentinel_.next_ = this_first;
    other.sentinel_.prev_ = this_last;
    this_first->prev_ = &other.sentinel_;
    this_last->next_ = &other.sentinel_;

    std::swap(size_, other.size_);

    if constexpr (kUsesAutoUnlink) {
      RefreshAllOwnerSizes();
      other.RefreshAllOwnerSizes();
    }
  }

  [[nodiscard]] bool Contains(const T* node) const noexcept {
    if (node == nullptr) {
      return false;
    }
    const BaseHook* const target = ToHook(node);
    if (!target->IsLinked()) {
      return false;
    }
    for (const BaseHook* cur = sentinel_.next_; cur != &sentinel_;
         cur = cur->next_) {
      if (cur == target) {
        return true;
      }
    }
    return false;
  }

  Status ValidateInvariants() const noexcept {
    std::size_t count = 0U;
    const BaseHook* prev = &sentinel_;
    const BaseHook* cur = sentinel_.next_;
    while (cur != &sentinel_) {
      if (cur == nullptr || cur->prev_ != prev || cur->next_ == nullptr) {
        return Status::Corruption(
            "IntrusiveList broken prev/next link invariant");
      }
      prev = cur;
      cur = cur->next_;
      ++count;
      if (count > size_) {
        return Status::Corruption(
            "IntrusiveList cycle or size undercount detected");
      }
    }
    if (sentinel_.prev_ != prev || count != size_) {
      return Status::Corruption(
          "IntrusiveList tail link or element count mismatch");
    }
    return Status::Ok();
  }

  [[nodiscard]] constexpr iterator begin() noexcept {
    return iterator(sentinel_.next_);
  }

  [[nodiscard]] constexpr const_iterator begin() const noexcept {
    return const_iterator(sentinel_.next_);
  }

  [[nodiscard]] constexpr const_iterator cbegin() const noexcept {
    return const_iterator(sentinel_.next_);
  }

  [[nodiscard]] constexpr iterator end() noexcept {
    return iterator(&sentinel_);
  }

  [[nodiscard]] constexpr const_iterator end() const noexcept {
    return const_iterator(&sentinel_);
  }

  [[nodiscard]] constexpr const_iterator cend() const noexcept {
    return const_iterator(&sentinel_);
  }

  [[nodiscard]] constexpr reverse_iterator rbegin() noexcept {
    return reverse_iterator(end());
  }

  [[nodiscard]] constexpr const_reverse_iterator rbegin() const noexcept {
    return const_reverse_iterator(end());
  }

  [[nodiscard]] constexpr const_reverse_iterator crbegin() const noexcept {
    return const_reverse_iterator(cend());
  }

  [[nodiscard]] constexpr reverse_iterator rend() noexcept {
    return reverse_iterator(begin());
  }

  [[nodiscard]] constexpr const_reverse_iterator rend() const noexcept {
    return const_reverse_iterator(begin());
  }

  [[nodiscard]] constexpr const_reverse_iterator crend() const noexcept {
    return const_reverse_iterator(cbegin());
  }

 private:
  [[nodiscard]] static constexpr BaseHook* ToHook(T* node) noexcept {
    return static_cast<BaseHook*>(node);
  }

  [[nodiscard]] static constexpr const BaseHook* ToHook(
      const T* node) noexcept {
    return static_cast<const BaseHook*>(node);
  }

  [[nodiscard]] static constexpr T* FromHook(BaseHook* hook) noexcept {
    return static_cast<T*>(hook);
  }

  [[nodiscard]] static constexpr const T* FromHook(
      const BaseHook* hook) noexcept {
    return static_cast<const T*>(hook);
  }

  static constexpr void LinkBetween(BaseHook* prev, BaseHook* next,
                                    BaseHook* node) noexcept {
    node->prev_ = prev;
    node->next_ = next;
    prev->next_ = node;
    next->prev_ = node;
  }

  static void BindOwnerSize(T* node, std::size_t* owner_sz) noexcept {
    if constexpr (kUsesAutoUnlink) {
      static_cast<AutoHook*>(node)->owner_size_ = owner_sz;
    } else {
      (void)node;
      (void)owner_sz;
    }
  }

  static void UnlinkHook(BaseHook* hook, T* node) noexcept {
    hook->prev_->next_ = hook->next_;
    hook->next_->prev_ = hook->prev_;
    hook->prev_ = nullptr;
    hook->next_ = nullptr;
    BindOwnerSize(node, nullptr);
  }

  void RefreshAllOwnerSizes() noexcept {
    if constexpr (kUsesAutoUnlink) {
      for (BaseHook* cur = sentinel_.next_; cur != &sentinel_;
           cur = cur->next_) {
        BindOwnerSize(FromHook(cur), &size_);
      }
    }
  }

  void MoveFrom(IntrusiveList&& other) noexcept {
    if (other.empty()) {
      sentinel_.prev_ = &sentinel_;
      sentinel_.next_ = &sentinel_;
      size_ = 0U;
      return;
    }

    BaseHook* const first = other.sentinel_.next_;
    BaseHook* const last = other.sentinel_.prev_;
    sentinel_.next_ = first;
    sentinel_.prev_ = last;
    first->prev_ = &sentinel_;
    last->next_ = &sentinel_;
    size_ = other.size_;

    other.sentinel_.prev_ = &other.sentinel_;
    other.sentinel_.next_ = &other.sentinel_;
    other.size_ = 0U;

    if constexpr (kUsesAutoUnlink) {
      RefreshAllOwnerSizes();
    }
  }

  BaseHook sentinel_;
  std::size_t size_{0U};
};

// ============================================================================
// RobinHoodHashTable & IntrusiveHashTable (Open-Addressed, Tombstone-Free)
// ============================================================================

template <typename Key, typename ValuePtr, typename Hash = std::hash<Key>,
          typename KeyEqual = std::equal_to<Key>,
          typename KeyExtractor = detail::AutoKeyExtractor<Key>>
class RobinHoodHashTable final {
  static_assert(std::is_pointer_v<ValuePtr>,
                "RobinHoodHashTable ValuePtr must be a non-null object pointer "
                "type (T*)");

 public:
  using key_type = Key;
  using mapped_type = ValuePtr;
  using T = std::remove_pointer_t<ValuePtr>;
  using value_type = T;
  using hasher = Hash;
  using key_equal = KeyEqual;
  using key_extractor = KeyExtractor;

 private:
  static constexpr bool kEmbeddedKey =
      detail::CanExtractKey<KeyExtractor, T, Key>;

  struct ExplicitKeySlot final {
    T* ptr{nullptr};
    uint32_t hash_tag{0U};
    uint32_t psl{0U};
    Key key{};
  };

  using Slot =
      std::conditional_t<kEmbeddedKey, detail::RobinHoodPtrSlot, ExplicitKeySlot>;

 public:
  template <bool kIsConst>
  class IteratorImpl final {
   public:
    using iterator_category = std::forward_iterator_tag;
    using value_type = T*;
    using difference_type = std::ptrdiff_t;
    using ElemPtr = std::conditional_t<kIsConst, const T*, T*>;
    using SlotPtr = std::conditional_t<kIsConst, const Slot*, Slot*>;

    constexpr IteratorImpl() noexcept = default;
    constexpr IteratorImpl(SlotPtr cur, SlotPtr end) noexcept
        : cur_(cur), end_(end) {
      AdvanceToLive();
    }

    template <bool kOtherConst>
      requires(kIsConst && !kOtherConst)
    constexpr IteratorImpl(const IteratorImpl<kOtherConst>& other) noexcept
        : cur_(other.cur_), end_(other.end_) {}

    [[nodiscard]] constexpr ElemPtr operator*() const noexcept {
      return static_cast<ElemPtr>(cur_->ptr);
    }

    [[nodiscard]] constexpr ElemPtr operator->() const noexcept {
      return static_cast<ElemPtr>(cur_->ptr);
    }

    constexpr IteratorImpl& operator++() noexcept {
      ++cur_;
      AdvanceToLive();
      return *this;
    }

    constexpr IteratorImpl operator++(int) noexcept {
      IteratorImpl copy(*this);
      ++(*this);
      return copy;
    }

    template <bool kOtherConst>
    [[nodiscard]] constexpr bool operator==(
        const IteratorImpl<kOtherConst>& rhs) const noexcept {
      return cur_ == rhs.cur_;
    }

   private:
    template <bool>
    friend class IteratorImpl;

    constexpr void AdvanceToLive() noexcept {
      while (cur_ != end_ && cur_->ptr == nullptr) {
        ++cur_;
      }
    }

    SlotPtr cur_{nullptr};
    SlotPtr end_{nullptr};
  };

  using iterator = IteratorImpl<false>;
  using const_iterator = IteratorImpl<true>;

  RobinHoodHashTable() noexcept = default;

  explicit RobinHoodHashTable(std::size_t expected_elements,
                              const Hash& hasher_fn = Hash{},
                              const KeyEqual& equal_fn = KeyEqual{},
                              const KeyExtractor& extractor_fn = KeyExtractor{})
      : hasher_(hasher_fn), equal_(equal_fn), extractor_(extractor_fn) {
    if (expected_elements > 0U) {
      Reserve(expected_elements);
    }
  }

  RobinHoodHashTable(const RobinHoodHashTable&) = delete;
  RobinHoodHashTable& operator=(const RobinHoodHashTable&) = delete;

  RobinHoodHashTable(RobinHoodHashTable&& other) noexcept
      : slots_(std::exchange(other.slots_, nullptr)),
        capacity_(std::exchange(other.capacity_, 0U)),
        size_(std::exchange(other.size_, 0U)),
        max_load_(std::exchange(other.max_load_, 0U)),
        hasher_(std::move(other.hasher_)),
        equal_(std::move(other.equal_)),
        extractor_(std::move(other.extractor_)) {}

  RobinHoodHashTable& operator=(RobinHoodHashTable&& other) noexcept {
    if (this == &other) {
      return *this;
    }
    ReleaseStorage();
    slots_ = std::exchange(other.slots_, nullptr);
    capacity_ = std::exchange(other.capacity_, 0U);
    size_ = std::exchange(other.size_, 0U);
    max_load_ = std::exchange(other.max_load_, 0U);
    hasher_ = std::move(other.hasher_);
    equal_ = std::move(other.equal_);
    extractor_ = std::move(other.extractor_);
    return *this;
  }

  ~RobinHoodHashTable() noexcept { ReleaseStorage(); }

  [[nodiscard]] constexpr std::size_t size() const noexcept { return size_; }

  [[nodiscard]] constexpr bool empty() const noexcept { return size_ == 0U; }

  [[nodiscard]] constexpr std::size_t capacity() const noexcept {
    return capacity_;
  }

  Status TryReserve(std::size_t expected_elements) noexcept {
    if (expected_elements <= max_load_) {
      return Status::Ok();
    }
    std::size_t target_cap = 0U;
    std::size_t target_load = 0U;
    if (!detail::ComputeRobinHoodCapacity(expected_elements, &target_cap,
                                          &target_load)) [[unlikely]] {
      return Status::OutOfMemory(
          "RobinHoodHashTable::TryReserve capacity overflows size_t");
    }
    if (target_cap <= capacity_) {
      return Status::Ok();
    }
    return RehashToCapacity(target_cap, target_load);
  }

  void Reserve(std::size_t expected_elements) {
    Status st = TryReserve(expected_elements);
    if (!st.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
  }

  void Clear() noexcept {
    if (slots_ == nullptr || size_ == 0U) {
      return;
    }
    for (std::size_t i = 0U; i < capacity_; ++i) {
      if (slots_[i].ptr != nullptr) {
        slots_[i] = Slot{};
      }
    }
    size_ = 0U;
  }

  [[nodiscard]] T* Find(const Key& key) const noexcept {
    if (size_ == 0U || slots_ == nullptr) {
      return nullptr;
    }
    const uint64_t mixed = detail::MixHash64(hasher_(key));
    const uint32_t tag = detail::ExtractHashTag(mixed);
    const std::size_t mask = capacity_ - 1U;
    std::size_t idx = static_cast<std::size_t>(mixed) & mask;
    uint32_t dist = 0U;

    while (true) {
      const Slot& s = slots_[idx];
      if (s.ptr == nullptr || dist > s.psl) {
        return nullptr;
      }
      if (s.hash_tag == tag && equal_(SlotKey(s), key)) {
        return static_cast<T*>(s.ptr);
      }
      idx = (idx + 1U) & mask;
      ++dist;
    }
  }

  [[nodiscard]] bool Contains(const Key& key) const noexcept {
    return Find(key) != nullptr;
  }

  Result<T*> TryInsertOrAssign(T* node) noexcept
    requires kEmbeddedKey
  {
    if (node == nullptr) [[unlikely]] {
      return Status::InvalidArgument(
          "RobinHoodHashTable::TryInsertOrAssign received null pointer");
    }
    return TryInsertImpl(extractor_(*node), node, /*overwrite=*/true);
  }

  T* InsertOrAssign(T* node)
    requires kEmbeddedKey
  {
    if (node == nullptr) [[unlikely]] {
      return nullptr;
    }
    Result<T*> res = TryInsertOrAssign(node);
    if (!res.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
    return res.value();
  }

  T* InsertOrAssign(const Key& key, T* node) {
    if (node == nullptr) [[unlikely]] {
      return nullptr;
    }
    Result<T*> res = TryInsertImpl(key, node, /*overwrite=*/true);
    if (!res.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
    return res.value();
  }

  Result<bool> TryInsertUnique(T* node) noexcept
    requires kEmbeddedKey
  {
    if (node == nullptr) [[unlikely]] {
      return Status::InvalidArgument(
          "RobinHoodHashTable::TryInsertUnique received null pointer");
    }
    Result<T*> res =
        TryInsertImpl(extractor_(*node), node, /*overwrite=*/false);
    if (!res.ok()) [[unlikely]] {
      return res.status();
    }
    return res.value() == nullptr;
  }

  bool InsertUnique(T* node)
    requires kEmbeddedKey
  {
    if (node == nullptr) [[unlikely]] {
      return false;
    }
    Result<bool> res = TryInsertUnique(node);
    if (!res.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
    return res.value();
  }

  bool InsertUnique(const Key& key, T* node) {
    if (node == nullptr) [[unlikely]] {
      return false;
    }
    Result<T*> res = TryInsertImpl(key, node, /*overwrite=*/false);
    if (!res.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
    return res.value() == nullptr;
  }

  T* Erase(const Key& key) noexcept {
    if (size_ == 0U || slots_ == nullptr) {
      return nullptr;
    }
    std::size_t found_idx = 0U;
    if (!FindSlotIndex(key, &found_idx)) {
      return nullptr;
    }
    T* const removed = static_cast<T*>(slots_[found_idx].ptr);
    CompactAfterErase(found_idx);
    --size_;
    return removed;
  }

  bool EraseNode(T* node) noexcept {
    if (node == nullptr || size_ == 0U || slots_ == nullptr) {
      return false;
    }
    if constexpr (kEmbeddedKey) {
      std::size_t found_idx = 0U;
      if (!FindSlotIndex(extractor_(*node), &found_idx)) {
        return false;
      }
      if (slots_[found_idx].ptr != node) {
        return false;
      }
      CompactAfterErase(found_idx);
      --size_;
      return true;
    } else {
      for (std::size_t i = 0U; i < capacity_; ++i) {
        if (slots_[i].ptr == node) {
          CompactAfterErase(i);
          --size_;
          return true;
        }
      }
      return false;
    }
  }

  [[nodiscard]] uint32_t max_psl() const noexcept {
    uint32_t peak = 0U;
    for (std::size_t i = 0U; i < capacity_; ++i) {
      if (slots_[i].ptr != nullptr && slots_[i].psl > peak) {
        peak = slots_[i].psl;
      }
    }
    return peak;
  }

  Status ValidateInvariants() const noexcept {
    if (slots_ == nullptr) {
      return (size_ == 0U && capacity_ == 0U)
                 ? Status::Ok()
                 : Status::Corruption(
                       "RobinHoodHashTable null slots with non-zero size");
    }
    if constexpr (kEmbeddedKey) {
      AETHER_RETURN_IF_ERROR(detail::ValidateRobinHoodPtrSlots(
          slots_, capacity_, size_, max_load_));
    }
    const std::size_t mask = capacity_ - 1U;
    std::size_t observed = 0U;
    for (std::size_t i = 0U; i < capacity_; ++i) {
      const Slot& s = slots_[i];
      if (s.ptr == nullptr) {
        continue;
      }
      ++observed;
      const uint64_t mixed = detail::MixHash64(hasher_(SlotKey(s)));
      const std::size_t ideal = static_cast<std::size_t>(mixed) & mask;
      const std::size_t expected_psl = (i - ideal) & mask;
      if (s.psl != static_cast<uint32_t>(expected_psl) ||
          s.hash_tag != detail::ExtractHashTag(mixed)) {
        return Status::Corruption(
            "RobinHoodHashTable PSL or hash_tag invariant violated");
      }
      if (s.psl > 0U) {
        const std::size_t prev_idx = (i + capacity_ - 1U) & mask;
        if (slots_[prev_idx].ptr == nullptr ||
            slots_[prev_idx].psl + 1U < s.psl) {
          return Status::Corruption(
              "RobinHoodHashTable PSL continuity invariant violated");
        }
      }
    }
    if (observed != size_) {
      return Status::Corruption("RobinHoodHashTable live slot count mismatch");
    }
    return Status::Ok();
  }

  void Swap(RobinHoodHashTable& other) noexcept {
    if (this == &other) {
      return;
    }
    std::swap(slots_, other.slots_);
    std::swap(capacity_, other.capacity_);
    std::swap(size_, other.size_);
    std::swap(max_load_, other.max_load_);
    std::swap(hasher_, other.hasher_);
    std::swap(equal_, other.equal_);
    std::swap(extractor_, other.extractor_);
  }

  [[nodiscard]] iterator begin() noexcept {
    return iterator(slots_, slots_ + capacity_);
  }

  [[nodiscard]] const_iterator begin() const noexcept {
    return const_iterator(slots_, slots_ + capacity_);
  }

  [[nodiscard]] const_iterator cbegin() const noexcept {
    return const_iterator(slots_, slots_ + capacity_);
  }

  [[nodiscard]] iterator end() noexcept {
    return iterator(slots_ + capacity_, slots_ + capacity_);
  }

  [[nodiscard]] const_iterator end() const noexcept {
    return const_iterator(slots_ + capacity_, slots_ + capacity_);
  }

  [[nodiscard]] const_iterator cend() const noexcept {
    return const_iterator(slots_ + capacity_, slots_ + capacity_);
  }

 private:
  [[nodiscard]] decltype(auto) SlotKey(const Slot& s) const noexcept {
    if constexpr (kEmbeddedKey) {
      return extractor_(*static_cast<const T*>(s.ptr));
    } else {
      return (s.key);
    }
  }

  [[nodiscard]] static Slot MakeSlot(const Key& key, T* node, uint32_t tag,
                                     uint32_t psl) {
    if constexpr (kEmbeddedKey) {
      (void)key;
      return Slot{.ptr = node, .hash_tag = tag, .psl = psl};
    } else {
      return Slot{.ptr = node, .hash_tag = tag, .psl = psl, .key = key};
    }
  }

  bool FindSlotIndex(const Key& key, std::size_t* out_idx) const noexcept {
    const uint64_t mixed = detail::MixHash64(hasher_(key));
    const uint32_t tag = detail::ExtractHashTag(mixed);
    const std::size_t mask = capacity_ - 1U;
    std::size_t idx = static_cast<std::size_t>(mixed) & mask;
    uint32_t dist = 0U;

    while (true) {
      const Slot& s = slots_[idx];
      if (s.ptr == nullptr || dist > s.psl) {
        return false;
      }
      if (s.hash_tag == tag && equal_(SlotKey(s), key)) {
        *out_idx = idx;
        return true;
      }
      idx = (idx + 1U) & mask;
      ++dist;
    }
  }

  void CompactAfterErase(std::size_t erase_idx) noexcept {
    const std::size_t mask = capacity_ - 1U;
    if constexpr (kEmbeddedKey) {
      detail::CompactRobinHoodPtrSlots(slots_, mask, erase_idx);
    } else {
      std::size_t hole = erase_idx;
      std::size_t next = (hole + 1U) & mask;
      while (slots_[next].ptr != nullptr && slots_[next].psl > 0U) {
        slots_[hole] = std::move(slots_[next]);
        --slots_[hole].psl;
        hole = next;
        next = (hole + 1U) & mask;
      }
      slots_[hole] = Slot{};
    }
  }

  Result<T*> TryInsertImpl(const Key& key, T* node, bool overwrite) noexcept {
    if (capacity_ == 0U) {
      AETHER_RETURN_IF_ERROR(TryReserve(1U));
    }

    uint64_t mixed = detail::MixHash64(hasher_(key));
    uint32_t tag = detail::ExtractHashTag(mixed);
    std::size_t mask = capacity_ - 1U;
    std::size_t idx = static_cast<std::size_t>(mixed) & mask;
    uint32_t dist = 0U;

    // Phase 1: Scan while probe distance <= occupant PSL to detect duplicates
    // BEFORE displacing any slot or growing capacity.
    while (slots_[idx].ptr != nullptr && dist <= slots_[idx].psl) {
      if (slots_[idx].hash_tag == tag && equal_(SlotKey(slots_[idx]), key)) {
        T* const existing = static_cast<T*>(slots_[idx].ptr);
        if (overwrite) {
          slots_[idx].ptr = node;
        }
        return existing;
      }
      idx = (idx + 1U) & mask;
      ++dist;
    }

    // Key is guaranteed absent. Grow if at max load factor, then recompute
    // insertion position in the resized table.
    if (size_ >= max_load_) {
      if (capacity_ > (std::numeric_limits<std::size_t>::max() >> 1U))
          [[unlikely]] {
        return Status::OutOfMemory("RobinHoodHashTable capacity overflow");
      }
      const std::size_t next_cap = capacity_ << 1U;
      const std::size_t next_load = (next_cap * 4U) / 5U;
      AETHER_RETURN_IF_ERROR(RehashToCapacity(next_cap, next_load));

      mask = capacity_ - 1U;
      idx = static_cast<std::size_t>(mixed) & mask;
      dist = 0U;
      while (slots_[idx].ptr != nullptr && dist <= slots_[idx].psl) {
        idx = (idx + 1U) & mask;
        ++dist;
      }
    }

    // Phase 2: Robin-Hood displacement loop minimizing PSL variance.
    try {
      Slot incoming = MakeSlot(key, node, tag, dist);
      while (slots_[idx].ptr != nullptr) {
        if (incoming.psl > slots_[idx].psl) {
          std::swap(incoming, slots_[idx]);
        }
        idx = (idx + 1U) & mask;
        ++incoming.psl;
      }
      slots_[idx] = std::move(incoming);
      ++size_;
      return static_cast<T*>(nullptr);
    } catch (...) {
      return Status::OutOfMemory(
          "RobinHoodHashTable key copy threw during insertion");
    }
  }

  Status RehashToCapacity(std::size_t new_cap,
                          std::size_t new_max_load) noexcept {
    Slot* new_slots = nullptr;
    if constexpr (kEmbeddedKey) {
      new_slots = static_cast<Slot*>(
          detail::AllocateCacheAlignedZeroed(new_cap, sizeof(Slot)));
      if (new_slots == nullptr) [[unlikely]] {
        return Status::OutOfMemory(
            "RobinHoodHashTable failed to allocate slot array");
      }
    } else {
      new_slots = new (std::nothrow) Slot[new_cap]{};
      if (new_slots == nullptr) [[unlikely]] {
        return Status::OutOfMemory(
            "RobinHoodHashTable failed to allocate explicit-key slot array");
      }
    }

    const std::size_t new_mask = new_cap - 1U;
    for (std::size_t i = 0U; i < capacity_; ++i) {
      if (slots_[i].ptr == nullptr) {
        continue;
      }
      Slot moving = std::move(slots_[i]);
      const uint64_t mixed = detail::MixHash64(hasher_(SlotKey(moving)));
      moving.hash_tag = detail::ExtractHashTag(mixed);
      moving.psl = 0U;
      std::size_t idx = static_cast<std::size_t>(mixed) & new_mask;

      while (new_slots[idx].ptr != nullptr) {
        if (moving.psl > new_slots[idx].psl) {
          std::swap(moving, new_slots[idx]);
        }
        idx = (idx + 1U) & new_mask;
        ++moving.psl;
      }
      new_slots[idx] = std::move(moving);
    }

    ReleaseSlotsBuffer(slots_);
    slots_ = new_slots;
    capacity_ = new_cap;
    max_load_ = new_max_load;
    return Status::Ok();
  }

  static void ReleaseSlotsBuffer(Slot* buf) noexcept {
    if (buf == nullptr) {
      return;
    }
    if constexpr (kEmbeddedKey) {
      detail::FreeCacheAligned(buf);
    } else {
      delete[] buf;
    }
  }

  void ReleaseStorage() noexcept {
    ReleaseSlotsBuffer(slots_);
    slots_ = nullptr;
    capacity_ = 0U;
    size_ = 0U;
    max_load_ = 0U;
  }

  Slot* slots_{nullptr};
  std::size_t capacity_{0U};
  std::size_t size_{0U};
  std::size_t max_load_{0U};
  [[no_unique_address]] Hash hasher_{};
  [[no_unique_address]] KeyEqual equal_{};
  [[no_unique_address]] KeyExtractor extractor_{};
};

template <typename T, typename KeyExtractor,
          typename Hash = std::hash<detail::ExtractedKeyT<T, KeyExtractor>>,
          typename KeyEqual =
              std::equal_to<detail::ExtractedKeyT<T, KeyExtractor>>,
          typename Tag = DefaultTag>
using IntrusiveHashTable =
    RobinHoodHashTable<detail::ExtractedKeyT<T, KeyExtractor>, T*, Hash,
                       KeyEqual, KeyExtractor>;

// ============================================================================
// IntrusiveHashHook<Tag> & IntrusiveChainedHashTable (Zero-Allocation Buckets)
// ============================================================================

template <typename T, typename KeyExtractor, typename Hash, typename KeyEqual,
          typename Tag>
class IntrusiveChainedHashTable;

template <typename Tag = DefaultTag>
class IntrusiveHashHook {
 public:
  constexpr IntrusiveHashHook() noexcept = default;

  IntrusiveHashHook(const IntrusiveHashHook&) = delete;
  IntrusiveHashHook& operator=(const IntrusiveHashHook&) = delete;
  IntrusiveHashHook(IntrusiveHashHook&&) = delete;
  IntrusiveHashHook& operator=(IntrusiveHashHook&&) = delete;

  ~IntrusiveHashHook() noexcept { assert(!IsLinked()); }

  [[nodiscard]] constexpr bool IsLinked() const noexcept {
    return prev_next_ != nullptr;
  }

 private:
  template <typename U, typename KE, typename H, typename EQ, typename UTag>
  friend class IntrusiveChainedHashTable;

  IntrusiveHashHook* next_{nullptr};
  IntrusiveHashHook** prev_next_{nullptr};
};

template <typename T, typename KeyExtractor,
          typename Hash = std::hash<detail::ExtractedKeyT<T, KeyExtractor>>,
          typename KeyEqual =
              std::equal_to<detail::ExtractedKeyT<T, KeyExtractor>>,
          typename Tag = DefaultTag>
class IntrusiveChainedHashTable final {
  static_assert(std::is_base_of_v<IntrusiveHashHook<Tag>, T>,
                "T must publicly inherit from IntrusiveHashHook<Tag>");

  using Hook = IntrusiveHashHook<Tag>;

 public:
  using key_type = detail::ExtractedKeyT<T, KeyExtractor>;
  using value_type = T;
  using hasher = Hash;
  using key_equal = KeyEqual;
  using key_extractor = KeyExtractor;

  template <bool kIsConst>
  class IteratorImpl final {
   public:
    using iterator_category = std::forward_iterator_tag;
    using value_type = T*;
    using difference_type = std::ptrdiff_t;
    using ElemPtr = std::conditional_t<kIsConst, const T*, T*>;
    using HookPtr = std::conditional_t<kIsConst, const Hook*, Hook*>;
    using BucketPtr =
        std::conditional_t<kIsConst, Hook* const*, Hook**>;

    constexpr IteratorImpl() noexcept = default;
    constexpr IteratorImpl(BucketPtr bucket_cur, BucketPtr bucket_end,
                           HookPtr node_cur) noexcept
        : bucket_cur_(bucket_cur),
          bucket_end_(bucket_end),
          node_cur_(node_cur) {
      if (node_cur_ == nullptr) {
        AdvanceToNextBucket();
      }
    }

    template <bool kOtherConst>
      requires(kIsConst && !kOtherConst)
    constexpr IteratorImpl(const IteratorImpl<kOtherConst>& other) noexcept
        : bucket_cur_(other.bucket_cur_),
          bucket_end_(other.bucket_end_),
          node_cur_(other.node_cur_) {}

    [[nodiscard]] constexpr ElemPtr operator*() const noexcept {
      return FromHook(node_cur_);
    }

    [[nodiscard]] constexpr ElemPtr operator->() const noexcept {
      return FromHook(node_cur_);
    }

    constexpr IteratorImpl& operator++() noexcept {
      node_cur_ = node_cur_->next_;
      if (node_cur_ == nullptr) {
        ++bucket_cur_;
        AdvanceToNextBucket();
      }
      return *this;
    }

    constexpr IteratorImpl operator++(int) noexcept {
      IteratorImpl copy(*this);
      ++(*this);
      return copy;
    }

    template <bool kOtherConst>
    [[nodiscard]] constexpr bool operator==(
        const IteratorImpl<kOtherConst>& rhs) const noexcept {
      return node_cur_ == rhs.node_cur_ && bucket_cur_ == rhs.bucket_cur_;
    }

   private:
    template <bool>
    friend class IteratorImpl;

    constexpr void AdvanceToNextBucket() noexcept {
      while (bucket_cur_ != bucket_end_ && *bucket_cur_ == nullptr) {
        ++bucket_cur_;
      }
      if (bucket_cur_ != bucket_end_) {
        node_cur_ = *bucket_cur_;
      }
    }

    BucketPtr bucket_cur_{nullptr};
    BucketPtr bucket_end_{nullptr};
    HookPtr node_cur_{nullptr};
  };

  using iterator = IteratorImpl<false>;
  using const_iterator = IteratorImpl<true>;

  explicit IntrusiveChainedHashTable(
      std::size_t initial_buckets = 64U, const Hash& hasher_fn = Hash{},
      const KeyEqual& equal_fn = KeyEqual{},
      const KeyExtractor& extractor_fn = KeyExtractor{})
      : buckets_(detail::NormalizeChainedBucketCount(initial_buckets), nullptr),
        hasher_(hasher_fn),
        equal_(equal_fn),
        extractor_(extractor_fn) {}

  IntrusiveChainedHashTable(const IntrusiveChainedHashTable&) = delete;
  IntrusiveChainedHashTable& operator=(const IntrusiveChainedHashTable&) =
      delete;

  IntrusiveChainedHashTable(IntrusiveChainedHashTable&& other) noexcept
      : buckets_(std::move(other.buckets_)),
        size_(std::exchange(other.size_, 0U)),
        hasher_(std::move(other.hasher_)),
        equal_(std::move(other.equal_)),
        extractor_(std::move(other.extractor_)) {}

  IntrusiveChainedHashTable& operator=(
      IntrusiveChainedHashTable&& other) noexcept {
    if (this == &other) {
      return *this;
    }
    Clear();
    buckets_ = std::move(other.buckets_);
    size_ = std::exchange(other.size_, 0U);
    hasher_ = std::move(other.hasher_);
    equal_ = std::move(other.equal_);
    extractor_ = std::move(other.extractor_);
    return *this;
  }

  ~IntrusiveChainedHashTable() noexcept { Clear(); }

  [[nodiscard]] std::size_t size() const noexcept { return size_; }

  [[nodiscard]] bool empty() const noexcept { return size_ == 0U; }

  [[nodiscard]] std::size_t capacity() const noexcept {
    return buckets_.size();
  }

  [[nodiscard]] T* Find(const key_type& key) const noexcept {
    if (size_ == 0U || buckets_.empty()) {
      return nullptr;
    }
    const std::size_t bucket_idx = BucketIndex(key);
    for (Hook* cur = buckets_[bucket_idx]; cur != nullptr; cur = cur->next_) {
      T* const candidate = FromHook(cur);
      if (equal_(extractor_(*candidate), key)) {
        return candidate;
      }
    }
    return nullptr;
  }

  [[nodiscard]] bool Contains(const key_type& key) const noexcept {
    return Find(key) != nullptr;
  }

  bool InsertUnique(T* node) noexcept {
    if (node == nullptr || buckets_.empty()) [[unlikely]] {
      return false;
    }
    Hook* const hook = ToHook(node);
    if (hook->IsLinked()) [[unlikely]] {
      return false;
    }
    const key_type& key = extractor_(*node);
    const std::size_t bucket_idx = BucketIndex(key);
    for (Hook* cur = buckets_[bucket_idx]; cur != nullptr; cur = cur->next_) {
      if (equal_(extractor_(*FromHook(cur)), key)) {
        return false;
      }
    }
    LinkAtHead(&buckets_[bucket_idx], hook);
    ++size_;
    return true;
  }

  T* InsertOrAssign(T* node) noexcept {
    if (node == nullptr || buckets_.empty()) [[unlikely]] {
      return nullptr;
    }
    Hook* const hook = ToHook(node);
    const key_type& key = extractor_(*node);
    const std::size_t bucket_idx = BucketIndex(key);

    for (Hook* cur = buckets_[bucket_idx]; cur != nullptr; cur = cur->next_) {
      T* const existing = FromHook(cur);
      if (equal_(extractor_(*existing), key)) {
        if (existing == node) {
          return existing;
        }
        if (hook->IsLinked()) [[unlikely]] {
          return nullptr;
        }
        hook->next_ = cur->next_;
        hook->prev_next_ = cur->prev_next_;
        *(cur->prev_next_) = hook;
        if (hook->next_ != nullptr) {
          hook->next_->prev_next_ = &hook->next_;
        }
        cur->next_ = nullptr;
        cur->prev_next_ = nullptr;
        return existing;
      }
    }

    if (hook->IsLinked()) [[unlikely]] {
      return nullptr;
    }
    LinkAtHead(&buckets_[bucket_idx], hook);
    ++size_;
    return nullptr;
  }

  T* Erase(const key_type& key) noexcept {
    if (size_ == 0U || buckets_.empty()) {
      return nullptr;
    }
    const std::size_t bucket_idx = BucketIndex(key);
    for (Hook* cur = buckets_[bucket_idx]; cur != nullptr; cur = cur->next_) {
      T* const candidate = FromHook(cur);
      if (equal_(extractor_(*candidate), key)) {
        UnlinkHook(cur);
        --size_;
        return candidate;
      }
    }
    return nullptr;
  }

  bool EraseNode(T* node) noexcept {
    if (node == nullptr || size_ == 0U) {
      return false;
    }
    Hook* const hook = ToHook(node);
    if (!hook->IsLinked()) {
      return false;
    }
    UnlinkHook(hook);
    --size_;
    return true;
  }

  Status TryReserve(std::size_t expected_elements) noexcept {
    const std::size_t target_buckets =
        detail::NormalizeChainedBucketCount(expected_elements);
    if (target_buckets <= buckets_.size()) {
      return Status::Ok();
    }
    std::vector<Hook*> fresh{};
    try {
      fresh.assign(target_buckets, nullptr);
    } catch (...) {
      return Status::OutOfMemory(
          "IntrusiveChainedHashTable::TryReserve allocation failed");
    }

    const std::size_t new_mask = target_buckets - 1U;
    for (Hook* head : buckets_) {
      Hook* cur = head;
      while (cur != nullptr) {
        Hook* const next = cur->next_;
        T* const elem = FromHook(cur);
        const std::size_t idx =
            static_cast<std::size_t>(
                detail::MixHash64(hasher_(extractor_(*elem)))) &
            new_mask;
        LinkAtHead(&fresh[idx], cur);
        cur = next;
      }
    }
    buckets_.swap(fresh);
    return Status::Ok();
  }

  void Reserve(std::size_t expected_elements) {
    Status st = TryReserve(expected_elements);
    if (!st.ok()) [[unlikely]] {
      throw std::bad_alloc();
    }
  }

  void Clear() noexcept {
    if (size_ == 0U) {
      return;
    }
    for (Hook*& head : buckets_) {
      Hook* cur = head;
      head = nullptr;
      while (cur != nullptr) {
        Hook* const next = cur->next_;
        cur->next_ = nullptr;
        cur->prev_next_ = nullptr;
        cur = next;
      }
    }
    size_ = 0U;
  }

  Status ValidateInvariants() const noexcept {
    if (!buckets_.empty() && !std::has_single_bit(buckets_.size())) {
      return Status::Corruption(
          "IntrusiveChainedHashTable bucket count is not a power of 2");
    }
    std::size_t observed = 0U;
    for (std::size_t b = 0U; b < buckets_.size(); ++b) {
      const Hook* const* expected_prev_next = &buckets_[b];
      for (const Hook* cur = buckets_[b]; cur != nullptr; cur = cur->next_) {
        if (cur->prev_next_ != expected_prev_next) {
          return Status::Corruption(
              "IntrusiveChainedHashTable broken prev_next backlink");
        }
        if (BucketIndex(extractor_(*FromHook(cur))) != b) {
          return Status::Corruption(
              "IntrusiveChainedHashTable element in wrong hash bucket");
        }
        expected_prev_next = &cur->next_;
        ++observed;
        if (observed > size_) {
          return Status::Corruption(
              "IntrusiveChainedHashTable cycle or size undercount");
        }
      }
    }
    if (observed != size_) {
      return Status::Corruption("IntrusiveChainedHashTable size mismatch");
    }
    return Status::Ok();
  }

  [[nodiscard]] iterator begin() noexcept {
    return iterator(buckets_.data(), buckets_.data() + buckets_.size(),
                    nullptr);
  }

  [[nodiscard]] const_iterator begin() const noexcept {
    return const_iterator(buckets_.data(), buckets_.data() + buckets_.size(),
                          nullptr);
  }

  [[nodiscard]] const_iterator cbegin() const noexcept {
    return const_iterator(buckets_.data(), buckets_.data() + buckets_.size(),
                          nullptr);
  }

  [[nodiscard]] iterator end() noexcept {
    return iterator(buckets_.data() + buckets_.size(),
                    buckets_.data() + buckets_.size(), nullptr);
  }

  [[nodiscard]] const_iterator end() const noexcept {
    return const_iterator(buckets_.data() + buckets_.size(),
                          buckets_.data() + buckets_.size(), nullptr);
  }

  [[nodiscard]] const_iterator cend() const noexcept {
    return const_iterator(buckets_.data() + buckets_.size(),
                          buckets_.data() + buckets_.size(), nullptr);
  }

 private:
  [[nodiscard]] static constexpr Hook* ToHook(T* node) noexcept {
    return static_cast<Hook*>(node);
  }

  [[nodiscard]] static constexpr T* FromHook(Hook* hook) noexcept {
    return static_cast<T*>(hook);
  }

  [[nodiscard]] static constexpr const T* FromHook(const Hook* hook) noexcept {
    return static_cast<const T*>(hook);
  }

  [[nodiscard]] std::size_t BucketIndex(const key_type& key) const noexcept {
    const uint64_t mixed = detail::MixHash64(hasher_(key));
    return static_cast<std::size_t>(mixed) & (buckets_.size() - 1U);
  }

  static constexpr void LinkAtHead(Hook** bucket_head, Hook* hook) noexcept {
    hook->next_ = *bucket_head;
    hook->prev_next_ = bucket_head;
    if (hook->next_ != nullptr) {
      hook->next_->prev_next_ = &hook->next_;
    }
    *bucket_head = hook;
  }

  static constexpr void UnlinkHook(Hook* hook) noexcept {
    *(hook->prev_next_) = hook->next_;
    if (hook->next_ != nullptr) {
      hook->next_->prev_next_ = hook->prev_next_;
    }
    hook->next_ = nullptr;
    hook->prev_next_ = nullptr;
  }

  std::vector<Hook*> buckets_{};
  std::size_t size_{0U};
  [[no_unique_address]] Hash hasher_{};
  [[no_unique_address]] KeyEqual equal_{};
  [[no_unique_address]] KeyExtractor extractor_{};
};

}  // namespace aether::common

namespace aether {

using common::AutoUnlinkHook;
using common::DefaultTag;
using common::IntrusiveChainedHashTable;
using common::IntrusiveHashHook;
using common::IntrusiveHashTable;
using common::IntrusiveList;
using common::IntrusiveListHook;
using common::RobinHoodHashTable;

}  // namespace aether
