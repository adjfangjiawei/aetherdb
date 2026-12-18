#if !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "aether/common/intrusive_containers.h"

#include <stdlib.h>

#include <algorithm>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>

namespace aether::common::detail {

namespace {

constexpr std::size_t kMinRobinHoodCapacity = 16U;
constexpr std::size_t kMinChainedBuckets = 16U;
constexpr std::size_t kCacheLineAlignment = 64U;

}  // namespace

uint64_t MixHash64(std::size_t raw_hash) noexcept {
  uint64_t z = static_cast<uint64_t>(raw_hash) + 0x9E3779B97F4A7C15ULL;
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31U);
}

bool ComputeRobinHoodCapacity(std::size_t requested_elements,
                              std::size_t* out_capacity,
                              std::size_t* out_max_load) noexcept {
  if (requested_elements == 0U) {
    *out_capacity = kMinRobinHoodCapacity;
    *out_max_load = (kMinRobinHoodCapacity * 4U) / 5U;
    return true;
  }

  constexpr std::size_t kMaxPowerOfTwo =
      (std::numeric_limits<std::size_t>::max() >> 1U) + 1U;
  if (requested_elements > ((kMaxPowerOfTwo / 5U) * 4U)) [[unlikely]] {
    return false;
  }

  // Minimum capacity C >= ceil(requested_elements * 5 / 4), rounded to pow2.
  const std::size_t q = requested_elements / 4U;
  const std::size_t r = requested_elements % 4U;
  const std::size_t min_needed =
      (q * 5U) + ((r * 5U + 3U) / 4U);

  if (min_needed > kMaxPowerOfTwo) [[unlikely]] {
    return false;
  }

  const std::size_t cap = std::max<std::size_t>(
      kMinRobinHoodCapacity, std::bit_ceil(min_needed));
  *out_capacity = cap;
  *out_max_load = (cap / 5U) * 4U + ((cap % 5U) * 4U) / 5U;
  return true;
}

std::size_t NormalizeChainedBucketCount(
    std::size_t requested_buckets) noexcept {
  if (requested_buckets <= kMinChainedBuckets) {
    return kMinChainedBuckets;
  }
  constexpr std::size_t kMaxSafeBuckets = std::size_t{1U} << 30U;
  if (requested_buckets >= kMaxSafeBuckets) {
    return kMaxSafeBuckets;
  }
  return std::bit_ceil(requested_buckets);
}

void* AllocateCacheAlignedZeroed(std::size_t count,
                                 std::size_t elem_size) noexcept {
  if (count == 0U || elem_size == 0U) [[unlikely]] {
    return nullptr;
  }
  if (count > (std::numeric_limits<std::size_t>::max() / elem_size))
      [[unlikely]] {
    return nullptr;
  }
  const std::size_t total_bytes = count * elem_size;
  void* raw_mem = nullptr;
  const int rc = ::posix_memalign(&raw_mem, kCacheLineAlignment, total_bytes);
  if (rc != 0 || raw_mem == nullptr) [[unlikely]] {
    return nullptr;
  }
  std::memset(raw_mem, 0, total_bytes);
  return raw_mem;
}

void FreeCacheAligned(void* ptr) noexcept {
  std::free(ptr);
}

void CompactRobinHoodPtrSlots(RobinHoodPtrSlot* slots,
                              std::size_t capacity_mask,
                              std::size_t erase_idx) noexcept {
  std::size_t hole = erase_idx;
  std::size_t next = (hole + 1U) & capacity_mask;
  while (slots[next].ptr != nullptr && slots[next].psl > 0U) {
    slots[hole] = slots[next];
    --slots[hole].psl;
    hole = next;
    next = (hole + 1U) & capacity_mask;
  }
  slots[hole] = RobinHoodPtrSlot{};
}

Status ValidateRobinHoodPtrSlots(const RobinHoodPtrSlot* slots,
                                 std::size_t capacity,
                                 std::size_t expected_size,
                                 std::size_t max_load) noexcept {
  if (slots == nullptr) {
    return (capacity == 0U && expected_size == 0U)
               ? Status::Ok()
               : Status::Corruption(
                     "RobinHoodPtrSlot array is null with non-zero metadata");
  }
  if (!std::has_single_bit(capacity)) {
    return Status::Corruption(
        "RobinHoodHashTable capacity is not a power of 2");
  }
  if (expected_size > max_load || max_load >= capacity) {
    return Status::Corruption(
        "RobinHoodHashTable load factor exceeds configured bound");
  }

  std::size_t live = 0U;
  for (std::size_t i = 0U; i < capacity; ++i) {
    if (slots[i].ptr != nullptr) {
      ++live;
      if (slots[i].psl >= capacity) {
        return Status::Corruption(
            "RobinHoodHashTable PSL exceeds table capacity");
      }
    } else if (slots[i].psl != 0U || slots[i].hash_tag != 0U) {
      return Status::Corruption(
          "RobinHoodHashTable empty slot retains stale PSL/hash_tag metadata");
    }
  }
  if (live != expected_size) {
    return Status::Corruption(
        "RobinHoodHashTable occupied slot count mismatches size_");
  }
  return Status::Ok();
}

}  // namespace aether::common::detail
