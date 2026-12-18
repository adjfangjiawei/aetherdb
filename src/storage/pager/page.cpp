#include "aether/storage/pager/page.h"

#include <array>
#include <cassert>
#include <charconv>
#include <cstring>
#include <initializer_list>
#include <string_view>
#include <system_error>
#include <utility>

#include "aether/common/crc32c.h"
#include "aether/common/slice.h"

namespace aether::pager {
namespace {

constexpr std::size_t kProtectedOffset = offsetof(PageHeader, space_id);
constexpr std::size_t kProtectedBytes = kPageSize - kProtectedOffset;
constexpr std::size_t kPayloadBytes = kPageSize - kPageHeaderSize;
static_assert(kProtectedOffset == sizeof(PageHeader::checksum) && kProtectedBytes == 8188U);
static_assert(wal::kInvalidLSN == 0U);

[[nodiscard]] constexpr bool InitializedType(uint16_t ordinal) noexcept {
  return ordinal >= static_cast<uint16_t>(PageType::kFileHeader) &&
         ordinal <= static_cast<uint16_t>(PageType::kTempRun);
}

struct Field final {
  std::string_view name;
  uint64_t value;
};

// Numeric diagnostics are built only on failure. Never expose page contents
// or replace the original status if its extra context cannot be represented.
[[nodiscard]] Status Describe(Status cause, std::initializer_list<Field> fields) noexcept {
  char text[256];
  char* next = text;
  char* const limit = text + sizeof(text);
  for (const auto& field : fields) {
    if (next != text) {
      if (next == limit) {
        return cause;
      }
      *next++ = ' ';
    }
    if (field.name.size() >= static_cast<std::size_t>(limit - next)) {
      return cause;
    }
    std::memcpy(next, field.name.data(), field.name.size());
    next += field.name.size();
    *next++ = '=';
    const auto result = std::to_chars(next, limit, field.value);
    if (result.ec != std::errc{}) {
      return cause;
    }
    next = result.ptr;
  }
  return std::move(cause).WithContext(
      std::string_view(text, static_cast<std::size_t>(next - text)));
}

[[nodiscard]] Status InvalidIdentity(PageId id) noexcept {
  return Describe(Status::InvalidArgument("page address contains a reserved component"),
                  {{"space_id", GetSpaceId(id)}, {"page_no", GetPageNo(id)}});
}

[[nodiscard]] uint32_t ImageChecksum(const uint8_t* data) noexcept {
  return common::Crc32c::Compute(data + kProtectedOffset, kProtectedBytes);
}

enum class ZeroPolicy : uint8_t { kRequireInitialized, kClassify };

[[nodiscard]] Result<PageImageState> InspectImage(std::span<const uint8_t> image,
                                                  PageId expected_id,
                                                  ZeroPolicy policy) noexcept {
  if (image.size() != kPageSize || image.data() == nullptr) {
    return Describe(Status::InvalidArgument("expected one complete physical page"),
                    {{"expected_bytes", kPageSize}, {"actual_bytes", image.size()}});
  }
  if (!IsValidPageId(expected_id)) {
    return InvalidIdentity(expected_id);
  }

  const auto* data = image.data();
  const uint32_t stored = endian::LoadLE32(data + offsetof(PageHeader, checksum));
  if (policy == ZeroPolicy::kClassify && stored == 0U) {
    // The checksum word is already known to be zero. A legitimate CRC can
    // also be zero, so only an entirely empty extent takes this branch.
    alignas(64) static constexpr std::array<uint8_t, kProtectedBytes> zeros{};
    if (std::memcmp(data + kProtectedOffset, zeros.data(), zeros.size()) == 0) {
      return PageImageState::kAllZero;
    }
  }

  // External input may be unaligned. Check the CRC before interpreting any
  // routing or layout fields so bit damage takes precedence over misdirection.
  const uint32_t computed = ImageChecksum(data);
  if (stored != computed) {
    return Describe(Status::ChecksumMismatch("page CRC32C mismatch"),
                    {{"expected_space", GetSpaceId(expected_id)},
                     {"expected_page", GetPageNo(expected_id)},
                     {"stored_crc32c", stored}, {"computed_crc32c", computed}});
  }

  const SpaceId space = endian::LoadLE32(data + offsetof(PageHeader, space_id));
  const PageNo page = endian::LoadLE32(data + offsetof(PageHeader, page_no));
  if (MakePageId(space, page) != expected_id) {
    return Describe(Status::Corruption("page image belongs to a different physical address"),
                    {{"expected_space", GetSpaceId(expected_id)},
                     {"expected_page", GetPageNo(expected_id)},
                     {"actual_space", space}, {"actual_page", page}});
  }

  const uint16_t type = endian::LoadLE16(data + offsetof(PageHeader, page_type));
  if (!InitializedType(type)) {
    return Describe(Status::Corruption("invalid initialized page type"),
                    {{"page_id", expected_id}, {"page_type", type}});
  }

  // A type without a slot directory may leave the boundary unused. Further
  // subheader, slot and fragment relationships belong to the type's decoder.
  const uint16_t offset = endian::LoadLE16(data + offsetof(PageHeader, free_space_offset));
  if (offset != 0U && (offset < kPageHeaderSize || offset > kPageSize)) {
    return Describe(Status::Corruption("free-space offset outside page payload"),
                    {{"page_id", expected_id}, {"free_space_offset", offset},
                     {"minimum", kPageHeaderSize}, {"maximum", kPageSize}});
  }
  const uint16_t fragmented =
      endian::LoadLE16(data + offsetof(PageHeader, fragmented_free_bytes));
  if (fragmented > kPayloadBytes) {
    return Describe(Status::Corruption("fragmented free space exceeds page payload"),
                    {{"page_id", expected_id}, {"fragmented_free_bytes", fragmented},
                     {"maximum", kPayloadBytes}});
  }
  const uint16_t reserved = endian::LoadLE16(data + offsetof(PageHeader, reserved));
  if (reserved != 0U) {
    return Describe(Status::Corruption("nonzero reserved page header field"),
                    {{"page_id", expected_id}, {"reserved", reserved}});
  }
  return PageImageState::kInitialized;
}

}  // namespace

PageLatch::~PageLatch() noexcept {
  assert(state_.load(std::memory_order_relaxed) == 0U);
  assert(next_writer_.load(std::memory_order_relaxed) ==
         serving_writer_.load(std::memory_order_relaxed));
}

bool PageLatch::TryRLatch() noexcept {
  uint32_t observed = state_.load(std::memory_order_relaxed);
  return CanRead(observed) &&
         state_.compare_exchange_strong(observed, observed + 1U,
                                        std::memory_order_acquire,
                                        std::memory_order_relaxed);
}

void PageLatch::RLatch() noexcept {
  uint32_t observed = state_.load(std::memory_order_relaxed);
  for (;;) {
    if (CanRead(observed)) [[likely]] {
      if (state_.compare_exchange_weak(observed, observed + 1U,
                                       std::memory_order_acquire,
                                       std::memory_order_relaxed)) {
        return;
      }
      // A competing reader may have left us eligible. Intermediate shared
      // releases need not notify, so always retry that predicate before parking.
      continue;
    }
    state_.wait(observed, std::memory_order_relaxed);
    observed = state_.load(std::memory_order_relaxed);
  }
}

void PageLatch::RUnlatch() noexcept {
  const uint32_t old = state_.fetch_sub(1U, std::memory_order_release);
  const uint32_t readers = old & kReaders;
  assert(readers != 0U && (old & kExclusive) == 0U);
  if (old == (kPending | 1U) || readers == kReaders) [[unlikely]] {
    // Readers and the serving writer park on the same word. Waking just one
    // could leave the eligible writer asleep behind an ineligible reader.
    state_.notify_all();
  }
}

bool PageLatch::TryWLatch() noexcept {
  uint32_t idle = 0U;
  return state_.compare_exchange_strong(idle, kExclusive,
                                        std::memory_order_acquire,
                                        std::memory_order_relaxed);
}

void PageLatch::WLatch() noexcept {
  if (!TryWLatch()) [[unlikely]] {
    QueueWriter();
  }
}

void PageLatch::QueueWriter() noexcept {
  const uint64_t ticket = next_writer_.fetch_add(1U, std::memory_order_relaxed);
  // Even a writer finding the gate closed must publish its ticket via this
  // RMW. The serving writer acquires that publication when consuming the gate.
  state_.fetch_or(kPending, std::memory_order_acq_rel);

  uint64_t serving = serving_writer_.load(std::memory_order_acquire);
  while (serving != ticket) {
    serving_writer_.wait(serving, std::memory_order_relaxed);
    serving = serving_writer_.load(std::memory_order_acquire);
  }

  // Only the serving ticket can consume a gate with no holders. Each failed
  // strong CAS supplies the exact blocked state to pass to wait.
  uint32_t observed = kPending;
  while (!state_.compare_exchange_strong(observed, kExclusive,
                                         std::memory_order_acq_rel,
                                         std::memory_order_relaxed)) {
    assert((observed & kPending) != 0U);
    state_.wait(observed, std::memory_order_relaxed);
    observed = kPending;
  }

  // While X excludes readers, restore demand published before our CAS.
  // Later publications set P on X themselves. Equality works across unsigned
  // ticket wrap with fewer than 2^64 simultaneous outstanding writers.
  const uint64_t successor = ticket + 1U;
  if (next_writer_.load(std::memory_order_acquire) != successor) {
    state_.fetch_or(kPending, std::memory_order_acq_rel);
  }
  serving_writer_.store(successor, std::memory_order_release);
  serving_writer_.notify_all();
}

void PageLatch::WUnlatch() noexcept {
  assert((state_.load(std::memory_order_relaxed) & ~kPending) == kExclusive);
  state_.fetch_and(~kExclusive, std::memory_order_release);
  state_.notify_all();
}

bool PageLatch::TryUpgradeLatch() noexcept {
  uint32_t observed = 1U;
  if (state_.compare_exchange_strong(observed, kExclusive,
                                      std::memory_order_acq_rel,
                                      std::memory_order_relaxed)) {
    return true;
  }
  // Once P is set, the serving writer cannot consume it while we retain
  // this read hold. Both failures leave the caller's reader reference intact.
  return observed == (kPending | 1U) &&
         state_.compare_exchange_strong(observed, kPending | kExclusive,
                                        std::memory_order_acq_rel,
                                        std::memory_order_relaxed);
}

void PageLatch::DowngradeLatch() noexcept {
  assert((state_.load(std::memory_order_relaxed) & ~kPending) == kExclusive);
  // X -> 1 and P|X -> P|1 in a single modification, with no idle interval.
  state_.fetch_sub(kExclusive - 1U, std::memory_order_acq_rel);
  state_.notify_all();
}

Page::Page() noexcept {
  // data_ provides aligned unsigned-char storage. Establish the typed header
  // once and keep its lifetime through image replacement and frame recycling.
  ::new (static_cast<void*>(data_)) PageHeader{};
}

Page::~Page() noexcept {
  assert(pin_count_ == 0U);
}

void Page::ResetMemory() noexcept {
  // The mapping owner must discharge the original generation's obligations.
  // Never discard outstanding pins or erase its first dirty LSN.
  if (pin_count_ != 0U || is_dirty_ || rec_lsn_ != wal::kInvalidLSN) [[unlikely]] {
    assert(pin_count_ == 0U && !is_dirty_ && rec_lsn_ == wal::kInvalidLSN);
    return;
  }
  *Header() = PageHeader{};
  std::memset(Payload(), 0, kPayloadBytes);
  page_id_ = kInvalidPageId;
  pin_count_ = 0U;
  is_dirty_ = false;
  rec_lsn_ = wal::kInvalidLSN;
}

Status Page::InitHeader(PageId id, PageType type) noexcept {
  if (!IsValidPageId(id)) [[unlikely]] {
    return InvalidIdentity(id);
  }
  const auto ordinal = static_cast<uint16_t>(type);
  if (!InitializedType(ordinal)) [[unlikely]] {
    return Describe(Status::InvalidArgument("cannot initialize an unsupported page type"),
                    {{"page_id", id}, {"page_type", ordinal}});
  }
  // A private allocation can already have one reservation pin. Changing a
  // cached mapping requires the owner to detach and reset the old frame first.
  if ((page_id_ != kInvalidPageId && page_id_ != id) || pin_count_ > 1U ||
      is_dirty_ || rec_lsn_ != wal::kInvalidLSN) [[unlikely]] {
    return Describe(Status::Busy("page frame still has a conflicting mapping or obligation"),
                    {{"requested_page_id", id}, {"cached_page_id", page_id_},
                     {"pin_count", pin_count_}, {"dirty", is_dirty_}, {"rec_lsn", rec_lsn_}});
  }

  PageHeader initial{};
  initial.space_id = GetSpaceId(id);
  initial.page_no = GetPageNo(id);
  initial.page_type = ordinal;
  initial.free_space_offset = static_cast<uint16_t>(kPageSize);
  *Header() = initial;
  std::memset(Payload(), 0, kPayloadBytes);
  page_id_ = id;
  return Status::Ok();
}

void Page::SealChecksum() noexcept {
  Header()->checksum = ImageChecksum(data_);
}

Status Page::VerifyChecksum(const uint8_t* raw_page, PageId expected_id) noexcept {
  if (raw_page == nullptr) [[unlikely]] {
    return Status::InvalidArgument("cannot verify a null page image");
  }
  return InspectImage(std::span<const uint8_t>(raw_page, kPageSize), expected_id,
                      ZeroPolicy::kRequireInitialized).status();
}

Result<PageImageState> Page::ClassifyImage(std::span<const uint8_t> image,
                                           PageId expected_id) noexcept {
  return InspectImage(image, expected_id, ZeroPolicy::kClassify);
}

}  // namespace aether::pager
