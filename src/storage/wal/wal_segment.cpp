#include "aether/storage/wal/wal_segment.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <initializer_list>
#include <new>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include "aether/common/crc32c.h"

namespace aether::wal {
namespace {

using common::AlignedBuffer;
using common::ByteBuffer;
using common::Crc32c;
using common::FaultInjector;
using common::ReadWriteFile;
using common::Slice;
using detail::WalScanStorage;
namespace le = common::endian;

constexpr uint64_t kMaxFileOffset = std::numeric_limits<int64_t>::max();
constexpr std::size_t kMaxRecordBytes =
    kWalRecordFixedPrefixSize + kMaxWalRecordPayloadBytes;
constexpr std::size_t kRetainedScratchBytes = 64U * 1024U;
static_assert(std::numeric_limits<std::size_t>::digits <= 64);
static_assert(std::atomic<uint64_t>::is_always_lock_free);

namespace header {
constexpr std::array<uint8_t, 8> kMagic{'A', 'E', 'T', 'H', 'W', 'A', 'L', '1'};
constexpr std::size_t kVersion = kMagic.size();
constexpr std::size_t kFlags = kVersion + sizeof(uint32_t);
constexpr std::size_t kSequence = kFlags + sizeof(uint32_t);
constexpr std::size_t kBase = kSequence + sizeof(uint64_t);
constexpr std::size_t kCapacity = kBase + sizeof(LSN);
constexpr std::size_t kChecksum = kCapacity + sizeof(uint64_t);
constexpr std::size_t kReserved = kChecksum + sizeof(uint32_t);
static_assert(kVersion == 8U && kFlags == 12U && kSequence == 16U &&
              kBase == 24U && kCapacity == 32U && kChecksum == 40U &&
              kReserved == 44U && kReserved < kWalBlockSize);
}  // namespace header

namespace fragment {
constexpr std::size_t kChecksum = 0U;
constexpr std::size_t kLength = kChecksum + sizeof(uint32_t);
constexpr std::size_t kType = kLength + sizeof(uint16_t);
constexpr std::size_t kFlags = kType + sizeof(uint8_t);
constexpr std::size_t kPayload = kFlags + sizeof(uint8_t);
static_assert(kLength == 4U && kType == 6U && kFlags == 7U &&
              kPayload == kWalFragmentHeaderSize);

[[nodiscard]] uint32_t Checksum(const uint8_t* p, std::size_t length) noexcept {
  // Neither the stored CRC nor the LE16 length is included in this checksum.
  return Crc32c::Compute(p + kType, kPayload - kType + length);
}

void Store(uint8_t* p, WalFragmentType type, uint8_t flags, Slice body) noexcept {
  le::StoreLE16(p + kLength, static_cast<uint16_t>(body.size()));
  p[kType] = static_cast<uint8_t>(type);
  p[kFlags] = flags;
  if (!body.empty()) {
    std::memcpy(p + kPayload, body.data(), body.size());
  }
  le::StoreLE32(p + kChecksum, Checksum(p, body.size()));
}
}  // namespace fragment

// Diagnostics include structural metadata only. Do not format a WAL payload,
// and do not allocate a temporary string proportional to a damaged field.
struct Field final {
  std::string_view name;
  uint64_t value;
};

[[nodiscard]] Status Describe(Status error,
                              std::initializer_list<Field> fields) noexcept {
  char buffer[320];
  char* p = buffer;
  char* const end = buffer + sizeof(buffer);
  for (const auto& field : fields) {
    if (p != buffer) {
      if (p == end) {
        return error;
      }
      *p++ = ' ';
    }
    if (field.name.size() >= static_cast<std::size_t>(end - p)) {
      return error;
    }
    std::memcpy(p, field.name.data(), field.name.size());
    p += field.name.size();
    *p++ = '=';
    const auto converted = std::to_chars(p, end, field.value);
    if (converted.ec != std::errc{}) {
      return error;
    }
    p = converted.ptr;
  }
  return std::move(error).WithContext(
      std::string_view(buffer, static_cast<std::size_t>(p - buffer)));
}

template <typename Operation>
[[nodiscard]] auto WithAllocationErrors(Operation&& operation)
    -> decltype(operation()) {
  try {
    return operation();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("WAL segment allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("WAL segment exceeds host storage limits");
  }
}

class Admission final {
 public:
  explicit Admission(std::atomic_flag& gate) noexcept
      : gate_(gate), acquired_(!gate.test_and_set(std::memory_order_acquire)) {}
  Admission(const Admission&) = delete;
  Admission& operator=(const Admission&) = delete;
  ~Admission() noexcept {
    if (acquired_) {
      gate_.clear(std::memory_order_release);
    }
  }

  [[nodiscard]] bool acquired() const noexcept { return acquired_; }

 private:
  std::atomic_flag& gate_;
  const bool acquired_;
};

class ScratchUse final {
 public:
  explicit ScratchUse(ByteBuffer& bytes) noexcept : bytes_(bytes) {
    bytes_.Clear();
  }
  ScratchUse(const ScratchUse&) = delete;
  ScratchUse& operator=(const ScratchUse&) = delete;
  ~ScratchUse() noexcept {
    if (bytes_.capacity() > kRetainedScratchBytes) {
      bytes_.Reset();
    } else {
      bytes_.Clear();
    }
  }

 private:
  ByteBuffer& bytes_;
};

class ProvisionalLsn final {
 public:
  ProvisionalLsn(LSN& slot, LSN assigned) noexcept
      : slot_(slot), saved_(std::exchange(slot, assigned)) {}
  ProvisionalLsn(const ProvisionalLsn&) = delete;
  ProvisionalLsn& operator=(const ProvisionalLsn&) = delete;
  ~ProvisionalLsn() noexcept {
    if (!committed_) {
      slot_ = saved_;
    }
  }

  void Commit() noexcept { committed_ = true; }

 private:
  LSN& slot_;
  const LSN saved_;
  bool committed_{false};
};

[[nodiscard]] constexpr uint64_t BlockBase(uint64_t offset) noexcept {
  return offset - offset % kWalBlockSize;
}

[[nodiscard]] constexpr std::size_t InBlock(uint64_t offset) noexcept {
  return static_cast<std::size_t>(offset % kWalBlockSize);
}

[[nodiscard]] bool AllZero(Slice part) noexcept {
  static constexpr std::array<uint8_t, kWalBlockSize> zeros{};
  return part.empty() || (part.size() <= zeros.size() &&
                          std::memcmp(part.data(), zeros.data(), part.size()) == 0);
}

[[nodiscard]] Status CheckGeometry(const WalSegmentHeader& h, bool persisted) noexcept {
  if (h.segment_capacity < 2U * kWalBlockSize ||
      InBlock(h.segment_capacity) != 0U) {
    return Describe(Status(persisted ? ErrorCode::kCorruption
                                     : ErrorCode::kInvalidArgument,
                           "WAL segment needs a header and whole data blocks"),
                    {{"capacity", h.segment_capacity}, {"block_size", kWalBlockSize}});
  }
  if (h.segment_capacity > kMaxFileOffset ||
      h.base_lsn > std::numeric_limits<LSN>::max() - h.segment_capacity) {
    return Describe(Status(persisted ? ErrorCode::kCorruption : ErrorCode::kOutOfRange,
                           "WAL segment file or LSN range is not representable"),
                    {{"base_lsn", h.base_lsn}, {"capacity", h.segment_capacity}});
  }
  return Status::Ok();
}

struct Placement final {
  uint64_t start;
  uint64_t end;
  LSN lsn;
  std::size_t padding;
  std::size_t first_capacity;
  std::size_t continuations;
};

// Debit the available physical budget before computing any endpoint. An
// unaligned start with exactly one payload byte available is legal, so even
// the M26 fixed prefix can cross a physical boundary.
[[nodiscard]] std::optional<Placement> Plan(const WalSegmentHeader& h,
                                             uint64_t cursor,
                                             std::size_t length) noexcept {
  if (length < kWalRecordFixedPrefixSize || length > kMaxRecordBytes ||
      cursor < kWalBlockSize || cursor >= h.segment_capacity) {
    return std::nullopt;
  }
  const std::size_t tail = kWalBlockSize - InBlock(cursor);
  const std::size_t padding = tail <= kWalFragmentHeaderSize ? tail : 0U;
  uint64_t budget = h.segment_capacity - cursor;
  if (padding > budget) {
    return std::nullopt;
  }
  budget -= padding;
  const uint64_t start = cursor + padding;
  if (budget < kWalFragmentHeaderSize ||
      length > budget - kWalFragmentHeaderSize) {
    return std::nullopt;
  }
  budget -= kWalFragmentHeaderSize + length;
  const std::size_t first = kMaxWalFragmentPayloadBytes - InBlock(start);
  const std::size_t rest = length > first ? length - first : 0U;
  const std::size_t extra =
      rest / kMaxWalFragmentPayloadBytes +
      static_cast<std::size_t>(rest % kMaxWalFragmentPayloadBytes != 0U);
  if (extra > budget / kWalFragmentHeaderSize) {
    return std::nullopt;
  }
  budget -= extra * kWalFragmentHeaderSize;
  return Placement{start, h.segment_capacity - budget, h.base_lsn + start,
                   padding, first, extra};
}

void StoreHeader(const WalSegmentHeader& h, AlignedBuffer& block) noexcept {
  block.Zero();
  auto* p = block.data();
  std::memcpy(p, header::kMagic.data(), header::kMagic.size());
  le::StoreLE32(p + header::kVersion, h.version);
  le::StoreLE32(p + header::kFlags, h.flags);
  le::StoreLE64(p + header::kSequence, h.segment_seq);
  le::StoreLE64(p + header::kBase, h.base_lsn);
  le::StoreLE64(p + header::kCapacity, h.segment_capacity);
  le::StoreLE32(p + header::kChecksum, Crc32c::Compute(p, header::kChecksum));
}

// Only the initialized extent of a successful read becomes resident. An EOF
// shorter than the file-size snapshot is not evidence of a zero suffix.
template <typename File>
[[nodiscard]] Status LoadBlock(const File& file, WalScanStorage& storage,
                               uint64_t base) {
  if (storage.block_base == base) {
    return Status::Ok();
  }
  storage.block_base = WalScanStorage::kInvalidBlock;
  storage.initialized = 0U;
  if (base >= storage.file_size || InBlock(base) != 0U) [[unlikely]] {
    return Describe(Status::Corruption("WAL block outside scan extent"),
                    {{"block", base}, {"size", storage.file_size}});
  }
  const auto count = static_cast<std::size_t>(
      std::min<uint64_t>(kWalBlockSize, storage.file_size - base));
  auto result = file.PRead(base, storage.block.data(), count);
  if (!result.ok()) [[unlikely]] {
    return Describe(std::move(result).status().WithContext("reading WAL block"),
                    {{"block", base}, {"requested", count}});
  }
  if (*result != count) [[unlikely]] {
    return Describe(Status::IoError("WAL file shortened during scan"),
                    {{"block", base}, {"requested", count}, {"received", *result}});
  }
  storage.initialized = count;
  storage.block_base = base;
  return Status::Ok();
}

template <typename File>
[[nodiscard]] Result<WalSegmentHeader> ReadHeader(const File& file,
                                                 WalScanStorage& storage) {
  AETHER_ASSIGN_OR_RETURN(storage.file_size, file.FileSize());
  if (storage.file_size < kWalBlockSize) {
    return Describe(Status::Corruption("Truncated WAL segment header block"),
                    {{"size", storage.file_size}, {"required", kWalBlockSize}});
  }
  AETHER_RETURN_IF_ERROR(LoadBlock(file, storage, 0ULL));
  const auto* p = storage.block.data();
  const uint32_t stored = le::LoadLE32(p + header::kChecksum);
  const uint32_t computed = Crc32c::Compute(p, header::kChecksum);
  if (stored != computed) [[unlikely]] {
    return Describe(Status::ChecksumMismatch("WAL segment header CRC32C mismatch"),
                    {{"stored", stored}, {"computed", computed}});
  }
  if (!AllZero(Slice(p + header::kReserved, kWalBlockSize - header::kReserved))) {
    return Status::ChecksumMismatch("WAL segment reserved header bytes are not zero");
  }
  if (std::memcmp(p, header::kMagic.data(), header::kMagic.size()) != 0) {
    return Status::Corruption("Invalid AETHWAL1 segment magic");
  }
  WalSegmentHeader h;
  h.version = le::LoadLE32(p + header::kVersion);
  h.flags = le::LoadLE32(p + header::kFlags);
  h.segment_seq = le::LoadLE64(p + header::kSequence);
  h.base_lsn = le::LoadLE64(p + header::kBase);
  h.segment_capacity = le::LoadLE64(p + header::kCapacity);
  if (h.version != kWalSegmentHeaderVersion ||
      (h.flags & ~kSegmentFlagClosed) != 0U) {
    return Describe(Status::Corruption("Unsupported WAL segment version or flags"),
                    {{"version", h.version}, {"flags", h.flags}});
  }
  AETHER_RETURN_IF_ERROR(CheckGeometry(h, true));
  if (storage.file_size > h.segment_capacity) {
    return Describe(Status::Corruption("WAL file exceeds declared segment capacity"),
                    {{"size", storage.file_size}, {"capacity", h.segment_capacity}});
  }
  return h;
}

[[nodiscard]] FaultInjector* SelectInjector(common::FileSystem& fs,
                                            FaultInjector* supplied) noexcept {
  return supplied != nullptr ? supplied : fs.options().fault_injector;
}

// One selection per physical image. S1 owns syscall retries, including short
// writes. Failed S1 writes may have transferred a prefix; only a successful
// transfer proves its byte count. Never retry an uncertain image here.
[[nodiscard]] Status WriteBlock(ReadWriteFile& file, FaultInjector* injector,
                                const WalSegmentHeader& h, uint64_t base,
                                const AlignedBuffer& block) {
  if (InBlock(base) != 0U || base > h.segment_capacity - kWalBlockSize ||
      block.size() != kWalBlockSize || block.alignment() < kWalBlockSize) {
    return Status::InternalError("Invalid WAL block publication extent");
  }
  const auto transfer = [&]() -> Status {
    if (injector == nullptr || !injector->IsEnabled()) [[likely]] {
      return file.PWrite(base, block.AsSlice());
    }
    AETHER_RETURN_IF_ERROR(injector->Check("wal_segment_write", file.Path()));
    AETHER_ASSIGN_OR_RETURN(
        auto plan, injector->PrepareWrite("wal_segment_torn_write", file.Path(),
                                          block.AsSlice()));
    Status physical = file.PWrite(base, plan.payload());
    const std::size_t confirmed = physical.ok() ? plan.selected_size() : 0U;
    return plan.Complete(confirmed, std::move(physical));
  };
  Status result = transfer();
  if (!result.ok()) [[unlikely]] {
    return Describe(std::move(result).WithContext("publishing WAL block"),
                    {{"segment", h.segment_seq}, {"block", base}});
  }
  return Status::Ok();
}

[[nodiscard]] Status SyncFile(ReadWriteFile& file, FaultInjector* injector,
                              const WalSegmentHeader& h) {
  Status result = common::CheckFault(injector, "wal_segment_sync", file.Path());
  if (result.ok()) {
    result = file.Sync(true);
  }
  if (!result.ok()) [[unlikely]] {
    return Describe(std::move(result).WithContext("synchronizing WAL segment"),
                    {{"segment", h.segment_seq}, {"base_lsn", h.base_lsn}});
  }
  return Status::Ok();
}

enum class FrameKind : uint8_t {
  kData,
  kImplicitPad,
  kExplicitPad,
  kUnwritten,
  kDamage,
  kInvalid,
};

// A view into one resident block, consumed before the next load. For damage,
// next is the first byte to inspect for later history, not an instruction to
// resume scanning records there. Invalid grammar never permits truncation.
struct Frame final {
  FrameKind kind;
  uint64_t next;
  WalFragmentType type{WalFragmentType::kZeroPad};
  Slice body{};
  Status error{};
};

[[nodiscard]] Frame BadFrame(FrameKind kind, uint64_t evidence,
                             Status error) noexcept {
  return Frame{kind, evidence, WalFragmentType::kZeroPad, {}, std::move(error)};
}

// Caller has loaded BlockBase(pos) and proved pos < file_size. Physical
// remainder and initialized remainder are intentionally separate quantities.
[[nodiscard]] Frame Inspect(const WalScanStorage& storage, uint64_t pos) noexcept {
  const std::size_t within = InBlock(pos);
  const std::size_t room = kWalBlockSize - within;
  if (storage.block_base != BlockBase(pos) || within >= storage.initialized)
      [[unlikely]] {
    return BadFrame(FrameKind::kInvalid, pos,
                    Status::InternalError("WAL scan cache identity mismatch"));
  }
  const std::size_t available = storage.initialized - within;
  const auto* p = storage.block.data() + within;
  if (room < kWalFragmentHeaderSize) {
    if (!AllZero(Slice(p, available))) {
      return BadFrame(FrameKind::kInvalid, pos,
                      Status::Corruption("Nonzero implicit WAL block padding"));
    }
    return available == room ? Frame{FrameKind::kImplicitPad, pos + room}
                             : Frame{FrameKind::kUnwritten, pos};
  }
  if (available < kWalFragmentHeaderSize) [[unlikely]] {
    return BadFrame(FrameKind::kDamage, pos + available,
                    Describe(Status::Corruption("Truncated WAL fragment header"),
                             {{"available", available}, {"room", room}}));
  }
  if (le::LoadLE64(p) == 0ULL) {
    return Frame{FrameKind::kUnwritten, pos};
  }

  const std::size_t length = le::LoadLE16(p + fragment::kLength);
  const uint8_t ordinal = p[fragment::kType];
  const uint8_t flags = p[fragment::kFlags];
  if (length > room - kWalFragmentHeaderSize) [[unlikely]] {
    // This length cannot describe a frame. Never use it to skip evidence.
    return BadFrame(
        FrameKind::kDamage, pos + kWalFragmentHeaderSize,
        Describe(Status::Corruption("WAL fragment crosses block boundary"),
                 {{"length", length}, {"maximum", room - kWalFragmentHeaderSize},
                  {"type", ordinal}, {"flags", flags}}));
  }
  if (length > available - kWalFragmentHeaderSize) [[unlikely]] {
    return BadFrame(
        FrameKind::kDamage, pos + available,
        Describe(Status::Corruption("Truncated WAL fragment payload"),
                 {{"length", length}, {"available", available - kWalFragmentHeaderSize},
                  {"type", ordinal}, {"flags", flags}}));
  }
  const uint64_t next = pos + kWalFragmentHeaderSize + length;
  const uint32_t stored = le::LoadLE32(p + fragment::kChecksum);
  const uint32_t computed = fragment::Checksum(p, length);
  if (stored != computed) [[unlikely]] {
    return BadFrame(
        FrameKind::kDamage, next,
        Describe(Status::ChecksumMismatch("WAL fragment CRC32C mismatch"),
                 {{"stored", stored}, {"computed", computed}, {"length", length},
                  {"type", ordinal}, {"flags", flags}}));
  }

  const auto type = static_cast<WalFragmentType>(ordinal);
  if (type == WalFragmentType::kZeroPad) {
    if (room == kWalFragmentHeaderSize && length == 0U &&
        flags == kFragFlagExplicitBlockPad) {
      return Frame{FrameKind::kExplicitPad, next};
    }
    return BadFrame(FrameKind::kInvalid, pos,
                    Describe(Status::Corruption("Invalid explicit WAL block padding"),
                             {{"room", room}, {"length", length}, {"flags", flags}}));
  }
  const bool nonterminal = type == WalFragmentType::kFirst ||
                           type == WalFragmentType::kMiddle;
  const bool continuation = type == WalFragmentType::kMiddle ||
                            type == WalFragmentType::kLast;
  if (ordinal > static_cast<uint8_t>(WalFragmentType::kLast) ||
      flags != 0U || length == 0U ||
      (nonterminal && length != room - kWalFragmentHeaderSize) ||
      (continuation && within != 0U)) [[unlikely]] {
    return BadFrame(
        FrameKind::kInvalid, pos,
        Describe(Status::Corruption("Invalid WAL fragment type, flags or placement"),
                 {{"type", ordinal}, {"flags", flags}, {"length", length},
                  {"room", room}}));
  }
  return Frame{FrameKind::kData, next, type, Slice(p + fragment::kPayload, length)};
}

// A chain owns only the concatenated M26 bytes, not a list of fragments.
// The prefix may start with a single byte in the previous block. Never act
// on the LE32 length until the entire fixed prefix has actually arrived.
struct Chain final {
  std::size_t fragments{0U};
  std::size_t expected{0U};

  [[nodiscard]] Status Add(ByteBuffer& bytes, const Frame& frame) noexcept {
    const std::size_t limit = expected == 0U ? kMaxRecordBytes : expected;
    if (bytes.size() > limit || frame.body.size() > limit - bytes.size()) {
      return Describe(Status::Corruption("WAL chain exceeds logical extent"),
                      {{"accumulated", bytes.size()}, {"fragment", frame.body.size()},
                       {"limit", limit}});
    }
    const std::size_t required = bytes.size() + frame.body.size();
    // S1 doubles on growth. Cap that final doubling using a fresh buffer
    // only once prior physical progress already accounts for half the limit.
    if (required > bytes.capacity() && bytes.capacity() > limit / 2U) {
      ByteBuffer bounded;
      AETHER_RETURN_IF_ERROR(bounded.TryReserve(limit));
      AETHER_RETURN_IF_ERROR(bounded.TryAppend(bytes.AsSlice()));
      bytes.Swap(bounded);
    }
    AETHER_RETURN_IF_ERROR_CTX(bytes.TryAppend(frame.body), "assembling WAL record");
    ++fragments;
    if (expected == 0U && bytes.size() >= kWalRecordFixedPrefixSize) {
      const std::size_t length =
          le::LoadLE32(bytes.data() + kWalRecordWireHeaderSize);
      if (length > kMaxWalRecordPayloadBytes) {
        return Describe(Status::Corruption("WAL chain declares oversized payload"),
                        {{"length", length}, {"limit", kMaxWalRecordPayloadBytes}});
      }
      expected = kWalRecordFixedPrefixSize + length;
    }
    const bool last = frame.type == WalFragmentType::kLast;
    if ((last && (expected == 0U || bytes.size() != expected)) ||
        (!last && expected != 0U && bytes.size() >= expected)) {
      return Describe(Status::Corruption("WAL fragment terminality disagrees with record"),
                      {{"assembled", bytes.size()}, {"expected", expected},
                       {"terminal", static_cast<uint64_t>(last)}});
    }
    return Status::Ok();
  }
};

[[nodiscard]] WalReadEvent ReadFailure(uint64_t pos, uint64_t restart,
                                       Status cause) noexcept {
  return WalReadEvent{WalReadEventKind::kCorrupted, {}, pos, restart,
                      std::move(cause)};
}

// Identical framing, verification and suffix rules for a read-only cursor and
// the exclusive read/write descriptor used to validate append restoration.
template <typename File>
class Scanner final {
 public:
  Scanner(const File& file, const WalSegmentHeader& h, WalScanStorage& storage) noexcept
      : file_(file), header_(h), storage_(storage) {}

  [[nodiscard]] bool cacheable() const noexcept { return cacheable_; }

  [[nodiscard]] WalReadEvent Next(uint64_t origin, bool later) {
    cacheable_ = false;
    ScratchUse scratch(storage_.assembly);
    Chain chain;
    uint64_t pos = origin;
    uint64_t start = origin;
    if (pos < kWalBlockSize || pos > storage_.file_size) [[unlikely]] {
      return ReadFailure(pos, start, Status::OutOfRange("Invalid WAL scan cursor"));
    }

    for (;;) {
      if (pos == storage_.file_size) {
        return End(pos, start, later, chain);
      }
      Status loaded = LoadBlock(file_, storage_, BlockBase(pos));
      if (!loaded.ok()) [[unlikely]] {
        return ReadFailure(pos, start, At(std::move(loaded), pos, start, chain));
      }
      Frame frame = Inspect(storage_, pos);
      if (frame.kind == FrameKind::kDamage) [[unlikely]] {
        uint64_t evidence = frame.next;
        // A validated earlier logical prefix can bound a damaged terminal
        // continuation more tightly than a corrupted physical length does.
        if (chain.expected > storage_.assembly.size() &&
            evidence - pos > kWalFragmentHeaderSize) {
          const std::size_t needed = chain.expected - storage_.assembly.size();
          if (needed < evidence - pos - kWalFragmentHeaderSize) {
            evidence = pos + kWalFragmentHeaderSize + needed;
          }
        }
        return Classify(pos, start, evidence, later, chain, std::move(frame.error));
      }
      if (frame.kind == FrameKind::kInvalid) [[unlikely]] {
        return Reject(pos, start, chain, std::move(frame.error));
      }
      if (frame.kind == FrameKind::kUnwritten) {
        return End(pos, start, later, chain);
      }
      if (frame.kind == FrameKind::kExplicitPad ||
          frame.kind == FrameKind::kImplicitPad) {
        if (chain.fragments != 0U) [[unlikely]] {
          return Reject(pos, start, chain,
                        Status::Corruption("Padding interrupts WAL record"));
        }
        pos = start = frame.next;
        continue;
      }

      const bool initial = frame.type == WalFragmentType::kFull ||
                           frame.type == WalFragmentType::kFirst;
      if (initial != (chain.fragments == 0U)) [[unlikely]] {
        return Reject(pos, start, chain,
                      Describe(Status::Corruption("Unexpected WAL fragment transition"),
                               {{"type", static_cast<uint8_t>(frame.type)}}));
      }

      Slice logical = frame.body;
      if (frame.type != WalFragmentType::kFull) {
        Status added = chain.Add(storage_.assembly, frame);
        if (!added.ok()) [[unlikely]] {
          return Reject(pos, start, chain, std::move(added));
        }
        if (frame.type != WalFragmentType::kLast) {
          pos = frame.next;
          continue;
        }
        logical = storage_.assembly.AsSlice();
      }

      // FULL goes directly from the aligned cache to the M26 owning decode.
      auto decoded = WalRecordCodec::Decode(logical);
      if (!decoded.ok()) [[unlikely]] {
        return Reject(pos, start, chain, std::move(decoded).status());
      }
      const LSN expected = header_.base_lsn + start;
      if (decoded->lsn != expected) [[unlikely]] {
        return Reject(pos, start, chain,
                      Describe(Status::Corruption("WAL record LSN disagrees with position"),
                               {{"stored_lsn", decoded->lsn}, {"expected_lsn", expected}}));
      }
      return WalReadEvent{WalReadEventKind::kRecord, std::move(decoded).value(),
                          start, frame.next, Status::Ok()};
    }
  }

  // Prove that [base,stop) consists of complete local framing. Only an
  // initial LAST at a noninitial block can close a chain from the left.
  // A FIRST or MIDDLE at the end means stop is not a record boundary.
  [[nodiscard]] Status Prefix(uint64_t base, uint64_t stop) {
    if (base < kWalBlockSize || InBlock(base) != 0U || stop < base ||
        stop - base > kWalBlockSize || stop > storage_.file_size) {
      return Status::OutOfRange("Invalid WAL local prefix extent");
    }
    if (stop == base) {
      return Status::Ok();
    }
    AETHER_RETURN_IF_ERROR(LoadBlock(file_, storage_, base));
    uint64_t pos = base;
    while (pos < stop) {
      const Frame frame = Inspect(storage_, pos);
      if (!frame.error.ok()) {
        return Describe(frame.error, {{"offset", pos}, {"target", stop}});
      }
      if (frame.kind == FrameKind::kUnwritten || frame.next > stop) {
        return Describe(Status::Corruption("WAL target is not a fragment boundary"),
                        {{"offset", pos}, {"target", stop}});
      }
      if (frame.kind == FrameKind::kData) {
        const bool leading_last = pos == base && base > kWalBlockSize &&
                                  frame.type == WalFragmentType::kLast;
        if (frame.type != WalFragmentType::kFull && !leading_last) {
          return Describe(Status::Corruption("WAL target lies in a continuation"),
                          {{"offset", pos}, {"target", stop}});
        }
        if (frame.type == WalFragmentType::kFull) {
          AETHER_RETURN_IF_ERROR(ValidateLocalFull(frame.body, pos));
        }
      }
      pos = frame.next;
    }
    return Status::Ok();
  }

  [[nodiscard]] Status Seek(uint64_t target) {
    if (target < kWalBlockSize) {
      return Status::InvalidArgument("Cannot seek into the WAL segment header");
    }
    if (target > storage_.file_size || target > header_.segment_capacity) {
      return Describe(Status::OutOfRange("WAL seek beyond the scan extent"),
                      {{"target", target}, {"size", storage_.file_size}});
    }
    const uint64_t base = BlockBase(target);
    if (target == base && base > kWalBlockSize) {
      // An aligned target must not point immediately after a nonterminal
      // fragment or an unused block in a preallocated suffix.
      AETHER_RETURN_IF_ERROR(Prefix(base - kWalBlockSize, base));
    } else {
      AETHER_RETURN_IF_ERROR(Prefix(base, target));
    }
    if (target == storage_.file_size) {
      return Status::Ok();
    }
    AETHER_RETURN_IF_ERROR(LoadBlock(file_, storage_, base));
    Frame frame = Inspect(storage_, target);
    if (!frame.error.ok()) {
      return Describe(std::move(frame.error), {{"target", target}});
    }
    if (frame.kind == FrameKind::kUnwritten &&
        kWalBlockSize - InBlock(target) >= kWalFragmentHeaderSize) {
      // Locally proven end. ReadNext checks the suffix before reporting EOF.
      return Status::Ok();
    }
    if (frame.kind != FrameKind::kData ||
        (frame.type != WalFragmentType::kFull &&
         frame.type != WalFragmentType::kFirst)) {
      return Describe(Status::Corruption("WAL seek selects padding or a continuation"),
                      {{"target", target}, {"type", static_cast<uint8_t>(frame.type)}});
    }
    return Status::Ok();
  }

 private:
  // Decode through the sole logical-format authority. The work is bounded by
  // one block and is not on the sequential scan path.
  [[nodiscard]] Status ValidateLocalFull(Slice bytes, uint64_t pos) const noexcept {
    auto decoded = WalRecordCodec::Decode(bytes);
    if (!decoded.ok()) {
      return Describe(std::move(decoded).status(), {{"offset", pos}});
    }
    if (decoded->lsn != header_.base_lsn + pos) {
      return Describe(Status::Corruption("Misplaced WAL record before target"),
                      {{"offset", pos}, {"stored_lsn", decoded->lsn}});
    }
    return Status::Ok();
  }

  [[nodiscard]] Status At(Status cause, uint64_t pos, uint64_t start,
                          const Chain& chain) const noexcept {
    return Describe(std::move(cause),
                    {{"segment", header_.segment_seq}, {"base_lsn", header_.base_lsn},
                     {"offset", pos}, {"block", BlockBase(pos)}, {"within", InBlock(pos)},
                     {"record_start", start}, {"fragments", chain.fragments},
                     {"assembled", storage_.assembly.size()}, {"expected", chain.expected}});
  }

  [[nodiscard]] WalReadEvent Reject(uint64_t pos, uint64_t start,
                                    const Chain& chain, Status cause) noexcept {
    Status error = At(std::move(cause), pos, start, chain);
    cacheable_ = error.IsCorruption();
    return ReadFailure(pos, start, std::move(error));
  }

  [[nodiscard]] Result<bool> ZeroSuffix(uint64_t pos) {
    if (pos > storage_.file_size) [[unlikely]] {
      return Status::InternalError("WAL evidence boundary exceeds file size");
    }
    while (pos < storage_.file_size) {
      AETHER_RETURN_IF_ERROR(LoadBlock(file_, storage_, BlockBase(pos)));
      const std::size_t within = InBlock(pos);
      const std::size_t count = storage_.initialized - within;
      if (!AllZero(Slice(storage_.block.data() + within, count))) {
        return false;
      }
      pos += count;
    }
    return true;
  }

  [[nodiscard]] WalReadEvent End(uint64_t pos, uint64_t start, bool later,
                                 const Chain& chain) {
    Status cause;
    if (chain.fragments != 0U) {
      cause = Status::Corruption("Missing WAL continuation at end of populated data");
    }
    return Classify(pos, start, pos, later, chain, std::move(cause));
  }

  // An OK cause denotes a possible clean EOF. A zero gap in the middle is
  // never skipped. Only an eligible physical failure with a *proven* empty
  // suffix in the last segment can yield a repair boundary.
  [[nodiscard]] WalReadEvent Classify(uint64_t pos, uint64_t start,
                                      uint64_t evidence, bool later,
                                      const Chain& chain, Status cause) {
    if (!cause.ok() && (later || !cause.IsCorruption())) {
      return Reject(pos, start, chain, std::move(cause));
    }
    auto empty = ZeroSuffix(evidence);
    if (!empty.ok()) [[unlikely]] {
      Status error = std::move(empty).status().WithContext("inspecting WAL suffix");
      if (!cause.ok()) {
        error = std::move(error).WithContext(cause.message());
      }
      return ReadFailure(pos, start, At(std::move(error), pos, start, chain));
    }
    if (!*empty) {
      if (cause.ok()) {
        cause = Status::Corruption("Nonzero WAL history follows an unwritten gap");
      }
      return Reject(pos, start, chain, std::move(cause));
    }
    if (cause.ok()) {
      cacheable_ = true;
      return WalReadEvent{WalReadEventKind::kCleanEof, {}, pos, start, Status::Ok()};
    }
    Status error = At(std::move(cause), pos, start, chain);
    if (!error.IsCorruption()) [[unlikely]] {
      return ReadFailure(pos, start, std::move(error));
    }
    cacheable_ = true;
    return WalReadEvent{WalReadEventKind::kTornTail, {}, pos, start, std::move(error)};
  }

  const File& file_;
  const WalSegmentHeader& header_;
  WalScanStorage& storage_;
  bool cacheable_{false};
};

struct RestorePoint final {
  LSN last_lsn;
  bool repair;
};

// Scan the entire snapshot before granting *any* permission to truncate.
// Reopening is intentionally a cold path, using the same descriptor for
// validation, prefix restoration, repair and all future appends.
[[nodiscard]] Result<RestorePoint> ValidateRestore(
    Scanner<ReadWriteFile>& scanner, uint64_t requested) {
  uint64_t cursor = kWalBlockSize;
  LSN last = kInvalidLSN;
  for (;;) {
    auto event = scanner.Next(cursor, false);
    if (event.kind == WalReadEventKind::kRecord) {
      cursor = event.next_valid_offset;
      last = event.record.lsn;
      continue;
    }
    if (event.kind == WalReadEventKind::kCorrupted) {
      return std::move(event.error_status).WithContext("validating WAL append history");
    }
    const bool repair = event.kind == WalReadEventKind::kTornTail;
    const std::size_t tail = kWalBlockSize - InBlock(cursor);
    // A fully verified implicit zero pad does not change logical history.
    // Never rewind over an explicit pad or through a torn chain's FIRST.
    const bool equivalent = !repair && requested == cursor &&
                            tail < kWalFragmentHeaderSize &&
                            event.next_valid_offset - cursor == tail;
    if (requested != event.next_valid_offset && !equivalent) {
      return Describe(Status::InvalidArgument("WAL append offset disagrees with history"),
                      {{"requested", requested}, {"verified", event.next_valid_offset},
                       {"last_record_end", cursor}});
    }
    return RestorePoint{last, repair};
  }
}

}  // namespace

WalSegmentWriter::~WalSegmentWriter() noexcept = default;
WalSegmentReader::~WalSegmentReader() noexcept = default;

Result<std::unique_ptr<WalSegmentWriter>> WalSegmentWriter::Create(
    common::FileSystem* fs, const std::string& path, uint64_t segment_seq,
    LSN base_lsn, uint64_t segment_capacity, FaultInjector* fault_injector) {
  if (fs == nullptr) {
    return Status::InvalidArgument("WAL creation requires a filesystem");
  }
  const WalSegmentHeader h{kWalSegmentHeaderVersion, 0U, segment_seq, base_lsn,
                           segment_capacity};
  AETHER_RETURN_IF_ERROR(CheckGeometry(h, false));
  return WithAllocationErrors([&]() -> Result<std::unique_ptr<WalSegmentWriter>> {
    auto writer = std::unique_ptr<WalSegmentWriter>(new WalSegmentWriter);
    writer->header_ = h;
    writer->injector_ = SelectInjector(*fs, fault_injector);
    AETHER_ASSIGN_OR_RETURN(writer->block_,
                            AlignedBuffer::Allocate(kWalBlockSize, kWalBlockSize, false));
    StoreHeader(h, writer->block_);
    const std::string parent = common::ParentDir(path);

    // The directory lock and unique-name allocator supply exclusion; the
    // S1 API does not offer exclusive create. Never open with O_TRUNC or
    // unlink an ambiguous name after a failed publication.
    AETHER_ASSIGN_OR_RETURN(const bool exists, fs->TryExists(path));
    if (exists) {
      return Status::AlreadyExists("WAL segment already exists").WithContext(path);
    }
    AETHER_ASSIGN_OR_RETURN(writer->file_, fs->OpenReadWrite(path, true, false));
    AETHER_ASSIGN_OR_RETURN(const auto initial_size, writer->file_->FileSize());
    if (initial_size != 0U) {
      return Status::AlreadyExists("Refusing to replace populated WAL segment")
          .WithContext(path);
    }
    AETHER_RETURN_IF_ERROR(WriteBlock(*writer->file_, writer->injector_, h, 0ULL,
                                      writer->block_));
    AETHER_RETURN_IF_ERROR(SyncFile(*writer->file_, writer->injector_, h));
    AETHER_RETURN_IF_ERROR_CTX(fs->SyncDir(parent),
                               "WAL header written; directory durability uncertain");
    writer->block_.Zero();
    return writer;
  });
}

Result<std::unique_ptr<WalSegmentWriter>> WalSegmentWriter::OpenForAppend(
    common::FileSystem* fs, const std::string& path, uint64_t write_offset,
    FaultInjector* fault_injector) {
  if (fs == nullptr || write_offset < kWalBlockSize) {
    return Status::InvalidArgument("Invalid WAL append filesystem or header offset");
  }
  return WithAllocationErrors([&]() -> Result<std::unique_ptr<WalSegmentWriter>> {
    auto writer = std::unique_ptr<WalSegmentWriter>(new WalSegmentWriter);
    writer->injector_ = SelectInjector(*fs, fault_injector);
    AETHER_ASSIGN_OR_RETURN(writer->file_, fs->OpenReadWrite(path, false, false));
    auto& file = *writer->file_;
    WalScanStorage storage;
    AETHER_ASSIGN_OR_RETURN(storage.block,
                            AlignedBuffer::Allocate(kWalBlockSize, kWalBlockSize, false));
    AETHER_ASSIGN_OR_RETURN(writer->header_, ReadHeader(file, storage));
    const auto& h = writer->header_;
    if ((h.flags & kSegmentFlagClosed) != 0U) {
      return Status::InvalidArgument("Cannot reopen a sealed WAL segment for append");
    }
    if (write_offset > storage.file_size || write_offset > h.segment_capacity) {
      return Describe(Status::OutOfRange("WAL append offset exceeds file extent"),
                      {{"requested", write_offset}, {"size", storage.file_size}});
    }

    Scanner<ReadWriteFile> scanner(file, h, storage);
    AETHER_ASSIGN_OR_RETURN(const auto restore, ValidateRestore(scanner, write_offset));
    writer->block_base_ = BlockBase(write_offset);
    writer->occupied_ = InBlock(write_offset);
    if (writer->occupied_ != 0U) {
      // Evidence scanning may have evicted this block. Validate precisely
      // the bytes that will be retained in the new aligned active image.
      AETHER_RETURN_IF_ERROR(scanner.Prefix(writer->block_base_, write_offset));
      std::memset(storage.block.data() + writer->occupied_, 0,
                  kWalBlockSize - writer->occupied_);
      if (storage.initialized == kWalBlockSize) {
        writer->submitted_prefix_ = writer->occupied_;
      }
    } else {
      storage.block.Zero();
    }
    writer->block_ = std::move(storage.block);
    writer->accepted_ = Horizon{write_offset, restore.last_lsn};
    writer->submitted_ = writer->accepted_;

    AETHER_ASSIGN_OR_RETURN(const auto observed_size, file.FileSize());
    if (observed_size != storage.file_size) {
      return Status::IoError("WAL segment changed during append validation");
    }
    if (restore.repair) {
      // Even an interruption immediately after truncate leaves a physically
      // short block ending at the exact verified logical restart boundary.
      AETHER_RETURN_IF_ERROR_CTX(file.Truncate(write_offset),
                                 "truncating verified torn WAL suffix");
      if (writer->occupied_ != 0U) {
        AETHER_RETURN_IF_ERROR_CTX(
            WriteBlock(file, writer->injector_, h, writer->block_base_, writer->block_),
            "restoring WAL block after truncation");
        writer->submitted_prefix_ = writer->occupied_;
      }
      AETHER_RETURN_IF_ERROR_CTX(SyncFile(file, writer->injector_, h),
                                 "synchronizing repaired WAL segment");
      writer->synchronized_ = writer->accepted_;
    }
    // A successful read alone is not proof of a completed durability barrier.
    writer->position_.store(write_offset, std::memory_order_release);
    return writer;
  });
}

uint64_t WalSegmentWriter::CurrentFileOffset() const noexcept {
  return position_.load(std::memory_order_acquire) & ~kUnavailable;
}

bool WalSegmentWriter::CanFitRecord(std::size_t encoded_record_len) const noexcept {
  const uint64_t cursor = position_.load(std::memory_order_acquire);
  return (cursor & kUnavailable) == 0U &&
         Plan(header_, cursor, encoded_record_len).has_value();
}

LSN WalSegmentWriter::NextWriteLsn() const noexcept {
  const uint64_t cursor = position_.load(std::memory_order_acquire);
  if ((cursor & kUnavailable) != 0U) {
    return kInvalidLSN;
  }
  const auto plan = Plan(header_, cursor, kWalRecordFixedPrefixSize);
  return plan ? plan->lsn : kInvalidLSN;
}

Status WalSegmentWriter::CheckOpen() const noexcept {
  if (state_ == State::kOpen) [[likely]] {
    return Status::Ok();
  }
  if (!failure_.ok()) {
    return failure_;
  }
  return Status::IoError("WAL segment is no longer writable");
}

void WalSegmentWriter::Fail(const Status& cause) noexcept {
  if (failure_.ok()) {
    failure_ = cause;
  }
  state_ = State::kFailed;
  position_.store(accepted_.end | kUnavailable, std::memory_order_release);
}

// Admission is held by the caller. This boundary begins only after preflight:
// failures from here on can leave a prefix on disk that no in-memory rollback
// can retract. A crash must poison this instance and still escape to its owner.
template <typename Operation>
Status WalSegmentWriter::Mutate(Operation&& operation) {
  try {
    Status result = WithAllocationErrors(std::forward<Operation>(operation));
    if (!result.ok()) [[unlikely]] {
      Fail(result);
    }
    return result;
  } catch (const common::SimulatedCrashException& crash) {
    Fail(crash.status());
    throw;
  }
}

Status WalSegmentWriter::SubmitActive() {
  if (submitted_prefix_ > occupied_ || occupied_ > kWalBlockSize) [[unlikely]] {
    return Status::InternalError("Invalid WAL active-block publication prefix");
  }
  if (submitted_prefix_ == occupied_) {
    return Status::Ok();
  }
  AETHER_RETURN_IF_ERROR(WriteBlock(*file_, injector_, header_, block_base_, block_));
  submitted_prefix_ = occupied_;
  // During a long append this write may contain FIRST or MIDDLE. Advance
  // only through the previously accepted records, not the transient cursor.
  submitted_ = accepted_;
  return Status::Ok();
}

Status WalSegmentWriter::AdvanceBlock() {
  if (block_base_ > header_.segment_capacity - kWalBlockSize ||
      occupied_ > kWalBlockSize ||
      kWalBlockSize - occupied_ >= kWalFragmentHeaderSize) [[unlikely]] {
    return Status::InternalError("Invalid WAL block rollover");
  }
  // Zero initialization and prefix-only emission already cover the implicit
  // short tail. An identical previously submitted image needs no rewrite.
  AETHER_RETURN_IF_ERROR(SubmitActive());
  block_base_ += kWalBlockSize;
  occupied_ = 0U;
  submitted_prefix_ = 0U;
  block_.Zero();
  return Status::Ok();
}

Result<LSN> WalSegmentWriter::AppendRecord(WalRecord* io_record) {
  Admission admission(admission_);
  if (!admission.acquired()) {
    return Status::Busy("WAL segment writer is in use");
  }
  AETHER_RETURN_IF_ERROR(CheckOpen());
  if (io_record == nullptr) {
    return Status::InvalidArgument("Missing WAL record to append");
  }
  const std::size_t size = WalRecordCodec::SerializedSize(*io_record);
  if (size < kWalRecordFixedPrefixSize || size > kMaxRecordBytes) {
    return Status::InvalidArgument("WAL append exceeds logical record limit");
  }
  const auto placement = Plan(header_, accepted_.end, size);
  if (!placement) {
    return Describe(Status::OutOfRange("WAL record does not fit in this segment"),
                    {{"offset", accepted_.end}, {"length", size},
                     {"capacity", header_.segment_capacity}});
  }

  const auto& plan = *placement;
  ProvisionalLsn identity(io_record->lsn, plan.lsn);
  ScratchUse scratch(encoded_);
  AETHER_RETURN_IF_ERROR(WalRecordCodec::Encode(*io_record, &encoded_));
  if (encoded_.size() != size) [[unlikely]] {
    return Status::InternalError("WAL logical size changed during encoding");
  }

  Status result = Mutate([&]() -> Status {
    if (block_base_ + occupied_ != accepted_.end ||
        submitted_prefix_ > occupied_) [[unlikely]] {
      return Status::InternalError("WAL active cursor disagrees with accepted history");
    }
    if (plan.padding != 0U) {
      if (plan.padding == kWalFragmentHeaderSize) {
        fragment::Store(block_.data() + occupied_, WalFragmentType::kZeroPad,
                        kFragFlagExplicitBlockPad, {});
        occupied_ += kWalFragmentHeaderSize;
      }
      AETHER_RETURN_IF_ERROR(AdvanceBlock());
    }
    if (block_base_ + occupied_ != plan.start) [[unlikely]] {
      return Status::InternalError("WAL normalized start disagrees with placement");
    }

    Slice remaining = encoded_.AsSlice();
    for (std::size_t i = 0U; i <= plan.continuations; ++i) {
      const bool first = i == 0U;
      const bool last = i == plan.continuations;
      const auto type = first ? (last ? WalFragmentType::kFull : WalFragmentType::kFirst)
                              : (last ? WalFragmentType::kLast : WalFragmentType::kMiddle);
      const std::size_t capacity =
          first ? plan.first_capacity : kMaxWalFragmentPayloadBytes;
      const std::size_t count = std::min(remaining.size(), capacity);
      if (count == 0U || occupied_ > kMaxWalFragmentPayloadBytes ||
          capacity != kMaxWalFragmentPayloadBytes - occupied_ ||
          last != (count == remaining.size())) [[unlikely]] {
        return Status::InternalError("WAL fragment plan disagrees with block cursor");
      }
      fragment::Store(block_.data() + occupied_, type, 0U,
                      Slice(remaining.data(), count));
      occupied_ += kWalFragmentHeaderSize + count;
      remaining.RemovePrefix(count);
      if (occupied_ == kWalBlockSize) {
        AETHER_RETURN_IF_ERROR(AdvanceBlock());
      }
    }
    if (!remaining.empty() || block_base_ + occupied_ != plan.end) [[unlikely]] {
      return Status::InternalError("WAL append did not reach planned endpoint");
    }
    return Status::Ok();
  });
  if (!result.ok()) {
    return result;
  }

  accepted_ = Horizon{plan.end, plan.lsn};
  if (occupied_ == 0U) {
    // FULL/LAST ended exactly at a submitted block boundary.
    submitted_ = accepted_;
  }
  identity.Commit();
  position_.store(accepted_.end, std::memory_order_release);
  return plan.lsn;
}

Status WalSegmentWriter::SyncData() {
  AETHER_RETURN_IF_ERROR(SubmitActive());
  if (submitted_.end != accepted_.end || submitted_.last != accepted_.last ||
      synchronized_.end > submitted_.end) [[unlikely]] {
    return Status::InternalError("Inconsistent WAL publication horizons");
  }
  AETHER_RETURN_IF_ERROR(SyncFile(*file_, injector_, header_));
  synchronized_ = submitted_;
  return Status::Ok();
}

Status WalSegmentWriter::Barrier(LSN target_lsn, bool synchronize) {
  Admission admission(admission_);
  if (!admission.acquired()) {
    return Status::Busy("WAL segment writer is in use");
  }
  AETHER_RETURN_IF_ERROR(CheckOpen());
  if (target_lsn != kInvalidLSN) {
    if (target_lsn < header_.base_lsn + kWalBlockSize ||
        target_lsn > accepted_.last) {
      return Describe(Status::OutOfRange("WAL fence outside accepted record range"),
                      {{"target", target_lsn}, {"last", accepted_.last}});
    }
    const auto& covered = synchronize ? synchronized_ : submitted_;
    if (target_lsn <= covered.last) {
      return Status::Ok();
    }
  }
  return Mutate([&]() -> Status {
    return synchronize ? SyncData() : SubmitActive();
  });
}

Status WalSegmentWriter::FlushToOs(LSN target_lsn) {
  return Barrier(target_lsn, false);
}

Status WalSegmentWriter::Sync(LSN target_lsn) {
  return Barrier(target_lsn, true);
}

Status WalSegmentWriter::SealAndClose() {
  Admission admission(admission_);
  if (!admission.acquired()) {
    return Status::Busy("WAL segment writer is in use");
  }
  if (state_ == State::kClosed) {
    return close_outcome_;
  }
  if (state_ == State::kOpen) {
    // Allocate before making sealing irreversible. Never overwrite the active
    // image with a header until its accepted data has crossed the barrier.
    AETHER_ASSIGN_OR_RETURN(auto image,
                            AlignedBuffer::Allocate(kWalBlockSize, kWalBlockSize, false));
    WalSegmentHeader sealed = header_;
    sealed.flags |= kSegmentFlagClosed;
    StoreHeader(sealed, image);
    state_ = State::kSealing;
    position_.store(accepted_.end | kUnavailable, std::memory_order_release);
    close_outcome_ = Mutate([&]() -> Status {
      AETHER_RETURN_IF_ERROR(SyncData());
      AETHER_RETURN_IF_ERROR(WriteBlock(*file_, injector_, sealed, 0ULL, image));
      return SyncFile(*file_, injector_, sealed);
    });
  } else {
    // No attempted "clean" shutdown of a physically uncertain segment.
    close_outcome_ = failure_;
  }
  Status closed = file_->Close();
  if (!closed.ok()) {
    if (close_outcome_.ok()) {
      close_outcome_ = std::move(closed);
    } else {
      close_outcome_ = std::move(close_outcome_).WithContext(closed.message());
    }
  }
  state_ = State::kClosed;
  encoded_.Reset();
  block_.Reset();
  return close_outcome_;
}

Result<std::unique_ptr<WalSegmentReader>> WalSegmentReader::Open(
    common::FileSystem* fs, const std::string& path) {
  if (fs == nullptr) {
    return Status::InvalidArgument("WAL reader requires a filesystem");
  }
  return WithAllocationErrors([&]() -> Result<std::unique_ptr<WalSegmentReader>> {
    auto reader = std::unique_ptr<WalSegmentReader>(new WalSegmentReader);
    AETHER_ASSIGN_OR_RETURN(reader->file_, fs->OpenRandomAccess(path));
    AETHER_ASSIGN_OR_RETURN(reader->scan_.block,
                            AlignedBuffer::Allocate(kWalBlockSize, kWalBlockSize, false));
    AETHER_ASSIGN_OR_RETURN(reader->header_, ReadHeader(*reader->file_, reader->scan_));
    return reader;
  });
}

Status WalSegmentReader::SeekToOffset(uint64_t file_offset) {
  Admission admission(admission_);
  if (!admission.acquired()) {
    return Status::Busy("WAL segment reader is in use");
  }
  Scanner<common::RandomAccessFile> scanner(*file_, header_, scan_);
  Status result = WithAllocationErrors([&]() { return scanner.Seek(file_offset); });
  if (!result.ok()) {
    // A failed candidate may have replaced the old cache but never the
    // accepted cursor. Future reads reload by absolute block identity.
    return Describe(std::move(result),
                    {{"segment", header_.segment_seq}, {"target", file_offset}});
  }
  terminal_.reset();
  cursor_ = file_offset;
  return Status::Ok();
}

WalReadEvent WalSegmentReader::ReadNext(bool has_subsequent_segments) {
  Admission admission(admission_);
  if (!admission.acquired()) {
    // The active call owns cursor_; don't race it to describe this failure.
    return ReadFailure(0ULL, 0ULL, Status::Busy("WAL segment reader is in use"));
  }
  if (terminal_ && terminal_->later == has_subsequent_segments) {
    return WalReadEvent{terminal_->kind, {}, terminal_->offset, terminal_->restart,
                        terminal_->cause};
  }
  terminal_.reset();
  Scanner<common::RandomAccessFile> scanner(*file_, header_, scan_);
  WalReadEvent event = scanner.Next(cursor_, has_subsequent_segments);
  if (event.kind == WalReadEventKind::kRecord) {
    cursor_ = event.next_valid_offset;
  } else if (scanner.cacheable()) {
    // No I/O or allocation failure is evidence about the remaining history.
    // A different later-segment context rescans from the original cursor.
    terminal_.emplace(Terminal{event.kind, event.file_offset, event.next_valid_offset,
                               has_subsequent_segments, event.error_status});
  }
  return event;
}

}  // namespace aether::wal
