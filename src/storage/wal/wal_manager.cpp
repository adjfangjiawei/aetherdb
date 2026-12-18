#include "aether/storage/wal/wal_manager.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <charconv>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <mutex>
#include <new>
#include <shared_mutex>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include "aether/common/crc32c.h"

namespace aether::wal {
namespace detail {

using common::Crc32c;
using common::FileSystem;
using common::LogLevel;
using common::Slice;
namespace le = common::endian;

namespace {

constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
constexpr uint64_t kMaxOffset = std::numeric_limits<int64_t>::max();
constexpr uint64_t kTopBit = uint64_t{1} << 63U;
constexpr std::string_view kMasterName = "wal_master.meta";
constexpr std::string_view kArchiveName = "archive";
constexpr std::size_t kSegmentNameBytes = 24U;
constexpr std::size_t kMaxLogical = kWalRecordFixedPrefixSize + kMaxWalRecordPayloadBytes;
static_assert(std::atomic<LSN>::is_always_lock_free);
static_assert(std::numeric_limits<std::size_t>::digits <= 64);

struct Field final {
  std::string_view key;
  uint64_t value;
};

[[nodiscard]] Status Context(Status error, std::initializer_list<Field> fields) noexcept {
  char text[320];
  char* p = text;
  char* const limit = text + sizeof(text);
  for (const auto& field : fields) {
    if (p != text) {
      if (p == limit) {
        return error;
      }
      *p++ = ' ';
    }
    if (field.key.size() >= static_cast<std::size_t>(limit - p)) {
      return error;
    }
    std::memcpy(p, field.key.data(), field.key.size());
    p += field.key.size();
    *p++ = '=';
    const auto number = std::to_chars(p, limit, field.value);
    if (number.ec != std::errc{}) {
      return error;
    }
    p = number.ptr;
  }
  return std::move(error).WithContext(
      std::string_view(text, static_cast<std::size_t>(p - text)));
}

[[nodiscard]] const Status& Cause(const Status& s) noexcept { return s; }

template <typename T>
[[nodiscard]] const Status& Cause(const Result<T>& result) noexcept {
  return result.status();
}

[[nodiscard]] Status Combine(Status first, Status second) noexcept {
  if (first.ok()) {
    return second;
  }
  if (!second.ok()) {
    return std::move(first).WithContext(second.message());
  }
  return first;
}

// Do not catch SimulatedCrashException. An interrupted mutation retains its
// physical evidence; resource release during unwinding performs no repair.
template <typename Operation>
[[nodiscard]] auto Checked(Operation&& operation) -> decltype(operation()) {
  try {
    return operation();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("WAL manager allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("WAL manager exceeded host container capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("WAL manager synchronization failure");
  }
}

[[nodiscard]] constexpr bool ValidCapacity(uint64_t capacity) noexcept {
  return capacity >= 2U * kWalBlockSize && capacity <= kMaxOffset &&
         capacity % kWalBlockSize == 0U;
}

[[nodiscard]] constexpr bool AlignBlock(uint64_t value, uint64_t& aligned) noexcept {
  const uint64_t residue = value % kWalBlockSize;
  const uint64_t pad = residue == 0U ? 0U : kWalBlockSize - residue;
  if (value > kMax - pad) {
    return false;
  }
  aligned = value + pad;
  return true;
}

// The complete logical length includes M26's prefix. The 64-byte allowance
// alone stops accounting for all fragment headers after eight fragments.
[[nodiscard]] Result<uint64_t> FreshCapacity(uint64_t configured,
                                             std::size_t length) noexcept {
  if (length < kWalRecordFixedPrefixSize || length > kMaxLogical) {
    return Status::InvalidArgument("Invalid WAL logical extent for a fresh segment");
  }
  const uint64_t blocks = length / kMaxWalFragmentPayloadBytes +
      static_cast<uint64_t>(length % kMaxWalFragmentPayloadBytes != 0U);
  if (blocks >= kMaxOffset / kWalBlockSize) {
    return Status::OutOfRange("WAL fragment count exceeds physical file range");
  }
  const uint64_t physical = (blocks + 1U) * kWalBlockSize;
  if (physical <= configured) {
    return configured;
  }
  static_assert(kMaxLogical <= kMax - kWalBlockSize - 64U);
  uint64_t hint = 0U;
  if (!AlignBlock(static_cast<uint64_t>(length) + kWalBlockSize + 64U, hint) ||
      hint > kMaxOffset) {
    return Status::OutOfRange("WAL jumbo segment size overflow");
  }
  return std::max(physical, hint);
}

[[nodiscard]] std::string SegmentName(uint64_t seq) {
  constexpr char digits[] = "0123456789abcdef";
  char name[] = "wal_0000000000000000.log";
  static_assert(sizeof(name) == kSegmentNameBytes + 1U);
  for (std::size_t i = 20U; i > 4U; --i) {
    name[i - 1U] = digits[seq & 15U];
    seq >>= 4U;
  }
  return std::string(name, kSegmentNameBytes);
}

[[nodiscard]] bool CanonicalSegment(std::string_view name, uint64_t& seq) noexcept {
  if (name.size() != kSegmentNameBytes || !name.starts_with("wal_") ||
      !name.ends_with(".log")) {
    return false;
  }
  uint64_t value = 0U;
  for (const char c : name.substr(4U, 16U)) {
    if (c >= '0' && c <= '9') {
      value = (value << 4U) | static_cast<uint64_t>(c - '0');
    } else if (c >= 'a' && c <= 'f') {
      value = (value << 4U) | static_cast<uint64_t>(c - 'a' + 10);
    } else {
      return false;
    }
  }
  seq = value;
  return value != 0U;
}

[[nodiscard]] bool SameAsciiName(std::string_view name,
                                 std::string_view lowercase) noexcept {
  if (name.size() != lowercase.size()) {
    return false;
  }
  for (std::size_t i = 0; i < name.size(); ++i) {
    const char c = name[i];
    const char folded = c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c;
    if (folded != lowercase[i]) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool ReservedSegment(std::string_view name) noexcept {
  return name.size() >= 8U && SameAsciiName(name.substr(0U, 4U), "wal_") &&
         SameAsciiName(name.substr(name.size() - 4U), ".log");
}

// S1 uses <target>.tmp.<unsigned decimal sequence>. Accept the exact bare
// .tmp suffix as well, but never sweep arbitrary application temporary files.
[[nodiscard]] bool OwnedTemporary(std::string_view name) noexcept {
  const auto marker = name.rfind(".tmp");
  if (marker == std::string_view::npos) {
    return false;
  }
  const auto target = name.substr(0U, marker);
  uint64_t seq = 0U;
  if (target != kMasterName && !CanonicalSegment(target, seq)) {
    return false;
  }
  auto rest = name.substr(marker + 4U);
  if (rest.empty()) {
    return true;
  }
  if (rest.front() != '.' || rest.size() == 1U) {
    return false;
  }
  rest.remove_prefix(1U);
  if (rest.size() > 1U && rest.front() == '0') {
    return false;
  }
  const auto parsed = std::from_chars(rest.data(), rest.data() + rest.size(), seq);
  return parsed.ec == std::errc{} && parsed.ptr == rest.data() + rest.size();
}

namespace master {
constexpr std::array<uint8_t, 8> kMagic{'A', 'E', 'T', 'H', 'W', 'M', 'E', 'T'};
constexpr std::size_t kVersion = kMagic.size();
constexpr std::size_t kBegin = kVersion + sizeof(uint32_t);
constexpr std::size_t kEnd = kBegin + sizeof(LSN);
constexpr std::size_t kKeep = kEnd + sizeof(LSN);
constexpr std::size_t kSequence = kKeep + sizeof(LSN);
constexpr std::size_t kCrc = kSequence + sizeof(uint64_t);
static_assert(kBegin == 12U && kEnd == 20U && kKeep == 28U &&
              kSequence == 36U && kCrc == 44U &&
              kCrc + sizeof(uint32_t) == kWalMasterMetaWireSize);
using Image = std::array<uint8_t, kWalMasterMetaWireSize>;

[[nodiscard]] bool Consistent(const WalMasterMeta& m) noexcept {
  if (m.checkpoint_begin_lsn == kInvalidLSN) {
    return m.checkpoint_end_lsn == kInvalidLSN;
  }
  return m.checkpoint_begin_lsn >= kMinWalRecordLSN &&
         m.checkpoint_end_lsn > m.checkpoint_begin_lsn &&
         m.min_keep_lsn <= m.checkpoint_begin_lsn;
}

[[nodiscard]] Image Encode(const WalMasterMeta& m) noexcept {
  Image image{};
  auto* p = image.data();
  std::memcpy(p, kMagic.data(), kMagic.size());
  le::StoreLE32(p + kVersion, kWalMasterMetaVersion);
  le::StoreLE64(p + kBegin, m.checkpoint_begin_lsn);
  le::StoreLE64(p + kEnd, m.checkpoint_end_lsn);
  le::StoreLE64(p + kKeep, m.min_keep_lsn);
  le::StoreLE64(p + kSequence, m.latest_segment_seq);
  le::StoreLE32(p + kCrc, Crc32c::Compute(p, kCrc));
  return image;
}

[[nodiscard]] Result<WalMasterMeta> Decode(const Image& image) noexcept {
  const auto* p = image.data();
  const uint32_t stored = le::LoadLE32(p + kCrc);
  const uint32_t computed = Crc32c::Compute(p, kCrc);
  if (stored != computed) {
    return Context(Status::ChecksumMismatch("WAL master CRC32C mismatch"),
                   {{"stored", stored}, {"computed", computed}});
  }
  if (std::memcmp(p, kMagic.data(), kMagic.size()) != 0 ||
      le::LoadLE32(p + kVersion) != kWalMasterMetaVersion) {
    return Status::Corruption("Unsupported AETHWMET magic or version");
  }
  WalMasterMeta m{le::LoadLE64(p + kBegin), le::LoadLE64(p + kEnd),
                  le::LoadLE64(p + kKeep), le::LoadLE64(p + kSequence)};
  if (!Consistent(m)) {
    return Status::Corruption("Inconsistent WAL master checkpoint fences");
  }
  return m;
}
}  // namespace master

// Only fixed-size master bytes or a sub-block interrupted header reach here.
// Check size on the opened descriptor, not just on a prior path observation.
[[nodiscard]] Status ReadFixed(FileSystem& fs, const std::string& path,
                               std::span<uint8_t> bytes) {
  AETHER_ASSIGN_OR_RETURN(auto file, fs.OpenRandomAccess(path));
  auto size = file->FileSize();
  Status result;
  if (!size.ok()) {
    result = std::move(size).status();
  } else if (*size != bytes.size()) {
    result = Context(Status::Corruption("Unexpected WAL metadata extent"),
                     {{"expected", bytes.size()}, {"actual", *size}});
  } else {
    Slice view;
    result = file->ReadExact(0U, bytes.size(), bytes.data(), &view);
    if (result.IsEndOfFile()) {
      result = Status::Corruption("WAL metadata shortened during read");
    }
  }
  return Combine(std::move(result), file->Close());
}

[[nodiscard]] Result<std::optional<WalMasterMeta>> ReadMaster(
    FileSystem& fs, const std::string& path) {
  AETHER_ASSIGN_OR_RETURN(const bool present, fs.TryExists(path));
  if (!present) {
    return std::optional<WalMasterMeta>{};
  }
  master::Image image{};
  AETHER_RETURN_IF_ERROR_CTX(ReadFixed(fs, path, image), "reading wal_master.meta");
  AETHER_ASSIGN_OR_RETURN(const auto value, master::Decode(image));
  return std::optional<WalMasterMeta>{value};
}

struct Candidate final {
  uint64_t seq;
  uint64_t size;
  std::string path;
};

struct Inventory final {
  std::vector<Candidate> files;
  std::vector<std::string> temporaries;
};

[[nodiscard]] Result<Inventory> Discover(FileSystem& fs, const std::string& dir) {
  AETHER_ASSIGN_OR_RETURN(const auto names, fs.ListDirectory(dir));
  Inventory inventory;
  for (const auto& name : names) {
    uint64_t seq = 0U;
    if (CanonicalSegment(name, seq)) {
      auto path = common::JoinPath(dir, name);
      AETHER_ASSIGN_OR_RETURN(const auto size, fs.GetFileSize(path));
      inventory.files.push_back(Candidate{seq, size, std::move(path)});
    } else if (OwnedTemporary(name)) {
      inventory.temporaries.push_back(common::JoinPath(dir, name));
    } else if (ReservedSegment(name) ||
               (name != kMasterName && SameAsciiName(name, kMasterName))) {
      return Status::Corruption("Noncanonical name in reserved WAL namespace");
    }
  }
  std::sort(inventory.files.begin(), inventory.files.end(),
            [](const Candidate& a, const Candidate& b) { return a.seq < b.seq; });
  for (std::size_t i = 1U; i < inventory.files.size(); ++i) {
    const uint64_t previous = inventory.files[i - 1U].seq;
    const uint64_t current = inventory.files[i].seq;
    if (previous == kMax || current != previous + 1U) {
      return Context(Status::Corruption("Discontinuous WAL segment sequence"),
                     {{"previous", previous}, {"current", current}});
    }
  }
  return inventory;
}

// A short file has no data block. Only recognize the prefix of an actual
// M27 creation image, never a complete block with a damaged checksum.
[[nodiscard]] Status CheckInterruptedHeader(FileSystem& fs, const Candidate& candidate,
                                             LSN expected_base) {
  if (candidate.size >= kWalBlockSize) {
    return Status::Corruption("WAL creation artifact contains a complete header");
  }
  std::array<uint8_t, kWalBlockSize> observed{};
  const auto n = static_cast<std::size_t>(candidate.size);
  AETHER_RETURN_IF_ERROR(ReadFixed(fs, candidate.path, std::span(observed).first(n)));
  if (n == 0U) {
    return Status::Ok();
  }

  std::array<uint8_t, 44> prefix{};
  std::memcpy(prefix.data(), "AETHWAL1", 8U);
  le::StoreLE32(prefix.data() + 8U, kWalSegmentHeaderVersion);
  le::StoreLE64(prefix.data() + 16U, candidate.seq);
  le::StoreLE64(prefix.data() + 24U, expected_base);
  if (std::memcmp(prefix.data(), observed.data(), std::min<std::size_t>(n, 32U)) != 0) {
    return Status::Corruption("Unrecognized partial WAL successor header");
  }
  if (n > 32U && (le::LoadLE64(observed.data() + 32U) % kWalBlockSize != 0U)) {
    return Status::Corruption("Misaligned capacity in interrupted WAL header");
  }
  if (n >= 40U) {
    const auto capacity = le::LoadLE64(observed.data() + 32U);
    if (!ValidCapacity(capacity) || expected_base > kMax - capacity) {
      return Status::Corruption("Invalid interrupted WAL successor geometry");
    }
    le::StoreLE64(prefix.data() + 32U, capacity);
    le::StoreLE32(prefix.data() + 40U, Crc32c::Compute(prefix.data(), 40U));
    if (std::memcmp(observed.data(), prefix.data(), std::min(n, prefix.size())) != 0 ||
        (n > prefix.size() && !std::all_of(observed.begin() + prefix.size(),
                                            observed.begin() + n,
                                            [](uint8_t v) { return v == 0U; }))) {
      return Status::ChecksumMismatch("Invalid interrupted WAL header suffix");
    }
  }
  return Status::Ok();
}

}  // namespace

enum class Health : uint8_t {
  kHealthy,
  kRecoveryPending,
  kMetadataUncertain,
  kNamespaceUncertain,
  kWriterFailed,
};

enum class Metric : std::size_t {
  kRecords, kBytes, kRollovers, kJumbo, kPoints, kCursors, kMaster,
  kRepairs, kRemoved, kArchived, kIoErrors, kCorruption, kCount,
};

struct Runtime;

// Same-thread recursive A -> B -> A calls must not wait for A's append or
// image lock. This frame also covers synchronous fault and logger callbacks.
class CallFrame final {
 public:
  explicit CallFrame(const Runtime* owner) noexcept
      : owner_(owner), previous_(top_) { top_ = this; }
  CallFrame(const CallFrame&) = delete;
  CallFrame& operator=(const CallFrame&) = delete;
  ~CallFrame() noexcept { top_ = previous_; }

  [[nodiscard]] static bool Contains(const Runtime* owner) noexcept {
    for (auto* item = top_; item != nullptr; item = item->previous_) {
      if (item->owner_ == owner) {
        return true;
      }
    }
    return false;
  }

 private:
  const Runtime* owner_;
  const CallFrame* previous_;
  static thread_local const CallFrame* top_;
};

thread_local const CallFrame* CallFrame::top_ = nullptr;

// Direct callers and cursor operations share admission, not the manager's
// lifetime. After stop, an idle cursor needs only this control and its leases.
struct Runtime final {
  explicit Runtime(const WalOptions& options)
      : fs(options.fs != nullptr ? *options.fs : FileSystem::Default()),
        injector(options.fault_injector), logger(options.logger) {
    if (options.metrics == nullptr) {
      return;
    }
    static constexpr std::string_view names[] = {
        "wal.manager.appended_records", "wal.manager.appended_bytes",
        "wal.manager.segment_rollovers", "wal.manager.jumbo_segments",
        "wal.manager.point_reads", "wal.manager.cursor_opens",
        "wal.manager.master_publications", "wal.manager.tail_repairs",
        "wal.manager.prefix_removed", "wal.manager.segments_archived",
        "wal.manager.io_errors", "wal.manager.corruption_errors",
    };
    static_assert(std::size(names) == static_cast<std::size_t>(Metric::kCount));
    for (std::size_t i = 0U; i < counters.size(); ++i) {
      counters[i] = options.metrics->GetOrCreateCounter(names[i]);
    }
  }

  void Count(Metric metric, uint64_t amount = 1U) const noexcept {
    auto* counter = counters[static_cast<std::size_t>(metric)];
    if (counter != nullptr) {
      counter->Add(amount);
    }
  }

  void Log(LogLevel level, std::string_view message,
           std::initializer_list<Field> fields = {},
           ErrorCode code = ErrorCode::kOk) const noexcept {
    if (logger == nullptr || !logger->ShouldLog(level)) {
      return;
    }
    try {
      std::array<common::LogField, 10> values;
      std::size_t used = 0U;
      if (code != ErrorCode::kOk) {
        values[used++] = common::KV("error_code", code);
      }
      for (const auto& field : fields) {
        if (used == values.size()) {
          break;
        }
        values[used++] = common::KV(field.key, field.value);
      }
      (void)logger->TryLog(level, "wal_manager", message,
                           std::span<const common::LogField>(values.data(), used));
    } catch (const std::bad_alloc&) {
      // Optional diagnostic field ownership cannot change a physical result.
      (void)logger->TryLog(level, "wal_manager", message);
    } catch (const std::length_error&) {
      (void)logger->TryLog(level, "wal_manager", message);
    }
  }

  [[nodiscard]] bool Closing() const noexcept {
    return (population.load(std::memory_order_acquire) & kTopBit) != 0U;
  }

  [[nodiscard]] bool Stop() noexcept {
    return (population.fetch_or(kTopBit, std::memory_order_acq_rel) & kTopBit) == 0U;
  }

  void Drain() noexcept {
    auto value = population.load(std::memory_order_acquire);
    while (value != kTopBit) {
      population.wait(value, std::memory_order_acquire);
      value = population.load(std::memory_order_acquire);
    }
  }

  [[nodiscard]] Status Admit() noexcept {
    if (CallFrame::Contains(this)) [[unlikely]] {
      return Status::Busy("Recursive WAL operation would wait on its owner");
    }
    uint64_t value = population.load(std::memory_order_acquire);
    for (;;) {
      if ((value & kTopBit) != 0U) {
        return Status::Cancelled("WAL manager admission is closed");
      }
      if (value == kTopBit - 1U) [[unlikely]] {
        return Status::Busy("WAL manager admission count exhausted");
      }
      if (population.compare_exchange_weak(value, value + 1U,
                                          std::memory_order_acquire,
                                          std::memory_order_relaxed)) {
        return Status::Ok();
      }
    }
  }

  void Release() noexcept {
    if (population.fetch_sub(1U, std::memory_order_release) == kTopBit + 1U) {
      population.notify_all();
    }
  }

  [[nodiscard]] bool Failed() const noexcept {
    const auto observed = health.load(std::memory_order_acquire);
    return observed != Health::kHealthy && observed != Health::kRecoveryPending;
  }

  [[nodiscard]] Status Writable() const noexcept {
    if (Closing()) {
      return Status::Cancelled("WAL manager is closing");
    }
    const auto state = health.load(std::memory_order_acquire);
    if (state == Health::kHealthy) [[likely]] {
      return Status::Ok();
    }
    if (state == Health::kRecoveryPending) {
      return Status::Busy("WAL tail must be repaired before mutation");
    }
    return failure;
  }

  void CountFailure(const Status& error) const noexcept {
    if (error.IsIoError()) {
      Count(Metric::kIoErrors);
    } else if (error.IsCorruption()) {
      Count(Metric::kCorruption);
    }
  }

  // The first uncertainty is sticky. The release store publishes immutable
  // failure details; never count the same physical error once per group waiter.
  void Poison(Health state, const Status& error) noexcept {
    std::lock_guard lock(failure_mutex);
    if (!Failed()) {
      failure = error;
      CountFailure(error);
      health.store(state, std::memory_order_release);
    }
  }

  template <typename Operation>
  [[nodiscard]] auto Physical(Health risk, Operation&& operation)
      -> decltype(operation()) {
    try {
      auto result = Checked(std::forward<Operation>(operation));
      if (!result.ok()) {
        Poison(risk, Cause(result));
      }
      return result;
    } catch (const common::SimulatedCrashException& crash) {
      Poison(risk, crash.status());
      throw;
    }
  }

  template <typename Operation>
  [[nodiscard]] auto Run(std::string_view name, Operation&& operation)
      -> decltype(operation()) {
    AETHER_RETURN_IF_ERROR(Admit());
    struct Permit final {
      Runtime& runtime;
      ~Permit() noexcept { runtime.Release(); }
    } permit{*this};
    CallFrame frame(this);
    auto result = Checked(std::forward<Operation>(operation));
    // All per-operation locks have gone out of scope. Keep the registration
    // and reentrancy frame through optional synchronous sink delivery.
    if (!result.ok()) {
      const auto& error = Cause(result);
      if (!Failed()) {
        CountFailure(error);
      }
      if (error.IsCorruption() || error.IsIoError() || Failed()) {
        Log(LogLevel::kError, name, {}, error.code());
      }
    }
    return result;
  }

  FileSystem& fs;
  common::FaultInjector* const injector;
  common::RingBufferLogger* const logger;
  std::array<common::Counter*, static_cast<std::size_t>(Metric::kCount)> counters{};
  alignas(64) std::atomic<uint64_t> population{0ULL};
  std::atomic<Health> health{Health::kHealthy};
  std::mutex failure_mutex{};
  Status failure{};
  Status close_outcome{};
  std::atomic<bool> closed{false};
};

// All exclusive claimants are already serialized by the manager append
// mutex. Set intent before draining old readers: a stream of new point reads
// cannot starve publication of the active block.
class ImageGate final {
 public:
  void lock_shared() noexcept {
    uint64_t value = word_.load(std::memory_order_acquire);
    for (;;) {
      if ((value & kTopBit) != 0U || value == kTopBit - 1U) {
        word_.wait(value, std::memory_order_acquire);
        value = word_.load(std::memory_order_acquire);
      } else if (word_.compare_exchange_weak(value, value + 1U,
                                             std::memory_order_acquire,
                                             std::memory_order_relaxed)) {
        return;
      }
    }
  }

  void unlock_shared() noexcept {
    const uint64_t old = word_.fetch_sub(1U, std::memory_order_release);
    if (old == kTopBit + 1U || old == kTopBit - 1U) {
      word_.notify_all();
    }
  }

  void lock() noexcept {
    const uint64_t old = word_.fetch_or(kTopBit, std::memory_order_acq_rel);
    assert((old & kTopBit) == 0U);
    uint64_t observed = old | kTopBit;
    while (observed != kTopBit) {
      word_.wait(observed, std::memory_order_acquire);
      observed = word_.load(std::memory_order_acquire);
    }
  }

  void unlock() noexcept {
    word_.store(0U, std::memory_order_release);
    word_.notify_all();
  }

 private:
  std::atomic<uint64_t> word_{0U};
};

enum class Disposition : uint8_t {
  kWritable, kSealed, kPending, kRepairing, kRetiring, kRetired, kUncertain,
};

struct Segment final {
  Segment(uint64_t sequence, LSN origin, uint64_t bytes, std::string name)
      : seq(sequence), base(origin), capacity(bytes), path(std::move(name)),
        end(origin + kWalBlockSize) {}

  const uint64_t seq;
  const LSN base;
  const uint64_t capacity;
  const std::string path;

  // These observations are published as one cut under the directory lock.
  LSN end;
  LSN last{kInvalidLSN};
  uint64_t restart{kWalBlockSize};
  Disposition state{Disposition::kWritable};
  std::atomic<uint64_t> pins{0U};

  ImageGate image{};
  uint64_t generation{1U};  // Protected by image; saturation disables cache reuse.
  LSN submitted{kInvalidLSN};  // Append owner only, never a durability proof.

  void Changed() noexcept {
    if (generation != kMax) {
      ++generation;
    }
  }
};

using SegmentPtr = std::shared_ptr<Segment>;

struct SegmentCut final {
  SegmentPtr segment{};
  LSN end{kInvalidLSN};
  LSN last{kInvalidLSN};
  uint64_t restart{0U};
  Disposition state{Disposition::kSealed};

  explicit SegmentCut(const SegmentPtr& s) noexcept
      : segment(s), end(s->end), last(s->last), restart(s->restart), state(s->state) {}
  SegmentCut() noexcept = default;

  [[nodiscard]] WalSegmentInfo Info() const {
    return WalSegmentInfo{segment->seq, segment->base, end, segment->path,
                          state == Disposition::kWritable ||
                          state == Disposition::kPending ||
                          state == Disposition::kRepairing};
  }
};

class SegmentLease final {
 public:
  SegmentLease() noexcept = default;
  SegmentLease(const SegmentLease&) = delete;
  SegmentLease& operator=(const SegmentLease&) = delete;
  SegmentLease(SegmentLease&& other) noexcept : cut_(std::move(other.cut_)) {}
  SegmentLease& operator=(SegmentLease&&) = delete;
  ~SegmentLease() noexcept { Reset(); }

  // Acquire while holding directory membership protection. Lifetime of the
  // control itself is not a substitute for exclusion of namespace retirement.
  [[nodiscard]] Status Acquire(const SegmentPtr& segment) noexcept {
    assert(!cut_.segment);
    if (segment->state == Disposition::kRetiring ||
        segment->state == Disposition::kRepairing) {
      return Status::Busy("WAL segment is reserved for maintenance");
    }
    if (segment->state == Disposition::kRetired ||
        segment->state == Disposition::kUncertain) {
      return Status::NotFound("WAL segment is not in the verified live directory");
    }
    auto pins = segment->pins.load(std::memory_order_relaxed);
    for (;;) {
      if (pins == kMax) [[unlikely]] {
        return Status::Busy("WAL segment pin count exhausted");
      }
      if (segment->pins.compare_exchange_weak(pins, pins + 1U,
                                              std::memory_order_relaxed)) {
        break;
      }
    }
    cut_ = SegmentCut(segment);
    return Status::Ok();
  }

  void Reset() noexcept {
    if (cut_.segment) {
      cut_.segment->pins.fetch_sub(1U, std::memory_order_release);
      cut_.segment.reset();
    }
  }

  [[nodiscard]] const SegmentCut& cut() const noexcept { return cut_; }

 private:
  SegmentCut cut_{};
};

struct TailEvidence final {
  uint64_t seq;
  LSN base;
  uint64_t file_size;
  uint64_t fault;
  uint64_t restart;
  LSN last;
  LSN end;
  Status cause;

  [[nodiscard]] bool Matches(const TailEvidence& other) const noexcept {
    return seq == other.seq && base == other.base && file_size == other.file_size &&
           fault == other.fault && restart == other.restart && last == other.last &&
           end == other.end && cause.code() == other.cause.code();
  }
};

namespace {

struct Inspection final {
  WalSegmentHeader header{};
  LSN last{kInvalidLSN};
  LSN end{kInvalidLSN};
  uint64_t restart{kWalBlockSize};
  std::optional<TailEvidence> tail{};
};

struct Anchors final {
  LSN begin{kInvalidLSN};
  LSN end{kInvalidLSN};
  bool found_begin{false};
  bool found_end{false};

  [[nodiscard]] Status Observe(const WalRecord& record) noexcept {
    if (record.lsn == begin) {
      if (record.type != WalRecordType::kCheckpointBegin) {
        return Status::Corruption("WAL master begin does not identify CHECKPOINT_BEGIN");
      }
      found_begin = true;
    }
    if (record.lsn == end) {
      if (record.type != WalRecordType::kCheckpointEnd) {
        return Status::Corruption("WAL master end does not identify CHECKPOINT_END");
      }
      found_end = true;
    }
    return Status::Ok();
  }
};

[[nodiscard]] Result<Inspection> InspectSegment(FileSystem& fs,
                                               const Candidate& candidate,
                                               bool later, Anchors* anchors) {
  AETHER_ASSIGN_OR_RETURN(auto reader, WalSegmentReader::Open(&fs, candidate.path));
  Inspection result;
  result.header = reader->Header();
  const auto& h = result.header;
  if (h.segment_seq != candidate.seq || h.base_lsn % kWalBlockSize != 0U ||
      h.base_lsn / kWalBlockSize < candidate.seq - 1U) {
    return Context(Status::Corruption("WAL filename or global origin disagrees with header"),
                   {{"filename_seq", candidate.seq}, {"header_seq", h.segment_seq},
                    {"base_lsn", h.base_lsn}});
  }
  const bool sealed = (h.flags & kSegmentFlagClosed) != 0U;
  result.end = h.base_lsn + kWalBlockSize;
  for (;;) {
    auto event = reader->ReadNext(later);
    if (event.kind == WalReadEventKind::kRecord) {
      if (event.record.lsn < result.end || event.next_valid_offset <= event.file_offset ||
          event.next_valid_offset > h.segment_capacity) {
        return Status::Corruption("Nonmonotonic WAL record geometry");
      }
      if (anchors != nullptr) {
        AETHER_RETURN_IF_ERROR(anchors->Observe(event.record));
      }
      result.last = event.record.lsn;
      result.end = h.base_lsn + event.next_valid_offset;
      continue;
    }
    if (event.kind == WalReadEventKind::kCorrupted ||
        (event.kind == WalReadEventKind::kTornTail && (sealed || later))) {
      return Context(std::move(event.error_status),
                     {{"segment", candidate.seq}, {"offset", event.file_offset}});
    }
    result.restart = event.next_valid_offset;
    if (result.restart > candidate.size || result.restart < result.end - h.base_lsn) {
      return Status::Corruption("WAL segment restart outside verified extent");
    }
    if (event.kind == WalReadEventKind::kTornTail) {
      result.tail.emplace(TailEvidence{candidate.seq, h.base_lsn, candidate.size,
                                       event.file_offset, result.restart, result.last,
                                       result.end, std::move(event.error_status)});
    }
    break;
  }
  if (later && !sealed) {
    return Status::Corruption("Unsealed WAL generation precedes later history");
  }
  AETHER_ASSIGN_OR_RETURN(const auto size, fs.GetFileSize(candidate.path));
  if (size != candidate.size) {
    return Status::IoError("WAL segment changed during history validation");
  }
  return result;
}

[[nodiscard]] Result<std::unique_ptr<WalSegmentReader>> OpenImage(
    FileSystem& fs, const SegmentCut& cut) {
  const auto& segment = *cut.segment;
  AETHER_ASSIGN_OR_RETURN(auto reader, WalSegmentReader::Open(&fs, segment.path));
  const auto& h = reader->Header();
  if (h.segment_seq != segment.seq || h.base_lsn != segment.base ||
      h.segment_capacity != segment.capacity ||
      (cut.state == Disposition::kSealed && (h.flags & kSegmentFlagClosed) == 0U)) {
    return Status::Corruption("WAL physical image disagrees with retained segment");
  }
  return reader;
}

[[nodiscard]] WalReadEvent CursorFailure(uint64_t offset, uint64_t restart,
                                         Status error) noexcept {
  return WalReadEvent{WalReadEventKind::kCorrupted, {}, offset, restart,
                      std::move(error)};
}

class CursorAdmission final {
 public:
  explicit CursorAdmission(std::atomic_flag& busy) noexcept : busy_(busy) {}
  CursorAdmission(const CursorAdmission&) = delete;
  CursorAdmission& operator=(const CursorAdmission&) = delete;
  ~CursorAdmission() noexcept { busy_.clear(std::memory_order_release); }

 private:
  std::atomic_flag& busy_;
};

}  // namespace

struct WalCursorState final {
  explicit WalCursorState(std::shared_ptr<Runtime> service, LSN start) noexcept
      : runtime(std::move(service)), lower(start) {}

  std::shared_ptr<Runtime> runtime;
  const LSN lower;
  std::vector<SegmentLease> leases{};
  std::optional<TailEvidence> tail{};
  std::size_t index{0U};
  std::unique_ptr<WalSegmentReader> reader{};
  uint64_t generation{0U};
  uint64_t resume{kWalBlockSize};
  uint64_t previous_start{0U};
  bool exact_start{false};
  std::optional<WalReadEvent> terminal{};
  std::atomic_flag busy = ATOMIC_FLAG_INIT;
  std::atomic<uint64_t> current_seq{0U};
  std::atomic<LSN> current_base{kInvalidLSN};
  std::atomic<LSN> restart_lsn{kInvalidLSN};

  void Observe(const Segment& segment, const WalReadEvent& event) noexcept {
    current_seq.store(segment.seq, std::memory_order_release);
    current_base.store(segment.base, std::memory_order_release);
    restart_lsn.store(segment.base + event.next_valid_offset, std::memory_order_release);
  }

  void ReleaseSegment() noexcept {
    reader.reset();
    leases[index].Reset();
    ++index;
    generation = 0U;
    previous_start = 0U;
    resume = kWalBlockSize;
    exact_start = false;
  }

  // Never seek directly onto a padding byte following a record. On cache
  // invalidation replay exactly the previous record and validate its endpoint;
  // M27 then consumes any implicit/explicit padding in its normal grammar.
  [[nodiscard]] Status Position(const SegmentCut& cut, bool later) {
    const auto& segment = *cut.segment;
    if (reader && generation == segment.generation && generation != kMax) {
      return Status::Ok();
    }
    reader.reset();
    AETHER_ASSIGN_OR_RETURN(auto fresh, OpenImage(runtime->fs, cut));
    if (previous_start != 0U) {
      AETHER_RETURN_IF_ERROR(fresh->SeekToOffset(previous_start));
      auto prior = fresh->ReadNext(later);
      if (prior.kind != WalReadEventKind::kRecord) {
        if (!prior.error_status.ok()) {
          return std::move(prior.error_status);
        }
        return Status::Corruption("WAL snapshot lost its preceding record");
      }
      if (prior.file_offset != previous_start || prior.next_valid_offset != resume) {
        return Status::Corruption("WAL record changed across active-image publication");
      }
    } else if (exact_start) {
      AETHER_RETURN_IF_ERROR(fresh->SeekToOffset(lower - segment.base));
      resume = lower - segment.base;
    }
    reader = std::move(fresh);
    generation = segment.generation;
    return Status::Ok();
  }

  [[nodiscard]] WalReadEvent ReadImage(const SegmentCut& cut, bool later) {
    const auto& segment = *cut.segment;
    std::shared_lock guard(cut.segment->image);
    if (cut.state != Disposition::kSealed && runtime->Failed()) {
      return CursorFailure(resume, resume, runtime->failure);
    }
    Status positioned = Position(cut, later);
    if (!positioned.ok()) {
      return CursorFailure(resume, resume, std::move(positioned));
    }
    auto event = reader->ReadNext(later);
    const uint64_t end = cut.end - segment.base;
    if (event.kind == WalReadEventKind::kRecord) {
      if (event.file_offset < resume || event.next_valid_offset > end ||
          event.next_valid_offset <= event.file_offset ||
          event.record.lsn != segment.base + event.file_offset) {
        return CursorFailure(event.file_offset, resume,
                             Status::Corruption("WAL record crosses snapshot boundary"));
      }
      return event;
    }
    if (event.kind == WalReadEventKind::kTornTail) {
      if (later || !tail || tail->seq != segment.seq || resume != end ||
          event.file_offset != tail->fault || event.next_valid_offset != tail->restart ||
          event.error_status.code() != tail->cause.code()) {
        event.kind = WalReadEventKind::kCorrupted;
      }
    } else if (event.kind == WalReadEventKind::kCleanEof &&
               (resume != end || cut.state == Disposition::kPending)) {
      return CursorFailure(event.file_offset, resume,
                           Status::Corruption("WAL history ended before its snapshot"));
    }
    return event;
  }

  [[nodiscard]] WalReadEvent Finish(WalReadEvent event) {
    // A terminal repair diagnostic is detached before releasing the last pin.
    // The caller can immediately repair without first destroying the cursor.
    terminal.emplace(WalReadEvent{event.kind, {}, event.file_offset,
                                  event.next_valid_offset, event.error_status});
    reader.reset();
    leases.clear();
    tail.reset();
    return event;
  }

  [[nodiscard]] WalReadEvent Step() {
    if (terminal) {
      return WalReadEvent{terminal->kind, {}, terminal->file_offset,
                          terminal->next_valid_offset, terminal->error_status};
    }
    while (index < leases.size()) {
      const auto& cut = leases[index].cut();
      const auto& segment = *cut.segment;
      const bool later = index + 1U < leases.size();
      const uint64_t end = cut.end - segment.base;
      // A lower bound past the captured tip neither scans the last segment
      // nor presents an earlier recovery event as a record in this range.
      if (!later && previous_start == 0U && lower > segment.base + cut.restart) {
        WalReadEvent eof{WalReadEventKind::kCleanEof, {}, cut.restart, cut.restart,
                         Status::Ok()};
        Observe(segment, eof);
        return Finish(std::move(eof));
      }
      if (resume == end && cut.state != Disposition::kPending) {
        if (later) {
          uint64_t next_base = 0U;
          const auto& successor = *leases[index + 1U].cut().segment;
          if (segment.seq == kMax || successor.seq != segment.seq + 1U ||
              !AlignBlock(cut.end, next_base) || next_base != successor.base) {
            auto bad = CursorFailure(resume, resume,
                                     Status::Corruption("Discontinuous WAL cursor snapshot"));
            Observe(segment, bad);
            return Finish(std::move(bad));
          }
          ReleaseSegment();
          continue;
        }
        WalReadEvent eof{WalReadEventKind::kCleanEof, {}, cut.restart, cut.restart,
                         Status::Ok()};
        Observe(segment, eof);
        return Finish(std::move(eof));
      }

      auto event = ReadImage(cut, later);
      if (event.kind == WalReadEventKind::kRecord) {
        previous_start = event.file_offset;
        resume = event.next_valid_offset;
        if (event.record.lsn < lower) {
          continue;
        }
        Observe(segment, event);
        return event;
      }
      Observe(segment, event);
      if (event.kind == WalReadEventKind::kCorrupted ||
          event.kind == WalReadEventKind::kTornTail) {
        runtime->CountFailure(event.error_status);
        runtime->Log(event.kind == WalReadEventKind::kTornTail ? LogLevel::kWarn
                                                               : LogLevel::kError,
                     "WAL cursor stopped", {{"segment_seq", segment.seq},
                     {"offset", event.file_offset}, {"restart_offset", event.next_valid_offset}},
                     event.error_status.code());
        if (!event.error_status.IsCorruption()) {
          reader.reset();
          return event;
        }
      }
      return Finish(std::move(event));
    }
    return Finish(WalReadEvent{});
  }

  [[nodiscard]] WalReadEvent Next() {
    if (busy.test_and_set(std::memory_order_acquire)) {
      return CursorFailure(0U, 0U, Status::Busy("WAL cursor is already in use"));
    }
    CursorAdmission use(busy);
    auto result = runtime->Run("WAL cursor read failed",
                               [&]() -> Result<WalReadEvent> { return Step(); });
    if (!result.ok()) {
      return CursorFailure(resume, resume, std::move(result).status());
    }
    return std::move(result).value();
  }
};

namespace {

[[nodiscard]] GroupCommitOptions CommitOptions(const WalOptions& options) noexcept {
  auto selected = options.group_commit;
  if (selected.metrics == nullptr) {
    selected.metrics = options.metrics;
  }
  return selected;
}

struct Rollover final {
  uint64_t predecessor{0U};
  LSN sealed_through{kInvalidLSN};
  uint64_t installed{0U};
  LSN base{kInvalidLSN};
  uint64_t capacity{0U};
};

struct Retention final {
  LSN cutoff{kInvalidLSN};
  uint64_t stop_seq{0U};
  uint64_t tip_seq{0U};
  std::size_t completed{0U};
  uint64_t attempted{0U};
};

}  // namespace

struct WalHistory final {
  explicit WalHistory(const WalOptions& options)
      : runtime(std::make_shared<Runtime>(options)), dir(options.wal_dir),
        master_path(common::JoinPath(dir, kMasterName)),
        archive_dir(common::JoinPath(dir, kArchiveName)),
        ordinary_capacity(options.segment_capacity), archive(options.enable_archiving),
        group([this](LSN target) { return SyncThrough(target); }, CommitOptions(options)) {}

  ~WalHistory() noexcept {
    // Do not implicitly make a crash durable. Idle cursors keep only their
    // controls; stop and join any actual cursor operations before teardown.
    (void)runtime->Stop();
    group.Shutdown();
    runtime->Drain();
  }

  const std::shared_ptr<Runtime> runtime;
  const std::string dir;
  const std::string master_path;
  const std::string archive_dir;
  const uint64_t ordinary_capacity;
  const bool archive;

  // Nested order: maintenance -> append -> image -> directory. A standalone
  // directory lookup must drop its lock before waiting for append or image.
  // No directory lock spans file I/O. Never join M28 under these locks.
  std::mutex maintenance_mutex{};
  std::mutex append_mutex{};
  mutable std::shared_mutex directory_mutex{};
  std::vector<SegmentPtr> segments{};
  std::size_t first{0U};
  std::optional<WalMasterMeta> master_meta{};
  std::optional<TailEvidence> pending_tail{};
  std::optional<std::pair<uint64_t, LSN>> repaired{};

  SegmentPtr active{};
  std::unique_ptr<WalSegmentWriter> writer{};
  LSN sealed_through{kInvalidLSN};
  LSN physical_through{kInvalidLSN};
  alignas(64) std::atomic<LSN> accepted{kInvalidLSN};
  std::atomic<LSN> next{kInvalidLSN};
  GroupCommitManager group;

  [[nodiscard]] Status Initialize();
  [[nodiscard]] Status VerifyInventory(const Inventory& inventory, bool& interrupted);
  [[nodiscard]] Status PrepareNamespace(const Inventory& inventory, bool interrupted);
  [[nodiscard]] Status RestoreWriters();
  [[nodiscard]] Status ValidateMetaBounds(const WalMasterMeta& candidate,
                                          bool persisted) const;
  [[nodiscard]] Status ReserveEntry();
  [[nodiscard]] Status Install(uint64_t seq, LSN base, uint64_t capacity,
                               SegmentPtr prepared);
  [[nodiscard]] LSN ProspectiveLocked() const noexcept;
  [[nodiscard]] Status RotateLocked(std::size_t length, Rollover& transition);
  [[nodiscard]] Result<LSN> Append(WalRecord* record);
  [[nodiscard]] Result<LSN> AppendLocked(WalRecord& record, std::size_t length,
                                         Rollover& transition);
  [[nodiscard]] Status PublishImageLocked();
  [[nodiscard]] Result<LSN> SyncThrough(LSN target);
  [[nodiscard]] Status SyncActiveLocked();
  [[nodiscard]] Status Flush(LSN target);

  [[nodiscard]] std::size_t LocateLocked(LSN target) const noexcept;
  [[nodiscard]] Result<WalRecord> Point(LSN target);
  [[nodiscard]] Status Snapshot(WalCursorState& snapshot);
  [[nodiscard]] std::vector<WalSegmentInfo> List() const;
  [[nodiscard]] std::optional<WalMasterMeta> Meta() const;

  [[nodiscard]] Status WriteMeta(const WalMasterMeta& candidate);
  [[nodiscard]] Status PublishMetaLocked(const WalMasterMeta& candidate);
  [[nodiscard]] Result<std::size_t> Trim(LSN safe);
  [[nodiscard]] Status TrimLocked(LSN safe, Retention& plan);
  [[nodiscard]] Status Retire(const SegmentPtr& entry, bool& pinned);
  [[nodiscard]] Status Repair(LSN cut);
  [[nodiscard]] Status RepairLocked(LSN cut, LSN& proof);
  [[nodiscard]] Status RevalidateTail(const TailEvidence& evidence);
  [[nodiscard]] Status Close();
  [[nodiscard]] Status FinalBarrier(LSN& proof);
};

Status WalHistory::ValidateMetaBounds(const WalMasterMeta& candidate,
                                      bool persisted) const {
  std::shared_lock lock(directory_mutex);
  const auto code = persisted ? ErrorCode::kCorruption : ErrorCode::kInvalidArgument;
  if (first == segments.size()) {
    return Status(code, "WAL master references an absent history");
  }
  const auto& oldest = *segments[first];
  const auto& tip = *segments.back();
  const LSN retained_start = oldest.base + kWalBlockSize;
  if (!master::Consistent(candidate) || candidate.latest_segment_seq > tip.seq ||
      (oldest.seq != 1U && candidate.min_keep_lsn < oldest.base) ||
      candidate.min_keep_lsn > tip.base + tip.restart ||
      (candidate.checkpoint_begin_lsn != kInvalidLSN &&
       (candidate.checkpoint_begin_lsn < retained_start ||
        candidate.checkpoint_end_lsn >= tip.end))) {
    return Context(Status(code, "WAL master disagrees with retained history"),
                   {{"first_segment", oldest.seq}, {"latest_segment", tip.seq},
                    {"checkpoint_begin", candidate.checkpoint_begin_lsn},
                    {"checkpoint_end", candidate.checkpoint_end_lsn},
                    {"min_keep", candidate.min_keep_lsn}});
  }
  return Status::Ok();
}

Status WalHistory::VerifyInventory(const Inventory& inventory, bool& interrupted) {
  auto& fs = runtime->fs;
  const auto& files = inventory.files;
  if (files.empty()) {
    if (master_meta) {
      return Status::Corruption("WAL master exists without retained WAL history");
    }
    AETHER_ASSIGN_OR_RETURN(const bool exists, fs.TryExists(archive_dir));
    if (exists) {
      AETHER_ASSIGN_OR_RETURN(const auto archived, fs.ListDirectory(archive_dir));
      if (std::any_of(archived.begin(), archived.end(), ReservedSegment)) {
        return Status::Corruption("Archived WAL exists without live history");
      }
    }
    return Status::Ok();
  }
  if (files.front().seq != 1U && (!master_meta || master_meta->min_keep_lsn == 0U)) {
    return Status::Corruption("Missing WAL prefix without retention authorization");
  }

  Anchors anchors;
  if (master_meta) {
    anchors.begin = master_meta->checkpoint_begin_lsn;
    anchors.end = master_meta->checkpoint_end_lsn;
  }
  segments.reserve(files.size());
  LSN latest = kInvalidLSN;
  for (std::size_t i = 0U; i < files.size(); ++i) {
    const auto& file = files[i];
    const bool later = i + 1U < files.size();
    LSN expected = 0U;
    if (!segments.empty() && !AlignBlock(segments.back()->end, expected)) {
      return Status::Corruption("WAL successor origin overflows LSN domain");
    }

    if (file.size < kWalBlockSize) {
      if (later || segments.empty() || segments.back()->state != Disposition::kSealed ||
          (master_meta && master_meta->latest_segment_seq >= file.seq)) {
        return Status::Corruption("Unproven incomplete WAL segment header");
      }
      AETHER_RETURN_IF_ERROR(CheckInterruptedHeader(fs, file, expected));
      interrupted = true;
      break;
    }

    AETHER_ASSIGN_OR_RETURN(auto scan, InspectSegment(fs, file, later, &anchors));
    const auto& h = scan.header;
    if ((!segments.empty() || file.seq == 1U) && h.base_lsn != expected) {
      return Context(Status::Corruption("WAL segment origin is discontinuous"),
                     {{"segment_seq", file.seq}, {"observed", h.base_lsn},
                      {"expected", expected}});
    }
    auto entry = std::make_shared<Segment>(file.seq, h.base_lsn, h.segment_capacity,
                                           file.path);
    entry->end = scan.end;
    entry->last = scan.last;
    entry->restart = scan.restart;
    entry->submitted = scan.last;
    if (scan.last != kInvalidLSN) {
      latest = scan.last;
    }
    if (scan.tail) {
      entry->state = Disposition::kPending;
      pending_tail = std::move(scan.tail);
    } else if ((h.flags & kSegmentFlagClosed) != 0U) {
      entry->state = Disposition::kSealed;
    }
    segments.push_back(std::move(entry));
  }
  if (master_meta) {
    AETHER_RETURN_IF_ERROR(ValidateMetaBounds(*master_meta, true));
    if (anchors.begin != kInvalidLSN && (!anchors.found_begin || !anchors.found_end)) {
      return Status::Corruption("WAL master checkpoint not found in complete history");
    }
  }
  accepted.store(latest, std::memory_order_release);
  return Status::Ok();
}

Status WalHistory::PrepareNamespace(const Inventory& inventory, bool interrupted) {
  auto& fs = runtime->fs;
  if (archive) {
    AETHER_RETURN_IF_ERROR(fs.CreateDirIfMissing(archive_dir));
  }
  for (const auto& path : inventory.temporaries) {
    AETHER_RETURN_IF_ERROR_CTX(fs.RemoveFile(path), "removing WAL temporary artifact");
  }
  if (interrupted) {
    const auto& candidate = inventory.files.back();
    AETHER_ASSIGN_OR_RETURN(const auto size, fs.GetFileSize(candidate.path));
    if (size != candidate.size) {
      return Status::IoError("Interrupted WAL successor changed during discovery");
    }
    AETHER_RETURN_IF_ERROR_CTX(fs.RemoveFile(candidate.path),
                               "removing interrupted WAL successor");
  }
  // Also establish a namespace barrier when reopening after an uncertain
  // directory publication from an earlier process.
  AETHER_RETURN_IF_ERROR(fs.SyncDir(dir));
  if (archive) {
    AETHER_RETURN_IF_ERROR(fs.SyncDir(archive_dir));
  }
  return Status::Ok();
}

Status WalHistory::Initialize() {
  auto& fs = runtime->fs;
  AETHER_ASSIGN_OR_RETURN(const bool existed, fs.TryExists(dir));
  AETHER_RETURN_IF_ERROR(fs.CreateDirRecursive(dir));
  if (!existed) {
    AETHER_RETURN_IF_ERROR(fs.SyncDir(common::ParentDir(dir)));
  }
  AETHER_ASSIGN_OR_RETURN(master_meta, ReadMaster(fs, master_path));
  AETHER_ASSIGN_OR_RETURN(const auto inventory, Discover(fs, dir));
  bool interrupted = false;
  AETHER_RETURN_IF_ERROR(VerifyInventory(inventory, interrupted));
  // Validation above is read-only. Do not remove even a candidate successor
  // until all earlier headers, records and checkpoint references have passed.
  AETHER_RETURN_IF_ERROR(PrepareNamespace(inventory, interrupted));
  AETHER_RETURN_IF_ERROR(RestoreWriters());
  group.AdvanceFlushedLsnMonotonic(physical_through);
  if (pending_tail) {
    runtime->CountFailure(pending_tail->cause);
    runtime->Log(LogLevel::kWarn, "WAL recovery requires final suffix repair",
                 {{"segment_seq", pending_tail->seq}, {"offset", pending_tail->fault},
                  {"restart_offset", pending_tail->restart}}, pending_tail->cause.code());
  } else {
    runtime->Log(LogLevel::kInfo, existed ? "WAL history opened" : "WAL initialized",
                 {{"segment_seq", active->seq}, {"base_lsn", active->base},
                  {"segment_capacity", active->capacity}, {"segments", segments.size()},
                  {"durable_lsn", physical_through}, {"interrupted_successor", interrupted}});
  }
  return Status::Ok();
}

Status WalHistory::RestoreWriters() {
  auto& fs = runtime->fs;
  // Cold path: establish contiguous physical proof one descriptor at a time.
  // A successful pread alone does not prove an earlier process's barrier.
  for (const auto& entry : segments) {
    if (entry->state != Disposition::kSealed) {
      break;
    }
    AETHER_ASSIGN_OR_RETURN(auto file, fs.OpenReadWrite(entry->path, false, false));
    Status barrier = file->Sync(true);
    AETHER_RETURN_IF_ERROR_CTX(Combine(std::move(barrier), file->Close()),
                               "establishing restored WAL predecessor durability");
    if (entry->last != kInvalidLSN) {
      sealed_through = entry->last;
    }
  }
  physical_through = sealed_through;

  if (segments.empty() || segments.back()->state == Disposition::kSealed) {
    uint64_t seq = 1U;
    LSN base = 0U;
    if (!segments.empty()) {
      const auto& tip = *segments.back();
      if (tip.seq == kMax || !AlignBlock(tip.end, base) ||
          base > kMax - ordinary_capacity) {
        return Status::OutOfRange("WAL successor sequence or LSN exhausted");
      }
      seq = tip.seq + 1U;
    }
    auto entry = std::make_shared<Segment>(seq, base, ordinary_capacity,
                                           common::JoinPath(dir, SegmentName(seq)));
    AETHER_RETURN_IF_ERROR(ReserveEntry());
    return Install(seq, base, ordinary_capacity, std::move(entry));
  }

  active = segments.back();
  if (pending_tail) {
    runtime->health.store(Health::kRecoveryPending, std::memory_order_release);
    return Status::Ok();
  }
  AETHER_ASSIGN_OR_RETURN(writer, WalSegmentWriter::OpenForAppend(
                                      &fs, active->path, active->restart, runtime->injector));
  AETHER_RETURN_IF_ERROR(writer->Sync(kInvalidLSN));
  physical_through = accepted.load(std::memory_order_acquire);
  next.store(ProspectiveLocked(), std::memory_order_release);
  return Status::Ok();
}

// Only the append owner can grow the tail. Prefix retirement can shrink
// membership during unlocked allocation but cannot increase the requirement.
Status WalHistory::ReserveEntry() {
  std::size_t capacity = 0U;
  {
    std::unique_lock lock(directory_mutex);
    if (first >= 64U && first >= segments.size() - first) {
      segments.erase(segments.begin(), segments.begin() + first);
      first = 0U;
    }
    if (segments.size() < segments.capacity()) {
      return Status::Ok();
    }
    const auto live = segments.size() - first;
    if (live == segments.max_size()) {
      return Status::OutOfRange("WAL segment directory exhausted");
    }
    capacity = live + std::min(segments.max_size() - live, std::max<std::size_t>(8U, live));
  }
  std::vector<SegmentPtr> fresh;
  fresh.reserve(capacity);
  {
    std::unique_lock lock(directory_mutex);
    for (std::size_t i = first; i < segments.size(); ++i) {
      fresh.push_back(std::move(segments[i]));
    }
    segments.swap(fresh);
    first = 0U;
  }
  return Status::Ok();
}

LSN WalHistory::ProspectiveLocked() const noexcept {
  if (!writer || !active) {
    return kInvalidLSN;
  }
  const LSN local = writer->NextWriteLsn();
  if (local != kInvalidLSN) {
    return local;
  }
  LSN base = 0U;
  const uint64_t endpoint = writer->CurrentFileOffset();
  if (active->seq == kMax || endpoint > active->capacity ||
      !AlignBlock(active->base + endpoint, base) || base > kMax - ordinary_capacity) {
    return kInvalidLSN;
  }
  return base + kWalBlockSize;
}

Status WalHistory::Install(uint64_t seq, LSN base, uint64_t capacity,
                            SegmentPtr prepared) {
  AETHER_ASSIGN_OR_RETURN(auto fresh, WalSegmentWriter::Create(
      &runtime->fs, prepared->path, seq, base, capacity, runtime->injector));
  if (fresh->CurrentFileOffset() != kWalBlockSize ||
      fresh->NextWriteLsn() != base + kWalBlockSize) {
    return Status::InternalError("New WAL writer disagrees with successor plan");
  }
  {
    std::unique_lock lock(directory_mutex);
    if (segments.size() >= segments.capacity() || prepared->seq != seq ||
        prepared->base != base || prepared->capacity != capacity) {
      return Status::InternalError("Unprepared WAL directory installation");
    }
    if (active) {
      active->state = Disposition::kSealed;
    }
    segments.push_back(prepared);
    active = std::move(prepared);
    writer = std::move(fresh);
    next.store(base + kWalBlockSize, std::memory_order_release);
  }
  return Status::Ok();
}

Status WalHistory::RotateLocked(std::size_t length, Rollover& transition) {
  const auto previous = active;
  const uint64_t offset = writer->CurrentFileOffset();
  const LSN prospective = writer->NextWriteLsn();
  if (previous->seq == kMax || offset > previous->capacity) {
    return Status::OutOfRange("WAL sequence or physical cursor exhausted");
  }
  AETHER_ASSIGN_OR_RETURN(const auto capacity, FreshCapacity(ordinary_capacity, length));
  LSN base = 0U;
  if (!AlignBlock(previous->base + offset, base) || base > kMax - capacity) {
    return Status::OutOfRange("WAL successor LSN range exhausted");
  }
  LSN normalized = 0U;
  if (prospective != kInvalidLSN &&
      (!AlignBlock(prospective, normalized) || normalized != base)) {
    return Status::InternalError("WAL writer and successor origin disagree");
  }
  const uint64_t seq = previous->seq + 1U;
  auto prepared = std::make_shared<Segment>(seq, base, capacity,
                                            common::JoinPath(dir, SegmentName(seq)));
  AETHER_RETURN_IF_ERROR(ReserveEntry());
  AETHER_ASSIGN_OR_RETURN(const bool exists, runtime->fs.TryExists(prepared->path));
  if (exists) {
    return Status::AlreadyExists("WAL successor name already occupied");
  }

  // From here the previous writer cannot be resurrected. Its successful
  // seal is independent durability evidence even if successor creation fails.
  std::unique_lock image(previous->image);
  Status result = runtime->Physical(Health::kWriterFailed, [&]() -> Status {
    AETHER_RETURN_IF_ERROR(writer->SealAndClose());
    previous->Changed();
    previous->submitted = previous->last;
    sealed_through = accepted.load(std::memory_order_acquire);
    physical_through = sealed_through;
    transition.predecessor = previous->seq;
    transition.sealed_through = sealed_through;
    AETHER_RETURN_IF_ERROR(Install(seq, base, capacity, std::move(prepared)));
    transition.installed = seq;
    transition.base = base;
    transition.capacity = capacity;
    if (!writer->CanFitRecord(length)) {
      return Status::InternalError("Fresh WAL segment rejected planned record extent");
    }
    return Status::Ok();
  });
  if (!result.ok()) {
    std::unique_lock directory(directory_mutex);
    previous->state = transition.predecessor == 0U ? Disposition::kUncertain
                                                 : Disposition::kSealed;
  }
  return result;
}

Result<LSN> WalHistory::AppendLocked(WalRecord& record, std::size_t length,
                                      Rollover& transition) {
  std::lock_guard append(append_mutex);
  AETHER_RETURN_IF_ERROR(runtime->Writable());
  if (!writer->CanFitRecord(length)) {
    AETHER_RETURN_IF_ERROR(RotateLocked(length, transition));
  }

  std::unique_lock image(active->image);
  const uint64_t before = writer->CurrentFileOffset();
  const LSN expected = writer->NextWriteLsn();
  Result<LSN> assigned = kInvalidLSN;
  try {
    assigned = writer->AppendRecord(&record);
  } catch (const common::SimulatedCrashException& crash) {
    runtime->Poison(Health::kWriterFailed, crash.status());
    throw;
  }
  if (!assigned.ok()) {
    // We proved fit before entering M27. A withdrawn fitting position means
    // physical uncertainty, not ordinary capacity exhaustion. Do not retry.
    if (!writer->CanFitRecord(length) || writer->CurrentFileOffset() != before) {
      runtime->Poison(Health::kWriterFailed, assigned.status());
    }
    return std::move(assigned).status();
  }
  const uint64_t after = writer->CurrentFileOffset();
  if (*assigned != expected || record.lsn != *assigned ||
      *assigned <= accepted.load(std::memory_order_relaxed) ||
      after <= before || after > active->capacity) [[unlikely]] {
    Status error = Status::InternalError("Accepted WAL record disagrees with physical plan");
    runtime->Poison(Health::kWriterFailed, error);
    return error;
  }

  if (before / kWalBlockSize != after / kWalBlockSize) {
    active->Changed();
    active->submitted = after % kWalBlockSize == 0U ? *assigned : active->last;
  }
  {
    std::unique_lock lock(directory_mutex);
    active->last = *assigned;
    active->end = active->base + after;
    active->restart = after;
    repaired.reset();
    accepted.store(*assigned, std::memory_order_release);
    next.store(ProspectiveLocked(), std::memory_order_release);
  }
  return *assigned;
}

Result<LSN> WalHistory::Append(WalRecord* record) {
  if (record == nullptr) {
    return Status::InvalidArgument("Missing WAL record");
  }
  const auto type = static_cast<uint8_t>(record->type);
  const auto engine = static_cast<uint8_t>(record->engine_kind);
  const auto length = WalRecordCodec::SerializedSize(*record);
  if (type < static_cast<uint8_t>(WalRecordType::kBegin) ||
      type > static_cast<uint8_t>(WalRecordType::kDdl) ||
      engine > static_cast<uint8_t>(WalEngineKind::kCatalog) ||
      length < kWalRecordFixedPrefixSize || length > kMaxLogical) {
    return Status::InvalidArgument("Invalid logical WAL record before placement");
  }
  Rollover transition;
  auto result = AppendLocked(*record, length, transition);
  // Reconcile M28 and deliver diagnostics only after releasing append/image.
  if (transition.predecessor != 0U) {
    group.AdvanceFlushedLsnMonotonic(transition.sealed_through);
    runtime->Log(LogLevel::kInfo, "WAL predecessor sealed",
                 {{"segment_seq", transition.predecessor},
                  {"durable_lsn", transition.sealed_through}});
  }
  if (transition.installed != 0U) {
    runtime->Count(Metric::kRollovers);
    const bool jumbo = transition.capacity > ordinary_capacity;
    if (jumbo) {
      runtime->Count(Metric::kJumbo);
    }
    runtime->Log(LogLevel::kInfo, jumbo ? "Jumbo WAL segment installed"
                                       : "WAL segment rolled over",
                 {{"segment_seq", transition.installed}, {"base_lsn", transition.base},
                  {"segment_capacity", transition.capacity}});
  }
  if (result.ok()) {
    runtime->Count(Metric::kRecords);
    runtime->Count(Metric::kBytes, length);
  }
  return result;
}

// Visibility for a physical reader is weaker than a durable barrier.
Status WalHistory::PublishImageLocked() {
  if (active->submitted == active->last) {
    return Status::Ok();
  }
  std::unique_lock image(active->image);
  AETHER_RETURN_IF_ERROR(runtime->Physical(Health::kWriterFailed, [&] {
    return writer->FlushToOs(kInvalidLSN);
  }));
  active->submitted = active->last;
  active->Changed();
  return Status::Ok();
}

Status WalHistory::SyncActiveLocked() {
  std::unique_lock image(active->image);
  AETHER_RETURN_IF_ERROR(runtime->Physical(Health::kWriterFailed, [&] {
    return writer->Sync(kInvalidLSN);
  }));
  if (active->submitted != active->last) {
    active->Changed();
  }
  active->submitted = active->last;
  // The record cut is sampled before releasing the writer. A later append
  // cannot accidentally be reported as included in this fdatasync.
  physical_through = accepted.load(std::memory_order_acquire);
  return Status::Ok();
}

Result<LSN> WalHistory::SyncThrough(LSN target) {
  // M28 invokes this without its queue mutex, within a registered caller.
  std::lock_guard append(append_mutex);
  if (target <= physical_through) {
    return physical_through;
  }
  if (runtime->Failed()) {
    return runtime->failure;
  }
  if (!writer || pending_tail) {
    return Status::Busy("No verified active WAL writer for requested fence");
  }
  if (target > accepted.load(std::memory_order_acquire) ||
      physical_through < sealed_through) {
    return Status::OutOfRange("WAL synchronization exceeds contiguous accepted history");
  }
  AETHER_RETURN_IF_ERROR(SyncActiveLocked());
  return physical_through;
}

Status WalHistory::Flush(LSN target) {
  if (target > group.FlushedLsn()) {
    if (runtime->Failed()) {
      return runtime->failure;
    }
    if (target > accepted.load(std::memory_order_acquire)) {
      return Context(Status::OutOfRange("Future WAL durability fence"),
                     {{"requested_lsn", target}, {"accepted_lsn", accepted.load()}});
    }
    if (runtime->health.load(std::memory_order_acquire) == Health::kRecoveryPending) {
      return Status::Busy("WAL repair required before new durability requests");
    }
  }
  return group.FlushUpTo(target);
}

std::size_t WalHistory::LocateLocked(LSN target) const noexcept {
  const auto begin = segments.begin() + first;
  const auto upper = std::upper_bound(begin, segments.end(), target,
                                      [](LSN lsn, const SegmentPtr& segment) {
    return lsn < segment->base;
  });
  return upper == begin ? segments.size()
                        : static_cast<std::size_t>(upper - segments.begin() - 1);
}

Result<WalRecord> WalHistory::Point(LSN target) {
  runtime->Count(Metric::kPoints);
  if (target == kInvalidLSN) {
    return Status::InvalidArgument("Zero is not a WAL record identity");
  }
  SegmentLease lease;
  {
    std::shared_lock lock(directory_mutex);
    const auto index = LocateLocked(target);
    if (index == segments.size() || target < segments[index]->base + kWalBlockSize ||
        target >= segments[index]->end || target > segments[index]->last) {
      return Status::NotFound("WAL record outside retained populated history");
    }
    AETHER_RETURN_IF_ERROR(lease.Acquire(segments[index]));
  }

  const auto& cut = lease.cut();
  const auto& segment = cut.segment;
  if (cut.state == Disposition::kWritable) {
    std::lock_guard append(append_mutex);
    if (runtime->Failed()) {
      return runtime->failure;
    }
    // A rollover may have sealed this leased entry since lookup.
    if (active == segment && segment->submitted < target) {
      AETHER_RETURN_IF_ERROR(PublishImageLocked());
    }
  }

  std::shared_lock image(segment->image);
  if (cut.state != Disposition::kSealed && runtime->Failed()) {
    return runtime->failure;
  }
  AETHER_ASSIGN_OR_RETURN(auto reader, OpenImage(runtime->fs, cut));
  const uint64_t offset = target - segment->base;
  AETHER_RETURN_IF_ERROR(reader->SeekToOffset(offset));
  // An exact read from a previously verified populated interval never
  // authorizes repair, even if this is the physical last segment.
  auto event = reader->ReadNext(true);
  if (event.kind != WalReadEventKind::kRecord) {
    if (!event.error_status.ok()) {
      return std::move(event.error_status);
    }
    return Status::Corruption("Missing record in accepted WAL extent");
  }
  if (event.file_offset != offset || event.record.lsn != target ||
      event.next_valid_offset > cut.end - segment->base) {
    return Status::Corruption("WAL point lookup returned an inconsistent identity");
  }
  return std::move(event.record);
}

Status WalHistory::Snapshot(WalCursorState& snapshot) {
  // An allocation retry never retains a directory lock or a partial pin set.
  for (;;) {
    std::size_t required = 0U;
    {
      std::lock_guard append(append_mutex);
      if (runtime->Failed()) {
        return runtime->failure;
      }
      if (writer) {
        AETHER_RETURN_IF_ERROR(PublishImageLocked());
      }
      std::shared_lock lock(directory_mutex);
      std::size_t begin = LocateLocked(snapshot.lower);
      if (begin == segments.size()) {
        begin = first;
      }
      required = segments.size() - begin;
      if (snapshot.leases.capacity() >= required) {
        for (std::size_t i = begin; i < segments.size(); ++i) {
          auto& lease = snapshot.leases.emplace_back();
          AETHER_RETURN_IF_ERROR(lease.Acquire(segments[i]));
        }
        snapshot.tail = pending_tail;
        if (required != 0U && snapshot.lower != kInvalidLSN) {
          const auto& start = snapshot.leases.front().cut();
          // Only use direct positioning for independently established
          // record identities. Other starts are inclusive lower bounds.
          snapshot.exact_start = snapshot.lower == start.last ||
              (master_meta && (snapshot.lower == master_meta->checkpoint_begin_lsn ||
                               snapshot.lower == master_meta->checkpoint_end_lsn));
        }
        break;
      }
    }
    const auto old = snapshot.leases.capacity();
    const auto largest = snapshot.leases.max_size();
    if (required > largest) {
      return Status::OutOfRange("WAL cursor snapshot is not representable");
    }
    snapshot.leases.reserve(std::max(required, old + std::min(old, largest - old)));
  }
  runtime->Count(Metric::kCursors);
  return Status::Ok();
}

std::vector<WalSegmentInfo> WalHistory::List() const {
  std::vector<SegmentCut> cuts;
  for (;;) {
    std::size_t required = 0U;
    {
      std::shared_lock lock(directory_mutex);
      required = segments.size() - first;
      if (cuts.capacity() >= required) {
        for (std::size_t i = first; i < segments.size(); ++i) {
          if (segments[i]->state != Disposition::kRetired &&
              segments[i]->state != Disposition::kUncertain) {
            cuts.emplace_back(segments[i]);
          }
        }
        break;
      }
    }
    const auto old = cuts.capacity();
    cuts.reserve(std::max(required, old + std::min(old, cuts.max_size() - old)));
  }
  std::vector<WalSegmentInfo> result;
  result.reserve(cuts.size());
  for (const auto& cut : cuts) {
    result.push_back(cut.Info());
  }
  return result;
}

std::optional<WalMasterMeta> WalHistory::Meta() const {
  std::shared_lock lock(directory_mutex);
  return master_meta;
}

Status WalHistory::PublishMetaLocked(const WalMasterMeta& candidate) {
  const auto previous = Meta();
  const auto image = master::Encode(candidate);
  Status written;
  try {
    written = Checked([&] {
      return runtime->fs.WriteFileAtomic(master_path, Slice(image.data(), image.size()));
    });
    if (!written.ok()) {
      // The rename may have succeeded even when its directory barrier did
      // not. Never infer a commit point by parsing an S1 diagnostic string.
      auto visible = Checked([&] { return ReadMaster(runtime->fs, master_path); });
      if (!visible.ok() || *visible != previous) {
        std::unique_lock lock(directory_mutex);
        master_meta.reset();
        runtime->Poison(Health::kMetadataUncertain, written);
      }
      return written;
    }
  } catch (const common::SimulatedCrashException& crash) {
    std::unique_lock lock(directory_mutex);
    master_meta.reset();
    runtime->Poison(Health::kMetadataUncertain, crash.status());
    throw;
  }
  {
    std::unique_lock lock(directory_mutex);
    master_meta = candidate;
  }
  runtime->Count(Metric::kMaster);
  return Status::Ok();
}

Status WalHistory::WriteMeta(const WalMasterMeta& candidate) {
  AETHER_RETURN_IF_ERROR(runtime->Writable());
  if (!master::Consistent(candidate)) {
    return Status::InvalidArgument("Invalid WAL checkpoint pair or retention minimum");
  }
  AETHER_RETURN_IF_ERROR(ValidateMetaBounds(candidate, false));
  if (candidate.checkpoint_end_lsn != kInvalidLSN) {
    // Never join a physical callback with maintenance or append held.
    AETHER_RETURN_IF_ERROR(Flush(candidate.checkpoint_end_lsn));
  }
  {
    std::lock_guard maintenance(maintenance_mutex);
    AETHER_RETURN_IF_ERROR(runtime->Writable());
    AETHER_RETURN_IF_ERROR(ValidateMetaBounds(candidate, false));
    if (candidate.checkpoint_end_lsn != kInvalidLSN) {
      const auto check = [&](LSN position, WalRecordType type) -> Status {
        AETHER_ASSIGN_OR_RETURN(auto record, Point(position));
        if (record.type != type) {
          return Context(Status::InvalidArgument("WAL checkpoint anchor has wrong type"),
                         {{"lsn", position}, {"type", static_cast<uint8_t>(record.type)}});
        }
        return Status::Ok();
      };
      AETHER_RETURN_IF_ERROR(check(candidate.checkpoint_begin_lsn,
                                   WalRecordType::kCheckpointBegin));
      AETHER_RETURN_IF_ERROR(check(candidate.checkpoint_end_lsn,
                                   WalRecordType::kCheckpointEnd));
    }
    AETHER_RETURN_IF_ERROR(PublishMetaLocked(candidate));
  }
  runtime->Log(LogLevel::kInfo, "WAL master published",
               {{"checkpoint_begin_lsn", candidate.checkpoint_begin_lsn},
                {"checkpoint_end_lsn", candidate.checkpoint_end_lsn},
                {"min_keep_lsn", candidate.min_keep_lsn},
                {"segment_seq", candidate.latest_segment_seq}});
  return Status::Ok();
}

// The caller holds maintenance. An entry is reserved under directory
// exclusivity, but no pathname operation or barrier holds that lock.
Status WalHistory::Retire(const SegmentPtr& entry, bool& pinned) {
  auto& fs = runtime->fs;
  std::string destination;
  if (archive) {
    destination = common::JoinPath(archive_dir, SegmentName(entry->seq));
    AETHER_ASSIGN_OR_RETURN(const bool exists, fs.TryExists(destination));
    if (exists) {
      return Status::AlreadyExists("Refusing to replace a WAL archive generation");
    }
  }
  {
    std::unique_lock lock(directory_mutex);
    if (first >= segments.size() || segments[first] != entry ||
        entry->state != Disposition::kSealed || first + 1U >= segments.size()) {
      return Status::InternalError("WAL retirement lost its contiguous prefix");
    }
    if (entry->pins.load(std::memory_order_acquire) != 0U) {
      pinned = true;
      return Status::Ok();
    }
    entry->state = Disposition::kRetiring;
  }

  bool published = false;
  bool intact = false;
  Status outcome;
  try {
    outcome = Checked([&]() -> Status {
      Status operation = archive ? fs.RenameFile(entry->path, destination)
                                 : fs.RemoveFile(entry->path);
      if (!operation.ok()) {
        auto source = fs.TryExists(entry->path);
        intact = source.ok() && *source;
        return operation;
      }
      published = true;
      Status destination_sync = archive ? fs.SyncDir(archive_dir) : Status::Ok();
      return Combine(std::move(destination_sync), fs.SyncDir(dir));
    });
  } catch (const common::SimulatedCrashException& crash) {
    std::unique_lock lock(directory_mutex);
    entry->state = Disposition::kUncertain;
    runtime->Poison(Health::kNamespaceUncertain, crash.status());
    throw;
  }
  {
    std::unique_lock lock(directory_mutex);
    if (published) {
      entry->state = Disposition::kRetired;
      segments[first++].reset();
      if (first >= 64U && first >= segments.size() - first) {
        segments.erase(segments.begin(), segments.begin() + first);
        first = 0U;
      }
    } else {
      entry->state = intact ? Disposition::kSealed : Disposition::kUncertain;
    }
    if (!outcome.ok() && !intact) {
      runtime->Poison(Health::kNamespaceUncertain, outcome);
    }
  }
  if (outcome.ok()) {
    runtime->Count(archive ? Metric::kArchived : Metric::kRemoved);
  }
  return outcome;
}

Status WalHistory::TrimLocked(LSN safe, Retention& plan) {
  std::lock_guard maintenance(maintenance_mutex);
  AETHER_RETURN_IF_ERROR(runtime->Writable());
  WalMasterMeta authority;
  LSN required_proof = kInvalidLSN;
  {
    // Bound the plan to a single finite, already sealed prefix. Rollover may
    // later extend the directory, but cannot enlarge this operation's plan.
    std::lock_guard append(append_mutex);
    AETHER_RETURN_IF_ERROR(runtime->Writable());
    std::shared_lock lock(directory_mutex);
    authority = master_meta.value_or(WalMasterMeta{});
    plan.tip_seq = segments.back()->seq;
    plan.stop_seq = segments[first]->seq;
    plan.cutoff = std::min(safe, segments.back()->base + kWalBlockSize);
    if (authority.checkpoint_begin_lsn != kInvalidLSN) {
      plan.cutoff = std::min(plan.cutoff, authority.checkpoint_begin_lsn);
      if (authority.min_keep_lsn != kInvalidLSN) {
        plan.cutoff = std::min(plan.cutoff, authority.min_keep_lsn);
      }
    }

    for (std::size_t i = first; i + 1U < segments.size(); ++i) {
      const auto& entry = segments[i];
      const auto& successor = segments[i + 1U];
      if (entry == active || entry->state != Disposition::kSealed ||
          entry->last > sealed_through || entry->end > plan.cutoff ||
          successor->base > plan.cutoff ||
          entry->pins.load(std::memory_order_acquire) != 0U) {
        break;
      }
      required_proof = successor->base;
      plan.stop_seq = successor->seq;
    }
  }
  if (required_proof == kInvalidLSN) {
    return Status::Ok();
  }
  // Publish the retention authorization before any unlink/rename. Extra
  // surviving history after a crash is safe. A retention-only master without
  // a checkpoint is evidence of prior removal, not a permanent new pin.
  if (authority.min_keep_lsn < required_proof ||
      authority.latest_segment_seq < plan.stop_seq) {
    if (authority.min_keep_lsn < required_proof) {
      authority.min_keep_lsn = authority.checkpoint_begin_lsn == kInvalidLSN
                                   ? required_proof : plan.cutoff;
    }
    authority.latest_segment_seq = plan.tip_seq;
    AETHER_RETURN_IF_ERROR(PublishMetaLocked(authority));
  }

  for (;;) {
    SegmentPtr entry;
    {
      std::shared_lock lock(directory_mutex);
      entry = segments[first];
      if (entry->seq >= plan.stop_seq) {
        break;
      }
    }
    AETHER_RETURN_IF_ERROR(runtime->Writable());
    plan.attempted = entry->seq;
    bool pinned = false;
    AETHER_RETURN_IF_ERROR(Retire(entry, pinned));
    if (pinned) {
      break;
    }
    ++plan.completed;
  }
  return Status::Ok();
}

Result<std::size_t> WalHistory::Trim(LSN safe) {
  if (safe == kInvalidLSN) {
    return std::size_t{0U};
  }
  Retention plan;
  Status result = Checked([&] { return TrimLocked(safe, plan); });
  if (!result.ok()) {
    return Context(std::move(result), {{"segment_seq", plan.attempted},
                                      {"completed", plan.completed},
                                      {"effective_watermark", plan.cutoff}});
  }
  if (plan.completed != 0U) {
    runtime->Log(LogLevel::kInfo, archive ? "WAL prefix archived" : "WAL prefix removed",
                 {{"safe_watermark_lsn", safe}, {"effective_watermark_lsn", plan.cutoff},
                  {"removed_count", plan.completed}, {"stop_seq", plan.stop_seq}});
  }
  return plan.completed;
}

Status WalHistory::RevalidateTail(const TailEvidence& evidence) {
  auto& fs = runtime->fs;
  AETHER_ASSIGN_OR_RETURN(const auto inventory, Discover(fs, dir));
  if (inventory.files.empty() || inventory.files.back().seq != evidence.seq ||
      inventory.files.back().size != evidence.file_size) {
    return Status::Corruption("WAL tip changed after torn-tail classification");
  }
  {
    std::shared_lock lock(directory_mutex);
    if (inventory.files.size() != segments.size() - first ||
        inventory.files.front().seq != segments[first]->seq) {
      return Status::Corruption("Retained WAL membership changed before repair");
    }
  }
  AETHER_ASSIGN_OR_RETURN(const auto visible_master, ReadMaster(fs, master_path));
  if (visible_master != Meta()) {
    return Status::Corruption("WAL master changed before tail repair");
  }
  AETHER_ASSIGN_OR_RETURN(const auto scan,
                          InspectSegment(fs, inventory.files.back(), false, nullptr));
  if (!scan.tail || !scan.tail->Matches(evidence) ||
      scan.header.segment_capacity != active->capacity) {
    return Status::Corruption("WAL tail no longer agrees with validated restart point");
  }
  return Status::Ok();
}

Status WalHistory::RepairLocked(LSN cut, LSN& proof) {
  std::lock_guard maintenance(maintenance_mutex);
  std::lock_guard append(append_mutex);
  if (runtime->Closing()) {
    return Status::Cancelled("Cannot repair a closing WAL");
  }
  if (runtime->Failed()) {
    return runtime->failure;
  }
  if (!pending_tail) {
    if (repaired && repaired->first == active->seq && repaired->second == cut &&
        writer && writer->CurrentFileOffset() == cut - active->base) {
      proof = physical_through;
      return Status::Ok();
    }
    return Status::InvalidArgument("No matching torn WAL tail to truncate");
  }
  const auto& evidence = *pending_tail;
  if (evidence.seq != active->seq || evidence.base != active->base ||
      cut < evidence.base + kWalBlockSize || cut - evidence.base != evidence.restart ||
      evidence.restart > evidence.file_size || cut <= group.FlushedLsn()) {
    return Context(Status::InvalidArgument("Unauthorized WAL tail restart"),
                   {{"requested_lsn", cut}, {"verified_lsn", evidence.base + evidence.restart}});
  }
  {
    std::unique_lock directory(directory_mutex);
    if (segments.back() != active || active->state != Disposition::kPending ||
        (master_meta && master_meta->checkpoint_end_lsn >= cut)) {
      return Status::Corruption("WAL tail intersects protected history");
    }
    if (active->pins.load(std::memory_order_acquire) != 0U) {
      return Status::Busy("WAL tail is pinned by a physical reader");
    }
    active->state = Disposition::kRepairing;
  }

  // A failed preflight releases the reservation. Once truncation begins,
  // never claim rollback or reuse the old recovery authorization on failure.
  struct Reservation final {
    WalHistory& owner;
    bool committed{false};
    ~Reservation() noexcept {
      if (!committed) {
        std::unique_lock lock(owner.directory_mutex);
        owner.active->state = owner.runtime->Failed() ? Disposition::kUncertain
                                                    : Disposition::kPending;
      }
    }
  } reservation{*this};
  std::unique_lock image(active->image);
  AETHER_RETURN_IF_ERROR(RevalidateTail(evidence));
  auto& fs = runtime->fs;
  AETHER_ASSIGN_OR_RETURN(auto file, fs.OpenReadWrite(active->path, false, false));
  AETHER_ASSIGN_OR_RETURN(const auto current, file->FileSize());
  if (current != evidence.file_size) {
    return Status::IoError("WAL extent changed immediately before repair");
  }

  AETHER_RETURN_IF_ERROR(runtime->Physical(Health::kWriterFailed, [&]() -> Status {
    Status result = file->Truncate(evidence.restart);
    if (result.ok()) {
      result = file->Sync(false);
    }
    AETHER_RETURN_IF_ERROR_CTX(Combine(std::move(result), file->Close()),
                               "truncating and synchronizing verified WAL suffix");
    AETHER_ASSIGN_OR_RETURN(auto restored, WalSegmentWriter::OpenForAppend(
        &fs, active->path, evidence.restart, runtime->injector));
    if (restored->CurrentFileOffset() != evidence.restart) {
      return Status::InternalError("Restored WAL writer changed recovery position");
    }
    writer = std::move(restored);
    return Status::Ok();
  }));

  active->Changed();
  active->submitted = evidence.last;
  physical_through = accepted.load(std::memory_order_acquire);
  proof = physical_through;
  {
    std::unique_lock directory(directory_mutex);
    active->state = Disposition::kWritable;
    active->restart = evidence.restart;
    repaired.emplace(active->seq, cut);
    pending_tail.reset();
    next.store(ProspectiveLocked(), std::memory_order_release);
    runtime->health.store(Health::kHealthy, std::memory_order_release);
    reservation.committed = true;
  }
  runtime->Count(Metric::kRepairs);
  return Status::Ok();
}

Status WalHistory::Repair(LSN cut) {
  LSN proof = kInvalidLSN;
  AETHER_RETURN_IF_ERROR(RepairLocked(cut, proof));
  group.AdvanceFlushedLsnMonotonic(proof);
  runtime->Log(LogLevel::kInfo, "WAL tail restart established",
               {{"restart_lsn", cut}, {"durable_lsn", proof}});
  return Status::Ok();
}

Status WalHistory::FinalBarrier(LSN& proof) {
  std::lock_guard maintenance(maintenance_mutex);
  std::lock_guard append(append_mutex);
  if (runtime->Failed()) {
    return runtime->failure;
  }
  if (pending_tail) {
    // A read-only recovery session has no new writes and no authority to
    // repair on close. Leave the failure evidence on disk without a barrier.
    return Status::Ok();
  }
  AETHER_RETURN_IF_ERROR(SyncActiveLocked());
  proof = physical_through;
  return Status::Ok();
}

Status WalHistory::Close() {
  if (CallFrame::Contains(runtime.get())) {
    return Status::Busy("WAL close cannot wait for its own operation");
  }
  if (!runtime->Stop()) {
    runtime->closed.wait(false, std::memory_order_acquire);
    return runtime->close_outcome;
  }
  CallFrame frame(runtime.get());
  struct ClosePublication final {
    Runtime& service;
    ~ClosePublication() noexcept {
      service.closed.store(true, std::memory_order_release);
      service.closed.notify_all();
    }
  } publication{*runtime};

  // No waiter is joined under a lock required by the physical callback.
  // The final proof also wakes a generation still in its collection window.
  LSN proof = kInvalidLSN;
  try {
    runtime->close_outcome = Checked([&] { return FinalBarrier(proof); });
    if (runtime->close_outcome.ok()) {
      group.AdvanceFlushedLsnMonotonic(proof);
    }
    group.Shutdown();
    runtime->Drain();
    writer.reset();
  } catch (const common::SimulatedCrashException& crash) {
    runtime->Poison(Health::kWriterFailed, crash.status());
    runtime->close_outcome = crash.status();
    // Never issue compensating I/O on the exceptional path.
    group.Shutdown();
    runtime->Drain();
    writer.reset();
    throw;
  } catch (const std::system_error&) {
    runtime->close_outcome = Status::InternalError("WAL service drainage failed");
  }
  runtime->Log(runtime->close_outcome.ok() ? LogLevel::kInfo : LogLevel::kError,
               "WAL manager closed", {{"durable_lsn", group.FlushedLsn()}},
               runtime->close_outcome.code());
  return runtime->close_outcome;
}

}  // namespace detail

WalLogCursor::WalLogCursor(std::unique_ptr<detail::WalCursorState> state) noexcept
    : state_(std::move(state)) {}

WalLogCursor::~WalLogCursor() noexcept = default;

WalReadEvent WalLogCursor::ReadNext() {
  return state_->Next();
}

uint64_t WalLogCursor::CurrentSegmentSeq() const noexcept {
  return state_->current_seq.load(std::memory_order_acquire);
}

LSN WalLogCursor::CurrentSegmentBaseLsn() const noexcept {
  return state_->current_base.load(std::memory_order_acquire);
}

LSN WalLogCursor::NextValidLsn() const noexcept {
  return state_->restart_lsn.load(std::memory_order_acquire);
}

WalManager::WalManager(std::unique_ptr<detail::WalHistory> state) noexcept
    : state_(std::move(state)) {}

WalManager::~WalManager() noexcept = default;

Result<std::unique_ptr<WalManager>> WalManager::Open(const WalOptions& options) {
  if (options.wal_dir.empty() || options.wal_dir.find('\0') != std::string::npos) {
    return Status::InvalidArgument("WAL directory must be a nonempty POSIX path");
  }
  if (!detail::ValidCapacity(options.segment_capacity)) {
    return Status::InvalidArgument("WAL capacity must be whole blocks including header");
  }
  return detail::Checked([&]() -> Result<std::unique_ptr<WalManager>> {
    auto manager = std::unique_ptr<WalManager>(
        new WalManager(std::make_unique<detail::WalHistory>(options)));
    auto& history = *manager->state_;
    AETHER_RETURN_IF_ERROR(history.runtime->Run("WAL initialization failed",
                                               [&] { return history.Initialize(); }));
    return manager;
  });
}

Result<LSN> WalManager::AppendRecord(WalRecord* io_record) {
  return state_->runtime->Run("WAL append failed", [&] {
    return state_->Append(io_record);
  });
}

Result<LSN> WalManager::AppendAndFlush(WalRecord* io_record) {
  return state_->runtime->Run("WAL append and barrier failed", [&]() -> Result<LSN> {
    AETHER_ASSIGN_OR_RETURN(const LSN assigned, state_->Append(io_record));
    Status result = state_->Flush(assigned);
    if (!result.ok()) {
      return detail::Context(std::move(result).WithContext("WAL append already accepted"),
                             {{"accepted_lsn", assigned}});
    }
    return assigned;
  });
}

Status WalManager::FlushUpTo(LSN target_lsn) {
  return state_->runtime->Run("WAL durability request failed", [&] {
    return state_->Flush(target_lsn);
  });
}

Status WalManager::FlushAll() {
  return state_->runtime->Run("WAL flush-all failed", [&] {
    return state_->Flush(state_->accepted.load(std::memory_order_acquire));
  });
}

Result<WalRecord> WalManager::ReadRecordAt(LSN target_lsn) {
  return state_->runtime->Run("WAL point read failed", [&] {
    return state_->Point(target_lsn);
  });
}

Result<std::unique_ptr<WalLogCursor>> WalManager::OpenCursor(LSN start_lsn) {
  return state_->runtime->Run("WAL cursor snapshot failed",
                              [&]() -> Result<std::unique_ptr<WalLogCursor>> {
    auto cursor = std::unique_ptr<WalLogCursor>(new WalLogCursor(
        std::make_unique<detail::WalCursorState>(state_->runtime, start_lsn)));
    AETHER_RETURN_IF_ERROR(state_->Snapshot(*cursor->state_));
    return cursor;
  });
}

Status WalManager::TruncateTailAt(LSN valid_end_lsn) {
  return state_->runtime->Run("WAL tail repair failed", [&] {
    return state_->Repair(valid_end_lsn);
  });
}

Result<std::size_t> WalManager::TruncatePrefix(LSN safe_watermark_lsn) {
  return state_->runtime->Run("WAL prefix retirement failed", [&] {
    return state_->Trim(safe_watermark_lsn);
  });
}

Status WalManager::WriteMasterMeta(const WalMasterMeta& meta) {
  return state_->runtime->Run("WAL master publication failed", [&] {
    return state_->WriteMeta(meta);
  });
}

std::optional<WalMasterMeta> WalManager::GetMasterMeta() const {
  return state_->Meta();
}

std::vector<WalSegmentInfo> WalManager::ListSegments() const {
  return state_->List();
}

LSN WalManager::FlushedLsn() const noexcept {
  return state_->group.FlushedLsn();
}

LSN WalManager::NextLsn() const noexcept {
  if (state_->runtime->Closing() ||
      state_->runtime->health.load(std::memory_order_acquire) != detail::Health::kHealthy) {
    return kInvalidLSN;
  }
  return state_->next.load(std::memory_order_acquire);
}

Status WalManager::Close() {
  return state_->Close();
}

}  // namespace aether::wal
