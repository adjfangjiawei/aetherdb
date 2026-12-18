#include "aether/storage/wal/wal_inspector.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <tuple>
#include <type_traits>
#include <utility>

#include "aether/common/slice.h"
#include "aether/storage/wal/wal_segment.h"

namespace aether::wal {
namespace {

using common::FileSystem;
using Type = WalRecordType;
using Engine = WalEngineKind;
using Traces = std::vector<WalInspectedRecord>;
using View = std::string_view;

constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
constexpr View kMasterName = "wal_master.meta";
constexpr std::size_t kSegmentNameBytes = 24U;
constexpr std::array kTypes{
    Type::kBegin, Type::kCommit, Type::kAbort, Type::kPrepare, Type::kInsert,
    Type::kUpdate, Type::kDelete, Type::kClr, Type::kPageSplit,
    Type::kCheckpointBegin, Type::kCheckpointEnd, Type::kDdl};
constexpr std::array kEngines{Engine::kNone, Engine::kHeap, Engine::kBTree,
                              Engine::kLsm, Engine::kClog, Engine::kCatalog};

template <typename Enum>
[[nodiscard]] constexpr std::size_t Ordinal(Enum value) noexcept {
  return static_cast<std::size_t>(value);
}

template <typename Enum, std::size_t N>
[[nodiscard]] consteval bool Dense(const std::array<Enum, N>& domain, std::size_t first) {
  for (std::size_t i = 0U; i < N; ++i) {
    if (Ordinal(domain[i]) != first + i) {
      return false;
    }
  }
  return true;
}

static_assert(kTypes.size() == 12U && Dense(kTypes, 1U));
static_assert(kEngines.size() == 6U && Dense(kEngines, 0U));
static_assert(sizeof(std::size_t) <= sizeof(uint64_t));
static_assert(kMaxWalRecordPayloadBytes <= std::numeric_limits<uint32_t>::max());
static_assert(std::is_nothrow_move_constructible_v<WalInspectedRecord>);
static_assert(std::is_nothrow_move_constructible_v<WalSegmentInspection>);
static_assert(std::is_nothrow_move_constructible_v<WalInspectionReport>);

// Keep the exception boundary narrow so simulated storage crashes can unwind.
template <typename Work>
[[nodiscard]] auto Checked(Work&& work) -> decltype(work()) {
  try {
    return work();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("WAL inspection allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("WAL inspection exceeded container capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("WAL inspection service reported a system error");
  }
}

[[nodiscard]] Status ValidateRequest(View path, const WalInspectOptions& options) {
  if (path.empty() || path.find('\0') != View::npos) {
    return Status::InvalidArgument("WAL inspection requires a nonempty path without NUL");
  }
  if (options.min_lsn > options.max_lsn) {
    return Status::InvalidArgument("WAL inspection LSN interval is reversed");
  }
  return Status::Ok();
}

void AppendNumber(std::string& out, uint64_t value) {
  char digits[std::numeric_limits<uint64_t>::digits10 + 1U];
  const auto result = std::to_chars(digits, digits + sizeof(digits), value);
  if (result.ec != std::errc{}) {
    throw std::length_error("WAL decimal representation exceeds its buffer");
  }
  out.append(digits, static_cast<std::size_t>(result.ptr - digits));
}

[[nodiscard]] std::string Decimal(uint64_t value) {
  std::string out;
  AppendNumber(out, value);
  return out;
}

template <typename Enum>
[[nodiscard]] std::string Label(Enum value) {
  std::string label(ToString(value));
  if (label == "UNKNOWN") {
    label.push_back('_');
    AppendNumber(label, Ordinal(value));
  }
  return label;
}

struct Number final {
  View key;
  uint64_t value;
};

using Numbers = std::initializer_list<Number>;

void AppendFields(std::string& out, Numbers fields) {
  for (const auto& field : fields) {
    if (!out.empty()) {
      out.push_back(' ');
    }
    out.append(field.key);
    out.push_back('=');
    AppendNumber(out, field.value);
  }
}

enum class Display { kJson, kText };

// Return zero for an invalid leading sequence. The caller consumes only its
// first byte on failure so a following quote, control or valid scalar survives.
[[nodiscard]] std::size_t Scalar(View bytes, uint32_t& value) noexcept {
  const auto lead = static_cast<uint8_t>(bytes.front());
  if (lead < 0x80U) {
    value = lead;
    return 1U;
  }
  if (lead < 0xC2U || lead > 0xF4U) {
    return 0U;
  }
  const std::size_t width = lead < 0xE0U ? 2U : (lead < 0xF0U ? 3U : 4U);
  if (bytes.size() < width) {
    return 0U;
  }
  const auto second = static_cast<uint8_t>(bytes[1]);
  if ((lead == 0xE0U && second < 0xA0U) || (lead == 0xEDU && second > 0x9FU) ||
      (lead == 0xF0U && second < 0x90U) || (lead == 0xF4U && second > 0x8FU)) {
    return 0U;
  }
  value = lead & (0x7FU >> width);
  for (std::size_t i = 1U; i < width; ++i) {
    const auto byte = static_cast<uint8_t>(bytes[i]);
    if ((byte & 0xC0U) != 0x80U) {
      return 0U;
    }
    value = (value << 6U) | (byte & 0x3FU);
  }
  return width;
}

[[nodiscard]] constexpr bool TerminalControl(uint32_t value) noexcept {
  return (value >= 0x7FU && value <= 0x9FU) || value == 0x061CU ||
         (value >= 0x200BU && value <= 0x200FU) ||
         (value >= 0x2028U && value <= 0x202EU) ||
         (value >= 0x2066U && value <= 0x206FU) || value == 0xFEFFU;
}

void UnicodeEscape(std::string& out, uint32_t value) {
  constexpr char hex[] = "0123456789ABCDEF";
  const char escaped[]{'\\', 'u', hex[(value >> 12U) & 15U], hex[(value >> 8U) & 15U],
                       hex[(value >> 4U) & 15U], hex[value & 15U]};
  out.append(escaped, sizeof(escaped));
}

// Most input is printable ASCII or intact UTF-8. Append each unchanged run
// once. JSON and terminal output both start from the original counted bytes.
void Escape(std::string& out, View input, Display display) {
  const bool json = display == Display::kJson;
  std::size_t run = 0U;
  for (std::size_t i = 0U; i < input.size();) {
    uint32_t scalar = 0U;
    const auto byte = static_cast<uint8_t>(input[i]);
    if (byte >= 0x20U && byte < 0x7FU && byte != '\\' && (!json || byte != '"')) {
      ++i;
      continue;
    }
    const auto width = Scalar(input.substr(i), scalar);
    if (width != 0U && scalar >= 0x20U && scalar != '\\' && (!json || scalar != '"') &&
        (json || !TerminalControl(scalar))) {
      i += width;
      continue;
    }
    out.append(input.substr(run, i - run));
    if (width == 0U) {
      UnicodeEscape(out, byte);
      ++i;
    } else {
      if (scalar == '\\' || (json && scalar == '"')) {
        out.push_back('\\');
        out.push_back(static_cast<char>(scalar));
      } else {
        UnicodeEscape(out, scalar);
      }
      i += width;
    }
    run = i;
  }
  out.append(input.substr(run));
}

void Quoted(std::string& out, View value) {
  out.push_back('"');
  Escape(out, value, Display::kJson);
  out.push_back('"');
}

// Restrict location context to a bounded suffix, preserving the filename.
// Diagnostic allocation pressure must not displace the original error code.
[[nodiscard]] Status Location(Status cause, View operation, View path,
                              Numbers fields = {}) noexcept {
  try {
    std::string text(operation);
    AppendFields(text, fields);
    if (!path.empty()) {
      text.append(" path=");
      constexpr std::size_t limit = 256U;
      if (path.size() > limit) {
        text.append("...");
        path.remove_prefix(path.size() - limit);
      }
      Escape(text, path, Display::kText);
    }
    return std::move(cause).WithContext(text);
  } catch (const std::bad_alloc&) {
    return cause;
  } catch (const std::length_error&) {
    return cause;
  }
}

// A later fragment checksum can establish a more specific cause than a
// previously noticed namespace or logical defect. Keep the first of each rank.
void Remember(Status& primary, Status issue) noexcept {
  if (primary.ok() || (issue.IsChecksumMismatch() && !primary.IsChecksumMismatch())) {
    primary = std::move(issue);
  }
}

[[nodiscard]] Status Changed(View path, View operation,
                             const Status& evidence = Status::OkRef()) {
  auto status = Location(Status::Busy("WAL source changed during inspection"), operation, path);
  if (!evidence.ok()) {
    status = std::move(status).WithContext(evidence.message().substr(0U, 256U));
    if (!evidence.context_chain().empty()) {
      const View location = evidence.context_chain().back().context;
      status = std::move(status).WithContext(location.substr(0U, 768U));
    }
  }
  return status;
}

// Distinguish a member that disappeared after discovery from an injected
// NotFound for a file which still exists.
[[nodiscard]] Status ObservedFailure(FileSystem& fs, const std::string& path,
                                     Status cause) {
  if (cause.IsNotFound()) {
    const auto present = fs.TryExists(path);
    if (present.ok() && !*present) {
      return Changed(path, "previously observed WAL member disappeared");
    }
  }
  return Location(std::move(cause), "reading observed WAL member", path);
}

[[nodiscard]] bool SameAsciiName(View value, View lowercase) noexcept {
  if (value.size() != lowercase.size()) {
    return false;
  }
  for (std::size_t i = 0U; i < value.size(); ++i) {
    const char ch = value[i];
    const auto folded = ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch;
    if (folded != lowercase[i]) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] bool ReservedSegment(View name) noexcept {
  return name.size() >= 8U && SameAsciiName(name.substr(0U, 4U), "wal_") &&
         SameAsciiName(name.substr(name.size() - 4U), ".log");
}

[[nodiscard]] uint64_t SegmentSequence(View name) noexcept {
  if (name.size() != kSegmentNameBytes || !name.starts_with("wal_") ||
      !name.ends_with(".log")) {
    return 0U;
  }
  uint64_t sequence = 0U;
  for (const char digit : name.substr(4U, 16U)) {
    if (digit >= '0' && digit <= '9') {
      sequence = (sequence << 4U) | static_cast<uint64_t>(digit - '0');
    } else if (digit >= 'a' && digit <= 'f') {
      sequence = (sequence << 4U) | static_cast<uint64_t>(digit - 'a' + 10);
    } else {
      return 0U;
    }
  }
  return sequence;
}

struct SegmentCandidate final {
  uint64_t sequence;
  uint64_t size;
  std::string path;

  [[nodiscard]] bool operator==(const SegmentCandidate&) const = default;
};

struct DirectoryInventory final {
  std::vector<SegmentCandidate> segments{};
  std::vector<std::string> malformed{};
  bool master{false};

  [[nodiscard]] bool operator==(const DirectoryInventory&) const = default;
};

[[nodiscard]] Result<DirectoryInventory> Discover(FileSystem& fs, const std::string& dir) {
  DirectoryInventory inventory;
  {
    AETHER_ASSIGN_OR_RETURN(auto names, fs.ListDirectory(dir));
    for (auto& name : names) {
      if (name == kMasterName) {
        inventory.master = true;
        continue;
      }
      const uint64_t sequence = SegmentSequence(name);
      if (sequence != 0U) {
        auto path = common::JoinPath(dir, name);
        auto size = fs.GetFileSize(path);
        if (!size.ok()) {
          return ObservedFailure(fs, path, std::move(size).status());
        }
        inventory.segments.push_back({sequence, *size, std::move(path)});
      } else if (ReservedSegment(name) || SameAsciiName(name, kMasterName)) {
        inventory.malformed.push_back(std::move(name));
      }
      // Unrelated entries, archive directories and .tmp[.N] remain untouched.
    }
  }
  std::sort(inventory.segments.begin(), inventory.segments.end(),
            [](const SegmentCandidate& a, const SegmentCandidate& b) noexcept {
              return a.sequence < b.sequence;
            });
  std::sort(inventory.malformed.begin(), inventory.malformed.end());
  return inventory;
}

namespace master {

constexpr View kMagic = "AETHWMET";
constexpr std::size_t kVersion = kMagic.size();
constexpr std::size_t kBegin = kVersion + sizeof(uint32_t);
constexpr std::size_t kEnd = kBegin + sizeof(LSN);
constexpr std::size_t kKeep = kEnd + sizeof(LSN);
constexpr std::size_t kSequence = kKeep + sizeof(LSN);
constexpr std::size_t kChecksum = kSequence + sizeof(uint64_t);
static_assert(kBegin == 12U && kEnd == 20U && kKeep == 28U && kSequence == 36U);
static_assert(kChecksum == 44U && kChecksum + sizeof(uint32_t) == kWalMasterMetaWireSize);

using Image = std::array<uint8_t, kWalMasterMetaWireSize>;

// The manager's master codec is private. This fixed-format Castagnoli check
// covers only the 44 protected bytes. Segment CRCs belong to WalSegmentReader.
[[nodiscard]] uint32_t Checksum(const Image& image) noexcept {
  uint32_t crc = 0xFFFFFFFFU;
  for (std::size_t i = 0U; i < kChecksum; ++i) {
    crc ^= image[i];
    for (unsigned bit = 0U; bit < 8U; ++bit) {
      crc = (crc >> 1U) ^ (0x82F63B78U & (0U - (crc & 1U)));
    }
  }
  return ~crc;
}

struct Observation final {
  uint64_t size{0U};
  Image image{};
  WalMasterMeta metadata{};
  Status damage{};

  [[nodiscard]] bool SameImage(const Observation& other) const noexcept {
    return size == other.size && image == other.image;
  }
};

[[nodiscard]] Status Decode(Observation& observation, View path) {
  const auto* bytes = observation.image.data();
  const uint32_t stored = endian::LoadLE32(bytes + kChecksum);
  const uint32_t computed = Checksum(observation.image);
  if (stored != computed) {
    return Location(Status::ChecksumMismatch("WAL master CRC32C mismatch"), "verify master",
                    path, {{"stored", stored}, {"computed", computed}});
  }
  if (std::memcmp(bytes, kMagic.data(), kMagic.size()) != 0 ||
      endian::LoadLE32(bytes + kVersion) != kWalMasterMetaVersion) {
    return Location(Status::Corruption("unsupported WAL master magic or version"),
                    "decode master", path);
  }
  const WalMasterMeta meta{endian::LoadLE64(bytes + kBegin), endian::LoadLE64(bytes + kEnd),
                           endian::LoadLE64(bytes + kKeep), endian::LoadLE64(bytes + kSequence)};
  const bool valid = meta.checkpoint_begin_lsn == kInvalidLSN
                         ? meta.checkpoint_end_lsn == kInvalidLSN
                         : meta.checkpoint_begin_lsn >= kMinWalRecordLSN &&
                               meta.checkpoint_end_lsn > meta.checkpoint_begin_lsn &&
                               meta.min_keep_lsn <= meta.checkpoint_begin_lsn;
  if (!valid) {
    return Location(Status::Corruption("inconsistent WAL master checkpoint fences"),
                    "decode master", path,
                    {{"begin", meta.checkpoint_begin_lsn}, {"end", meta.checkpoint_end_lsn},
                     {"keep", meta.min_keep_lsn}});
  }
  observation.metadata = meta;
  return Status::Ok();
}

[[nodiscard]] Result<Observation> Read(FileSystem& fs, const std::string& path) {
  auto opened = fs.OpenRandomAccess(path);
  if (!opened.ok()) {
    return ObservedFailure(fs, path, std::move(opened).status());
  }
  auto& file = *opened;
  Observation result;
  Status failure;
  auto extent = file->FileSize();
  if (!extent.ok()) {
    failure = std::move(extent).status();
  } else {
    result.size = *extent;
    if (result.size != result.image.size()) {
      result.damage = Location(Status::Corruption("invalid WAL master extent"), "read master",
                               path, {{"expected", result.image.size()}, {"actual", result.size}});
    } else {
      Slice view;
      failure = file->ReadExact(0U, result.image.size(), result.image.data(), &view);
      if (failure.IsEndOfFile()) {
        failure = Changed(path, "master shortened during read");
      }
      if (failure.ok()) {
        result.damage = Decode(result, path);
      }
    }
  }
  Status closed = file->Close();
  if (!failure.ok()) {
    if (!closed.ok()) {
      failure = std::move(failure).WithContext(closed.message());
    }
    return Location(std::move(failure), "read master", path);
  }
  if (!closed.ok()) {
    if (result.damage.ok()) {
      return Location(std::move(closed), "close master", path);
    }
    result.damage = std::move(result.damage).WithContext(closed.message());
  }
  return result;
}

}  // namespace master

struct TraceWindow final {
  const WalInspectOptions& options;
  Traces& records;
  std::size_t capacity;

  [[nodiscard]] bool Select(LSN position) const noexcept {
    return options.include_records && records.size() < capacity &&
           options.min_lsn <= position && position <= options.max_lsn;
  }
};

struct InspectionCounts final {
  std::array<uint64_t, kTypes.size() + 1U> by_type{};
  std::array<uint64_t, kEngines.size()> by_engine{};
  std::size_t total{0U};

  [[nodiscard]] Status Count(const WalRecord& record, WalSegmentInspection& segment) {
    const auto type = Ordinal(record.type);
    const auto engine = Ordinal(record.engine_kind);
    if (type == 0U || type >= by_type.size() || engine >= by_engine.size()) {
      return Status::Corruption("invalid WAL record or engine ordinal");
    }
    constexpr auto limit = std::numeric_limits<std::size_t>::max();
    if (segment.record_count == limit || total == limit ||
        by_type[type] == kMax || by_engine[engine] == kMax) {
      return Status::OutOfRange("WAL inspection record counters exhausted");
    }
    ++segment.record_count;
    ++total;
    ++by_type[type];
    ++by_engine[engine];
    return Status::Ok();
  }

  template <typename Enum, std::size_t N, std::size_t K>
  [[nodiscard]] Status PublishMap(const std::array<Enum, N>& keys,
                                  const std::array<uint64_t, K>& counts,
                                  std::map<Enum, uint64_t>& out) const {
    uint64_t remaining = total;
    for (const auto key : keys) {
      const uint64_t count = counts[Ordinal(key)];
      if (count > remaining) {
        return Status::InternalError("WAL category counts exceed record population");
      }
      if (count != 0U) {
        out.emplace_hint(out.end(), key, count);
        remaining -= count;
      }
    }
    return remaining == 0U ? Status::Ok()
                            : Status::InternalError("incomplete WAL category counts");
  }

  [[nodiscard]] Status Publish(WalInspectionReport& report,
                               const WalInspectOptions& options) const {
    std::size_t remaining = total;
    for (const auto& segment : report.segments) {
      if (segment.record_count > remaining || segment.has_corruption) {
        return Status::InternalError("invalid WAL segment accounting");
      }
      remaining -= segment.record_count;
    }
    if (remaining != 0U || report.records.size() > total ||
        report.records.size() > options.max_records ||
        (!options.include_records && !report.records.empty())) {
      return Status::InternalError("inconsistent WAL trace or segment totals");
    }
    LSN previous = kInvalidLSN;
    for (const auto& record : report.records) {
      if (record.lsn <= previous || record.lsn < options.min_lsn ||
          record.lsn > options.max_lsn) {
        return Status::InternalError("WAL trace violates the requested window");
      }
      previous = record.lsn;
    }
    AETHER_RETURN_IF_ERROR(PublishMap(kTypes, by_type, report.counts_by_type));
    AETHER_RETURN_IF_ERROR(PublishMap(kEngines, by_engine, report.counts_by_engine));
    report.total_records = total;
    report.total_segments = report.segments.size();
    return Status::Ok();
  }
};

struct PayloadDetails final {
  CommitPayload commit{};
  PreparePayload prepare{};
  LSN checkpoint_begin{kInvalidLSN};
  TxnId max_txn{0U};
  uint64_t max_csn{0U};
  std::size_t att_count{0U};
  std::size_t dpt_count{0U};
};

// Typed validation precedes trace selection. The large checkpoint tables die
// here, leaving only the scalar observations needed for linkage and display.
[[nodiscard]] Status DecodeDetails(const WalRecord& record, PayloadDetails& details) {
  const Slice bytes = record.payload.AsSlice();
  switch (record.type) {
    case Type::kCommit: {
      AETHER_ASSIGN_OR_RETURN(details.commit, WalRecordCodec::DecodeCommitPayload(bytes));
      break;
    }
    case Type::kPrepare: {
      AETHER_ASSIGN_OR_RETURN(details.prepare, WalRecordCodec::DecodePreparePayload(bytes));
      break;
    }
    case Type::kCheckpointEnd: {
      AETHER_ASSIGN_OR_RETURN(auto checkpoint, WalRecordCodec::DecodeCheckpointEndPayload(bytes));
      details.checkpoint_begin = checkpoint.checkpoint_begin_lsn;
      details.max_txn = checkpoint.max_txn_id;
      details.max_csn = checkpoint.max_csn;
      details.att_count = checkpoint.att.size();
      details.dpt_count = checkpoint.dpt.size();
      break;
    }
    default:
      // Engine subtypes define their own binary images.
      break;
  }
  return Status::Ok();
}

struct AnchorEvidence final {
  WalMasterMeta expected{};
  bool found_begin{false};
  bool found_end{false};

  [[nodiscard]] Status Observe(const WalRecord& record, const PayloadDetails& details) {
    if (record.lsn == expected.checkpoint_begin_lsn) {
      if (record.type != Type::kCheckpointBegin) {
        return Status::Corruption("master BEGIN identifies a different record type");
      }
      found_begin = true;
    }
    if (record.lsn == expected.checkpoint_end_lsn) {
      if (record.type != Type::kCheckpointEnd ||
          details.checkpoint_begin != expected.checkpoint_begin_lsn) {
        return Location(Status::Corruption("master END does not identify its checkpoint"),
                        "checkpoint linkage", {},
                        {{"expected_begin", expected.checkpoint_begin_lsn},
                         {"observed_begin", details.checkpoint_begin}});
      }
      found_end = true;
    }
    return Status::Ok();
  }
};

[[nodiscard]] constexpr uint32_t SpaceId(uint64_t page) noexcept {
  return static_cast<uint32_t>(page >> 32U);
}

[[nodiscard]] constexpr uint32_t PageNumber(uint64_t page) noexcept {
  return static_cast<uint32_t>(page & 0xFFFFFFFFULL);
}

[[nodiscard]] std::string Summary(const WalRecord& record, const PayloadDetails& details) {
  std::string text;
  const bool nested = (record.flags & kWalFlagNestedTopAction) != 0U;
  switch (record.type) {
    case Type::kBegin:
      AppendFields(text, {{"first_lsn", record.lsn}});
      break;
    case Type::kCommit:
      AppendFields(text, {{"commit_csn", details.commit.commit_csn},
                          {"commit_ts_us", details.commit.commit_ts_us}});
      break;
    case Type::kAbort:
      text = (record.flags & kWalFlagAbortComplete) != 0U ||
                     record.undo_next_lsn == kInvalidLSN
                 ? "abort_complete=true" : "abort_complete=false";
      AppendFields(text, {{"undo_next_lsn", record.undo_next_lsn}});
      break;
    case Type::kPrepare:
      text = "global_txn_id=";
      text.append(details.prepare.global_txn_id);
      break;
    case Type::kCheckpointBegin:
      AppendFields(text, {{"checkpoint_begin_lsn", record.lsn}});
      break;
    case Type::kCheckpointEnd:
      AppendFields(text, {{"checkpoint_begin_lsn", details.checkpoint_begin},
                          {"max_txn_id", details.max_txn}, {"max_csn", details.max_csn},
                          {"att_count", details.att_count}, {"dpt_count", details.dpt_count}});
      break;
    case Type::kClr:
      AppendFields(text, {{"prev_lsn", record.prev_lsn},
                          {"undo_next_lsn", record.undo_next_lsn}});
      break;
    case Type::kPageSplit:
    case Type::kInsert:
    case Type::kUpdate:
    case Type::kDelete:
    case Type::kDdl:
      AppendFields(text, {{"sub_type", record.sub_type}});
      break;
  }
  if (nested || record.type == Type::kPageSplit) {
    text.append(nested ? " nested_top_action=true" : " nested_top_action=false");
  }
  if (record.page_id != kInvalidWalPageId) {
    AppendFields(text, {{"space_id", SpaceId(record.page_id)},
                        {"page_no", PageNumber(record.page_id)}});
  }
  return text;
}

struct SegmentScan final {
  WalSegmentInspection info{};
  Status damage{};
  bool header_valid{false};
  bool terminal{false};
  uint64_t raw_end{kWalBlockSize};
  uint64_t restart{kWalBlockSize};

  // Keep a displayable forensic diagnosis and its original typed cause.
  // Neither the directory caller nor the formatter has to parse message text.
  void Diagnose(Status cause, View operation, Numbers evidence, bool torn = false) {
    if (!damage.ok() && (torn || damage.IsChecksumMismatch() || !cause.IsChecksumMismatch())) {
      return;
    }
    std::string message(cause.code_name());
    message.push_back(' ');
    message.append(operation);
    message.push_back(' ');
    message.append(cause.message().substr(0U, 256U));
    AppendFields(message, {{"segment", info.segment_seq}, {"base_lsn", info.base_lsn},
                           {"verified_records", info.record_count}});
    AppendFields(message, evidence);
    info.error_message = std::move(message);
    info.has_corruption = !torn;
    info.has_torn_tail = torn;
    if (!torn) {
      info.torn_tail_offset = 0U;
      damage = Location(std::move(cause), info.error_message, info.path);
    }
  }

  [[nodiscard]] Status Record(const WalReadEvent& event, InspectionCounts& counts,
                              TraceWindow& window, AnchorEvidence& anchors) {
    const auto& record = event.record;
    PayloadDetails details;
    Status valid = DecodeDetails(record, details);
    if (valid.ok()) {
      valid = anchors.Observe(record, details);
    }
    if (!valid.ok()) {
      if (!valid.IsCorruption()) {
        return Location(std::move(valid), "decode WAL payload", info.path,
                        {{"segment", info.segment_seq}, {"lsn", record.lsn}});
      }
      Diagnose(std::move(valid), "invalid WAL payload or checkpoint anchor",
               {{"offset", event.file_offset}, {"lsn", record.lsn},
                {"type", Ordinal(record.type)}, {"engine", Ordinal(record.engine_kind)}});
      return Status::Ok();
    }

    // Preserve the verified prefix for standalone callers. The physical
    // reader still advances and validates later frames after a logical defect.
    if (!damage.ok()) {
      return Status::Ok();
    }
    AETHER_RETURN_IF_ERROR(counts.Count(record, info));
    if (window.Select(record.lsn)) {
      window.records.push_back(WalInspectedRecord{
          info.segment_seq, event.file_offset, record.lsn, record.prev_lsn,
          record.undo_next_lsn, record.txn_id, record.page_id, record.type,
          record.engine_kind, record.sub_type, record.flags,
          static_cast<uint32_t>(record.payload.size()), Summary(record, details)});
    }
    return Status::Ok();
  }

  [[nodiscard]] Status Traverse(WalSegmentReader& reader, const SegmentCandidate& file,
                                bool final, InspectionCounts& counts, TraceWindow& window,
                                AnchorEvidence& anchors) {
    const auto& header = reader.Header();
    header_valid = true;
    info.base_lsn = header.base_lsn;
    info.segment_seq = header.segment_seq;
    if (header.segment_seq == 0U ||
        (file.sequence != 0U && header.segment_seq != file.sequence)) {
      Diagnose(Status::Corruption("invalid WAL segment identity"), "verify segment header",
               {{"filename_seq", file.sequence}, {"header_seq", header.segment_seq}});
    }
    const bool closed = (header.flags & kSegmentFlagClosed) != 0U;
    const bool strict = !final || closed;
    for (;;) {
      auto event = reader.ReadNext(strict);
      const uint64_t offset = event.file_offset;
      const uint64_t next = event.next_valid_offset;
      if (event.kind == WalReadEventKind::kRecord) {
        if (offset < raw_end || next <= offset || next > header.segment_capacity ||
            next > file.size || info.base_lsn > kMax - next ||
            event.record.lsn != info.base_lsn + offset ||
            event.record.payload.size() > std::numeric_limits<uint32_t>::max()) {
          Diagnose(Status::Corruption("inconsistent WAL record geometry"), "verify record",
                   {{"offset", offset}, {"end", next}, {"lsn", event.record.lsn}});
          break;
        }
        raw_end = next;
        AETHER_RETURN_IF_ERROR(Record(event, counts, window, anchors));
        continue;
      }

      if (event.kind == WalReadEventKind::kCorrupted ||
          (event.kind == WalReadEventKind::kTornTail && strict)) {
        if (event.error_status.ok()) {
          return Status::InternalError("WAL reader reported damage without a cause");
        }
        if (!event.error_status.IsCorruption()) {
          return Location(std::move(event.error_status), "read WAL segment", info.path,
                          {{"segment", info.segment_seq}, {"offset", offset}});
        }
        Diagnose(std::move(event.error_status), "verify WAL framing",
                 {{"offset", offset}, {"record_start", next}});
        break;
      }
      if (next < raw_end || next > file.size || offset < next || offset > file.size ||
          info.base_lsn > kMax - next) {
        Diagnose(Status::Corruption("invalid terminal WAL extent"), "verify WAL boundary",
                 {{"offset", offset}, {"restart_offset", next}, {"raw_end", raw_end}});
        break;
      }
      restart = next;
      terminal = true;
      if (event.kind == WalReadEventKind::kTornTail) {
        if (!event.error_status.IsCorruption()) {
          return event.error_status.ok() ? Status::InternalError("missing torn-tail evidence")
                                         : std::move(event.error_status);
        }
        if (damage.ok()) {
          info.torn_tail_offset = offset;
          Diagnose(std::move(event.error_status), "torn WAL tail",
                   {{"offset", offset}, {"restart_offset", next},
                    {"restart_lsn", info.base_lsn + next}}, true);
        }
      } else if (event.kind != WalReadEventKind::kCleanEof || !event.error_status.ok()) {
        return event.error_status.ok() ? Status::InternalError("unknown WAL terminal event")
                                       : std::move(event.error_status);
      }
      break;
    }
    if (!final && !closed) {
      Diagnose(Status::Corruption("unsealed segment precedes later WAL history"),
               "verify segment sealing", {});
    }
    return Status::Ok();
  }
};

[[nodiscard]] Result<SegmentScan> ScanSegment(
    FileSystem& fs, const SegmentCandidate& file, bool final, InspectionCounts& counts,
    TraceWindow& window, AnchorEvidence& anchors) {
  SegmentScan scan;
  scan.info.path = file.path;
  scan.info.file_size_bytes = file.size;
  scan.info.segment_seq = file.sequence;
  {
    auto reader = WalSegmentReader::Open(&fs, file.path);
    if (!reader.ok()) {
      if (!reader.status().IsCorruption()) {
        return ObservedFailure(fs, file.path, std::move(reader).status());
      }
      scan.Diagnose(std::move(reader).status(), "verify WAL header", {{"offset", 0U}});
    } else {
      AETHER_RETURN_IF_ERROR(scan.Traverse(**reader, file, final, counts, window, anchors));
    }
  }
  auto after = fs.GetFileSize(file.path);
  if (!after.ok()) {
    return ObservedFailure(fs, file.path, std::move(after).status());
  }
  if (*after != file.size) {
    return Changed(file.path, "segment extent changed", scan.damage);
  }
  return scan;
}

// The next base is rounded from the accepted FULL/LAST endpoint. The
// predecessor may have rolled over early or used a jumbo capacity.
[[nodiscard]] Result<LSN> SuccessorBase(LSN base, uint64_t raw_end) {
  if (base > kMax - raw_end) {
    return Status::Corruption("WAL segment logical endpoint overflows");
  }
  const LSN end = base + raw_end;
  const uint64_t remainder = end % kWalBlockSize;
  const uint64_t padding = remainder == 0U ? 0U : kWalBlockSize - remainder;
  if (end > kMax - padding) {
    return Status::Corruption("WAL rollover alignment overflows");
  }
  return end + padding;
}

struct History final {
  std::optional<LSN> expected_base{};
  LSN first_base{kInvalidLSN};
  LSN tip_end{kInvalidLSN};
  LSN tip_restart{kInvalidLSN};
  bool first_valid{false};
  bool tip_valid{false};

  void Observe(SegmentScan& scan, const SegmentCandidate& file, bool first, bool final) {
    if (!scan.header_valid) {
      expected_base.reset();
      return;
    }
    const LSN base = scan.info.base_lsn;
    if (first) {
      first_base = base;
      first_valid = true;
      if (file.sequence == 1U) {
        expected_base = 0U;
      }
    }
    if (base % kWalBlockSize != 0U || base / kWalBlockSize < file.sequence - 1U ||
        (expected_base && base != *expected_base)) {
      scan.Diagnose(Status::Corruption("discontinuous WAL segment origin"),
                    "verify rollover", {{"sequence", file.sequence},
                                        {"expected_base", expected_base.value_or(0U)},
                                        {"actual_base", base}});
    }
    expected_base.reset();
    if (!scan.terminal) {
      return;
    }
    if (final) {
      tip_valid = true;
      tip_end = base + scan.raw_end;
      tip_restart = base + scan.restart;
    } else {
      auto successor = SuccessorBase(base, scan.raw_end);
      if (!successor.ok()) {
        scan.Diagnose(std::move(successor).status(), "verify rollover", {});
      } else {
        expected_base = *successor;
      }
    }
  }

  [[nodiscard]] Status Verify(const DirectoryInventory& inventory,
                              const AnchorEvidence& anchors, View dir) const {
    if (inventory.segments.empty()) {
      return Status::Ok();
    }
    const auto& authority = anchors.expected;
    const uint64_t first = inventory.segments.front().sequence;
    const uint64_t tip = inventory.segments.back().sequence;
    if (first != 1U && (!inventory.master || authority.min_keep_lsn == kInvalidLSN)) {
      return Location(Status::Corruption("retained WAL suffix lacks retention authority"),
                      "verify first segment", dir, {{"first_sequence", first}});
    }
    if (!inventory.master) {
      return Status::Ok();
    }
    if (authority.latest_segment_seq > tip ||
        (first_valid && first != 1U && authority.min_keep_lsn < first_base) ||
        (tip_valid && authority.min_keep_lsn > tip_restart)) {
      return Location(Status::Corruption("WAL master disagrees with retained history"),
                      "verify master bounds", dir,
                      {{"first_sequence", first}, {"tip_sequence", tip},
                       {"master_sequence", authority.latest_segment_seq},
                       {"min_keep_lsn", authority.min_keep_lsn}});
    }
    if (authority.checkpoint_begin_lsn != kInvalidLSN &&
        (!anchors.found_begin || !anchors.found_end ||
         (first_valid && (first_base > kMax - kWalBlockSize ||
                          authority.checkpoint_begin_lsn < first_base + kWalBlockSize)) ||
         (tip_valid && authority.checkpoint_end_lsn >= tip_end))) {
      return Location(Status::Corruption("WAL master checkpoint anchors are unavailable"),
                      "verify checkpoint coverage", dir,
                      {{"begin", authority.checkpoint_begin_lsn},
                       {"end", authority.checkpoint_end_lsn},
                       {"found_begin", anchors.found_begin}, {"found_end", anchors.found_end}});
    }
    return Status::Ok();
  }
};

[[nodiscard]] Result<WalInspectionReport> Inspect(FileSystem& fs, const std::string& dir,
                                                  const WalInspectOptions& options) {
  AETHER_RETURN_IF_ERROR(ValidateRequest(dir, options));
  AETHER_ASSIGN_OR_RETURN(auto inventory, Discover(fs, dir));
  WalInspectionReport report;
  report.wal_dir = dir;
  report.segments.reserve(inventory.segments.size());
  Status damage;
  if (!inventory.malformed.empty()) {
    damage = Location(Status::Corruption("noncanonical name in reserved WAL namespace"),
                      "discover WAL", common::JoinPath(dir, inventory.malformed.front()));
  }

  const auto master_path = common::JoinPath(dir, kMasterName);
  master::Observation initial;
  if (inventory.master) {
    AETHER_ASSIGN_OR_RETURN(initial, master::Read(fs, master_path));
    if (!initial.damage.ok()) {
      Remember(damage, initial.damage);
    } else {
      report.master_meta_present = true;
      report.master_meta = initial.metadata;
    }
  }

  AnchorEvidence anchors{report.master_meta};
  InspectionCounts counts;
  TraceWindow window{options, report.records, options.max_records};
  History history;
  uint64_t previous = 0U;
  for (std::size_t i = 0U; i < inventory.segments.size(); ++i) {
    const auto& file = inventory.segments[i];
    const bool final = i + 1U == inventory.segments.size();
    if (i != 0U && (previous == kMax || file.sequence != previous + 1U)) {
      Remember(damage, Location(Status::Corruption("discontinuous WAL segment sequence"),
                                "verify sequence", file.path,
                                {{"previous", previous}, {"current", file.sequence}}));
    }
    previous = file.sequence;
    // Each segment has independent framing. Continue with the next header
    // even if damage made more records in the preceding segment unreachable.
    AETHER_ASSIGN_OR_RETURN(auto scan, ScanSegment(fs, file, final, counts, window, anchors));
    history.Observe(scan, file, i == 0U, final);
    if (!scan.damage.ok()) {
      Remember(damage, std::move(scan.damage));
    }
    report.has_torn_tail = report.has_torn_tail || scan.info.has_torn_tail;
    report.segments.push_back(std::move(scan.info));
  }
  if (initial.damage.ok()) {
    Remember(damage, history.Verify(inventory, anchors, dir));
  }
  report.healthy = damage.ok();

  // No exclusive lock: check the observable evidence again before publishing
  // either a stable integrity diagnosis or a complete successful report.
  auto final = Discover(fs, dir);
  if (!final.ok()) {
    return ObservedFailure(fs, dir, std::move(final).status());
  }
  if (*final != inventory) {
    return Changed(dir, "WAL membership or extent changed", damage);
  }
  if (inventory.master) {
    AETHER_ASSIGN_OR_RETURN(auto last, master::Read(fs, master_path));
    if (!initial.SameImage(last)) {
      return Changed(master_path, "WAL master image changed", damage);
    }
    if (!last.damage.ok()) {
      Remember(damage, std::move(last.damage));
    }
  }
  if (!damage.ok()) {
    return damage;
  }
  AETHER_RETURN_IF_ERROR(counts.Publish(report, options));
  return report;
}

[[nodiscard]] Result<WalSegmentInspection> InspectOne(
    FileSystem& fs, const std::string& path, bool final, const WalInspectOptions& options,
    Traces* out) {
  AETHER_RETURN_IF_ERROR(ValidateRequest(path, options));
  AETHER_ASSIGN_OR_RETURN(const auto size, fs.GetFileSize(path));
  const auto name = common::BaseName(path);
  const SegmentCandidate file{SegmentSequence(name), size, path};
  const auto available = out != nullptr && out->size() < options.max_records
                             ? options.max_records - out->size() : 0U;
  Traces staged;
  TraceWindow window{options, staged, available};
  InspectionCounts counts;
  AnchorEvidence anchors;
  AETHER_ASSIGN_OR_RETURN(auto scan, ScanSegment(fs, file, final, counts, window, anchors));
  if (out != nullptr && !staged.empty()) {
    if (staged.size() > out->max_size() - out->size()) {
      return Status::OutOfRange("WAL trace destination capacity exceeded");
    }
    // Finish every operation that can fail before modifying the caller's
    // population. The original path may itself live inside this vector.
    out->reserve(out->size() + staged.size());
    for (auto& record : staged) {
      out->push_back(std::move(record));
    }
  }
  return std::move(scan.info);
}

class JsonObject final {
 public:
  explicit JsonObject(std::string& out) : out_(out) { out_.push_back('{'); }

  std::string& Key(View key) {
    if (!first_) {
      out_.push_back(',');
    }
    first_ = false;
    Quoted(out_, key);
    out_.push_back(':');
    return out_;
  }

  void Number(View key, uint64_t value) { AppendNumber(Key(key), value); }
  void Text(View key, View value) { Quoted(Key(key), value); }
  void Boolean(View key, bool value) { Key(key).append(value ? "true" : "false"); }
  void Finish() { out_.push_back('}'); }

 private:
  std::string& out_;
  bool first_{true};
};

template <typename Enum>
void JsonCounts(std::string& out, const std::map<Enum, uint64_t>& counts) {
  JsonObject object(out);
  for (const auto& [value, count] : counts) {
    object.Number(Label(value), count);
  }
  object.Finish();
}

template <typename T, typename Emit>
void JsonArray(std::string& out, const std::vector<T>& entries, Emit emit) {
  out.push_back('[');
  bool first = true;
  for (const auto& entry : entries) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    JsonObject object(out);
    emit(object, entry);
    object.Finish();
  }
  out.push_back(']');
}

void JsonSegment(JsonObject& object, const WalSegmentInspection& segment) {
  object.Number("segment_seq", segment.segment_seq);
  object.Text("path", segment.path);
  object.Number("base_lsn", segment.base_lsn);
  object.Number("file_size_bytes", segment.file_size_bytes);
  object.Number("record_count", segment.record_count);
  object.Boolean("has_torn_tail", segment.has_torn_tail);
  object.Number("torn_tail_offset", segment.torn_tail_offset);
  object.Boolean("has_corruption", segment.has_corruption);
  object.Text("error_message", segment.error_message);
}

void JsonRecord(JsonObject& object, const WalInspectedRecord& record) {
  object.Number("segment_seq", record.segment_seq);
  object.Number("file_offset", record.file_offset);
  object.Number("lsn", record.lsn);
  object.Number("prev_lsn", record.prev_lsn);
  object.Number("undo_next_lsn", record.undo_next_lsn);
  object.Number("txn_id", record.txn_id);
  object.Number("page_id", record.page_id);
  if (record.page_id != kInvalidWalPageId) {
    object.Number("space_id", SpaceId(record.page_id));
    object.Number("page_no", PageNumber(record.page_id));
  }
  object.Text("type", Label(record.type));
  object.Text("engine_kind", Label(record.engine_kind));
  object.Number("sub_type", record.sub_type);
  object.Number("flags", record.flags);
  object.Number("payload_bytes", record.payload_bytes);
  object.Text("detail_summary", record.detail_summary);
}

void Padded(std::string& out, View value, std::size_t width, bool right) {
  const auto padding = width > value.size() ? width - value.size() : 0U;
  if (right) {
    out.append(padding, ' ');
  }
  out.append(value);
  if (!right) {
    out.append(padding, ' ');
  }
}

void Property(std::string& out, View key, View value) {
  Padded(out, key, 24U, false);
  Escape(out, value, Display::kText);
  out.push_back('\n');
}

void Property(std::string& out, View key, uint64_t value) {
  Padded(out, key, 24U, false);
  AppendNumber(out, value);
  out.push_back('\n');
}

template <typename Enum>
void TextCounts(std::string& out, const std::map<Enum, uint64_t>& counts) {
  if (counts.empty()) {
    out.append("(none)\n");
    return;
  }
  std::size_t width = 1U;
  for (const auto& entry : counts) {
    width = std::max(width, Decimal(entry.second).size());
  }
  for (const auto& [value, count] : counts) {
    Padded(out, Label(value), 24U, false);
    Padded(out, Decimal(count), width, true);
    out.push_back('\n');
  }
}

struct Column final {
  View title;
  bool right{true};
};

// Only bounded ASCII columns participate in alignment. The final free-form
// cell is escaped directly into the document, keeping just one temporary row.
template <std::size_t N, typename Entry, typename Cells, typename Suffix>
void TextTable(std::string& out, const std::array<Column, N>& columns, View last,
               const std::vector<Entry>& entries, Cells cells, Suffix suffix) {
  std::array<std::size_t, N> widths{};
  for (std::size_t i = 0U; i < N; ++i) {
    widths[i] = columns[i].title.size();
  }
  for (const auto& entry : entries) {
    const auto row = cells(entry);
    static_assert(std::tuple_size_v<decltype(row)> == N);
    for (std::size_t i = 0U; i < N; ++i) {
      widths[i] = std::max(widths[i], row[i].size());
    }
  }
  const auto cell = [&](std::size_t i, View value) {
    Padded(out, value, widths[i], columns[i].right);
    out.append("  ");
  };
  for (std::size_t i = 0U; i < N; ++i) {
    cell(i, columns[i].title);
  }
  out.append(last);
  out.push_back('\n');
  for (const auto& entry : entries) {
    const auto row = cells(entry);
    for (std::size_t i = 0U; i < N; ++i) {
      cell(i, row[i]);
    }
    suffix(out, entry);
    out.push_back('\n');
  }
  if (entries.empty()) {
    out.append("(none)\n");
  }
}

void TextSegments(std::string& out, const std::vector<WalSegmentInspection>& segments) {
  constexpr std::array<Column, 5> columns{{
      {"Sequence"}, {"Base LSN"}, {"Bytes"}, {"Records"}, {"Status", false}}};
  TextTable(out, columns, "Path", segments,
            [](const WalSegmentInspection& segment) {
              const char* state = segment.has_corruption ? "CORRUPT"
                                  : segment.has_torn_tail ? "TORN_TAIL" : "CLEAN";
              return std::array<std::string, 5>{
                  Decimal(segment.segment_seq), Decimal(segment.base_lsn),
                  Decimal(segment.file_size_bytes), Decimal(segment.record_count), state};
            },
            [](std::string& text, const WalSegmentInspection& segment) {
              Escape(text, segment.path, Display::kText);
              if (segment.has_torn_tail) {
                text.append("\n  Torn tail at offset ");
                AppendNumber(text, segment.torn_tail_offset);
              }
              if (!segment.error_message.empty()) {
                text.append("\n  ");
                Escape(text, segment.error_message, Display::kText);
              }
            });
}

void TextRecords(std::string& out, const Traces& records) {
  constexpr std::array<Column, 12> columns{{
      {"LSN"}, {"Segment"}, {"Offset"}, {"Txn ID"}, {"Type", false}, {"Engine", false},
      {"Page ID"}, {"Prev LSN"}, {"Undo next LSN"}, {"Subtype"}, {"Flags"}, {"Payload bytes"}}};
  TextTable(out, columns, "Detail", records,
            [](const WalInspectedRecord& record) {
              return std::array<std::string, 12>{
                  Decimal(record.lsn), Decimal(record.segment_seq), Decimal(record.file_offset),
                  Decimal(record.txn_id), Label(record.type), Label(record.engine_kind),
                  record.page_id == kInvalidWalPageId ? "-" : Decimal(record.page_id),
                  Decimal(record.prev_lsn), Decimal(record.undo_next_lsn),
                  Decimal(record.sub_type), Decimal(record.flags), Decimal(record.payload_bytes)};
            },
            [](std::string& text, const WalInspectedRecord& record) {
              Escape(text, record.detail_summary, Display::kText);
            });
}

}  // namespace

WalInspector::WalInspector(common::FileSystem* fs) noexcept
    : fs_(fs != nullptr ? fs : &common::FileSystem::Default()) {}

Result<WalInspectionReport> WalInspector::InspectDirectory(
    const std::string& wal_dir, const WalInspectOptions& options) const {
  return Checked([&] { return Inspect(*fs_, wal_dir, options); });
}

Result<WalSegmentInspection> WalInspector::InspectSegmentFile(
    const std::string& segment_path, bool is_final_segment, const WalInspectOptions& options,
    std::vector<WalInspectedRecord>* out_records) const {
  return Checked([&] {
    return InspectOne(*fs_, segment_path, is_final_segment, options, out_records);
  });
}

std::string WalInspector::FormatJson(const WalInspectionReport& report) {
  std::string out;
  JsonObject root(out);
  root.Text("wal_dir", report.wal_dir);
  root.Boolean("master_meta_present", report.master_meta_present);
  if (report.master_meta_present) {
    JsonObject master(root.Key("master_meta"));
    master.Number("checkpoint_begin_lsn", report.master_meta.checkpoint_begin_lsn);
    master.Number("checkpoint_end_lsn", report.master_meta.checkpoint_end_lsn);
    master.Number("min_keep_lsn", report.master_meta.min_keep_lsn);
    master.Number("latest_segment_seq", report.master_meta.latest_segment_seq);
    master.Finish();
  } else {
    root.Key("master_meta").append("null");
  }
  root.Number("total_segments", report.total_segments);
  root.Number("total_records", report.total_records);
  JsonCounts(root.Key("counts_by_type"), report.counts_by_type);
  JsonCounts(root.Key("counts_by_engine"), report.counts_by_engine);
  root.Boolean("healthy", report.healthy);
  root.Boolean("has_torn_tail", report.has_torn_tail);
  JsonArray(root.Key("segments"), report.segments, JsonSegment);
  JsonArray(root.Key("records"), report.records, JsonRecord);
  root.Finish();
  return out;
}

std::string WalInspector::FormatText(const WalInspectionReport& report) {
  std::string out = "WAL INSPECTION\n\nSUMMARY\n";
  Property(out, "Directory", report.wal_dir);
  Property(out, "Health", report.healthy ? "HEALTHY" : "CORRUPT");
  Property(out, "Torn tail", report.has_torn_tail ? "YES" : "NO");
  Property(out, "Total segments", report.total_segments);
  Property(out, "Total records", report.total_records);
  Property(out, "Retained traces", report.records.size());
  Property(out, "Master metadata", report.master_meta_present ? "PRESENT" : "ABSENT");

  out.append("\nMASTER METADATA\n");
  if (report.master_meta_present) {
    Property(out, "Checkpoint BEGIN LSN", report.master_meta.checkpoint_begin_lsn);
    Property(out, "Checkpoint END LSN", report.master_meta.checkpoint_end_lsn);
    Property(out, "Minimum retained LSN", report.master_meta.min_keep_lsn);
    Property(out, "Latest segment", report.master_meta.latest_segment_seq);
    if (report.total_segments == 0U) {
      out.append("No live segments available for checkpoint anchor verification.\n");
    }
  } else {
    out.append("(absent)\n");
  }
  out.append("\nRECORD TYPE COUNTS\n");
  TextCounts(out, report.counts_by_type);
  out.append("\nENGINE COUNTS\n");
  TextCounts(out, report.counts_by_engine);
  out.append("\nSEGMENTS\n");
  TextSegments(out, report.segments);
  out.append("\nRECORD TRACE\n");
  if (report.records.size() < report.total_records) {
    out.append("Showing ");
    AppendNumber(out, report.records.size());
    out.append(" of ");
    AppendNumber(out, report.total_records);
    out.append(" verified records.\n");
  }
  TextRecords(out, report.records);
  return out;
}

}  // namespace aether::wal
