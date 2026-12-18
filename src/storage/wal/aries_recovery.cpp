#include "aether/storage/wal/aries_recovery.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <exception>
#include <functional>
#include <initializer_list>
#include <limits>
#include <new>
#include <optional>
#include <queue>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <variant>

#include "aether/common/fault_injection.h"
#include "aether/common/logger.h"
#include "aether/common/metrics.h"
#include "aether/storage/wal/recovery_applier.h"
#include "aether/storage/wal/wal_manager.h"
#include "aether/storage/wal/wal_segment.h"

namespace aether::wal {
namespace {

using common::LogLevel;
using common::SimulatedCrashException;
using Att = std::unordered_map<TxnId, AttEntry>;
using Dpt = std::unordered_map<uint64_t, LSN>;
using Type = WalRecordType;
using Engine = WalEngineKind;

static_assert(std::is_nothrow_move_assignable_v<AriesRecoveryReport>);
static_assert(std::is_nothrow_swappable_v<Att> && std::is_nothrow_swappable_v<Dpt>);
static_assert(sizeof(std::size_t) <= sizeof(uint64_t));

struct Field final {
  std::string_view key;
  std::variant<uint64_t, std::string_view> value;

  Field(std::string_view name, uint64_t number) noexcept : key(name), value(number) {}
  Field(std::string_view name, std::string_view text) noexcept : key(name), value(text) {}
};

using Fields = std::initializer_list<Field>;

// Only control labels and scalar identities enter diagnostics. The temporary
// strings are built after severity filtering and never contain record images.
void Log(common::RingBufferLogger* logger, LogLevel level, std::string_view event,
         Fields fields) noexcept {
  if (logger == nullptr || !logger->ShouldLog(level)) {
    return;
  }
  try {
    std::array<common::LogField, 20> values;
    std::size_t count = 0U;
    for (const auto& field : fields) {
      if (count == values.size()) {
        break;
      }
      values[count++] = std::visit(
          [&](auto value) { return common::KV(field.key, value); }, field.value);
    }
    logger->Log(level, "aries", event,
                std::span<const common::LogField>(values.data(), count));
  } catch (const std::bad_alloc&) {
    logger->Log(level, "aries", event);
  } catch (const std::length_error&) {
    logger->Log(level, "aries", event);
  }
}

[[nodiscard]] Status Context(Status cause, Fields fields) noexcept {
  char text[768];
  char* pos = text;
  char* const end = text + sizeof(text);
  const auto append = [&](std::string_view part) noexcept {
    if (part.size() > static_cast<std::size_t>(end - pos)) {
      return false;
    }
    if (!part.empty()) {
      std::memcpy(pos, part.data(), part.size());
      pos += part.size();
    }
    return true;
  };
  for (const auto& field : fields) {
    if ((pos != text && !append(" ")) || !append(field.key) || !append("=")) {
      return cause;
    }
    if (const auto* number = std::get_if<uint64_t>(&field.value)) {
      const auto result = std::to_chars(pos, end, *number);
      if (result.ec != std::errc{}) {
        return cause;
      }
      pos = result.ptr;
    } else if (!append(std::get<std::string_view>(field.value))) {
      return cause;
    }
  }
  return std::move(cause).WithContext(
      std::string_view(text, static_cast<std::size_t>(pos - text)));
}

void Add(common::Counter* counter, uint64_t value = 1U) noexcept {
  if (counter != nullptr) {
    counter->Add(value);
  }
}

void Set(common::Gauge* gauge, uint64_t value) noexcept {
  if (gauge != nullptr) {
    constexpr uint64_t limit = std::numeric_limits<int64_t>::max();
    gauge->Set(static_cast<int64_t>(std::min(value, limit)));
  }
}

[[nodiscard]] Status CheckCount(std::size_t count) noexcept {
  if (count == std::numeric_limits<std::size_t>::max()) [[unlikely]] {
    return Status::OutOfRange("ARIES operation count exhausted");
  }
  return Status::Ok();
}

template <typename Container>
[[nodiscard]] Status Reserve(Container& container, std::size_t size) {
  if (size > container.max_size()) {
    return Status::OutOfRange("ARIES working set exceeds container capacity");
  }
  container.reserve(size);
  return Status::Ok();
}

enum class Action : uint8_t { kControl, kUndoable, kStructural, kCompensation, kInvalid };

[[nodiscard]] constexpr Action Classify(const WalRecord& record) noexcept {
  switch (record.type) {
    case Type::kClr:
      return Action::kCompensation;
    case Type::kPageSplit:
      return Action::kStructural;
    case Type::kInsert:
    case Type::kUpdate:
    case Type::kDelete:
    case Type::kDdl:
      return (record.flags & kWalFlagNestedTopAction) != 0U
                 ? Action::kStructural : Action::kUndoable;
    case Type::kBegin:
    case Type::kPrepare:
    case Type::kCommit:
    case Type::kAbort:
    case Type::kCheckpointBegin:
    case Type::kCheckpointEnd:
      return Action::kControl;
  }
  return Action::kInvalid;
}

[[nodiscard]] constexpr bool TerminalAbort(const WalRecord& record) noexcept {
  return record.type == Type::kAbort &&
         ((record.flags & kWalFlagAbortComplete) != 0U ||
          record.undo_next_lsn == kInvalidLSN);
}

[[nodiscard]] constexpr bool Terminal(const WalRecord& record) noexcept {
  return record.type == Type::kCommit || TerminalAbort(record);
}

[[nodiscard]] constexpr bool Checkpoint(Type type) noexcept {
  return type == Type::kCheckpointBegin || type == Type::kCheckpointEnd;
}

[[nodiscard]] constexpr bool Earlier(LSN link, LSN position) noexcept {
  return link == kInvalidLSN || (link >= kMinWalRecordLSN && link < position);
}

[[nodiscard]] Status ValidateRecord(const WalRecord& record) {
  const auto action = Classify(record);
  if (record.lsn < kMinWalRecordLSN || action == Action::kInvalid ||
      record.engine_kind > Engine::kCatalog) {
    return Status::Corruption("invalid WAL record domain during recovery");
  }
  if (Checkpoint(record.type)) {
    if (record.engine_kind != Engine::kNone || record.txn_id != kInvalidTxnId ||
        record.prev_lsn != kInvalidLSN || record.undo_next_lsn != kInvalidLSN) {
      return Status::Corruption("checkpoint anchor participates in a transaction");
    }
    return Status::Ok();
  }
  if (!Earlier(record.prev_lsn, record.lsn) ||
      (record.type == Type::kBegin && record.prev_lsn != kInvalidLSN)) {
    return Status::Corruption("invalid previous LSN in transaction history");
  }
  if ((record.type == Type::kClr || record.type == Type::kAbort) &&
      !Earlier(record.undo_next_lsn, record.lsn)) {
    return Status::Corruption("WAL rollback continuation does not descend");
  }
  if (record.engine_kind == Engine::kNone &&
      (action == Action::kUndoable || action == Action::kStructural)) {
    return Status::Corruption("WAL mutation lacks a recovery engine");
  }
  return Status::Ok();
}

[[nodiscard]] Status ValidateEntry(TxnId id, const AttEntry& entry, LSN upper) {
  if (id == kInvalidTxnId || id != entry.txn_id || entry.status > AttStatus::kAborting) {
    return Status::Corruption("invalid recovery transaction identity or state");
  }
  for (const LSN position : {entry.first_lsn, entry.last_lsn, entry.undo_next_lsn}) {
    if (position != kInvalidLSN &&
        (position < kMinWalRecordLSN || (upper != kInvalidLSN && position > upper))) {
      return Status::Corruption("transaction position outside recovery history");
    }
  }
  if (entry.first_lsn > entry.last_lsn || entry.undo_next_lsn > entry.last_lsn ||
      (entry.first_lsn != kInvalidLSN && entry.undo_next_lsn != kInvalidLSN &&
       entry.undo_next_lsn < entry.first_lsn)) {
    return Status::Corruption("inconsistent transaction origin, head or continuation");
  }
  if (entry.global_txn_id.size() > kMaxGlobalTxnIdLen ||
      (entry.status == AttStatus::kPrepared && entry.last_lsn == kInvalidLSN)) {
    return Status::Corruption("invalid prepared transaction descriptor");
  }
  return Status::Ok();
}

void Dirty(Dpt& dpt, uint64_t page, LSN lsn) {
  auto [it, inserted] = dpt.try_emplace(page, lsn);
  if (!inserted) {
    it->second = std::min(it->second, lsn);
  }
}

struct History final {
  LSN first{kInvalidLSN};
  LSN begin{kInvalidLSN};
  LSN end{kInvalidLSN};
  LSN keep{kInvalidLSN};
  bool retired{false};

  [[nodiscard]] LSN ReplayFloor(const Dpt& dpt) const noexcept {
    if (begin == kInvalidLSN) {
      return kInvalidLSN;
    }
    LSN floor = keep == kInvalidLSN ? begin : std::min(begin, keep);
    for (const auto& [page, position] : dpt) {
      if (page != kInvalidWalPageId) {
        floor = std::min(floor, position);
      }
    }
    return floor;
  }
};

struct Decision final {
  TxnId id;
  LSN lsn;
  uint64_t csn;
  bool committed;

  [[nodiscard]] bool operator==(const Decision&) const noexcept = default;
};

// The index holds vector offsets, never addresses into a growing vector.
// Decision order is normally already chronological. Exact reads of historical
// committing heads can contribute older decisions at the end of Analysis.
struct Analysis final {
  AriesRecoveryReport report{};
  Att att{};
  std::vector<Decision> decisions{};
  std::unordered_map<TxnId, std::size_t> resolved{};

  [[nodiscard]] Status Decide(const WalRecord& record) {
    const bool committed = record.type == Type::kCommit;
    uint64_t csn = 0U;
    if (committed) {
      AETHER_ASSIGN_OR_RETURN(auto payload, WalRecordCodec::DecodeCommitPayload(record.payload));
      csn = payload.commit_csn;
      report.recovered_max_csn = std::max(report.recovered_max_csn, csn);
    }
    const TxnId id = record.txn_id;
    if (id == kInvalidTxnId) {
      return Status::Ok();
    }
    const Decision outcome{id, record.lsn, csn, committed};
    const auto [index, inserted] = resolved.try_emplace(id, decisions.size());
    if (!inserted) {
      if (decisions[index->second] != outcome) {
        return Status::Corruption("conflicting terminal WAL decisions for transaction");
      }
      return Status::Ok();
    }
    if (auto it = att.find(id); it != att.end()) {
      if (it->second.last_lsn > record.lsn) {
        return Status::Corruption("transaction snapshot advances past its terminal decision");
      }
      att.erase(it);
    }
    decisions.push_back(outcome);
    return Status::Ok();
  }

  void OrderDecisions() {
    decltype(resolved){}.swap(resolved);
    const auto earlier = [](const Decision& a, const Decision& b) noexcept {
      return a.lsn < b.lsn;
    };
    if (!std::is_sorted(decisions.begin(), decisions.end(), earlier)) {
      std::sort(decisions.begin(), decisions.end(), earlier);
    }
  }
};

struct WorkItem final {
  LSN position;
  TxnId id;

  [[nodiscard]] bool operator<(const WorkItem& other) const noexcept {
    return position < other.position || (position == other.position && id < other.id);
  }
};

using UndoQueue = std::priority_queue<WorkItem, std::vector<WorkItem>>;

[[nodiscard]] constexpr LSN Successor(const WalRecord& record) noexcept {
  return record.type == Type::kClr || record.type == Type::kAbort
             ? record.undo_next_lsn : record.prev_lsn;
}

struct Position final {
  LSN lsn{kInvalidLSN};
  TxnId txn{kInvalidTxnId};
  LSN prev{kInvalidLSN};
  LSN next{kInvalidLSN};
  uint64_t page{kInvalidWalPageId};
  Engine engine{Engine::kNone};
  Type type{static_cast<Type>(0U)};

  void Observe(const WalRecord& record) noexcept {
    *this = {record.lsn, record.txn_id, record.prev_lsn, record.undo_next_lsn,
             record.page_id, record.engine_kind, record.type};
  }
};

}  // namespace

class AriesRecoveryEngine::Attempt final {
 public:
  explicit Attempt(AriesRecoveryEngine& engine) noexcept
      : engine_(engine), wal_(*engine.wal_), applier_(*engine.applier_),
        options_(engine.options_) {}

  [[nodiscard]] Status Analyze(AriesRecoveryReport& report, Att& att, Dpt* extra_dpt);
  [[nodiscard]] Status Redo(const Dpt& dpt, LSN upper, AriesRecoveryReport& report);
  [[nodiscard]] Status Undo(Att& att, AriesRecoveryReport& report);
  [[nodiscard]] Status Seal();
  [[nodiscard]] Status Failure(Status cause) const noexcept;
  void Account(bool success) const noexcept;

 private:
  [[nodiscard]] Status Inspect();
  [[nodiscard]] Status Bootstrap(Analysis& state);
  [[nodiscard]] Status Seed(Analysis& state, CheckpointEndPayload& payload);
  [[nodiscard]] Result<WalRecord> Read(LSN position, TxnId expected);
  [[nodiscard]] Status ValidateMarker(const WalRecord& marker);
  [[nodiscard]] Status CheckRouting(const WalRecord& record);
  [[nodiscard]] Status Repair(WalReadEvent& event, LSN restart);
  template <typename Visitor>
  [[nodiscard]] Status Scan(LSN lower, std::optional<LSN> upper, Visitor&& visit);
  [[nodiscard]] Status Observe(Analysis& state, const WalRecord& record);
  [[nodiscard]] Status Reconcile(Analysis& state);
  [[nodiscard]] Status ValidateChain(AttEntry& txn, LSN upper);
  [[nodiscard]] Status Replay(const Dpt& dpt, const WalRecord& record);
  [[nodiscard]] Status Compensate(AttEntry& txn, const WalRecord& record);
  [[nodiscard]] Status Abort(Att& att, TxnId id);
  [[nodiscard]] Status Fault(std::string_view name);
  void Event(LogLevel level, std::string_view message, Fields fields) const noexcept {
    Log(options_.logger, level, message, fields);
  }

  AriesRecoveryEngine& engine_;
  WalManager& wal_;
  RecoveryPageApplier& applier_;
  const AriesRecoveryOptions& options_;
  History history_{};
  std::string_view phase_{"admission"};
  std::string_view step_{"begin"};
  Position current_{};
  uint64_t segment_{0U};
  uint64_t offset_{0U};
  LSN restart_{kInvalidLSN};
  LSN horizon_{kInvalidLSN};
  LSN chain_head_{kInvalidLSN};
  LSN clr_{kInvalidLSN};
  LSN written_{kInvalidLSN};
  std::size_t examined_{0U};
  std::size_t applied_{0U};
  std::size_t compensated_{0U};
  std::size_t aborted_{0U};
  std::size_t survivors_{0U};
  bool repaired_{false};
  bool analyzed_{false};
  bool undone_{false};
};

Status AriesRecoveryEngine::Attempt::Failure(Status cause) const noexcept {
  const Fields fields{
      {"phase", phase_}, {"operation", step_}, {"error", cause.code_name()},
      {"record", ToString(current_.type)}, {"engine", ToString(current_.engine)},
      {"lsn", current_.lsn}, {"txn_id", current_.txn}, {"page_id", current_.page},
      {"prev_lsn", current_.prev}, {"undo_next_lsn", current_.next},
      {"chain_head", chain_head_}, {"clr_lsn", clr_}, {"original_end", horizon_},
      {"checkpoint_begin", history_.begin}, {"checkpoint_end", history_.end},
      {"segment_seq", segment_}, {"offset", offset_}, {"restart_lsn", restart_},
      {"compensated", compensated_}, {"recovery_wal", written_}};
  Event(LogLevel::kError, "ARIES recovery interrupted", fields);
  return Context(std::move(cause), fields);
}

void AriesRecoveryEngine::Attempt::Account(bool success) const noexcept {
  Add(engine_.repairs_, repaired_ ? 1U : 0U);
  Add(engine_.examined_, examined_);
  Add(engine_.applied_, applied_);
  Add(engine_.compensated_, compensated_);
  Add(engine_.aborted_, aborted_);
  if (success && analyzed_) {
    Set(engine_.last_valid_, horizon_);
  }
  if (success && undone_) {
    Set(engine_.prepared_, survivors_);
  }
}

Status AriesRecoveryEngine::Attempt::Fault(std::string_view name) {
  step_ = name;
  return options_.fault_injector == nullptr ? Status::Ok()
                                            : options_.fault_injector->Check(name);
}

Status AriesRecoveryEngine::Attempt::Inspect() {
  step_ = "retained_inventory";
  {
    const auto segments = wal_.ListSegments();
    if (segments.empty()) {
      return Status::Corruption("no retained WAL segments for recovery");
    }
    history_.retired = segments.front().segment_seq != 1U;
    for (const auto& segment : segments) {
      if (segment.base_lsn > std::numeric_limits<LSN>::max() - kWalBlockSize) {
        return Status::Corruption("WAL segment cannot address its first record");
      }
      const LSN first = segment.base_lsn + kWalBlockSize;
      if (segment.max_end_lsn > first) {
        history_.first = first;
        break;
      }
    }
  }
  step_ = "master";
  const auto master = wal_.GetMasterMeta();
  if (!master || (master->checkpoint_begin_lsn == kInvalidLSN &&
                  master->checkpoint_end_lsn == kInvalidLSN)) {
    return Status::Ok();
  }
  if (master->checkpoint_begin_lsn == kInvalidLSN ||
      master->checkpoint_end_lsn == kInvalidLSN) {
    return history_.retired
               ? Status::Corruption("incomplete checkpoint after WAL retirement")
               : Status::Ok();
  }
  history_.begin = master->checkpoint_begin_lsn;
  history_.end = master->checkpoint_end_lsn;
  history_.keep = master->min_keep_lsn;
  if (history_.begin < kMinWalRecordLSN || history_.end <= history_.begin ||
      history_.keep > history_.begin || history_.first == kInvalidLSN ||
      history_.begin < history_.first) {
    return Status::Corruption("invalid checkpoint bounds in WAL master");
  }
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Seed(Analysis& state, CheckpointEndPayload& payload) {
  step_ = "checkpoint_seed";
  if (payload.checkpoint_begin_lsn != history_.begin) {
    return Status::Corruption("checkpoint END refers to a different BEGIN");
  }
  auto& report = state.report;
  report.analysis_start_lsn = history_.begin;
  report.recovered_max_txn_id = payload.max_txn_id;
  report.recovered_max_csn = payload.max_csn;
  AETHER_RETURN_IF_ERROR(Reserve(state.att, payload.att.size()));
  AETHER_RETURN_IF_ERROR(Reserve(report.reconstructed_dpt, payload.dpt.size()));
  for (auto& entry : payload.att) {
    current_.txn = entry.txn_id;
    chain_head_ = entry.last_lsn;
    AETHER_RETURN_IF_ERROR(ValidateEntry(entry.txn_id, entry, history_.end - 1U));
    report.recovered_max_txn_id = std::max(report.recovered_max_txn_id, entry.txn_id);
    const auto [it, inserted] = state.att.try_emplace(entry.txn_id, std::move(entry));
    // try_emplace leaves its argument untouched on an existing key.
    if (!inserted && it->second != entry) {
      return Status::Corruption("conflicting checkpoint transaction descriptors");
    }
  }
  chain_head_ = kInvalidLSN;
  for (const auto& page : payload.dpt) {
    current_.page = page.page_id;
    if (page.page_id == kInvalidWalPageId || page.rec_lsn >= history_.end) {
      return Status::Corruption("invalid checkpoint dirty page descriptor");
    }
    LSN floor = page.rec_lsn;
    if (floor == kInvalidLSN && !history_.retired) {
      floor = history_.first;
    }
    if (floor < history_.first) {
      return Status::Corruption("dirty page requires unavailable WAL history");
    }
    Dirty(report.reconstructed_dpt, page.page_id, floor);
  }
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Bootstrap(Analysis& state) {
  AETHER_RETURN_IF_ERROR(Inspect());
  if (history_.begin == kInvalidLSN) {
    Event(LogLevel::kInfo, "analyzing retained WAL", {{"first_lsn", history_.first}});
    return Status::Ok();
  }
  CheckpointEndPayload payload;
  for (const auto type : {Type::kCheckpointBegin, Type::kCheckpointEnd}) {
    const bool begin = type == Type::kCheckpointBegin;
    step_ = begin ? "read_checkpoint_begin" : "read_checkpoint_end";
    const LSN position = begin ? history_.begin : history_.end;
    current_ = Position{position};
    auto anchor = wal_.ReadRecordAt(position);
    if (!anchor.ok()) {
      if (!anchor.status().IsNotFound()) {
        return std::move(anchor).status();
      }
      if (history_.retired) {
        return Status::Corruption("required checkpoint anchor is missing after retirement");
      }
      // A missing anchor can be superseded only by a complete history.
      history_.begin = history_.end = history_.keep = kInvalidLSN;
      Event(LogLevel::kWarn, "missing checkpoint anchor, scanning full WAL",
            {{"missing_lsn", position}});
      return Status::Ok();
    }
    current_.Observe(*anchor);
    AETHER_RETURN_IF_ERROR(ValidateRecord(*anchor));
    if (anchor->lsn != position || anchor->type != type) {
      return Status::Corruption("WAL master points to a different record");
    }
    if (!begin) {
      step_ = "decode_checkpoint_end";
      AETHER_ASSIGN_OR_RETURN(payload, WalRecordCodec::DecodeCheckpointEndPayload(
                                           anchor->payload.AsSlice()));
    }
  }
  AETHER_RETURN_IF_ERROR(Seed(state, payload));
  Event(LogLevel::kInfo, "checkpoint selected",
        {{"begin_lsn", history_.begin}, {"end_lsn", history_.end},
         {"min_keep_lsn", history_.keep}, {"att_count", state.att.size()},
         {"dpt_count", state.report.reconstructed_dpt.size()}});
  return Status::Ok();
}

// Missing logical predecessors are integrity failures. Preserve read and
// resource failures from the WAL manager, which never substitutes a neighbor.
Result<WalRecord> AriesRecoveryEngine::Attempt::Read(LSN position, TxnId expected) {
  current_ = Position{position, expected};
  if (position < kMinWalRecordLSN) {
    return Status::Corruption("invalid transaction-chain record position");
  }
  auto result = wal_.ReadRecordAt(position);
  if (!result.ok()) {
    if (result.status().IsNotFound()) {
      return Status::Corruption("required transaction record outside retained WAL");
    }
    return std::move(result).status();
  }
  current_.Observe(*result);
  if (result->lsn != position || result->txn_id != expected) {
    return Context(Status::Corruption("transaction chain references a different owner"),
                   {{"expected_txn_id", expected}, {"expected_lsn", position}});
  }
  AETHER_RETURN_IF_ERROR(ValidateRecord(*result));
  return result;
}

// Only a proven B+Tree bypass can omit engine routing. An empty payload by
// itself says nothing about whether a compensation has physical work.
Status AriesRecoveryEngine::Attempt::ValidateMarker(const WalRecord& marker) {
  if (marker.txn_id == kInvalidTxnId || !marker.payload.empty() ||
      marker.page_id != kInvalidWalPageId || marker.prev_lsn == kInvalidLSN ||
      marker.prev_lsn <= marker.undo_next_lsn) {
    return Status::Corruption("untagged CLR lacks a structural bypass");
  }
  LSN position = marker.prev_lsn;
  while (position != marker.undo_next_lsn) {
    if (position < marker.undo_next_lsn || position == kInvalidLSN) {
      return Status::Corruption("structural CLR skips outside its transaction chain");
    }
    AETHER_ASSIGN_OR_RETURN(auto action, Read(position, marker.txn_id));
    if (action.engine_kind != Engine::kBTree || Classify(action) != Action::kStructural) {
      return Status::Corruption("untagged CLR bypasses nonstructural work");
    }
    position = action.prev_lsn;
  }
  current_.Observe(marker);
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::CheckRouting(const WalRecord& record) {
  AETHER_RETURN_IF_ERROR(ValidateRecord(record));
  if (record.type == Type::kClr && record.engine_kind == Engine::kNone) {
    return ValidateMarker(record);
  }
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Repair(WalReadEvent& event, LSN restart) {
  step_ = "verify_torn_tail";
  restart_ = restart;
  if (!event.error_status.IsCorruption()) {
    return event.error_status.ok() ? Status::Corruption("torn tail without damage evidence")
                                    : std::move(event.error_status);
  }
  if (!options_.truncate_torn_tail) {
    return std::move(event.error_status).WithContext("WAL tail repair is disabled");
  }
  if (restart < kMinWalRecordLSN || restart <= horizon_ || restart <= history_.end) {
    return Status::Corruption("torn WAL restart overlaps accepted history");
  }
  step_ = "truncate_torn_tail";
  AETHER_RETURN_IF_ERROR(wal_.TruncateTailAt(restart));
  repaired_ = true;
  Event(LogLevel::kWarn, "repaired torn WAL tail",
        {{"segment_seq", segment_}, {"fault_offset", offset_},
         {"local_restart", event.next_valid_offset}, {"restart_lsn", restart}});
  return Status::Ok();
}

// An absent upper bound selects Analysis and is the only source of repair
// authority. An inclusive Redo bound must be met by an exact logical record.
template <typename Visitor>
Status AriesRecoveryEngine::Attempt::Scan(LSN lower, std::optional<LSN> upper,
                                         Visitor&& visit) {
  step_ = "open_cursor";
  AETHER_ASSIGN_OR_RETURN(auto cursor, wal_.OpenCursor(lower));
  LSN previous = kInvalidLSN;
  for (;;) {
    step_ = "read_cursor";
    auto event = cursor->ReadNext();
    segment_ = cursor->CurrentSegmentSeq();
    offset_ = event.file_offset;
    switch (event.kind) {
      case WalReadEventKind::kCleanEof:
        if (upper) {
          return Status::Corruption("WAL ended before the inclusive redo horizon");
        }
        return Status::Ok();
      case WalReadEventKind::kTornTail: {
        if (upper) {
          return Status::Corruption("new torn tail inside validated redo history");
        }
        // Event offsets are segment-local. Capture the global cut before
        // destroying the cursor and releasing any remaining physical leases.
        const LSN restart = cursor->NextValidLsn();
        cursor.reset();
        return Repair(event, restart);
      }
      case WalReadEventKind::kCorrupted:
        if (event.error_status.ok()) {
          return Status::Corruption("WAL cursor reported damage without a cause");
        }
        if (event.error_status.IsCorruption() && !event.error_status.IsChecksumMismatch()) {
          return Status::ChecksumMismatch("physical damage inside accepted WAL history")
              .WithContext(event.error_status.message());
        }
        return std::move(event.error_status);
      case WalReadEventKind::kRecord:
        break;
    }

    const auto& record = event.record;
    current_.Observe(record);
    if (record.lsn <= previous || record.lsn < lower || (upper && record.lsn > *upper)) {
      return Status::Corruption("WAL cursor violated logical order or skipped redo horizon");
    }
    previous = record.lsn;
    if (!upper) {
      horizon_ = record.lsn;
    }
    step_ = "validate_record";
    AETHER_RETURN_IF_ERROR(CheckRouting(record));
    AETHER_RETURN_IF_ERROR(visit(record));
    if (upper && record.lsn == *upper) {
      return Status::Ok();
    }
  }
}

Status AriesRecoveryEngine::Attempt::Observe(Analysis& state, const WalRecord& record) {
  step_ = "analyze_record";
  const auto id = record.txn_id;
  auto& report = state.report;
  report.recovered_max_txn_id = std::max(report.recovered_max_txn_id, id);
  if (Checkpoint(record.type)) {
    if ((record.lsn == history_.begin && record.type != Type::kCheckpointBegin) ||
        (record.lsn == history_.end && record.type != Type::kCheckpointEnd)) {
      return Status::Corruption("checkpoint anchor changed during Analysis");
    }
    return Status::Ok();
  }
  if (Terminal(record)) {
    step_ = "analyze_decision";
    return state.Decide(record);
  }
  if (id != kInvalidTxnId && state.resolved.contains(id)) {
    return Status::Corruption("transaction activity after terminal decision");
  }
  // Earlier retained batches need their decisions. Their transactions and
  // pages were already accounted for by the selected checkpoint snapshot.
  if (record.lsn < history_.begin) {
    return Status::Ok();
  }
  const Action action = Classify(record);
  if (action != Action::kControl && record.page_id != kInvalidWalPageId) {
    Dirty(report.reconstructed_dpt, record.page_id, record.lsn);
  }
  if (id == kInvalidTxnId) {
    return Status::Ok();
  }

  auto [it, inserted] = state.att.try_emplace(id);
  auto& txn = it->second;
  if (inserted) {
    txn.txn_id = id;
  }
  std::optional<PreparePayload> prepared;
  if (record.type == Type::kPrepare) {
    step_ = "decode_prepare";
    AETHER_ASSIGN_OR_RETURN(auto payload,
                            WalRecordCodec::DecodePreparePayload(record.payload.AsSlice()));
    prepared.emplace(std::move(payload));
  }
  if (record.lsn <= txn.last_lsn) {
    // Never regress a later seeded CLR or prepared state during fuzzy overlap.
    if (record.lsn == txn.last_lsn && prepared && txn.status == AttStatus::kPrepared &&
        txn.global_txn_id != prepared->global_txn_id) {
      return Status::Corruption("checkpoint and PREPARE identifiers disagree");
    }
    return Status::Ok();
  }
  const LSN old_head = txn.last_lsn;
  if (old_head != kInvalidLSN && record.prev_lsn != old_head) {
    return Status::Corruption("transaction record bypasses the current WAL chain head");
  }
  if (old_head == kInvalidLSN && record.prev_lsn == kInvalidLSN) {
    txn.first_lsn = record.lsn;
  }
  if (txn.status == AttStatus::kPrepared && record.type != Type::kAbort &&
      record.type != Type::kClr) {
    return Status::Corruption("unresolved prepared transaction acquired new work");
  }
  txn.last_lsn = record.lsn;
  if (prepared) {
    if (txn.status == AttStatus::kAborting) {
      return Status::Corruption("aborting transaction entered prepared state");
    }
    txn.status = AttStatus::kPrepared;
    txn.global_txn_id = std::move(prepared->global_txn_id);
    if (old_head == kInvalidLSN) {
      txn.undo_next_lsn = record.prev_lsn;
    }
  } else if (record.type == Type::kAbort) {
    txn.status = AttStatus::kAborting;
    txn.undo_next_lsn = record.undo_next_lsn;
  } else if (action == Action::kCompensation) {
    // CLRs can close savepoints or structural actions in a running transaction.
    // A CLR *after* PREPARE, however, establishes a rollback already in progress.
    if (txn.status == AttStatus::kPrepared || txn.status == AttStatus::kCommitting) {
      txn.status = AttStatus::kAborting;
    }
    txn.undo_next_lsn = record.undo_next_lsn;
  } else if (action == Action::kStructural &&
             (record.flags & kWalFlagNestedTopAction) != 0U) {
    if (old_head == kInvalidLSN) {
      txn.undo_next_lsn = record.prev_lsn;
    }
  } else {
    // An unflagged PAGE_SPLIT is a traversal step. Undo follows its predecessor.
    txn.undo_next_lsn = record.lsn;
  }
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Reconcile(Analysis& state) {
  // A committed transaction can be absent from a fuzzy ATT, or its checkpoint
  // descriptor can still say "committing" with a pre-BEGIN head. Only durable
  // decision records establish the outcome. Never infer commit from that label.
  for (auto it = state.att.begin(); it != state.att.end();) {
    auto& txn = (it++)->second;
    current_ = Position{txn.last_lsn, txn.txn_id};
    chain_head_ = txn.last_lsn;
    step_ = "reconcile_head";
    AETHER_RETURN_IF_ERROR(ValidateEntry(txn.txn_id, txn, horizon_));
    if (txn.last_lsn == kInvalidLSN) {
      if (txn.status == AttStatus::kCommitting) {
        txn.status = AttStatus::kRunning;
      }
      continue;
    }
    {
      AETHER_ASSIGN_OR_RETURN(auto head, Read(txn.last_lsn, txn.txn_id));
      if (Terminal(head)) {
        AETHER_RETURN_IF_ERROR(state.Decide(head));
        continue;
      }
      if (head.type == Type::kPrepare) {
        AETHER_ASSIGN_OR_RETURN(auto prepared,
                                WalRecordCodec::DecodePreparePayload(head.payload.AsSlice()));
        if (txn.status == AttStatus::kPrepared &&
            txn.global_txn_id != prepared.global_txn_id) {
          return Status::Corruption("prepared recovery descriptor has a different identity");
        }
        if (txn.status != AttStatus::kAborting) {
          txn.status = AttStatus::kPrepared;
          txn.global_txn_id = std::move(prepared.global_txn_id);
        }
      } else if (head.type == Type::kClr || head.type == Type::kAbort) {
        txn.undo_next_lsn = head.undo_next_lsn;
        if (head.type == Type::kAbort || txn.status == AttStatus::kPrepared ||
            txn.status == AttStatus::kCommitting) {
          txn.status = AttStatus::kAborting;
        }
      } else if (txn.status == AttStatus::kCommitting) {
        txn.status = AttStatus::kRunning;
        txn.undo_next_lsn = head.lsn;
      }
    }
    // Only a surviving provisional transaction requires its earlier origin.
    // A transaction that committed during snapshot collection may already
    // have lost its predecessor to legitimate prefix retirement.
    if (txn.first_lsn == kInvalidLSN) {
      step_ = "resolve_origin";
      LSN position = txn.last_lsn;
      while (position != kInvalidLSN) {
        AETHER_ASSIGN_OR_RETURN(auto record, Read(position, txn.txn_id));
        if (Terminal(record) || Checkpoint(record.type)) {
          return Status::Corruption("invalid unresolved transaction origin");
        }
        txn.first_lsn = position;
        position = record.prev_lsn;
      }
    }
    AETHER_RETURN_IF_ERROR(ValidateEntry(txn.txn_id, txn, horizon_));
  }
  chain_head_ = kInvalidLSN;
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Analyze(AriesRecoveryReport& report, Att& att,
                                            Dpt* extra_dpt) {
  phase_ = "analysis";
  Analysis state;
  AETHER_RETURN_IF_ERROR(Bootstrap(state));
  const LSN lower = history_.ReplayFloor(state.report.reconstructed_dpt);
  bool found_begin = history_.begin == kInvalidLSN;
  bool found_end = history_.end == kInvalidLSN;
  AETHER_RETURN_IF_ERROR(Scan(lower, std::nullopt, [&](const WalRecord& record) {
    if (record.lsn == history_.begin) {
      found_begin = record.type == Type::kCheckpointBegin;
    }
    if (record.lsn == history_.end) {
      found_end = record.type == Type::kCheckpointEnd;
    }
    return Observe(state, record);
  }));
  if (!found_begin || !found_end) {
    return Status::Corruption("analysis scan did not cover the selected checkpoint");
  }
  state.report.last_valid_lsn = horizon_;
  state.report.truncated_torn_tail = repaired_;
  AETHER_RETURN_IF_ERROR(Reconcile(state));

  // Stage the second owner before delivering any decisions. Both swaps and
  // the report move below are nonthrowing, including the aliased DPT case.
  step_ = "stage_analysis_outputs";
  const bool copy_dpt = extra_dpt != nullptr && extra_dpt != &report.reconstructed_dpt;
  Dpt second;
  if (copy_dpt) {
    second = state.report.reconstructed_dpt;
  }
  state.OrderDecisions();
  step_ = "notify_decisions";
  for (const auto& decision : state.decisions) {
    current_ = Position{decision.lsn, decision.id};
    current_.type = decision.committed ? Type::kCommit : Type::kAbort;
    AETHER_RETURN_IF_ERROR(
        applier_.OnRecoveryTransactionResolved(decision.id, decision.committed));
  }
  Event(LogLevel::kInfo, "analysis complete",
        {{"last_valid_lsn", horizon_}, {"transactions", state.att.size()},
         {"dirty_pages", state.report.reconstructed_dpt.size()},
         {"max_txn_id", state.report.recovered_max_txn_id},
         {"max_csn", state.report.recovered_max_csn},
         {"decisions", state.decisions.size()}});
  AETHER_RETURN_IF_ERROR(Fault("aries_after_analysis"));
  att.swap(state.att);
  if (copy_dpt) {
    extra_dpt->swap(second);
  }
  report = std::move(state.report);
  analyzed_ = true;
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Replay(const Dpt& dpt, const WalRecord& record) {
  step_ = "redo_filter";
  AETHER_RETURN_IF_ERROR(CheckCount(examined_));
  ++examined_;
  // Untagged records have already passed CheckRouting, including structural
  // proof for any dummy CLR. Tagged lifecycle records can carry CLOG work.
  if (record.engine_kind == Engine::kNone) {
    return Status::Ok();
  }
  const bool physical = record.engine_kind == Engine::kHeap ||
                        record.engine_kind == Engine::kBTree;
  if (physical && record.type != Type::kDdl && Classify(record) != Action::kControl &&
      record.page_id != kInvalidWalPageId) {
    const auto page = dpt.find(record.page_id);
    if (page == dpt.end() || record.lsn < page->second) {
      return Status::Ok();
    }
  }
  step_ = "redo_record";
  AETHER_RETURN_IF_ERROR(applier_.RedoRecord(record));
  ++applied_;  // Bounded by the checked examined count.
  return Fault("aries_mid_redo");
}

Status AriesRecoveryEngine::Attempt::Redo(const Dpt& dpt, LSN upper,
                                         AriesRecoveryReport& report) {
  phase_ = "redo";
  step_ = "replay_bounds";
  current_ = {};
  report.redo_start_lsn = kInvalidLSN;
  report.redo_records_examined = 0U;
  report.redo_records_applied = 0U;
  if (upper == kInvalidLSN) {
    return Status::Ok();
  }
  if (upper < kMinWalRecordLSN ||
      (report.last_valid_lsn != kInvalidLSN && upper > report.last_valid_lsn)) {
    return Status::InvalidArgument("redo horizon is outside the analyzed history");
  }
  if (!analyzed_) {
    AETHER_RETURN_IF_ERROR(Inspect());
    if (report.analysis_start_lsn == kInvalidLSN) {
      history_.begin = history_.end = history_.keep = kInvalidLSN;
    } else if (history_.begin != report.analysis_start_lsn) {
      return Status::Corruption("redo checkpoint differs from Analysis");
    }
  }
  horizon_ = upper;
  if (history_.end > upper) {
    return Status::Corruption("redo horizon precedes the selected checkpoint END");
  }
  for (const auto& [page, rec] : dpt) {
    if (page == kInvalidWalPageId || rec > upper ||
        (rec != kInvalidLSN && rec < history_.first)) {
      return Status::Corruption("dirty page references unavailable redo history");
    }
  }
  const LSN lower = history_.ReplayFloor(dpt);
  struct Progress final {
    AriesRecoveryReport& report;
    const std::size_t& examined;
    const std::size_t& applied;
    ~Progress() noexcept {
      report.redo_records_examined = examined;
      report.redo_records_applied = applied;
    }
  } progress{report, examined_, applied_};
  AETHER_RETURN_IF_ERROR(Scan(lower, upper, [&](const WalRecord& record) {
    if (examined_ == 0U) {
      report.redo_start_lsn = record.lsn;
    }
    return Replay(dpt, record);
  }));
  Event(LogLevel::kInfo, "redo complete",
        {{"start_lsn", report.redo_start_lsn}, {"end_lsn", upper},
         {"examined", examined_}, {"delegated", applied_}});
  return Status::Ok();
}

// Walk the physical prev_lsn chain and the logical undo path together. A
// continuation bypassing a CLR or structural action must still be reachable
// in the same transaction. Strict descent bounds both walks without recursion.
Status AriesRecoveryEngine::Attempt::ValidateChain(AttEntry& txn, LSN upper) {
  step_ = "undo_preflight";
  chain_head_ = txn.last_lsn;
  current_ = Position{txn.last_lsn, txn.txn_id};
  if (txn.status == AttStatus::kCommitting) {
    return Status::Corruption("committing transaction requires decision reconciliation");
  }
  LSN position = txn.last_lsn;
  LSN pending = txn.undo_next_lsn;
  LSN origin = kInvalidLSN;
  bool rollback = false;
  bool prepared = false;
  while (position != kInvalidLSN) {
    if (pending > position || (upper != kInvalidLSN && position > upper)) {
      return Status::Corruption("undo continuation is outside its original transaction");
    }
    AETHER_ASSIGN_OR_RETURN(auto record, Read(position, txn.txn_id));
    if (Terminal(record) || Checkpoint(record.type)) {
      return Status::Corruption("terminal or checkpoint record in an unresolved chain");
    }
    if (position == txn.last_lsn && (record.type == Type::kClr || record.type == Type::kAbort) &&
        pending != position && pending != record.undo_next_lsn) {
      return Status::Corruption("ATT continuation conflicts with the latest rollback record");
    }
    if (record.type == Type::kClr && record.engine_kind == Engine::kNone) {
      AETHER_RETURN_IF_ERROR(ValidateMarker(record));
    }
    if (record.type == Type::kPrepare) {
      AETHER_ASSIGN_OR_RETURN(auto payload,
                              WalRecordCodec::DecodePreparePayload(record.payload.AsSlice()));
      if (prepared) {
        return Status::Corruption("multiple PREPARE records in one unresolved transaction");
      }
      prepared = true;
      if (txn.status == AttStatus::kPrepared && !rollback &&
          txn.global_txn_id != payload.global_txn_id) {
        return Status::Corruption("prepared transaction identifier differs from its WAL");
      }
      if (rollback) {
        txn.status = AttStatus::kAborting;
      }
    } else if (!prepared && (record.type == Type::kAbort || record.type == Type::kClr)) {
      // Descending traversal sees post-PREPARE rollback first. Earlier
      // savepoint CLRs encountered after the PREPARE cannot change its fate.
      rollback = true;
    }
    if (pending == position) {
      pending = Successor(record);
    }
    origin = position;
    position = record.prev_lsn;
  }
  if (pending != kInvalidLSN ||
      (txn.first_lsn != kInvalidLSN && txn.first_lsn != origin)) {
    return Status::Corruption("transaction origin or outstanding continuation is missing");
  }
  if (txn.first_lsn == kInvalidLSN) {
    txn.first_lsn = origin;
  }
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Compensate(AttEntry& txn, const WalRecord& record) {
  step_ = "undo_record";
  AETHER_RETURN_IF_ERROR(CheckCount(compensated_));
  const UndoContext context{txn.txn_id, txn.last_lsn, record.prev_lsn, &wal_};
  clr_ = kInvalidLSN;
  LSN staged = kInvalidLSN;
  AETHER_RETURN_IF_ERROR(applier_.UndoRecord(record, context, &staged));
  clr_ = staged;
  step_ = "verify_clr";
  if (staged == kInvalidLSN || staged <= txn.last_lsn || staged <= horizon_ ||
      staged <= written_) {
    return Status::InternalError("undo did not report a fresh compensation LSN");
  }
  {
    AETHER_ASSIGN_OR_RETURN(auto compensation, Read(staged, txn.txn_id));
    if (compensation.type != Type::kClr || compensation.prev_lsn != txn.last_lsn ||
        compensation.undo_next_lsn != record.prev_lsn) {
      return Status::InternalError("reported CLR does not link this compensation step");
    }
    AETHER_RETURN_IF_ERROR(CheckRouting(compensation));
  }
  written_ = staged;
  txn.last_lsn = staged;
  txn.undo_next_lsn = record.prev_lsn;
  txn.status = AttStatus::kAborting;
  ++compensated_;
  current_.Observe(record);
  chain_head_ = staged;
  // An accepted active block can still be volatile. Give the deliberate crash
  // a durable continuation even when aggregate flushing has been disabled.
  if (options_.fault_injector != nullptr && options_.fault_injector->IsEnabled()) {
    step_ = "flush_injected_clr";
    AETHER_RETURN_IF_ERROR(wal_.FlushUpTo(staged));
    if (wal_.FlushedLsn() < staged) {
      return Status::InternalError("WAL barrier did not cover the compensation");
    }
    AETHER_RETURN_IF_ERROR(Fault("aries_mid_undo_step"));
  }
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Abort(Att& att, TxnId id) {
  step_ = "complete_abort";
  const auto it = att.find(id);
  if (it == att.end() || it->second.undo_next_lsn != kInvalidLSN) {
    return Status::InternalError("terminal rollback requires an exhausted loser");
  }
  AETHER_RETURN_IF_ERROR(CheckCount(aborted_));
  WalRecord abort;
  abort.type = Type::kAbort;
  abort.flags = kWalFlagAbortComplete;
  abort.txn_id = id;
  abort.prev_lsn = it->second.last_lsn;
  chain_head_ = abort.prev_lsn;
  current_.Observe(abort);
  auto appended = wal_.AppendAndFlush(&abort);
  current_.Observe(abort);
  if (!appended.ok()) {
    return std::move(appended).status();
  }
  if (*appended != abort.lsn || abort.lsn <= chain_head_ || abort.lsn <= horizon_ ||
      abort.lsn <= written_ || wal_.FlushedLsn() < abort.lsn) {
    return Status::InternalError("terminal ABORT identity or durability mismatch");
  }
  written_ = abort.lsn;
  step_ = "notify_abort";
  AETHER_RETURN_IF_ERROR(applier_.OnRecoveryTransactionResolved(id, false));
  att.erase(it);
  ++aborted_;
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Undo(Att& att, AriesRecoveryReport& report) {
  phase_ = "undo";
  step_ = "classify_losers";
  horizon_ = report.last_valid_lsn;
  report.undo_records_compensated = 0U;
  report.loser_txns_aborted = 0U;
  report.surviving_prepared_txns.clear();
  const auto retain = [&](const AttEntry& entry) noexcept {
    return options_.retain_prepared_transactions && entry.status == AttStatus::kPrepared;
  };
  std::size_t immediate_count = 0U;
  std::size_t prepared_count = 0U;
  for (auto& [id, txn] : att) {
    current_ = Position{txn.last_lsn, id};
    AETHER_RETURN_IF_ERROR(ValidateEntry(id, txn, horizon_));
    AETHER_RETURN_IF_ERROR(ValidateChain(txn, horizon_));
    if (retain(txn)) {
      ++prepared_count;
    } else if (txn.undo_next_lsn == kInvalidLSN) {
      ++immediate_count;
    }
  }

  step_ = "build_undo_queue";
  std::vector<AttEntry> prepared;
  std::vector<TxnId> immediate;
  std::vector<WorkItem> pending;
  AETHER_RETURN_IF_ERROR(Reserve(prepared, prepared_count));
  AETHER_RETURN_IF_ERROR(Reserve(immediate, immediate_count));
  AETHER_RETURN_IF_ERROR(Reserve(pending, att.size() - prepared_count - immediate_count));
  for (const auto& [id, txn] : att) {
    if (retain(txn)) {
      prepared.push_back(txn);
    } else if (txn.undo_next_lsn == kInvalidLSN) {
      immediate.push_back(id);
    } else {
      pending.push_back({txn.undo_next_lsn, id});
    }
  }
  std::sort(prepared.begin(), prepared.end(),
            [](const AttEntry& a, const AttEntry& b) noexcept { return a.txn_id < b.txn_id; });
  std::sort(immediate.begin(), immediate.end());
  UndoQueue queue(std::less<WorkItem>{}, std::move(pending));
  Event(LogLevel::kInfo, "undo initialized",
        {{"losers", att.size() - prepared_count}, {"prepared", prepared_count},
         {"immediate", immediate_count}});

  // Keep diagnostic progress even when a later callback or barrier fails.
  struct Progress final {
    AriesRecoveryReport& report;
    const std::size_t& compensations;
    const std::size_t& aborts;
    ~Progress() noexcept {
      report.undo_records_compensated = compensations;
      report.loser_txns_aborted = aborts;
    }
  } progress{report, compensated_, aborted_};

  for (const auto id : immediate) {
    AETHER_RETURN_IF_ERROR(Abort(att, id));
  }
  LSN previous = kInvalidLSN;
  while (!queue.empty()) {
    const WorkItem item = queue.top();
    queue.pop();
    step_ = "select_undo";
    current_ = Position{item.position, item.id};
    clr_ = kInvalidLSN;
    const auto it = att.find(item.id);
    if (it == att.end() || it->second.undo_next_lsn != item.position ||
        (previous != kInvalidLSN && item.position >= previous)) {
      return Status::Corruption("inconsistent global undo order or transaction head");
    }
    auto& txn = it->second;
    previous = item.position;
    chain_head_ = txn.last_lsn;
    {
      step_ = "read_undo";
      AETHER_ASSIGN_OR_RETURN(auto record, Read(item.position, item.id));
      if (Terminal(record) || Checkpoint(record.type)) {
        return Status::Corruption("resolved transaction or checkpoint selected for undo");
      }
      const LSN next = Successor(record);
      if (!Earlier(next, item.position)) {
        return Status::Corruption("non-descending undo work item");
      }
      if (Classify(record) == Action::kUndoable) {
        AETHER_RETURN_IF_ERROR(Compensate(txn, record));
      } else {
        // Existing CLR and incomplete ABORT use their explicit continuations.
        // PREPARE, BEGIN and structural records follow the original predecessor.
        txn.undo_next_lsn = next;
      }
    }
    if (txn.undo_next_lsn == kInvalidLSN) {
      AETHER_RETURN_IF_ERROR(Abort(att, item.id));
    } else {
      // One predecessor replaces the item just popped. Capacity cannot grow.
      queue.push({txn.undo_next_lsn, item.id});
    }
  }
  if (att.size() != prepared.size()) {
    return Status::InternalError("undo left unresolved non-prepared transactions");
  }
  att.clear();
  report.surviving_prepared_txns.swap(prepared);
  survivors_ = report.surviving_prepared_txns.size();
  undone_ = true;
  Event(LogLevel::kInfo, "undo complete",
        {{"compensations", compensated_}, {"aborted", aborted_}, {"prepared", survivors_}});
  return Status::Ok();
}

Status AriesRecoveryEngine::Attempt::Seal() {
  phase_ = "seal";
  if (!options_.flush_after_recovery) {
    return Status::Ok();
  }
  // Cover all accepted input as well as recovery appends. A recovered-state
  // flush can itself perform WAL maintenance, hence the final aggregate barrier.
  const LSN required = std::max(horizon_, written_);
  step_ = "wal_before_data";
  if (required != kInvalidLSN) {
    AETHER_RETURN_IF_ERROR(wal_.FlushUpTo(required));
    if (wal_.FlushedLsn() < required) {
      return Status::InternalError("recovery WAL barrier fell short of recovered history");
    }
  }
  step_ = "flush_recovered";
  AETHER_RETURN_IF_ERROR(applier_.FlushAllRecovered());
  step_ = "flush_wal";
  AETHER_RETURN_IF_ERROR(wal_.FlushAll());
  Event(LogLevel::kInfo, "recovery persistence complete",
        {{"required_lsn", required}, {"flushed_lsn", wal_.FlushedLsn()}});
  return Status::Ok();
}

AriesRecoveryEngine::AriesRecoveryEngine(WalManager* wal_manager,
                                         RecoveryPageApplier* applier,
                                         AriesRecoveryOptions options)
    : wal_(wal_manager), applier_(applier), options_(options) {
  if (auto* registry = options_.metrics) {
    attempts_ = registry->GetOrCreateCounter("wal.recovery.attempts");
    completed_ = registry->GetOrCreateCounter("wal.recovery.completed");
    failures_ = registry->GetOrCreateCounter("wal.recovery.failures");
    crashes_ = registry->GetOrCreateCounter("wal.recovery.simulated_crashes");
    repairs_ = registry->GetOrCreateCounter("wal.recovery.torn_tail_repairs");
    examined_ = registry->GetOrCreateCounter("wal.recovery.redo_examined");
    applied_ = registry->GetOrCreateCounter("wal.recovery.redo_applied");
    compensated_ = registry->GetOrCreateCounter("wal.recovery.undo_compensated");
    aborted_ = registry->GetOrCreateCounter("wal.recovery.losers_aborted");
    prepared_ = registry->GetOrCreateGauge("wal.recovery.prepared_survivors");
    last_valid_ = registry->GetOrCreateGauge("wal.recovery.last_valid_lsn");
  }
}

template <typename Work>
Status AriesRecoveryEngine::Invoke(Operation operation, Work&& work) {
  if (active_.test_and_set(std::memory_order_acquire)) {
    return Status::Busy("ARIES recovery is already active");
  }
  struct Release final {
    std::atomic_flag& active;
    ~Release() noexcept { active.clear(std::memory_order_release); }
  } release{active_};
  if (!crash_.ok()) {
    return crash_;
  }
  if (wal_ == nullptr || applier_ == nullptr) {
    return Status::InvalidArgument("ARIES requires a WAL manager and recovery applier");
  }
  const bool full = operation == Operation::kRecover;
  if (full) {
    Add(attempts_);
    Log(options_.logger, LogLevel::kInfo, "ARIES recovery started",
        {{"retain_prepared", options_.retain_prepared_transactions},
         {"repair_tail", options_.truncate_torn_tail}, {"flush", options_.flush_after_recovery}});
  }
  Attempt attempt(*this);
  Status status;
  try {
    status = work(attempt);
  } catch (const SimulatedCrashException& crash) {
    crash_ = crash.status();
    attempt.Account(false);
    Add(crashes_);
    Log(options_.logger, LogLevel::kError, "simulated recovery crash",
        {{"fault_point", crash.fault_point_name()}});
    (void)attempt.Failure(crash.status());
    throw;
  } catch (const std::bad_alloc&) {
    status = Status::OutOfMemory("ARIES recovery allocation failed");
  } catch (const std::length_error&) {
    status = Status::OutOfRange("ARIES recovery storage limit exceeded");
  } catch (const std::system_error&) {
    status = Status::InternalError("recovery dependency raised a system error");
  } catch (const std::exception&) {
    status = Status::InternalError("recovery dependency raised a standard exception");
  } catch (...) {
    status = Status::InternalError("unexpected recovery callback exception");
  }
  attempt.Account(status.ok());
  if (!status.ok()) {
    Add(failures_);
    return attempt.Failure(std::move(status));
  }
  if (full) {
    Add(completed_);
  }
  return Status::Ok();
}

Result<AriesRecoveryReport> AriesRecoveryEngine::Recover() {
  AriesRecoveryReport report;
  Status outcome = Invoke(Operation::kRecover, [&](Attempt& attempt) -> Status {
    Att att;
    AETHER_RETURN_IF_ERROR(attempt.Analyze(report, att, nullptr));
    AETHER_RETURN_IF_ERROR(attempt.Redo(report.reconstructed_dpt, report.last_valid_lsn, report));
    AETHER_RETURN_IF_ERROR(attempt.Undo(att, report));
    AETHER_RETURN_IF_ERROR(attempt.Seal());
    Log(options_.logger, LogLevel::kInfo, "ARIES recovery complete",
        {{"last_valid_lsn", report.last_valid_lsn}, {"redo", report.redo_records_applied},
         {"undo", report.undo_records_compensated}, {"aborted", report.loser_txns_aborted},
         {"prepared", report.surviving_prepared_txns.size()}});
    return Status::Ok();
  });
  if (!outcome.ok()) {
    return outcome;
  }
  return report;
}

Status AriesRecoveryEngine::RunAnalysisPhase(AriesRecoveryReport* report, Att* out_att,
                                             Dpt* out_dpt) {
  if (report == nullptr || out_att == nullptr || out_dpt == nullptr) {
    return Status::InvalidArgument("Analysis requires report, ATT and DPT outputs");
  }
  return Invoke(Operation::kAnalysis, [&](Attempt& attempt) {
    return attempt.Analyze(*report, *out_att, out_dpt);
  });
}

Status AriesRecoveryEngine::RunRedoPhase(const Dpt& dpt, LSN analysis_end_lsn,
                                         AriesRecoveryReport* report) {
  if (report == nullptr) {
    return Status::InvalidArgument("Redo requires a report");
  }
  return Invoke(Operation::kRedo, [&](Attempt& attempt) {
    return attempt.Redo(dpt, analysis_end_lsn, *report);
  });
}

Status AriesRecoveryEngine::RunUndoPhase(Att* io_att, AriesRecoveryReport* report) {
  if (io_att == nullptr || report == nullptr) {
    return Status::InvalidArgument("Undo requires an ATT and report");
  }
  return Invoke(Operation::kUndo, [&](Attempt& attempt) {
    return attempt.Undo(*io_att, *report);
  });
}

}  // namespace aether::wal
