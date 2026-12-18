#include "aether/storage/wal/checkpoint_manager.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <charconv>
#include <chrono>
#include <cstring>
#include <exception>
#include <initializer_list>
#include <limits>
#include <new>
#include <span>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>
#include <variant>

#include "aether/common/clock.h"
#include "aether/common/logger.h"
#include "aether/common/metrics.h"
#include "aether/storage/wal/wal_manager.h"

namespace aether::wal {
namespace {

using common::LogLevel;
using common::RingBufferLogger;
using common::SimulatedCrashException;

constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();
constexpr uint64_t kNsPerMs = 1'000'000ULL;
constexpr uint64_t kMaxHostWaitNs = 60'000'000'000ULL;
constexpr uint64_t kMaxGauge = std::numeric_limits<int64_t>::max();
static_assert(sizeof(std::size_t) <= sizeof(uint64_t));
static_assert(kMaxHostWaitNs <= std::numeric_limits<std::chrono::nanoseconds::rep>::max());

// Cover the whole external call chain, including A -> B -> A and callbacks
// from the scheduler's clock and logger. No shared state on this path.
class CallFrame final {
 public:
  CallFrame(const CheckpointManager& owner, std::string_view operation) noexcept
      : owner_(&owner), operation_(operation), previous_(top_) {
    top_ = this;
  }

  CallFrame(const CallFrame&) = delete;
  CallFrame& operator=(const CallFrame&) = delete;
  ~CallFrame() noexcept { top_ = previous_; }

  [[nodiscard]] static std::string_view Active(const CheckpointManager& owner) noexcept {
    for (auto* frame = top_; frame != nullptr; frame = frame->previous_) {
      if (frame->owner_ == &owner) {
        return frame->operation_;
      }
    }
    return {};
  }

 private:
  const CheckpointManager* const owner_;
  const std::string_view operation_;
  const CallFrame* const previous_;
  static thread_local const CallFrame* top_;
};

thread_local const CallFrame* CallFrame::top_ = nullptr;

struct Field final {
  std::string_view name;
  std::variant<uint64_t, std::string_view> value;

  Field(std::string_view key, uint64_t number) noexcept : name(key), value(number) {}
  Field(std::string_view key, std::string_view text) noexcept : name(key), value(text) {}
};

using Fields = std::initializer_list<Field>;

// All strings are bounded control labels or error code names. Provider data,
// transaction identifiers and physical paths never enter the event fields.
void Log(RingBufferLogger* logger, LogLevel level, std::string_view message,
         Fields fields) noexcept {
  if (logger == nullptr || !logger->ShouldLog(level)) {
    return;
  }
  try {
    std::array<common::LogField, 16> values;
    std::size_t count = 0U;
    for (const auto& field : fields) {
      if (count == values.size()) {
        break;
      }
      values[count++] = std::visit(
          [&](auto value) { return common::KV(field.name, value); }, field.value);
    }
    logger->Log(level, "checkpoint", message,
                std::span<const common::LogField>(values.data(), count));
  } catch (const std::bad_alloc&) {
    logger->Log(level, "checkpoint", message);
  } catch (const std::length_error&) {
    logger->Log(level, "checkpoint", message);
  }
}

[[nodiscard]] Status Context(Status cause, Fields fields) noexcept {
  char text[512];
  char* cursor = text;
  char* const end = text + sizeof(text);
  const auto append = [&](std::string_view part) noexcept {
    if (part.size() > static_cast<std::size_t>(end - cursor)) {
      return false;
    }
    if (!part.empty()) {
      std::memcpy(cursor, part.data(), part.size());
      cursor += part.size();
    }
    return true;
  };
  for (const auto& field : fields) {
    if ((cursor != text && !append(" ")) || !append(field.name) || !append("=")) {
      return cause;
    }
    if (const auto* number = std::get_if<uint64_t>(&field.value)) {
      const auto result = std::to_chars(cursor, end, *number);
      if (result.ec != std::errc{}) {
        return cause;
      }
      cursor = result.ptr;
    } else if (!append(std::get<std::string_view>(field.value))) {
      return cause;
    }
  }
  return std::move(cause).WithContext(
      std::string_view(text, static_cast<std::size_t>(cursor - text)));
}

// Exceptions from value-only snapshot methods cannot be interpreted as an
// empty table. Unexpected callback exceptions also end the worker generation.
template <typename Work>
[[nodiscard]] Status Checked(Work&& work, bool* unexpected = nullptr) {
  try {
    return work();
  } catch (const SimulatedCrashException&) {
    throw;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("checkpoint allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("checkpoint storage capacity exceeded");
  } catch (const std::system_error& error) {
    return Context(Status::InternalError("checkpoint operation raised a system error"),
                   {{"system_code", static_cast<uint32_t>(error.code().value())}});
  } catch (const std::logic_error&) {
    return Status::InternalError("checkpoint dependency reported a logic error");
  } catch (const std::runtime_error&) {
    return Status::InternalError("checkpoint dependency reported a runtime error");
  } catch (...) {
    if (unexpected != nullptr) {
      *unexpected = true;
    }
    return Status::InternalError("unexpected exception in checkpoint operation");
  }
}

template <typename Metric>
[[nodiscard]] Metric* Bind(Result<Metric*> result, RingBufferLogger* logger,
                           std::string_view name) noexcept {
  if (result.ok()) {
    return *result;
  }
  Log(logger, LogLevel::kWarn, "checkpoint metric unavailable",
      {{"metric", name}, {"error", result.status().code_name()}});
  return nullptr;
}

[[nodiscard]] Status Fault(common::FaultInjector* injector, std::string_view point) {
  return injector == nullptr ? Status::Ok() : injector->Check(point, {});
}

}  // namespace

struct CheckpointManager::Attempt final {
  // Generation zero is reserved for foreground operations.
  explicit Attempt(uint64_t generation) noexcept : generation(generation) {}

  const uint64_t generation;
  CheckpointResult result{};
  std::string_view phase{"admission"};
  std::string_view last{"none"};
  std::string_view publication{"unattempted"};
  uint64_t segment_seq{0U};
  uint64_t start_ns{0U};
  std::size_t provider_index{0U};
  bool unexpected{false};

  [[nodiscard]] std::string_view Trigger() const noexcept {
    return generation == 0U ? "explicit" : "background";
  }

  [[nodiscard]] Status Failure(RingBufferLogger* logger, Status cause) const noexcept {
    const Fields fields{
        {"trigger", Trigger()}, {"generation", generation}, {"phase", phase},
        {"last_completed", last}, {"master", publication}, {"error", cause.code_name()},
        {"begin_lsn", result.checkpoint_begin_lsn}, {"end_lsn", result.checkpoint_end_lsn},
        {"safe_lsn", result.safe_truncation_lsn}, {"att_count", result.att_count},
        {"dpt_count", result.dpt_count}, {"segment_seq", segment_seq},
        {"min_provider_ordinal", provider_index},
        {"truncated_segments", result.truncated_segments}};
    Log(logger, cause.code() == ErrorCode::kCancelled ? LogLevel::kDebug : LogLevel::kError,
        "checkpoint operation failed", fields);
    return Context(std::move(cause), fields);
  }
};

// The queue node lives in the caller. Only the reservation persists during
// callbacks. Releasing the mutex while reserved lets Stop cancel a queued
// worker even if an unrelated checkpoint is blocked in storage.
class CheckpointManager::Admission final {
 public:
  Admission(const CheckpointManager& owner, Operation operation,
            uint64_t generation = 0U) noexcept
      : owner_(owner), operation_(operation), generation_(generation) {}

  Admission(const Admission&) = delete;
  Admission& operator=(const Admission&) = delete;

  ~Admission() noexcept {
    assert(!queued_);
    if (admitted_) {
      const std::lock_guard lock(owner_.checkpoint_mutex_);
      assert(owner_.active_ == operation_);
      owner_.active_ = Operation::kIdle;
      owner_.admission_cv_.notify_all();
    }
  }

  [[nodiscard]] Status Acquire() {
    std::unique_lock lock(owner_.checkpoint_mutex_);
    assert(!admitted_ && !queued_);
    if (!RejectedLocked() &&
        (owner_.active_ != Operation::kIdle || owner_.head_ != nullptr)) {
      EnqueueLocked();
      // The lock outlives this guard, including on condition-variable errors.
      struct Pending final {
        Admission& waiter;
        ~Pending() noexcept { waiter.UnlinkLocked(); }
      } pending{*this};
      owner_.admission_cv_.wait(lock, [&] {
        return RejectedLocked() ||
               (owner_.head_ == this && owner_.active_ == Operation::kIdle);
      });
    }

    // Even after a crash a replacement must drain outstanding borrows.
    if (operation_ != Operation::kConfigure) {
      AETHER_RETURN_IF_ERROR(owner_.HealthLocked());
      if (operation_ == Operation::kBackground && !owner_.RunningLocked(generation_)) {
        return Status::Cancelled("background checkpoint admission cancelled");
      }
    }
    assert(owner_.active_ == Operation::kIdle);
    owner_.active_ = operation_;
    admitted_ = true;
    return Status::Ok();
  }

 private:
  [[nodiscard]] bool RejectedLocked() const noexcept {
    if (operation_ == Operation::kConfigure) {
      return false;
    }
    return owner_.crash_.has_value() || !owner_.configuration_failure_.ok() ||
           (operation_ == Operation::kBackground && !owner_.RunningLocked(generation_));
  }

  void EnqueueLocked() noexcept {
    previous_ = owner_.tail_;
    if (previous_ != nullptr) {
      previous_->next_ = this;
    } else {
      owner_.head_ = this;
    }
    owner_.tail_ = this;
    queued_ = true;
  }

  void UnlinkLocked() noexcept {
    assert(queued_);
    const bool first = previous_ == nullptr;
    if (first) {
      owner_.head_ = next_;
    } else {
      previous_->next_ = next_;
    }
    if (next_ == nullptr) {
      owner_.tail_ = previous_;
    } else {
      next_->previous_ = previous_;
    }
    previous_ = next_ = nullptr;
    queued_ = false;
    assert((owner_.head_ == nullptr) == (owner_.tail_ == nullptr));
    if (first && owner_.head_ != nullptr && owner_.active_ == Operation::kIdle) {
      owner_.admission_cv_.notify_all();
    }
  }

  const CheckpointManager& owner_;
  const Operation operation_;
  const uint64_t generation_;
  Admission* previous_{nullptr};
  Admission* next_{nullptr};
  bool queued_{false};
  bool admitted_{false};
};

CheckpointManager::CheckpointManager(WalManager* wal_manager, CheckpointOptions options)
    : wal_(wal_manager),
      options_(options),
      clock_(options.clock != nullptr ? options.clock : &common::SystemClock::Instance()) {
  if (auto* registry = options_.metrics) {
    constexpr std::string_view completed = "checkpoints_completed";
    constexpr std::string_view last = "checkpoint_last_lsn";
    constexpr std::string_view truncated = "wal_segments_truncated";
    completed_ = Bind(registry->TryGetOrCreateCounter(completed, "Published WAL checkpoints"),
                      options_.logger, completed);
    last_lsn_ = Bind(registry->TryGetOrCreateGauge(last, "Last published checkpoint END LSN"),
                     options_.logger, last);
    truncated_ = Bind(registry->TryGetOrCreateCounter(
                          truncated, "Confirmed WAL segments retired by checkpointing"),
                      options_.logger, truncated);
  }
}

CheckpointManager::~CheckpointManager() noexcept {
  StopBackgroundFlusher();
  // External callers have quiesced. Retain ownership across a native join
  // error and give the destructor a final drain attempt.
  if (worker_.joinable()) {
    StopBackgroundFlusher();
  }
}

Status CheckpointManager::HealthLocked() const noexcept {
  return crash_ ? crash_->status() : configuration_failure_;
}

Status CheckpointManager::Health() const {
  const std::lock_guard lock(checkpoint_mutex_);
  return HealthLocked();
}

void CheckpointManager::FailConfiguration(Status failure) {
  const std::lock_guard lock(checkpoint_mutex_);
  if (configuration_failure_.ok()) {
    configuration_failure_ = std::move(failure);
  }
  RequestStopLocked();
}

void CheckpointManager::LatchCrash(const SimulatedCrashException& crash) const {
  const std::lock_guard lock(checkpoint_mutex_);
  if (!crash_) {
    crash_.emplace(crash);
  }
  RequestStopLocked();
}

template <typename Update>
void CheckpointManager::Configure(Update&& update) {
  const auto active = CallFrame::Active(*this);
  if (!active.empty()) {
    FailConfiguration(Status::Busy("reentrant checkpoint provider change").WithContext(active));
    return;
  }

  CallFrame frame(*this, "configure");
  Admission reservation(*this, Operation::kConfigure);
  Status status = Checked([&]() -> Status {
    AETHER_RETURN_IF_ERROR(reservation.Acquire());
    update();
    return Status::Ok();
  });
  if (!status.ok()) {
    // A missing minimum cannot safely be interpreted as an empty MemTable.
    FailConfiguration(status.WithContext("checkpoint provider configuration"));
    Log(options_.logger, LogLevel::kError, "checkpoint provider configuration failed",
        {{"error", status.code_name()}});
  }
}

void CheckpointManager::SetDptProvider(IDptProvider* dpt_provider) {
  Configure([&] { dpt_provider_ = dpt_provider; });
}

void CheckpointManager::SetAttProvider(IAttProvider* att_provider) {
  Configure([&] { att_provider_ = att_provider; });
}

void CheckpointManager::AddMinLsnProvider(IMinLsnProvider* min_lsn_provider) {
  if (min_lsn_provider == nullptr) {
    return;
  }
  Configure([&] {
    if (std::find(minima_.begin(), minima_.end(), min_lsn_provider) == minima_.end()) {
      minima_.push_back(min_lsn_provider);
    }
  });
}

Status CheckpointManager::Reduce(Attempt& attempt, const std::vector<DptEntry>& dpt,
                                 const std::vector<AttEntry>& att) const {
  attempt.phase = "reduce_snapshots";
  LSN minimum = attempt.result.checkpoint_begin_lsn;
  if (minimum == kInvalidLSN) {
    return Status::InvalidArgument("checkpoint retention requires a BEGIN position");
  }
  const auto consider = [&](LSN position) noexcept {
    if (position != kInvalidLSN && position < minimum) {
      minimum = position;
    }
  };
  for (const auto& page : dpt) {
    consider(page.rec_lsn);
  }
  for (const auto& txn : att) {
    // A CLR changes the head and continuation, never the original undo floor.
    consider(txn.first_lsn);
  }
  if (att_provider_ != nullptr) {
    attempt.phase = "min_active_first_lsn";
    consider(att_provider_->MinActiveFirstLsn());
  }
  attempt.phase = "min_unflushed_lsn";
  for (std::size_t i = 0U; i < minima_.size(); ++i) {
    attempt.provider_index = i + 1U;
    const LSN position = minima_[i]->MinUnflushedLsn();
    if (position != kMaxU64) {
      consider(position);
    }
  }
  attempt.provider_index = 0U;
  AETHER_RETURN_IF_ERROR(Health());
  if (minimum == kInvalidLSN || minimum > attempt.result.checkpoint_begin_lsn) {
    return Status::InternalError("checkpoint retention reduction lost its BEGIN bound");
  }
  attempt.result.safe_truncation_lsn = minimum;
  attempt.last = "watermark_ready";
  return Status::Ok();
}

LSN CheckpointManager::ComputeSafeTruncationWatermark(
    LSN checkpoint_begin_lsn, const std::vector<DptEntry>& dpt,
    const std::vector<AttEntry>& att) const {
  if (checkpoint_begin_lsn == kInvalidLSN || !CallFrame::Active(*this).empty()) {
    return kInvalidLSN;
  }
  CallFrame frame(*this, "watermark");
  Admission reservation(*this, Operation::kWatermark);
  Attempt attempt(0U);
  attempt.result.checkpoint_begin_lsn = checkpoint_begin_lsn;
  attempt.result.att_count = att.size();
  attempt.result.dpt_count = dpt.size();
  try {
    Status status = Checked([&]() -> Status {
      AETHER_RETURN_IF_ERROR(reservation.Acquire());
      return Reduce(attempt, dpt, att);
    });
    if (!status.ok()) {
      (void)attempt.Failure(options_.logger, std::move(status));
      return kInvalidLSN;
    }
    return attempt.result.safe_truncation_lsn;
  } catch (const SimulatedCrashException& crash) {
    LatchCrash(crash);
    (void)attempt.Failure(options_.logger, crash.status());
    throw;
  }
}

// Keep the potentially large encoded record out of the later retention and
// segment-inventory phases. The detached tables survive until Reduce finishes.
Status CheckpointManager::AppendEnd(Attempt& attempt,
                                    const CheckpointEndPayload& payload) {
  WalRecord end;
  end.type = WalRecordType::kCheckpointEnd;
  attempt.phase = "encode_end";
  AETHER_RETURN_IF_ERROR(WalRecordCodec::EncodeCheckpointEndPayload(payload, &end.payload));
  attempt.last = "end_encoded";
  attempt.phase = "append_and_flush_end";
  auto& result = attempt.result;
  try {
    auto appended = wal_->AppendAndFlush(&end);
    result.checkpoint_end_lsn = end.lsn;
    if (end.lsn != kInvalidLSN) {
      attempt.last = "end_accepted";
    }
    if (!appended.ok()) {
      return std::move(appended).status();
    }
    if (*appended != end.lsn || end.lsn <= result.checkpoint_begin_lsn ||
        wal_->FlushedLsn() < end.lsn) {
      return Status::InternalError("checkpoint END identity or durability mismatch");
    }
  } catch (...) {
    // AppendAndFlush can assign the identity before its barrier is interrupted.
    result.checkpoint_end_lsn = end.lsn;
    if (end.lsn != kInvalidLSN) {
      attempt.last = "end_accepted";
    }
    throw;
  }
  attempt.last = "end_durable";
  return Status::Ok();
}

Status CheckpointManager::Capture(Attempt& attempt) {
  CheckpointEndPayload payload;
  payload.checkpoint_begin_lsn = attempt.result.checkpoint_begin_lsn;
  if (att_provider_ != nullptr) {
    attempt.phase = "snapshot_att";
    payload.att = att_provider_->SnapshotActiveTransactions();
    attempt.result.att_count = payload.att.size();
    attempt.phase = "current_max_txn_id";
    payload.max_txn_id = att_provider_->CurrentMaxTxnId();
    attempt.phase = "current_max_csn";
    payload.max_csn = att_provider_->CurrentMaxCsn();
    for (const auto& txn : payload.att) {
      payload.max_txn_id = std::max(payload.max_txn_id, txn.txn_id);
    }
  }
  if (dpt_provider_ != nullptr) {
    attempt.phase = "snapshot_dpt";
    payload.dpt = dpt_provider_->SnapshotDirtyPageTable();
    attempt.result.dpt_count = payload.dpt.size();
  }
  attempt.last = "snapshots_captured";
  AETHER_RETURN_IF_ERROR(Health());
  AETHER_RETURN_IF_ERROR(AppendEnd(attempt, payload));
  return Reduce(attempt, payload.dpt, payload.att);
}

Status CheckpointManager::Execute(Attempt& attempt) {
  if (wal_ == nullptr) {
    return Status::InvalidArgument("checkpoint requires a WAL manager");
  }
  auto& result = attempt.result;
  attempt.start_ns = clock_->NowMonotonicNs();
  Log(options_.logger, LogLevel::kDebug, "checkpoint started",
      {{"trigger", attempt.Trigger()}, {"generation", attempt.generation},
       {"flush_dirty_pages", options_.flush_dirty_pages_before_snapshot},
       {"auto_truncate_wal", options_.auto_truncate_wal}});

  // This is the last cancellation boundary. Drain admitted storage work once
  // we commit to issuing BEGIN, even if shutdown arrives during the append.
  {
    const std::lock_guard lock(checkpoint_mutex_);
    AETHER_RETURN_IF_ERROR(HealthLocked());
    if (attempt.generation != 0U && !RunningLocked(attempt.generation)) {
      return Status::Cancelled("background checkpoint stopped before BEGIN");
    }
  }
  attempt.phase = "append_begin";
  {
    WalRecord begin;
    begin.type = WalRecordType::kCheckpointBegin;
    AETHER_ASSIGN_OR_RETURN(result.checkpoint_begin_lsn, wal_->AppendRecord(&begin));
    if (begin.lsn != result.checkpoint_begin_lsn || begin.lsn < kMinWalRecordLSN) {
      return Status::InternalError("invalid checkpoint BEGIN assignment");
    }
  }
  attempt.last = "begin_accepted";
  attempt.phase = "checkpoint_after_begin";
  AETHER_RETURN_IF_ERROR(Fault(options_.fault_injector, attempt.phase));
  AETHER_RETURN_IF_ERROR(Health());

  attempt.phase = "flush_dirty_pages";
  if (options_.flush_dirty_pages_before_snapshot && dpt_provider_ != nullptr) {
    AETHER_RETURN_IF_ERROR(dpt_provider_->FlushDirtyPagesUpTo(result.checkpoint_begin_lsn));
    AETHER_RETURN_IF_ERROR(Health());
  }
  attempt.last = "pages_processed";
  AETHER_RETURN_IF_ERROR(Capture(attempt));

  // Observe the tip after releasing both snapshots. An ordinary rollover
  // after this point is legal. The WAL manager validates both exact anchors.
  attempt.phase = "prepare_metadata";
  {
    const auto segments = wal_->ListSegments();
    if (segments.empty() || segments.back().segment_seq == 0U ||
        segments.front().segment_seq > segments.back().segment_seq) {
      return Status::InternalError("checkpoint has no consistent WAL inventory");
    }
    attempt.segment_seq = segments.back().segment_seq;
    if (segments.front().segment_seq > 1U &&
        result.safe_truncation_lsn < segments.front().base_lsn + kMinWalRecordLSN) {
      return Status::Corruption("checkpoint requires WAL history already retired");
    }
  }
  const auto previous = wal_->GetMasterMeta();
  if (previous && (previous->checkpoint_end_lsn >= result.checkpoint_begin_lsn ||
                   previous->latest_segment_seq > attempt.segment_seq)) {
    return Status::Busy("checkpoint conflicts with a newer master observation");
  }
  const WalMasterMeta master{result.checkpoint_begin_lsn, result.checkpoint_end_lsn,
                             result.safe_truncation_lsn, attempt.segment_seq};
  attempt.last = "metadata_prepared";
  attempt.phase = "checkpoint_before_meta_write";
  AETHER_RETURN_IF_ERROR(Fault(options_.fault_injector, attempt.phase));
  AETHER_RETURN_IF_ERROR(Health());

  // A rename can succeed before its directory barrier fails. Only an explicit
  // success authorizes cleanup. Never restore or retry a possibly visible master.
  attempt.phase = "write_master";
  attempt.publication = "unconfirmed";
  AETHER_RETURN_IF_ERROR(wal_->WriteMasterMeta(master));
  attempt.publication = "confirmed";
  attempt.last = "master_published";
  if (last_lsn_ != nullptr) {
    last_lsn_->Set(static_cast<int64_t>(std::min(result.checkpoint_end_lsn, kMaxGauge)));
  }
  if (completed_ != nullptr) {
    completed_->Inc();
  }
  attempt.phase = "checkpoint_after_meta_write";
  AETHER_RETURN_IF_ERROR(Fault(options_.fault_injector, attempt.phase));
  Log(options_.logger, LogLevel::kInfo, "checkpoint published",
      {{"trigger", attempt.Trigger()}, {"begin_lsn", result.checkpoint_begin_lsn},
       {"end_lsn", result.checkpoint_end_lsn}, {"safe_lsn", result.safe_truncation_lsn},
       {"att_count", result.att_count}, {"dpt_count", result.dpt_count},
       {"segment_seq", attempt.segment_seq}});

  AETHER_RETURN_IF_ERROR(Health());
  attempt.phase = "truncate_prefix";
  if (options_.auto_truncate_wal) {
    AETHER_ASSIGN_OR_RETURN(result.truncated_segments,
                            wal_->TruncatePrefix(result.safe_truncation_lsn));
    if (truncated_ != nullptr) {
      truncated_->Add(result.truncated_segments);
    }
  }
  attempt.last = "retirement_processed";
  const uint64_t now = clock_->NowMonotonicNs();
  Log(options_.logger, LogLevel::kInfo, "checkpoint maintenance completed",
      {{"trigger", attempt.Trigger()}, {"safe_lsn", result.safe_truncation_lsn},
       {"auto_truncate_wal", options_.auto_truncate_wal},
       {"truncated_segments", result.truncated_segments},
       {"elapsed_ns", now >= attempt.start_ns ? now - attempt.start_ns : 0U}});
  attempt.phase = "completion";
  AETHER_RETURN_IF_ERROR(Health());
  attempt.last = "completed";
  return Status::Ok();
}

Result<CheckpointResult> CheckpointManager::RunCheckpoint(Attempt& attempt) {
  const bool background = attempt.generation != 0U;
  if (!background) {
    const auto active = CallFrame::Active(*this);
    if (!active.empty()) {
      return Status::Busy("recursive checkpoint request").WithContext(active);
    }
  }
  CallFrame frame(*this, attempt.Trigger());
  Admission reservation(*this, background ? Operation::kBackground : Operation::kExplicit,
                        attempt.generation);
  try {
    Status status = Checked([&]() -> Status {
      AETHER_RETURN_IF_ERROR(reservation.Acquire());
      attempt.last = "admitted";
      attempt.phase = "preflight";
      return Execute(attempt);
    }, &attempt.unexpected);
    if (!status.ok()) {
      return attempt.Failure(options_.logger, std::move(status));
    }
    return attempt.result;
  } catch (const SimulatedCrashException& crash) {
    // Latch before the active reservation can wake the next publisher.
    LatchCrash(crash);
    (void)attempt.Failure(options_.logger, crash.status());
    throw;
  }
}

Result<CheckpointResult> CheckpointManager::CreateCheckpoint() {
  Attempt attempt(0U);
  return RunCheckpoint(attempt);
}

bool CheckpointManager::RunningLocked(uint64_t generation) const noexcept {
  return generation == generation_ && worker_state_ == WorkerState::kRunning;
}

void CheckpointManager::RequestStopLocked() const noexcept {
  if (worker_state_ == WorkerState::kStarting) {
    cancel_start_ = true;
  } else if (worker_state_ == WorkerState::kRunning) {
    worker_state_ = WorkerState::kStopRequested;
  }
  worker_cv_.notify_all();
  admission_cv_.notify_all();
}

Status CheckpointManager::StartBackgroundFlusher() {
  const uint64_t interval_ms = options_.background_interval_ms;
  if (interval_ms == 0U) {
    return Status::Ok();
  }
  if (wal_ == nullptr) {
    return Status::InvalidArgument("background checkpoint requires a WAL manager");
  }
  if (interval_ms > kMaxU64 / kNsPerMs) {
    return Status::OutOfRange("checkpoint interval exceeds monotonic clock range");
  }
  const uint64_t interval_ns = interval_ms * kNsPerMs;
  return Checked([&]() -> Status {
    std::unique_lock lock(checkpoint_mutex_);
    AETHER_RETURN_IF_ERROR(HealthLocked());
    if (worker_state_ == WorkerState::kRunning) {
      return Status::Ok();
    }
    if (!CallFrame::Active(*this).empty()) {
      return Status::Busy("cannot start a checkpoint worker from its callback");
    }
    if (worker_state_ == WorkerState::kStarting) {
      const auto observed = generation_;
      worker_cv_.wait(lock, [&] {
        return generation_ != observed || worker_state_ != WorkerState::kStarting ||
               cancel_start_;
      });
      AETHER_RETURN_IF_ERROR(HealthLocked());
      if (RunningLocked(observed)) {
        return Status::Ok();
      }
      if (generation_ == observed && !worker_failure_.ok()) {
        return worker_failure_;
      }
      return Status::Busy("concurrent checkpoint worker startup interrupted");
    }
    if (worker_state_ != WorkerState::kStopped) {
      if (!worker_failure_.ok()) {
        return worker_failure_;
      }
      return Status::Busy("checkpoint worker is awaiting shutdown");
    }
    if (generation_ == kMaxU64) {
      return Status::OutOfRange("checkpoint worker generation exhausted");
    }
    assert(!worker_.joinable() && joined_generation_ == generation_);
    const uint64_t generation = ++generation_;
    worker_state_ = WorkerState::kStarting;
    cancel_start_ = false;
    worker_failure_ = Status::Ok();

    // Establish the initial logical deadline before returning to a simulation
    // that might advance time before the new thread gets its first timeslice.
    lock.unlock();
    CallFrame frame(*this, "worker startup");
    const bool simulated = clock_->IsSimulated();
    const uint64_t origin_ns = clock_->NowMonotonicNs();
    lock.lock();

    Status started = HealthLocked();
    if (started.ok() && cancel_start_) {
      started = Status::Cancelled("checkpoint worker startup cancelled");
    }
    if (started.ok()) {
      // Thread handle installation is nonthrowing after successful construction.
      // The worker first acquires this mutex to observe the installed generation.
      started = Checked([&]() -> Status {
        worker_ = std::thread(&CheckpointManager::WorkerMain, this, generation,
                              origin_ns, interval_ns, simulated);
        return Status::Ok();
      });
    }
    if (!started.ok()) {
      worker_failure_ = started.WithContext("start checkpoint worker");
      joined_generation_ = generation;
      worker_state_ = WorkerState::kStopped;
      worker_cv_.notify_all();
      return worker_failure_;
    }
    worker_id_ = worker_.get_id();
    worker_state_ = WorkerState::kRunning;
    worker_cv_.notify_all();
    return Status::Ok();
  });
}

Status CheckpointManager::Schedule(uint64_t generation, uint64_t origin_ns,
                                   uint64_t interval_ns, bool simulated) {
  uint64_t elapsed_ns = 0U;
  for (;;) {
    const uint64_t now = clock_->NowMonotonicNs();
    if (now >= origin_ns) {
      elapsed_ns = std::max(elapsed_ns, now - origin_ns);
    }
    {
      std::unique_lock lock(checkpoint_mutex_);
      const auto stopping = [&] { return !RunningLocked(generation); };
      if (stopping()) {
        return HealthLocked();
      }
      if (elapsed_ns < interval_ns) {
        if (now == kMaxU64) {
          // No representable logical instant can make this interval due.
          worker_cv_.wait(lock, stopping);
          return HealthLocked();
        }
        // Simulated time never advances on a host timeout. Use a fixed short
        // observation period even when only one logical nanosecond remains.
        const auto slice = simulated ? kNsPerMs :
            std::min(interval_ns - elapsed_ns, kMaxHostWaitNs);
        if (worker_cv_.wait_for(lock, std::chrono::nanoseconds(slice), stopping)) {
          return HealthLocked();
        }
        continue;
      }
    }

    Attempt attempt(generation);
    auto result = RunCheckpoint(attempt);
    if (!result.ok() && attempt.unexpected) {
      return std::move(result).status();
    }
    {
      const std::lock_guard lock(checkpoint_mutex_);
      if (!RunningLocked(generation)) {
        return HealthLocked();
      }
    }
    // Fixed delay, including after a checked provider or I/O failure. Coalesce
    // elapsed periods instead of replaying a backlog or retrying the same END.
    origin_ns = clock_->NowMonotonicNs();
    elapsed_ns = 0U;
  }
}

void CheckpointManager::WorkerMain(uint64_t generation, uint64_t origin_ns,
                                   uint64_t interval_ns, bool simulated) noexcept {
  CallFrame frame(*this, "checkpoint worker");
  Status outcome;
  try {
    outcome = Checked([&]() -> Status {
      {
        const std::lock_guard lock(checkpoint_mutex_);
        if (!RunningLocked(generation)) {
          return HealthLocked();
        }
      }
      Log(options_.logger, LogLevel::kInfo, "checkpoint worker started",
          {{"generation", generation}, {"interval_ms", options_.background_interval_ms},
           {"simulated", simulated}});
      return Schedule(generation, origin_ns, interval_ns, simulated);
    });
  } catch (const SimulatedCrashException& crash) {
    LatchCrash(crash);
    outcome = crash.status();
    Log(options_.logger, LogLevel::kError, "checkpoint worker simulated crash",
        {{"generation", generation}, {"fault_point", crash.fault_point_name()}});
  }
  Log(options_.logger, outcome.ok() ? LogLevel::kInfo : LogLevel::kError,
      "checkpoint worker exited", {{"generation", generation}, {"error", outcome.code_name()}});
  const std::lock_guard lock(checkpoint_mutex_);
  assert(generation_ == generation);
  worker_id_ = {};
  if (worker_failure_.ok()) {
    worker_failure_ = std::move(outcome);
  }
  if (worker_state_ != WorkerState::kJoining) {
    worker_state_ = WorkerState::kExited;
  }
  worker_cv_.notify_all();
}

void CheckpointManager::StopBackgroundFlusher() noexcept {
  std::unique_lock lock(checkpoint_mutex_);
  if (worker_state_ == WorkerState::kStopped) {
    return;
  }
  const uint64_t target = generation_;
  RequestStopLocked();
  if (worker_id_ == std::this_thread::get_id() || !CallFrame::Active(*this).empty()) {
    return;
  }

  // Only one caller may touch the thread handle during join. Other callers
  // wait for their observed generation, even if another starts immediately.
  while (joined_generation_ < target) {
    if (worker_state_ == WorkerState::kStarting || worker_state_ == WorkerState::kJoining) {
      try {
        worker_cv_.wait(lock, [&] {
          return joined_generation_ >= target ||
                 (worker_state_ != WorkerState::kStarting &&
                  worker_state_ != WorkerState::kJoining);
        });
      } catch (const std::system_error&) {
        // Preserve ownership and let the starter or join owner finish.
        lock.unlock();
        std::this_thread::yield();
        lock.lock();
      }
      continue;
    }
    assert(generation_ == target && worker_.joinable());
    worker_state_ = WorkerState::kJoining;
    lock.unlock();
    Status joined = Checked([&]() -> Status {
      worker_.join();
      return Status::Ok();
    });
    lock.lock();
    if (!joined.ok() && worker_.joinable()) {
      worker_failure_ = joined.WithContext("join checkpoint worker");
      worker_state_ = worker_id_ == std::thread::id{} ? WorkerState::kExited
                                                     : WorkerState::kStopRequested;
      worker_cv_.notify_all();
      lock.unlock();
      CallFrame frame(*this, "worker join failure");
      Log(options_.logger, LogLevel::kError, "checkpoint worker join failed",
          {{"generation", target}, {"error", joined.code_name()}});
      return;
    }
    joined_generation_ = target;
    worker_state_ = WorkerState::kStopped;
    worker_cv_.notify_all();
  }
}

}  // namespace aether::wal
