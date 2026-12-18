#include "aether/storage/wal/recovery_applier.h"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <functional>
#include <limits>
#include <new>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

namespace aether::wal {
namespace {

static_assert(static_cast<uint8_t>(WalEngineKind::kNone) == 0U &&
              static_cast<uint8_t>(WalEngineKind::kHeap) == 1U &&
              static_cast<uint8_t>(WalEngineKind::kBTree) == 2U &&
              static_cast<uint8_t>(WalEngineKind::kLsm) == 3U &&
              static_cast<uint8_t>(WalEngineKind::kClog) == 4U &&
              static_cast<uint8_t>(WalEngineKind::kCatalog) == 5U);
static_assert(kInvalidLSN == 0U && kInvalidTxnId == 0U);

constexpr std::string_view kRegister = "RegisterApplier";
constexpr std::string_view kRedo = "RedoRecord";
constexpr std::string_view kUndo = "UndoRecord";
constexpr std::string_view kResolve = "OnRecoveryTransactionResolved";
constexpr std::string_view kFlush = "FlushAllRecovered";

enum class RecordClass : uint8_t { kControl, kMutation, kInvalid };

// Direct callers can supply a draft that never passed through the codec.
// A tagged control still belongs to its engine, e.g. a CLOG commit.
[[nodiscard]] constexpr RecordClass Classify(WalRecordType type) noexcept {
  switch (type) {
    case WalRecordType::kBegin:
    case WalRecordType::kCommit:
    case WalRecordType::kAbort:
    case WalRecordType::kPrepare:
    case WalRecordType::kCheckpointBegin:
    case WalRecordType::kCheckpointEnd:
      return RecordClass::kControl;
    case WalRecordType::kInsert:
    case WalRecordType::kUpdate:
    case WalRecordType::kDelete:
    case WalRecordType::kClr:
    case WalRecordType::kPageSplit:
    case WalRecordType::kDdl:
      return RecordClass::kMutation;
  }
  return RecordClass::kInvalid;
}

// Assemble one context frame only on failure. Keep the original cause even
// if an entire field cannot be formatted. Never copy engine payload bytes.
class FailureContext final {
 public:
  FailureContext(std::string_view operation, WalEngineKind kind) noexcept {
    Add("operation", operation);
    Add("engine", ToString(kind));
    Add("engine_id", static_cast<uint8_t>(kind));
  }

  void Add(std::string_view name, std::string_view value) noexcept {
    if (size_ != 0U) {
      Append(" ");
    }
    Append(name);
    Append("=");
    Append(value);
  }

  void Add(std::string_view name, uint64_t value) noexcept {
    char digits[std::numeric_limits<uint64_t>::digits10 + 1U];
    const auto result = std::to_chars(digits, digits + sizeof(digits), value);
    if (result.ec != std::errc{}) {
      complete_ = false;
      return;
    }
    Add(name, std::string_view(digits, static_cast<std::size_t>(result.ptr - digits)));
  }

  [[nodiscard]] Status Attach(Status failure) const noexcept {
    if (!complete_) {
      return failure;
    }
    return std::move(failure).WithContext(std::string_view(text_, size_));
  }

 private:
  void Append(std::string_view text) noexcept {
    if (text.size() > sizeof(text_) - size_) {
      complete_ = false;
      return;
    }
    if (!text.empty()) {
      std::memcpy(text_ + size_, text.data(), text.size());
      size_ += text.size();
    }
  }

  char text_[384];
  std::size_t size_{0U};
  bool complete_{true};
};

[[nodiscard]] Status RecordFailure(Status failure, std::string_view operation,
                                   const WalRecord& record,
                                   const UndoContext* ctx = nullptr) noexcept {
  FailureContext context(operation, record.engine_kind);
  context.Add("record", ToString(record.type));
  context.Add("type_id", static_cast<uint8_t>(record.type));
  context.Add("lsn", record.lsn);
  context.Add("txn_id", record.txn_id);
  if (ctx != nullptr) {
    context.Add("prev_lsn", record.prev_lsn);
    context.Add("undo_txn_id", ctx->txn_id);
    context.Add("current_txn_last_lsn", ctx->current_txn_last_lsn);
    context.Add("target_undo_next_lsn", ctx->target_undo_next_lsn);
  }
  return context.Attach(std::move(failure));
}

// A handler can enter a second dispatcher which calls back into the first.
// Keep the whole synchronous chain local to this thread, including during
// exception unwinding. Independent threads do not share an admission gate.
class RecoveryFrame final {
 public:
  RecoveryFrame(const CompositeRecoveryApplier& owner,
                std::string_view operation) noexcept
      : owner_(&owner), operation_(operation), previous_(top_) {
    top_ = this;
  }

  RecoveryFrame(const RecoveryFrame&) = delete;
  RecoveryFrame& operator=(const RecoveryFrame&) = delete;
  ~RecoveryFrame() noexcept { top_ = previous_; }

  [[nodiscard]] static std::string_view ActiveOperation(
      const CompositeRecoveryApplier& owner) noexcept {
    for (auto* frame = top_; frame != nullptr; frame = frame->previous_) {
      if (frame->owner_ == &owner) {
        return frame->operation_;
      }
    }
    return {};
  }

 private:
  const CompositeRecoveryApplier* const owner_;
  const std::string_view operation_;
  const RecoveryFrame* const previous_;
  static thread_local const RecoveryFrame* top_;
};

thread_local const RecoveryFrame* RecoveryFrame::top_ = nullptr;

// Narrow catches leave SimulatedCrashException free to unwind. A failed
// operation may already have appended a CLR or persisted part of a broadcast.
template <typename Callback>
[[nodiscard]] Status Invoke(const CompositeRecoveryApplier& owner,
                            std::string_view operation, Callback&& callback) {
  const auto active = RecoveryFrame::ActiveOperation(owner);
  if (!active.empty()) [[unlikely]] {
    return Status::Busy("recursive recovery dispatch into an active operation")
        .WithContext(active);
  }
  RecoveryFrame frame(owner, operation);
  try {
    return callback();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("recovery callback allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("recovery callback exceeded a storage limit");
  } catch (const std::system_error&) {
    return Status::IoError("recovery callback reported a system error");
  } catch (const std::bad_function_call&) {
    return Status::InternalError("recovery callback invoked an empty callable");
  } catch (const std::logic_error&) {
    return Status::InternalError("recovery callback reported a logic error");
  } catch (const std::runtime_error&) {
    return Status::InternalError("recovery callback reported a runtime error");
  }
}

struct Resolution final {
  TxnId txn_id;
  bool committed;
};

}  // namespace

// Capture only the mask. Copying the entire directory would read unpublished
// slots that a concurrent writer may still be initializing.
class CompositeRecoveryApplier::PublishedBindings final {
 public:
  explicit PublishedBindings(const CompositeRecoveryApplier& owner) noexcept
      : owner_(owner), mask_(owner.published_.load(std::memory_order_acquire)) {}

  [[nodiscard]] RecoveryPageApplier* Lookup(WalEngineKind kind) const noexcept {
    if ((mask_ & EngineBit(kind)) == 0U) {
      return nullptr;
    }
    return owner_.appliers_[static_cast<std::size_t>(kind)];
  }

  [[nodiscard]] Result<RecoveryPageApplier*> Require(WalEngineKind kind) const noexcept {
    if (auto* handler = Lookup(kind)) [[likely]] {
      return handler;
    }
    const uint32_t bit = EngineBit(kind);
    if (bit == 0U) {
      return Status::InvalidArgument("recovery requires a concrete WAL engine");
    }
    if ((mask_ & bit) == 0U) {
      return Status::InvalidArgument("no recovery applier registered for WAL engine");
    }
    return Status::InternalError("published recovery binding has no applier");
  }

  [[nodiscard]] Status Broadcast(std::optional<Resolution> resolution) const {
    const auto operation = resolution ? kResolve : kFlush;
    WalEngineKind current = WalEngineKind::kNone;
    std::size_t completed = 0U;
    Status status = Invoke(owner_, operation, [&]() -> Status {
      std::array<RecoveryPageApplier*, kSlotCount - 1U> notified{};
      for (std::size_t slot = 1U; slot < kSlotCount; ++slot) {
        const auto kind = static_cast<WalEngineKind>(slot);
        if ((mask_ & EngineBit(kind)) == 0U) {
          continue;
        }
        current = kind;
        AETHER_ASSIGN_OR_RETURN(auto* handler, Require(kind));
        if (resolution) {
          // A single transaction decision can release a shared handler's
          // pending batches only once. Keep this identity set local to the call.
          const auto end = notified.begin() + completed;
          if (std::find(notified.begin(), end, handler) != end) {
            continue;
          }
          AETHER_RETURN_IF_ERROR(handler->OnRecoveryTransactionResolved(
              resolution->txn_id, resolution->committed));
          notified[completed] = handler;
        } else {
          AETHER_RETURN_IF_ERROR(handler->FlushAllRecovered());
        }
        ++completed;
      }
      return Status::Ok();
    });
    if (status.ok()) [[likely]] {
      return status;
    }
    FailureContext context(operation, current);
    context.Add("published_mask", mask_);
    context.Add("completed", completed);
    if (resolution) {
      context.Add("txn_id", resolution->txn_id);
      context.Add("committed", resolution->committed ? "true" : "false");
    }
    return context.Attach(std::move(status));
  }

 private:
  const CompositeRecoveryApplier& owner_;
  const uint32_t mask_;
};

Status CompositeRecoveryApplier::RegisterApplier(WalEngineKind engine_kind,
                                                  RecoveryPageApplier* applier) {
  const auto fail = [engine_kind](Status failure) noexcept {
    return FailureContext(kRegister, engine_kind).Attach(std::move(failure));
  };
  const uint32_t bit = EngineBit(engine_kind);
  if (bit == 0U) {
    return fail(Status::InvalidArgument("cannot bind a reserved or unknown WAL engine"));
  }
  if (applier == nullptr) {
    return fail(Status::InvalidArgument("cannot register a null recovery applier"));
  }
  if (applier == this) {
    return fail(Status::InvalidArgument("recovery dispatcher cannot register itself"));
  }

  bool duplicate;
  try {
    const std::lock_guard lock(registration_mutex_);
    // The mutex orders writers. Readers acquire the release publication below.
    const uint32_t mask = published_.load(std::memory_order_relaxed);
    auto& slot = appliers_[static_cast<std::size_t>(engine_kind)];
    if ((mask & bit) == 0U && slot == nullptr) {
      slot = applier;
      published_.store(mask | bit, std::memory_order_release);
      return Status::Ok();
    }
    duplicate = (mask & bit) != 0U && slot != nullptr;
  } catch (const std::bad_alloc&) {
    return fail(Status::OutOfMemory("recovery registration allocation failed"));
  } catch (const std::system_error&) {
    return fail(Status::InternalError("failed to lock recovery registrations"));
  }
  if (duplicate) {
    return fail(Status::AlreadyExists("WAL engine already has a recovery applier"));
  }
  return fail(Status::InternalError("recovery binding disagrees with publication mask"));
}

bool CompositeRecoveryApplier::HasApplier(WalEngineKind engine_kind) const noexcept {
  return PublishedBindings(*this).Lookup(engine_kind) != nullptr;
}

Status CompositeRecoveryApplier::RedoRecord(const WalRecord& record) {
  const auto category = Classify(record.type);
  if (category == RecordClass::kInvalid) [[unlikely]] {
    return RecordFailure(Status::InvalidArgument("unknown WAL record type"),
                         kRedo, record);
  }
  if (record.engine_kind == WalEngineKind::kNone) {
    if (category == RecordClass::kControl) {
      return Status::Ok();
    }
    return RecordFailure(Status::InvalidArgument("WAL mutation has no engine"),
                         kRedo, record);
  }

  auto handler = PublishedBindings(*this).Require(record.engine_kind);
  if (!handler.ok()) [[unlikely]] {
    return RecordFailure(std::move(handler).status(), kRedo, record);
  }
  Status status = Invoke(*this, kRedo, [&] { return (*handler)->RedoRecord(record); });
  if (!status.ok()) [[unlikely]] {
    return RecordFailure(std::move(status), kRedo, record);
  }
  return status;
}

Status CompositeRecoveryApplier::UndoRecord(const WalRecord& record,
                                            const UndoContext& ctx,
                                            LSN* out_clr_lsn) {
  const auto fail = [&](Status failure) noexcept {
    return RecordFailure(std::move(failure), kUndo, record, &ctx);
  };
  if (out_clr_lsn == nullptr) [[unlikely]] {
    return fail(Status::InvalidArgument("undo requires a CLR LSN output"));
  }
  auto handler = PublishedBindings(*this).Require(record.engine_kind);
  if (!handler.ok()) [[unlikely]] {
    return fail(std::move(handler).status());
  }
  if (Classify(record.type) == RecordClass::kInvalid) [[unlikely]] {
    return fail(Status::InvalidArgument("unknown WAL record type"));
  }

  // A previous successful call may have left an LSN in the caller's slot.
  // Isolate this attempt even when the destination is the current chain head.
  LSN staged = kInvalidLSN;
  Status status = Invoke(*this, kUndo, [&] {
    return (*handler)->UndoRecord(record, ctx, &staged);
  });
  if (!status.ok()) [[unlikely]] {
    return fail(std::move(status));
  }
  if (staged == kInvalidLSN) [[unlikely]] {
    return fail(Status::InternalError("undo succeeded without reporting a CLR LSN"));
  }
  *out_clr_lsn = staged;
  return Status::Ok();
}

Status CompositeRecoveryApplier::OnRecoveryTransactionResolved(TxnId txn_id,
                                                               bool committed) {
  return PublishedBindings(*this).Broadcast(Resolution{txn_id, committed});
}

Status CompositeRecoveryApplier::FlushAllRecovered() {
  return PublishedBindings(*this).Broadcast(std::nullopt);
}

}  // namespace aether::wal
