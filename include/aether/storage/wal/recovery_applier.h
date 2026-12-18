#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <type_traits>

#include "aether/common/status.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::wal {

class WalManager;

// One step of the original transaction's undo chain. The current head may
// already be a CLR from a previous step. A zero continuation ends the chain.
struct UndoContext final {
  TxnId txn_id{kInvalidTxnId};
  LSN current_txn_last_lsn{kInvalidLSN};
  LSN target_undo_next_lsn{kInvalidLSN};
  WalManager* wal_manager{nullptr};
};

// Calls are synchronous. Keep the input record, payload and context immutable
// through return. Handlers retaining deferred work must own its bytes. The
// caller supplies exclusive output storage and keeps the WAL manager alive.
// Deliberate simulated crashes propagate through the recovery stack.
class RecoveryPageApplier {
 public:
  virtual ~RecoveryPageApplier() = default;

  // Repeat history, including compensation. The engine checks its payload,
  // flags and persistent page LSN or equivalent replay watermark on each call.
  [[nodiscard]] virtual Status RedoRecord(const WalRecord& record) = 0;

  // ARIES selects an undoable record. Before mutation the engine validates
  // the manager, transaction, current chain head and continuation. Append a
  // kClr through ctx.wal_manager with txn_id = ctx.txn_id, prev_lsn =
  // ctx.current_txn_last_lsn and undo_next_lsn = ctx.target_undo_next_lsn
  // (record.prev_lsn). Use the assigned LSN for WAL-before-data enforcement
  // and report it through *out_clr_lsn on success. Never retain that pointer.
  // A failure can follow WAL acceptance. Stop and reconcile with WAL history
  // before attempting further compensation.
  [[nodiscard]] virtual Status UndoRecord(const WalRecord& record,
                                          const UndoContext& ctx,
                                          LSN* out_clr_lsn) = 0;

  // Only a final decision releases pending transaction work. The orchestrator
  // defers this call for unresolved prepared transactions. Page-only handlers
  // with no pending work need no transaction finalization.
  [[nodiscard]] virtual Status OnRecoveryTransactionResolved(TxnId txn_id,
                                                             bool committed) {
    (void)txn_id;
    (void)committed;
    return Status::Ok();
  }

  // Persist outstanding recovered state. Earlier callbacks may have succeeded
  // before a failure or crash, so handlers must tolerate replay and reflush.
  [[nodiscard]] virtual Status FlushAllRecovered() = 0;
};

// Bindings are borrowed and permanent. Publish fully constructed handlers,
// establish the intended set before starting recovery, and drain all users
// before destroying the dispatcher, handlers or their dependencies. Destruction
// performs no callbacks or I/O.
//
// Lookups can overlap registration. One broadcast sees one membership snapshot.
// Callbacks run without the registration mutex. The caller orders phases and
// must respect each handler's concurrency requirements. Same-thread cycles
// through this dispatcher are rejected with kBusy.
class CompositeRecoveryApplier final : public RecoveryPageApplier {
 public:
  CompositeRecoveryApplier() noexcept = default;
  CompositeRecoveryApplier(const CompositeRecoveryApplier&) = delete;
  CompositeRecoveryApplier& operator=(const CompositeRecoveryApplier&) = delete;
  CompositeRecoveryApplier(CompositeRecoveryApplier&&) = delete;
  CompositeRecoveryApplier& operator=(CompositeRecoveryApplier&&) = delete;
  ~CompositeRecoveryApplier() noexcept override = default;

  // Each concrete kind binds once. Different kinds may share a handler.
  [[nodiscard]] Status RegisterApplier(WalEngineKind engine_kind,
                                       RecoveryPageApplier* applier);
  [[nodiscard]] bool HasApplier(WalEngineKind engine_kind) const noexcept;

  // Only engine-independent transaction and checkpoint controls bypass routing.
  [[nodiscard]] Status RedoRecord(const WalRecord& record) override;

  // Publish a nonzero CLR LSN only on success. Failure preserves the caller's
  // previous value. The producing handler is responsible for the actual append.
  [[nodiscard]] Status UndoRecord(const WalRecord& record, const UndoContext& ctx,
                                  LSN* out_clr_lsn) override;

  // Notify once per distinct handler, ordered by its first engine ordinal.
  [[nodiscard]] Status OnRecoveryTransactionResolved(TxnId txn_id,
                                                     bool committed) override;

  // Flush once per bound kind in wire order. Both broadcasts stop on the first
  // error and leave the completed prefix intact.
  [[nodiscard]] Status FlushAllRecovered() override;

 private:
  static constexpr std::size_t kSlotCount = 6U;
  static_assert(kSlotCount == static_cast<std::size_t>(WalEngineKind::kCatalog) + 1U);
  static_assert(kSlotCount <= std::numeric_limits<uint32_t>::digits);
  static_assert(std::atomic<uint32_t>::is_always_lock_free);

  [[nodiscard]] static constexpr uint32_t EngineBit(WalEngineKind kind) noexcept {
    const auto slot = static_cast<std::size_t>(kind);
    return slot > 0U && slot < kSlotCount ? uint32_t{1} << slot : 0U;
  }

  class PublishedBindings;

  // Slot zero stays empty. A writer initializes one slot before publishing
  // its bit. Readers may touch only slots in their acquired mask.
  std::array<RecoveryPageApplier*, kSlotCount> appliers_{};
  std::atomic<uint32_t> published_{0U};
  std::mutex registration_mutex_;
};

static_assert(std::has_virtual_destructor_v<RecoveryPageApplier>);
static_assert(!std::is_copy_constructible_v<CompositeRecoveryApplier> &&
              !std::is_copy_assignable_v<CompositeRecoveryApplier> &&
              !std::is_move_constructible_v<CompositeRecoveryApplier> &&
              !std::is_move_assignable_v<CompositeRecoveryApplier>);

}  // namespace aether::wal
