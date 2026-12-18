#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "aether/common/status.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::common {
class Counter;
class FaultInjector;
class Gauge;
class MetricsRegistry;
class RingBufferLogger;
}  // namespace aether::common

namespace aether::wal {

class WalManager;
class RecoveryPageApplier;

struct AriesRecoveryOptions final {
  // A durable rollback already in progress must finish under either policy.
  bool retain_prepared_transactions{true};
  bool truncate_torn_tail{true};
  // Controls the aggregate seal. Terminal decisions and injected compensation
  // boundaries retain their own WAL durability requirements.
  bool flush_after_recovery{true};
  common::FaultInjector* fault_injector{nullptr};
  common::RingBufferLogger* logger{nullptr};
  common::MetricsRegistry* metrics{nullptr};
};

// Detached, owning observations. All LSNs are global logical record starts.
// Zero analysis_start_lsn selects all retained history. Redo may start before
// the checkpoint, including at a retained non-page engine's recovery floor.
struct AriesRecoveryReport final {
  LSN analysis_start_lsn{kInvalidLSN};
  LSN redo_start_lsn{kInvalidLSN};
  LSN last_valid_lsn{kInvalidLSN};  // Original history, excludes recovery writes.
  bool truncated_torn_tail{false};
  TxnId recovered_max_txn_id{0U};
  uint64_t recovered_max_csn{0U};
  std::size_t redo_records_examined{0U};
  // Successful delegations include an engine finding its page already current.
  std::size_t redo_records_applied{0U};
  std::size_t undo_records_compensated{0U};
  std::size_t loser_txns_aborted{0U};
  std::vector<AttEntry> surviving_prepared_txns{};
  std::unordered_map<uint64_t, LSN> reconstructed_dpt{};
};

// Startup requires exclusive ownership of the database and stable applier
// bindings. Exclude other recovery sessions, normal traffic, checkpointing
// and WAL maintenance until recovery and prepared-lock restoration finish.
// The WAL, applier and optional services are borrowed. Drain calls before
// teardown. One operation at a time per instance, including diagnostic phases.
//
// All phases can change persistent state. After a failure reconcile against
// WAL with fresh Analysis before attempting more compensation. A deliberate
// simulated crash propagates and disables this instance. Destruction does no I/O.
class AriesRecoveryEngine final {
 public:
  AriesRecoveryEngine(WalManager* wal_manager, RecoveryPageApplier* applier,
                      AriesRecoveryOptions options = {});
  AriesRecoveryEngine(const AriesRecoveryEngine&) = delete;
  AriesRecoveryEngine& operator=(const AriesRecoveryEngine&) = delete;
  AriesRecoveryEngine(AriesRecoveryEngine&&) = delete;
  AriesRecoveryEngine& operator=(AriesRecoveryEngine&&) = delete;
  ~AriesRecoveryEngine() noexcept = default;

  [[nodiscard]] Result<AriesRecoveryReport> Recover();

  // Analysis may repair a verified final tail. It delivers terminal outcomes
  // before Redo, so logical handlers must remember decisions for later batches.
  // On success replace all outputs. out_dpt may be &report->reconstructed_dpt.
  [[nodiscard]] Status RunAnalysisPhase(
      AriesRecoveryReport* report, std::unordered_map<TxnId, AttEntry>* out_att,
      std::unordered_map<uint64_t, LSN>* out_dpt);

  // Use the original inclusive last_valid_lsn. Zero requests an empty replay.
  // Keep the supplied DPT and the source WAL history stable through return.
  [[nodiscard]] Status RunRedoPhase(
      const std::unordered_map<uint64_t, LSN>& dpt, LSN analysis_end_lsn,
      AriesRecoveryReport* report);

  // Consumes the ATT on success, handing unresolved prepared transactions to
  // the report in transaction-ID order. Partial progress can survive failure.
  // Granular phases leave the final aggregate persistence barrier to the owner.
  [[nodiscard]] Status RunUndoPhase(std::unordered_map<TxnId, AttEntry>* io_att,
                                    AriesRecoveryReport* report);

 private:
  enum class Operation : uint8_t { kRecover, kAnalysis, kRedo, kUndo };
  class Attempt;

  template <typename Work>
  [[nodiscard]] Status Invoke(Operation operation, Work&& work);

  WalManager* const wal_;
  RecoveryPageApplier* const applier_;
  const AriesRecoveryOptions options_;
  std::atomic_flag active_ = ATOMIC_FLAG_INIT;
  Status crash_{};

  common::Counter* attempts_{nullptr};
  common::Counter* completed_{nullptr};
  common::Counter* failures_{nullptr};
  common::Counter* crashes_{nullptr};
  common::Counter* repairs_{nullptr};
  common::Counter* examined_{nullptr};
  common::Counter* applied_{nullptr};
  common::Counter* compensated_{nullptr};
  common::Counter* aborted_{nullptr};
  common::Gauge* prepared_{nullptr};
  common::Gauge* last_valid_{nullptr};
};

}  // namespace aether::wal
