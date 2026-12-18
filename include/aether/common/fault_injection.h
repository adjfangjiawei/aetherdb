#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "aether/common/prng.h"
#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

enum class FaultAction : uint8_t {
  kNone = 0,
  kReturnError = 1,
  kSimulatedCrash = 2,
  kPartialIo = 3,
  kCorruptBuffer = 4,
  kCustomCallback = 5
};

enum class FaultInterceptionKind : uint8_t {
  kCheck,
  kWrite,
  kBorrowedWrite,
  kMutableBuffer
};

static_assert(sizeof(FaultAction) == 1U);
static_assert(static_cast<uint8_t>(FaultAction::kCustomCallback) == 5U);
static_assert(std::atomic<bool>::is_always_lock_free);

// Views are valid only for the synchronous invocation. Ordinals are assigned
// under the injector lock; the callable runs outside it and may reconfigure
// the injector. Concurrent invocations must synchronize shared capture state.
struct FaultContext final {
  std::string_view point_name;
  std::string_view matched_pattern;
  std::string_view target_path;
  FaultInterceptionKind kind{FaultInterceptionKind::kCheck};
  uint64_t hit_count{0U};
  uint64_t trigger_count{0U};
  std::size_t requested_bytes{0U};
};

using FaultCallback = std::function<Status(const FaultContext&)>;

// Identity is the literal registered name, including its optional final '*'
// (prefix match). The path filter is a case-sensitive substring, not a glob.
// Replacing an identity resets its counters, not the injector's random stream.
struct FaultRule final {
  std::string point_name;
  std::string path_filter;
  FaultAction action{FaultAction::kNone};
  ErrorCode error_code{ErrorCode::kIoError};
  std::string error_message{"injected fault"};
  uint64_t skip_count{0U};
  uint64_t max_triggers{1U};  // Zero is unlimited, never an exhausted budget.
  double probability{1.0};
  std::size_t partial_bytes_limit{0U};
  FaultAction partial_completion{FaultAction::kReturnError};
  std::size_t corrupt_byte_offset{0U};
  uint8_t corrupt_xor_mask{1U};
  FaultCallback callback{};
};

// Selection counters describe a single synchronized observation. Outcomes
// are sampled independently: reserved operations may still be in flight.
struct FaultRuleStats final {
  std::string point_name;
  std::string path_filter;
  bool is_wildcard{false};
  std::size_t prefix_length{0U};
  FaultAction action{FaultAction::kNone};
  FaultAction partial_completion{FaultAction::kNone};
  ErrorCode error_code{ErrorCode::kOk};
  double probability{0.0};
  std::size_t partial_bytes_limit{0U};
  std::size_t corrupt_byte_offset{0U};
  uint8_t corrupt_xor_mask{0U};
  uint64_t skip_count{0U};
  uint64_t remaining_skip{0U};
  uint64_t max_triggers{0U};
  uint64_t remaining_triggers{0U};
  bool unlimited{false};
  bool armed{false};
  bool exhausted{false};
  uint64_t hit_count{0U};
  uint64_t trigger_count{0U};
  uint64_t probability_rejections{0U};
  uint64_t inapplicable_count{0U};
  uint64_t materialization_failures{0U};
  uint64_t callback_invocations{0U};
  uint64_t callback_failures{0U};
  uint64_t partial_completions{0U};
  uint64_t physical_failures{0U};
  uint64_t abandoned_plans{0U};
  uint64_t protocol_errors{0U};
  uint64_t crashes_delivered{0U};
};

struct FaultInjectorStats final {
  bool enabled{false};
  std::size_t rule_count{0U};
  std::size_t armed_rule_count{0U};
  std::size_t wildcard_rule_count{0U};
  uint64_t seed{Prng::kDefaultSeed};
  std::pair<uint64_t, uint64_t> prng_state{};
  uint64_t probability_draws{0U};
  uint64_t synchronization_failures{0U};
  Status last_configuration_status{};
};

namespace detail {
struct FaultOutcomes;
}  // namespace detail

class FaultInjector;

// Only a configured immediate or post-transfer crash can construct a payload.
// Copies share immutable storage; all inspectors survive rule/injector teardown.
class SimulatedCrashException final : public std::exception {
 public:
  SimulatedCrashException(const SimulatedCrashException&) noexcept = default;
  SimulatedCrashException& operator=(const SimulatedCrashException&) noexcept = default;
  ~SimulatedCrashException() noexcept override = default;

  [[nodiscard]] const char* what() const noexcept override;
  [[nodiscard]] std::string_view fault_point_name() const noexcept;
  [[nodiscard]] const Status& status() const noexcept;

 private:
  friend class FaultInjector;
  struct Payload;
  explicit SimulatedCrashException(std::shared_ptr<const Payload> payload) noexcept;

  std::shared_ptr<const Payload> payload_;
};

// Prepare once per logical write. Retry short transfers only within payload(),
// then call Complete exactly once with cumulative physical progress. Completion
// is not a durability barrier. A borrowed source must outlive the transfer;
// a corrupted write owns its private bytes. No plan borrows its injector.
class WriteFaultPlan final {
 public:
  enum class State : uint8_t { kInert, kReady, kConsumed };

  WriteFaultPlan() noexcept = default;
  WriteFaultPlan(const WriteFaultPlan&) = delete;
  WriteFaultPlan& operator=(const WriteFaultPlan&) = delete;
  WriteFaultPlan(WriteFaultPlan&& other) noexcept;
  WriteFaultPlan& operator=(WriteFaultPlan&&) = delete;
  ~WriteFaultPlan() noexcept;

  [[nodiscard]] State state() const noexcept { return state_; }
  [[nodiscard]] bool ready() const noexcept { return state_ == State::kReady; }
  [[nodiscard]] FaultAction action() const noexcept { return action_; }
  [[nodiscard]] FaultAction completion_action() const noexcept { return completion_; }
  [[nodiscard]] std::size_t original_size() const noexcept { return original_size_; }
  [[nodiscard]] std::size_t selected_size() const noexcept { return selected_size_; }
  [[nodiscard]] bool owns_payload() const noexcept {
    return action_ == FaultAction::kCorruptBuffer;
  }

  // Derive the view on demand: moving a ByteBuffer can relocate inline bytes.
  // Do not retain a previously obtained view across plan moves or completion.
  [[nodiscard]] Slice payload() const noexcept {
    if (!ready()) {
      return {};
    }
    return owns_payload() ? staged_.AsSlice() : borrowed_;
  }

  // A real transfer failure wins over the deferred outcome. On a successful
  // selected transfer this may throw the already prepared crash exception.
  [[nodiscard]] Status Complete(std::size_t bytes_transferred,
                                Status physical_status = Status::Ok());

 private:
  friend class FaultInjector;
  explicit WriteFaultPlan(Slice input) noexcept
      : state_(State::kReady), original_size_(input.size()),
        selected_size_(input.size()), borrowed_(input) {}

  State state_{State::kInert};
  FaultAction action_{FaultAction::kNone};
  FaultAction completion_{FaultAction::kNone};
  std::size_t original_size_{0U};
  std::size_t selected_size_{0U};
  Slice borrowed_{};
  ByteBuffer staged_{};
  Status deferred_error_{};
  std::optional<SimulatedCrashException> crash_{};
  std::shared_ptr<detail::FaultOutcomes> outcomes_{};
};

// Per-instance deterministic selection. A matching exhausted rule continues
// to count hits and shadow broader patterns until removed. Thus IsEnabled()
// indicates installed monitoring, whereas HasArmedRules() indicates that a
// future trigger is possible. Quiesce interception calls before destruction.
class FaultInjector final {
 public:
  FaultInjector() noexcept;
  explicit FaultInjector(uint64_t seed) noexcept;
  FaultInjector(const FaultInjector&) = delete;
  FaultInjector& operator=(const FaultInjector&) = delete;
  FaultInjector(FaultInjector&&) = delete;
  FaultInjector& operator=(FaultInjector&&) = delete;
  ~FaultInjector() noexcept;

  [[nodiscard]] static FaultInjector& Global() noexcept;

  [[nodiscard]] bool IsEnabled() const noexcept {
    return enabled_.load(std::memory_order_acquire);
  }

  // kNone withdraws this exact registration. Prefer checked configuration
  // when the caller must know whether this particular operation succeeded.
  [[nodiscard]] Status TrySetRule(const FaultRule& rule);
  [[nodiscard]] Status TrySetRule(FaultRule&& rule);
  void SetRule(FaultRule rule) { (void)TrySetRule(std::move(rule)); }

  [[nodiscard]] Status TryEnableErrorAfter(
      std::string_view point_name, uint64_t skip_count,
      ErrorCode code = ErrorCode::kIoError, uint64_t max_triggers = 1U,
      std::string_view path_filter = "");
  void EnableErrorAfter(std::string_view point_name, uint64_t skip_count,
                        ErrorCode code = ErrorCode::kIoError,
                        uint64_t max_triggers = 1U, std::string_view path_filter = "") {
    (void)TryEnableErrorAfter(point_name, skip_count, code, max_triggers, path_filter);
  }

  [[nodiscard]] Status TryEnableCrashAfter(std::string_view point_name,
                                            uint64_t skip_count,
                                            std::string_view path_filter = "");
  void EnableCrashAfter(std::string_view point_name, uint64_t skip_count,
                        std::string_view path_filter = "") {
    (void)TryEnableCrashAfter(point_name, skip_count, path_filter);
  }

  [[nodiscard]] Status TryEnableTornWrite(
      std::string_view point_name, uint64_t skip_count, std::size_t torn_bytes,
      bool throw_crash = true, std::string_view path_filter = "");
  void EnableTornWrite(std::string_view point_name, uint64_t skip_count,
                       std::size_t torn_bytes, bool throw_crash = true,
                       std::string_view path_filter = "") {
    (void)TryEnableTornWrite(point_name, skip_count, torn_bytes, throw_crash, path_filter);
  }

  [[nodiscard]] Status TryRemoveRule(std::string_view point_name) noexcept;
  void RemoveRule(std::string_view point_name) { (void)TryRemoveRule(point_name); }
  // Clear withdraws monitoring and rewinds to the last configured seed.
  // Reseeding alone preserves installed rules, budgets and observation counts.
  void ClearAll() noexcept;
  void SetSeed(uint64_t seed) noexcept;

  [[nodiscard]] Status LastConfigurationStatus() const noexcept;
  [[nodiscard]] bool HasArmedRules() const noexcept;
  [[nodiscard]] std::size_t RuleCount() const noexcept;
  [[nodiscard]] uint64_t HitCount(std::string_view point_name) const noexcept;
  [[nodiscard]] uint64_t TriggerCount(std::string_view point_name) const noexcept;
  [[nodiscard]] FaultInjectorStats GetStats() const noexcept;
  [[nodiscard]] Result<FaultRuleStats> GetRuleStats(
      std::string_view point_name) const noexcept;
  [[nodiscard]] Result<std::vector<FaultRuleStats>> TrySnapshotRules() const noexcept;
  [[nodiscard]] std::vector<FaultRuleStats> SnapshotRules() const;
  [[nodiscard]] Status ValidateInvariants() const noexcept;

  // These interception boundaries deliberately allow SimulatedCrashException
  // to unwind. Do not call from destructors or nonthrowing storage operations.
  [[nodiscard]] Status Check(std::string_view point_name,
                             std::string_view target_path = "") {
    if (!IsEnabled()) [[likely]] {
      return Status::Ok();
    }
    return CheckActive(point_name, target_path);
  }

  // For content that the caller explicitly owns and synchronizes for writing.
  [[nodiscard]] Status InterceptBuffer(std::string_view point_name,
                                       std::string_view target_path,
                                       std::span<uint8_t> buffer) {
    if (!IsEnabled()) [[likely]] {
      return Status::Ok();
    }
    return InterceptBufferActive(point_name, target_path, buffer);
  }

  // Canonical filesystem path, including zero-byte and full-length tears.
  [[nodiscard]] Result<WriteFaultPlan> PrepareWrite(std::string_view point_name,
                                                    std::string_view target_path,
                                                    Slice payload) {
    if (!IsEnabled()) [[likely]] {
      return WriteFaultPlan(payload);
    }
    return PrepareWriteActive(point_name, target_path, payload);
  }

  // Borrowed projection only. A true flag means a crash is due AFTER the
  // selected prefix. IsDeferredWriteError distinguishes a post-prefix error
  // from a pre-write rejection even if the selected length did not change.
  // Use PrepareWrite instead (never in addition) to own completion authority.
  [[nodiscard]] Status InterceptWrite(std::string_view point_name,
                                      std::string_view target_path,
                                      Slice* inout_payload,
                                      bool* out_crash_after_partial) {
    if (out_crash_after_partial == nullptr) [[unlikely]] {
      return Status::InvalidArgument("Missing deferred crash flag");
    }
    *out_crash_after_partial = false;
    if (inout_payload == nullptr) [[unlikely]] {
      return Status::InvalidArgument("Missing write payload");
    }
    if (!IsEnabled()) [[likely]] {
      return Status::Ok();
    }
    return InterceptWriteActive(point_name, target_path, *inout_payload,
                                *out_crash_after_partial);
  }

  [[nodiscard]] static bool IsDeferredWriteError(const Status& status) noexcept;

 private:
  struct Directory;
  struct Decision;

  [[nodiscard]] std::unique_lock<std::mutex> Acquire(bool configuring = false) const noexcept;
  [[nodiscard]] Status FinishConfigurationLocked(Status outcome) noexcept;
  [[nodiscard]] Status ConfigurationFailure(Status failure) noexcept;

  template <typename Rule>
  [[nodiscard]] Status Install(Rule&& rule);
  [[nodiscard]] Status Configure(std::string_view point, std::string_view filter,
                                 FaultAction action, uint64_t skip, uint64_t maximum,
                                 ErrorCode code, std::size_t limit,
                                 FaultAction completion);

  [[nodiscard]] Result<Decision> Reserve(std::string_view point,
                                         std::string_view path,
                                         FaultInterceptionKind kind,
                                         std::size_t bytes) noexcept;
  [[nodiscard]] Result<Decision> Decide(std::string_view point, std::string_view path,
                                        FaultInterceptionKind kind, std::size_t bytes);
  [[nodiscard]] Status InvokeCallback(Decision& decision);
  [[nodiscard]] static Result<SimulatedCrashException> PrepareCrash(
      const Decision& decision) noexcept;
  [[nodiscard]] static Status PrepareError(const Decision& decision,
                                          bool borrowed_partial) noexcept;

  [[nodiscard]] Status CheckActive(std::string_view point, std::string_view path);
  [[nodiscard]] Status InterceptBufferActive(std::string_view point,
                                             std::string_view path,
                                             std::span<uint8_t> buffer);
  [[nodiscard]] Result<WriteFaultPlan> PrepareWriteActive(
      std::string_view point, std::string_view path, Slice payload);
  [[nodiscard]] Status InterceptWriteActive(std::string_view point,
                                            std::string_view path, Slice& payload,
                                            bool& crash_after_partial);

  alignas(64) std::atomic<bool> enabled_{false};
  alignas(64) mutable std::mutex mutex_;
  std::unique_ptr<Directory> directory_{};
  uint64_t seed_;
  Prng prng_;
  uint64_t draws_{0U};
  Status last_configuration_{};
  bool shutting_down_{false};
  mutable std::atomic<bool> configuration_lock_error_{false};
  mutable std::atomic<uint64_t> synchronization_failures_{0U};
};

[[nodiscard]] inline Status CheckFault(FaultInjector* injector,
                                       std::string_view point_name,
                                       std::string_view target_path = "") {
  return injector != nullptr ? injector->Check(point_name, target_path) : Status::Ok();
}

[[nodiscard]] inline Status CheckFault(std::string_view point_name,
                                       std::string_view target_path = "") {
  return FaultInjector::Global().Check(point_name, target_path);
}

}  // namespace aether::common

namespace aether {

using common::CheckFault;
using common::FaultAction;
using common::FaultCallback;
using common::FaultContext;
using common::FaultInjector;
using common::FaultInjectorStats;
using common::FaultInterceptionKind;
using common::FaultRule;
using common::FaultRuleStats;
using common::SimulatedCrashException;
using common::WriteFaultPlan;

}  // namespace aether

// Evaluate the injector once. Keep temporaries alive through Check rather
// than returning string views from separately evaluated argument factories.
#define AETHER_DETAIL_FAULT_POINT_IMPL(local, injector_expr, name_expr, path_expr) \
  ([&](::aether::common::FaultInjector* local) -> ::aether::common::Status {       \
    if (local == nullptr || !local->IsEnabled()) [[likely]] {                     \
      return ::aether::common::Status::Ok();                                     \
    }                                                                            \
    return local->Check((name_expr), (path_expr));                                \
  }((injector_expr)))

#define AETHER_FAULT_POINT_CTX(injector_ptr, name, path)                         \
  AETHER_DETAIL_FAULT_POINT_IMPL(                                                \
      AETHER_STATUS_IMPL_CONCAT(_aether_injector_, __COUNTER__),                  \
      (injector_ptr), (name), (path))

#define AETHER_FAULT_POINT(name)                                                 \
  AETHER_FAULT_POINT_CTX(&::aether::common::FaultInjector::Global(), (name),      \
                         ::std::string_view{})
