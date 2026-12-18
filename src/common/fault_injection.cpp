#include "aether/common/fault_injection.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <new>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <unordered_map>

namespace aether::common {
namespace {

constexpr uint64_t kMaxCount = std::numeric_limits<uint64_t>::max();
constexpr std::string_view kPartialDetail = "aether.fault.deferred_partial_io.v1";

constexpr uint64_t SaturatingAdd(uint64_t lhs, uint64_t rhs) noexcept {
  return rhs > kMaxCount - lhs ? kMaxCount : lhs + rhs;
}

void Increment(uint64_t& count) noexcept {
  if (count != kMaxCount) {
    ++count;
  }
}

void Increment(std::atomic<uint64_t>& count) noexcept {
  uint64_t observed = count.load(std::memory_order_relaxed);
  while (observed != kMaxCount) {
    if (count.compare_exchange_weak(observed, observed + 1U,
                                    std::memory_order_relaxed)) {
      return;
    }
  }
}

[[nodiscard]] Status LockFailure() noexcept {
  return Status::InternalError("Unable to synchronize fault injector state");
}

[[nodiscard]] bool ValidIdentity(std::string_view name) noexcept {
  if (name.empty() || name.find('\0') != std::string_view::npos) {
    return false;
  }
  const std::size_t star = name.find('*');
  return star == std::string_view::npos || star == name.size() - 1U;
}

[[nodiscard]] Status ValidateRule(const FaultRule& rule) noexcept {
  if (!ValidIdentity(rule.point_name)) {
    return Status::InvalidArgument("Fault point must be nonempty with at most one final '*'");
  }
  if (rule.action == FaultAction::kNone) {
    return Status::Ok();
  }
  if (rule.path_filter.find('\0') != std::string::npos) {
    return Status::InvalidArgument("Fault path filter contains a NUL byte");
  }
  if (!std::isfinite(rule.probability) || rule.probability < 0.0 ||
      rule.probability > 1.0) {
    return Status::InvalidArgument("Fault probability must be finite and in [0,1]");
  }
  if (!IsValidErrorCode(rule.error_code)) {
    return Status::InvalidArgument("Unknown fault error code");
  }
  switch (rule.action) {
    case FaultAction::kReturnError:
      if (rule.error_code == ErrorCode::kOk ||
          rule.error_code == ErrorCode::kSimulatedCrash) {
        return Status::InvalidArgument("An injected ordinary error cannot be OK or a crash");
      }
      break;
    case FaultAction::kSimulatedCrash:
      break;
    case FaultAction::kPartialIo:
      if (rule.partial_completion != FaultAction::kReturnError &&
          rule.partial_completion != FaultAction::kSimulatedCrash) {
        return Status::InvalidArgument("Partial I/O must complete with an error or a crash");
      }
      if (rule.partial_completion == FaultAction::kReturnError &&
          rule.error_code != ErrorCode::kIoError) {
        return Status::InvalidArgument("A deferred partial I/O failure requires kIoError");
      }
      break;
    case FaultAction::kCorruptBuffer:
      if (rule.corrupt_xor_mask == 0U) {
        return Status::InvalidArgument("Buffer corruption requires a nonzero XOR mask");
      }
      break;
    case FaultAction::kCustomCallback:
      if (!rule.callback) {
        return Status::InvalidArgument("Custom fault action requires a callable");
      }
      break;
    default:
      return Status::InvalidArgument("Unknown fault action");
  }
  return Status::Ok();
}

struct IdentityHash final {
  using is_transparent = void;

  [[nodiscard]] std::size_t operator()(std::string_view name) const noexcept {
    // Both map keys and borrowed lookups use exactly the same hash function.
    return std::hash<std::string_view>{}(name);
  }
};

// Frames on the invoking thread detect both direct recursion and A -> B -> A.
// Configuration and inspection never dispatch callbacks and need no frame.
class CallbackFrame final {
 public:
  explicit CallbackFrame(const FaultInjector* injector) noexcept
      : injector_(injector), previous_(top_) {
    top_ = this;
  }

  CallbackFrame(const CallbackFrame&) = delete;
  CallbackFrame& operator=(const CallbackFrame&) = delete;
  ~CallbackFrame() noexcept { top_ = previous_; }

  [[nodiscard]] static bool Contains(const FaultInjector* injector) noexcept {
    for (const auto* frame = top_; frame != nullptr; frame = frame->previous_) {
      if (frame->injector_ == injector) {
        return true;
      }
    }
    return false;
  }

 private:
  static inline thread_local const CallbackFrame* top_{nullptr};
  const FaultInjector* injector_;
  const CallbackFrame* previous_;
};

}  // namespace

namespace detail {

// Only this small diagnostic block, not the directory, callback or injector,
// is needed by an outstanding write. Every replacement gets fresh counters.
struct FaultOutcomes final {
  std::atomic<uint64_t> materialization_failures{0U};
  std::atomic<uint64_t> callback_invocations{0U};
  std::atomic<uint64_t> callback_failures{0U};
  std::atomic<uint64_t> partial_completions{0U};
  std::atomic<uint64_t> physical_failures{0U};
  std::atomic<uint64_t> abandoned_plans{0U};
  std::atomic<uint64_t> protocol_errors{0U};
  std::atomic<uint64_t> crashes_delivered{0U};

  void Observe(FaultRuleStats& result) const noexcept {
    result.materialization_failures = materialization_failures.load(std::memory_order_relaxed);
    result.callback_invocations = callback_invocations.load(std::memory_order_relaxed);
    result.callback_failures = callback_failures.load(std::memory_order_relaxed);
    result.partial_completions = partial_completions.load(std::memory_order_relaxed);
    result.physical_failures = physical_failures.load(std::memory_order_relaxed);
    result.abandoned_plans = abandoned_plans.load(std::memory_order_relaxed);
    result.protocol_errors = protocol_errors.load(std::memory_order_relaxed);
    result.crashes_delivered = crashes_delivered.load(std::memory_order_relaxed);
  }
};

}  // namespace detail

namespace {

struct RuleDefinition final {
  explicit RuleDefinition(FaultRule input)
      : rule(std::move(input)),
        prefix_length(rule.point_name.size() -
                      static_cast<std::size_t>(rule.point_name.back() == '*')),
        outcomes(std::make_shared<detail::FaultOutcomes>()) {}

  [[nodiscard]] bool IsWildcard() const noexcept {
    return prefix_length != rule.point_name.size();
  }

  [[nodiscard]] std::string_view Prefix() const noexcept {
    return std::string_view(rule.point_name.data(), prefix_length);
  }

  [[nodiscard]] bool MatchesPath(std::string_view path) const noexcept {
    return rule.path_filter.empty() ||
           path.find(rule.path_filter) != std::string_view::npos;
  }

  const FaultRule rule;
  const std::size_t prefix_length;
  const std::shared_ptr<detail::FaultOutcomes> outcomes;
};

using DefinitionPtr = std::shared_ptr<const RuleDefinition>;

bool Precedes(const RuleDefinition& lhs, const RuleDefinition& rhs) noexcept {
  if (lhs.prefix_length != rhs.prefix_length) {
    return lhs.prefix_length > rhs.prefix_length;
  }
  return lhs.rule.point_name < rhs.rule.point_name;
}

// Only read or modified under the owning injector's mutex. The remaining
// budgets, unlike the observation counters, never saturate or wrap.
struct RuntimeRule final {
  explicit RuntimeRule(const DefinitionPtr& owner) noexcept
      : definition(owner), remaining_skip(owner->rule.skip_count),
        remaining_triggers(owner->rule.max_triggers) {}

  [[nodiscard]] bool Exhausted() const noexcept {
    return definition->rule.max_triggers != 0U && remaining_triggers == 0U;
  }

  [[nodiscard]] bool Armed() const noexcept {
    return definition->rule.probability > 0.0 && !Exhausted();
  }

  [[nodiscard]] Status Applicable(FaultInterceptionKind kind,
                                   std::size_t byte_count) const noexcept {
    const auto& rule = definition->rule;
    if (rule.action == FaultAction::kPartialIo &&
        kind != FaultInterceptionKind::kWrite &&
        kind != FaultInterceptionKind::kBorrowedWrite) {
      return Status::NotSupported("Partial I/O requires a write interception");
    }
    if (rule.action == FaultAction::kCorruptBuffer) {
      if (kind != FaultInterceptionKind::kMutableBuffer &&
          kind != FaultInterceptionKind::kWrite) {
        return Status::NotSupported("Buffer corruption requires mutable or owned bytes");
      }
      if (rule.corrupt_byte_offset >= byte_count) {
        return Status::OutOfRange("Fault corruption offset lies outside the payload");
      }
    }
    return Status::Ok();
  }

  // Called once per qualifying observation. No draw is consumed before the
  // countdown or at either probability endpoint.
  [[nodiscard]] bool TryReserve(Prng& prng, uint64_t& draws) noexcept {
    Increment(hits);
    if (Exhausted()) {
      return false;
    }
    if (remaining_skip != 0U) {
      --remaining_skip;
      return false;
    }
    const FaultRule& rule = definition->rule;
    if (rule.probability < 1.0) {
      bool accepted = false;
      if (rule.probability > 0.0) {
        Increment(draws);
        accepted = prng.Bernoulli(rule.probability);
      }
      if (!accepted) {
        Increment(rejections);
        return false;
      }
    }
    Increment(triggers);
    if (rule.max_triggers != 0U) {
      --remaining_triggers;
    }
    return true;
  }

  [[nodiscard]] bool ValidBudgets() const noexcept {
    const FaultRule& rule = definition->rule;
    if (remaining_skip > rule.skip_count || remaining_triggers > rule.max_triggers ||
        (remaining_skip != 0U && (triggers != 0U || rejections != 0U)) ||
        (rule.max_triggers != 0U && triggers != rule.max_triggers - remaining_triggers) ||
        (rule.probability == 0.0 && triggers != 0U) ||
        (rule.probability == 1.0 && rejections != 0U)) {
      return false;
    }
    const uint64_t accounted = SaturatingAdd(rule.skip_count - remaining_skip,
                                             SaturatingAdd(triggers, rejections));
    // Once exhausted, subsequent passive hits need not belong to any of
    // the countdown, trigger or probability-rejection categories.
    return Exhausted() ? hits >= accounted : hits == accounted;
  }

  DefinitionPtr definition;
  uint64_t remaining_skip;
  uint64_t remaining_triggers;
  uint64_t hits{0U};
  uint64_t triggers{0U};
  uint64_t rejections{0U};
  uint64_t inapplicable{0U};
};

static_assert(std::is_nothrow_move_assignable_v<RuntimeRule>);

// Capture numbers and pin a definition without copying any callback or
// allocating strings under the decision lock. Detach only after unlocking.
struct RuleObservation final {
  explicit RuleObservation(const RuntimeRule& entry) noexcept
      : definition(entry.definition) {
    const auto& rule = definition->rule;
    stats.is_wildcard = definition->IsWildcard();
    stats.prefix_length = definition->prefix_length;
    stats.action = rule.action;
    stats.partial_completion = rule.action == FaultAction::kPartialIo
                                   ? rule.partial_completion : FaultAction::kNone;
    stats.error_code = rule.error_code;
    stats.probability = rule.probability;
    stats.partial_bytes_limit = rule.partial_bytes_limit;
    stats.corrupt_byte_offset = rule.corrupt_byte_offset;
    stats.corrupt_xor_mask = rule.corrupt_xor_mask;
    stats.skip_count = rule.skip_count;
    stats.remaining_skip = entry.remaining_skip;
    stats.max_triggers = rule.max_triggers;
    stats.remaining_triggers = entry.remaining_triggers;
    stats.unlimited = rule.max_triggers == 0U;
    stats.armed = entry.Armed();
    stats.exhausted = entry.Exhausted();
    stats.hit_count = entry.hits;
    stats.trigger_count = entry.triggers;
    stats.probability_rejections = entry.rejections;
    stats.inapplicable_count = entry.inapplicable;
    definition->outcomes->Observe(stats);
  }

  [[nodiscard]] FaultRuleStats Detach() && {
    stats.point_name = definition->rule.point_name;
    stats.path_filter = definition->rule.path_filter;
    return std::move(stats);
  }

  DefinitionPtr definition;
  FaultRuleStats stats;
};

}  // namespace

struct FaultInjector::Directory final {
  using Map = std::unordered_map<std::string, RuntimeRule, IdentityHash, std::equal_to<>>;

  [[nodiscard]] const RuntimeRule* Find(std::string_view identity) const noexcept {
    const auto it = entries.find(identity);
    return it == entries.end() ? nullptr : &it->second;
  }

  [[nodiscard]] RuntimeRule* Match(std::string_view point, std::string_view path) noexcept {
    const auto exact = entries.find(point);
    if (exact != entries.end() && exact->second.definition->MatchesPath(path)) {
      return &exact->second;
    }
    for (RuntimeRule* entry : prefixes) {
      const auto& definition = *entry->definition;
      if (point.starts_with(definition.Prefix()) && definition.MatchesPath(path)) {
        return entry;
      }
    }
    return nullptr;
  }

  // The caller keeps candidate and retired ownership outside the lock. A
  // failed emplace therefore cannot destroy a user callable in this section.
  [[nodiscard]] Status Publish(const DefinitionPtr& candidate, DefinitionPtr& retired) {
    const std::string& name = candidate->rule.point_name;
    const auto existing = entries.find(name);
    if (existing != entries.end()) {
      auto& slot = existing->second;
      if (slot.Armed()) {
        --armed;
      }
      retired = std::move(slot.definition);
      slot = RuntimeRule(candidate);
      armed += static_cast<std::size_t>(slot.Armed());
      // Identity is unchanged, so both prefix ordering and the address of
      // the mapped object remain valid for the replacement generation.
      return Status::Ok();
    }

    if (entries.size() == entries.max_size()) {
      return Status::OutOfRange("Fault rule directory is full");
    }
    const bool wildcard = candidate->IsWildcard();
    if (wildcard && prefixes.size() == prefixes.capacity()) {
      const std::size_t size = prefixes.size();
      if (size == prefixes.max_size()) {
        return Status::OutOfRange("Fault prefix directory is full");
      }
      const std::size_t growth = std::min(prefixes.max_size() - size,
                                          std::max<std::size_t>(size, 4U));
      prefixes.reserve(size + growth);
    }

    const auto [position, inserted] = entries.try_emplace(name, candidate);
    if (!inserted) [[unlikely]] {
      return Status::InternalError("Fault rule identity changed during publication");
    }
    auto* slot = &position->second;
    if (wildcard) {
      // No allocations after map insertion. Only node pointers are indexed;
      // unlike map iterators they survive any later unordered_map rehash.
      const auto where = std::lower_bound(
          prefixes.begin(), prefixes.end(), *candidate,
          [](const RuntimeRule* lhs, const RuleDefinition& rhs) noexcept {
            return Precedes(*lhs->definition, rhs);
          });
      prefixes.insert(where, slot);
    }
    armed += static_cast<std::size_t>(slot->Armed());
    return Status::Ok();
  }

  [[nodiscard]] Status Extract(std::string_view identity, Map::node_type& retired) noexcept {
    const auto it = entries.find(identity);
    if (it == entries.end()) {
      return Status::Ok();
    }
    RuntimeRule& slot = it->second;
    if (slot.definition->IsWildcard()) {
      const auto index = std::find(prefixes.begin(), prefixes.end(), &slot);
      if (index == prefixes.end()) [[unlikely]] {
        return Status::InternalError("Fault wildcard is missing its prefix index");
      }
      prefixes.erase(index);
    }
    if (slot.Armed()) {
      --armed;
    }
    retired = entries.extract(it);
    return Status::Ok();
  }

  [[nodiscard]] Status Validate() const noexcept {
    std::size_t observed_armed = 0U;
    std::size_t observed_prefixes = 0U;
    for (const auto& [identity, slot] : entries) {
      if (!slot.definition || !slot.definition->outcomes) {
        return Status::InternalError("Fault rule lacks definition or outcome ownership");
      }
      const auto& definition = *slot.definition;
      const auto& rule = definition.rule;
      if (identity != rule.point_name || rule.action == FaultAction::kNone ||
          !ValidateRule(rule).ok()) {
        return Status::InternalError("Invalid published fault rule");
      }
      const bool wildcard = identity.back() == '*';
      if (definition.prefix_length != identity.size() - static_cast<std::size_t>(wildcard) ||
          !slot.ValidBudgets()) {
        return Status::InternalError("Fault pattern or runtime budget mismatch");
      }
      observed_armed += static_cast<std::size_t>(slot.Armed());
      if (wildcard) {
        ++observed_prefixes;
        if (std::count(prefixes.begin(), prefixes.end(), &slot) != 1) {
          return Status::InternalError("Missing or duplicate fault prefix reference");
        }
      }
    }
    if (observed_armed != armed || observed_prefixes != prefixes.size()) {
      return Status::InternalError("Fault directory membership count mismatch");
    }
    // Every indexed pointer has now been matched to a live, distinct node.
    for (std::size_t i = 1U; i < prefixes.size(); ++i) {
      if (!Precedes(*prefixes[i - 1U]->definition, *prefixes[i]->definition)) {
        return Status::InternalError("Fault prefix precedence is inconsistent");
      }
    }
    return Status::Ok();
  }

  Map entries;
  std::vector<RuntimeRule*> prefixes;
  std::size_t armed{0U};
};

struct FaultInjector::Decision final {
  DefinitionPtr definition;
  FaultContext context{};

  [[nodiscard]] Status PreparationFailure(Status failure) const noexcept {
    Increment(definition->outcomes->materialization_failures);
    return failure;
  }
};

struct SimulatedCrashException::Payload final {
  std::string point;
  std::string description;
  Status status;
};

SimulatedCrashException::SimulatedCrashException(
    std::shared_ptr<const Payload> payload) noexcept : payload_(std::move(payload)) {}

const char* SimulatedCrashException::what() const noexcept {
  return payload_->description.c_str();
}

std::string_view SimulatedCrashException::fault_point_name() const noexcept {
  return payload_->point;
}

const Status& SimulatedCrashException::status() const noexcept {
  return payload_->status;
}

FaultInjector::FaultInjector() noexcept : FaultInjector(Prng::kDefaultSeed) {}

FaultInjector::FaultInjector(uint64_t seed) noexcept : seed_(seed), prng_(seed) {}

FaultInjector::~FaultInjector() noexcept {
  // External callers have quiesced. Keep the mutex and diagnostics alive
  // while final callback captures are destroyed, but forbid republication.
  shutting_down_ = true;
  enabled_.store(false, std::memory_order_release);
  directory_.reset();
}

FaultInjector& FaultInjector::Global() noexcept {
  static FaultInjector injector;
  return injector;
}

std::unique_lock<std::mutex> FaultInjector::Acquire(bool configuring) const noexcept {
  try {
    return std::unique_lock<std::mutex>(mutex_);
  } catch (const std::system_error&) {
    Increment(synchronization_failures_);
    if (configuring) {
      configuration_lock_error_.store(true, std::memory_order_release);
    }
    return {};
  }
}

Status FaultInjector::FinishConfigurationLocked(Status outcome) noexcept {
  last_configuration_ = outcome;
  configuration_lock_error_.store(false, std::memory_order_release);
  return outcome;
}

Status FaultInjector::ConfigurationFailure(Status failure) noexcept {
  auto lock = Acquire(true);
  if (!lock) {
    return LockFailure();
  }
  return FinishConfigurationLocked(std::move(failure));
}

Status FaultInjector::LastConfigurationStatus() const noexcept {
  auto lock = Acquire();
  if (!lock || configuration_lock_error_.load(std::memory_order_acquire)) {
    return LockFailure();
  }
  return last_configuration_;
}

template <typename Rule>
Status FaultInjector::Install(Rule&& rule) {
  if (rule.action == FaultAction::kNone) {
    return TryRemoveRule(rule.point_name);
  }
  Status validation = ValidateRule(rule);
  if (!validation.ok()) {
    return ConfigurationFailure(std::move(validation));
  }

  try {
    // Copying a std::function can run application code. All owning locals
    // precede the lock so their final releases, including rollback, run last.
    auto candidate = std::make_shared<const RuleDefinition>(std::forward<Rule>(rule));
    DefinitionPtr retired;
    std::unique_ptr<Directory> initial;
    auto lock = Acquire(true);
    if (!lock) {
      return LockFailure();
    }
    if (shutting_down_) {
      return FinishConfigurationLocked(Status::Cancelled("Fault injector is shutting down"));
    }
    if (!directory_) {
      initial = std::make_unique<Directory>();
    }
    Directory& target = initial ? *initial : *directory_;
    Status result = target.Publish(candidate, retired);
    if (result.ok()) {
      if (initial) {
        directory_ = std::move(initial);
      }
      enabled_.store(true, std::memory_order_release);
    }
    return FinishConfigurationLocked(std::move(result));
  } catch (const SimulatedCrashException&) {
    throw;
  } catch (const std::bad_alloc&) {
    return ConfigurationFailure(Status::OutOfMemory("Unable to allocate fault rule"));
  } catch (const std::length_error&) {
    return ConfigurationFailure(Status::OutOfRange("Fault rule exceeds container capacity"));
  } catch (...) {
    return ConfigurationFailure(Status::InternalError("Fault rule capture construction failed"));
  }
}

Status FaultInjector::TrySetRule(const FaultRule& rule) {
  return Install(rule);
}

Status FaultInjector::TrySetRule(FaultRule&& rule) {
  return Install(std::move(rule));
}

Status FaultInjector::Configure(std::string_view point, std::string_view filter,
                                FaultAction action, uint64_t skip, uint64_t maximum,
                                ErrorCode code, std::size_t limit, FaultAction completion) {
  try {
    FaultRule rule;
    rule.point_name.assign(point);
    rule.path_filter.assign(filter);
    rule.action = action;
    rule.error_code = code;
    rule.skip_count = skip;
    rule.max_triggers = maximum;
    rule.partial_bytes_limit = limit;
    rule.partial_completion = completion;
    return TrySetRule(std::move(rule));
  } catch (const std::bad_alloc&) {
    return ConfigurationFailure(Status::OutOfMemory("Unable to own fault configuration"));
  } catch (const std::length_error&) {
    return ConfigurationFailure(Status::OutOfRange("Fault configuration string too long"));
  }
}

Status FaultInjector::TryEnableErrorAfter(std::string_view point_name,
                                          uint64_t skip_count, ErrorCode code,
                                          uint64_t max_triggers,
                                          std::string_view path_filter) {
  return Configure(point_name, path_filter, FaultAction::kReturnError, skip_count,
                   max_triggers, code, 0U, FaultAction::kNone);
}

Status FaultInjector::TryEnableCrashAfter(std::string_view point_name,
                                          uint64_t skip_count,
                                          std::string_view path_filter) {
  return Configure(point_name, path_filter, FaultAction::kSimulatedCrash, skip_count,
                   1U, ErrorCode::kSimulatedCrash, 0U, FaultAction::kNone);
}

Status FaultInjector::TryEnableTornWrite(std::string_view point_name,
                                         uint64_t skip_count, std::size_t torn_bytes,
                                         bool throw_crash, std::string_view path_filter) {
  return Configure(point_name, path_filter, FaultAction::kPartialIo, skip_count,
                   1U, ErrorCode::kIoError, torn_bytes,
                   throw_crash ? FaultAction::kSimulatedCrash : FaultAction::kReturnError);
}

Status FaultInjector::TryRemoveRule(std::string_view point_name) noexcept {
  if (!ValidIdentity(point_name)) {
    return ConfigurationFailure(Status::InvalidArgument("Invalid fault rule identity"));
  }
  Directory::Map::node_type retired;
  std::unique_ptr<Directory> empty;
  auto lock = Acquire(true);
  if (!lock) {
    return LockFailure();
  }
  if (!directory_) {
    return FinishConfigurationLocked(Status::Ok());
  }
  Status outcome = directory_->Extract(point_name, retired);
  if (outcome.ok() && directory_->entries.empty()) {
    empty = std::move(directory_);
    enabled_.store(false, std::memory_order_release);
  }
  return FinishConfigurationLocked(std::move(outcome));
}

void FaultInjector::ClearAll() noexcept {
  std::unique_ptr<Directory> retired;
  auto lock = Acquire(true);
  if (!lock) {
    return;
  }
  retired = std::move(directory_);
  draws_ = 0U;
  prng_.Reseed(seed_);
  synchronization_failures_.store(0U, std::memory_order_relaxed);
  (void)FinishConfigurationLocked(Status::Ok());
  enabled_.store(false, std::memory_order_release);
  // The lock is destroyed first. Destruction of even a very large directory
  // cannot hold up a new configuration or deadlock a reentrant capture.
}

void FaultInjector::SetSeed(uint64_t seed) noexcept {
  auto lock = Acquire(true);
  if (!lock) {
    return;
  }
  seed_ = seed;
  prng_.Reseed(seed);
  draws_ = 0U;
  (void)FinishConfigurationLocked(Status::Ok());
}

Result<FaultInjector::Decision> FaultInjector::Reserve(
    std::string_view point, std::string_view path, FaultInterceptionKind kind,
    std::size_t bytes) noexcept {
  if (point.empty() || point.find('*') != std::string_view::npos ||
      point.find('\0') != std::string_view::npos ||
      path.find('\0') != std::string_view::npos) [[unlikely]] {
    return Status::InvalidArgument("Invalid concrete fault point or target path");
  }
  if (CallbackFrame::Contains(this)) [[unlikely]] {
    return Status::Busy("Recursive interception through an active fault callback");
  }

  auto lock = Acquire();
  if (!lock) {
    return LockFailure();
  }
  // A concurrent clear can withdraw the directory between the initial
  // acquire-load and this critical section. Never dereference a cached node.
  if (!directory_) {
    return Decision{};
  }
  RuntimeRule* slot = directory_->Match(point, path);
  if (slot == nullptr) {
    return Decision{};
  }

  // Exhausted rules still own their observations and shadow broader rules,
  // but no longer need a mutable buffer or a particular physical operation.
  if (!slot->Exhausted()) {
    Status applicable = slot->Applicable(kind, bytes);
    if (!applicable.ok()) {
      Increment(slot->inapplicable);
      return applicable;
    }
  }
  if (!slot->TryReserve(prng_, draws_)) {
    return Decision{};
  }
  if (slot->Exhausted()) {
    --directory_->armed;
  }
  // No allocation or callable copy after committing the trigger. All action
  // materialization and all external behavior happen after leaving Reserve.
  return Decision{slot->definition,
                  FaultContext{point, slot->definition->rule.point_name, path, kind,
                               slot->hits, slot->triggers, bytes}};
}

Result<SimulatedCrashException> FaultInjector::PrepareCrash(
    const Decision& decision) noexcept {
  try {
    auto payload = std::make_shared<SimulatedCrashException::Payload>();
    payload->point.assign(decision.context.point_name);
    payload->description.assign("Simulated crash at ");
    payload->description.append(payload->point);
    if (decision.definition->IsWildcard()) {
      payload->description.append(" (matched ");
      payload->description.append(decision.context.matched_pattern);
      payload->description.push_back(')');
    }
    payload->status = Status::SimulatedCrash(payload->description);
    // Status construction itself can fall back to the static OOM state.
    // Never turn such a resource failure into apparent crash evidence.
    if (payload->status.code() != ErrorCode::kSimulatedCrash) [[unlikely]] {
      return decision.PreparationFailure(
          Status::OutOfMemory("Unable to materialize simulated crash status"));
    }
    return SimulatedCrashException(std::move(payload));
  } catch (const std::bad_alloc&) {
    return decision.PreparationFailure(
        Status::OutOfMemory("Unable to own simulated crash payload"));
  } catch (const std::length_error&) {
    return decision.PreparationFailure(
        Status::OutOfRange("Simulated crash description exceeds string capacity"));
  }
}

Status FaultInjector::PrepareError(const Decision& decision, bool borrowed_partial) noexcept {
  const auto& rule = decision.definition->rule;
  Status outcome = Status(rule.error_code, rule.error_message)
                       .WithContext(decision.context.point_name);
  if (borrowed_partial) {
    outcome = std::move(outcome).WithDetail(kPartialDetail);
  }
  if (outcome.code() != rule.error_code ||
      (borrowed_partial && !IsDeferredWriteError(outcome))) [[unlikely]] {
    return decision.PreparationFailure(
        Status::OutOfMemory("Unable to materialize injected error metadata"));
  }
  return outcome;
}

bool FaultInjector::IsDeferredWriteError(const Status& status) noexcept {
  return status.code() == ErrorCode::kIoError && status.detail() == kPartialDetail;
}

Status FaultInjector::InvokeCallback(Decision& decision) {
  CallbackFrame frame(this);
  // Release the pin before popping the frame, including when the callback
  // cleared its own registration and this is its last owning reference.
  auto definition = std::move(decision.definition);
  auto& outcomes = *definition->outcomes;
  Increment(outcomes.callback_invocations);
  Status outcome;
  try {
    outcome = definition->rule.callback(decision.context);
    if (outcome.code() == ErrorCode::kSimulatedCrash || IsDeferredWriteError(outcome)) {
      outcome = Status::InvalidArgument("Fault callback returned a reserved outcome");
    }
  } catch (const SimulatedCrashException&) {
    Increment(outcomes.callback_failures);
    throw;
  } catch (const std::bad_alloc&) {
    outcome = Status::OutOfMemory("Fault callback allocation failed");
  } catch (const std::length_error&) {
    outcome = Status::OutOfRange("Fault callback exceeded container capacity");
  } catch (...) {
    outcome = Status::InternalError("Unexpected exception from fault callback");
  }
  if (!outcome.ok()) {
    Increment(outcomes.callback_failures);
  }
  return outcome;
}

Result<FaultInjector::Decision> FaultInjector::Decide(
    std::string_view point, std::string_view path, FaultInterceptionKind kind,
    std::size_t bytes) {
  AETHER_ASSIGN_OR_RETURN(auto decision, Reserve(point, path, kind, bytes));
  if (!decision.definition) {
    return decision;
  }
  switch (decision.definition->rule.action) {
    case FaultAction::kReturnError:
      return PrepareError(decision, false);
    case FaultAction::kSimulatedCrash: {
      AETHER_ASSIGN_OR_RETURN(auto crash, PrepareCrash(decision));
      Increment(decision.definition->outcomes->crashes_delivered);
      throw crash;
    }
    case FaultAction::kCustomCallback:
      AETHER_RETURN_IF_ERROR(InvokeCallback(decision));
      return Decision{};
    case FaultAction::kPartialIo:
    case FaultAction::kCorruptBuffer:
      return decision;
    case FaultAction::kNone:
      break;
  }
  return Status::InternalError("Invalid fault action reached dispatch");
}

Status FaultInjector::CheckActive(std::string_view point, std::string_view path) {
  return Decide(point, path, FaultInterceptionKind::kCheck, 0U).status();
}

Status FaultInjector::InterceptBufferActive(std::string_view point,
                                            std::string_view path,
                                            std::span<uint8_t> buffer) {
  AETHER_ASSIGN_OR_RETURN(auto decision,
                          Decide(point, path, FaultInterceptionKind::kMutableBuffer,
                                 buffer.size()));
  if (decision.definition) {
    // Applicability validated this exact span before reserving the trigger.
    const FaultRule& rule = decision.definition->rule;
    buffer[rule.corrupt_byte_offset] ^= rule.corrupt_xor_mask;
  }
  return Status::Ok();
}

Result<WriteFaultPlan> FaultInjector::PrepareWriteActive(
    std::string_view point, std::string_view path, Slice payload) {
  AETHER_ASSIGN_OR_RETURN(auto decision,
                          Decide(point, path, FaultInterceptionKind::kWrite, payload.size()));
  WriteFaultPlan plan(payload);
  if (!decision.definition) {
    return plan;
  }

  const FaultRule& rule = decision.definition->rule;
  if (rule.action == FaultAction::kPartialIo) {
    plan.selected_size_ = std::min(payload.size(), rule.partial_bytes_limit);
    plan.borrowed_.RemoveSuffix(payload.size() - plan.selected_size_);
    plan.completion_ = rule.partial_completion;
    if (rule.partial_completion == FaultAction::kSimulatedCrash) {
      AETHER_ASSIGN_OR_RETURN(auto crash, PrepareCrash(decision));
      plan.crash_.emplace(std::move(crash));
    } else {
      plan.deferred_error_ = PrepareError(decision, false);
      if (plan.deferred_error_.code() != ErrorCode::kIoError) [[unlikely]] {
        return std::move(plan.deferred_error_);
      }
    }
  } else {
    // Stage only when the selected operation actually needs corruption.
    // ByteBuffer may use inline storage; never cache a Slice into staged_.
    Status copied = plan.staged_.TryAppend(payload);
    if (!copied.ok()) {
      return decision.PreparationFailure(std::move(copied));
    }
    plan.staged_[rule.corrupt_byte_offset] ^= rule.corrupt_xor_mask;
    plan.borrowed_.Clear();
  }
  // Attach completion accounting only once physical authorization is ready.
  plan.action_ = rule.action;
  plan.outcomes_ = decision.definition->outcomes;
  return plan;
}

Status FaultInjector::InterceptWriteActive(std::string_view point,
                                           std::string_view path, Slice& payload,
                                           bool& crash_after_partial) {
  AETHER_ASSIGN_OR_RETURN(auto decision,
                          Decide(point, path, FaultInterceptionKind::kBorrowedWrite,
                                 payload.size()));
  if (!decision.definition) {
    return Status::Ok();
  }
  const FaultRule& rule = decision.definition->rule;
  Status outcome;
  const bool crash = rule.partial_completion == FaultAction::kSimulatedCrash;
  if (!crash) {
    outcome = PrepareError(decision, true);
    if (!IsDeferredWriteError(outcome)) [[unlikely]] {
      return outcome;
    }
  }
  // Commit the output pair only after the deferred classification is certain.
  const std::size_t selected = std::min(payload.size(), rule.partial_bytes_limit);
  payload.RemoveSuffix(payload.size() - selected);
  crash_after_partial = crash;
  return outcome;
}

WriteFaultPlan::WriteFaultPlan(WriteFaultPlan&& other) noexcept
    : state_(std::exchange(other.state_, State::kInert)),
      action_(std::exchange(other.action_, FaultAction::kNone)),
      completion_(std::exchange(other.completion_, FaultAction::kNone)),
      original_size_(std::exchange(other.original_size_, 0U)),
      selected_size_(std::exchange(other.selected_size_, 0U)),
      borrowed_(std::exchange(other.borrowed_, Slice{})),
      staged_(std::move(other.staged_)),
      deferred_error_(std::move(other.deferred_error_)),
      crash_(std::move(other.crash_)),
      outcomes_(std::move(other.outcomes_)) {
  other.crash_.reset();
}

WriteFaultPlan::~WriteFaultPlan() noexcept {
  if (ready() && outcomes_) {
    Increment(outcomes_->abandoned_plans);
  }
}

Status WriteFaultPlan::Complete(std::size_t bytes_transferred, Status physical_status) {
  if (!ready()) [[unlikely]] {
    if (outcomes_) {
      Increment(outcomes_->protocol_errors);
    }
    return Status::InvalidArgument("Write plan is inert or already completed");
  }

  // Every attempt is terminal, including failed physical I/O and a throw.
  // Never consult the injector again: its rule may no longer exist.
  state_ = State::kConsumed;
  borrowed_.Clear();
  if (bytes_transferred > selected_size_) [[unlikely]] {
    if (outcomes_) {
      Increment(outcomes_->protocol_errors);
    }
    return Status::InternalError("Physical write exceeded the authorized prefix");
  }
  if (!physical_status.ok() || bytes_transferred != selected_size_) {
    if (outcomes_) {
      Increment(outcomes_->physical_failures);
    }
    if (!physical_status.ok()) {
      return physical_status;
    }
    return Status::IoError("Physical write stopped before the authorized prefix completed");
  }

  if (action_ != FaultAction::kPartialIo) {
    return Status::Ok();
  }
  Increment(outcomes_->partial_completions);
  if (completion_ == FaultAction::kSimulatedCrash) {
    Increment(outcomes_->crashes_delivered);
    throw *crash_;
  }
  return std::move(deferred_error_);
}

static_assert(std::is_nothrow_move_constructible_v<WriteFaultPlan>);
static_assert(!std::is_copy_constructible_v<WriteFaultPlan>);
static_assert(std::is_nothrow_copy_constructible_v<SimulatedCrashException>);

bool FaultInjector::HasArmedRules() const noexcept {
  auto lock = Acquire();
  return lock && directory_ && directory_->armed != 0U;
}

std::size_t FaultInjector::RuleCount() const noexcept {
  auto lock = Acquire();
  return lock && directory_ ? directory_->entries.size() : 0U;
}

uint64_t FaultInjector::HitCount(std::string_view point_name) const noexcept {
  auto lock = Acquire();
  const auto* entry = lock && directory_ ? directory_->Find(point_name) : nullptr;
  return entry != nullptr ? entry->hits : 0U;
}

uint64_t FaultInjector::TriggerCount(std::string_view point_name) const noexcept {
  auto lock = Acquire();
  const auto* entry = lock && directory_ ? directory_->Find(point_name) : nullptr;
  return entry != nullptr ? entry->triggers : 0U;
}

FaultInjectorStats FaultInjector::GetStats() const noexcept {
  FaultInjectorStats result;
  auto lock = Acquire();
  result.synchronization_failures = synchronization_failures_.load(std::memory_order_relaxed);
  result.enabled = IsEnabled();
  if (!lock) {
    result.last_configuration_status = LockFailure();
    return result;
  }
  result.seed = seed_;
  result.prng_state = prng_.State();
  result.probability_draws = draws_;
  if (directory_) {
    result.rule_count = directory_->entries.size();
    result.armed_rule_count = directory_->armed;
    result.wildcard_rule_count = directory_->prefixes.size();
  }
  if (configuration_lock_error_.load(std::memory_order_acquire)) {
    result.last_configuration_status = LockFailure();
  } else {
    result.last_configuration_status = last_configuration_;
  }
  return result;
}

Result<FaultRuleStats> FaultInjector::GetRuleStats(std::string_view point_name) const noexcept {
  try {
    std::optional<RuleObservation> captured;
    {
      auto lock = Acquire();
      if (!lock) {
        return LockFailure();
      }
      const auto* entry = directory_ ? directory_->Find(point_name) : nullptr;
      if (entry == nullptr) {
        return Status::NotFound("Fault rule is not installed");
      }
      captured.emplace(*entry);
    }
    return std::move(*captured).Detach();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to copy fault rule statistics");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Fault rule metadata exceeds string capacity");
  }
}

Result<std::vector<FaultRuleStats>> FaultInjector::TrySnapshotRules() const noexcept {
  try {
    std::vector<RuleObservation> captured;
    for (;;) {
      std::size_t count;
      {
        auto lock = Acquire();
        if (!lock) {
          return LockFailure();
        }
        if (!directory_) {
          return std::vector<FaultRuleStats>{};
        }
        count = directory_->entries.size();
        if (captured.capacity() >= count) {
          for (const auto& item : directory_->entries) {
            captured.emplace_back(item.second);
          }
          break;
        }
      }
      // Reserve outside the lock. Concurrent registrations may increase the
      // required size between attempts, so grow geometrically on retries.
      if (count > captured.max_size()) {
        return Status::OutOfRange("Too many fault rules to snapshot");
      }
      const std::size_t growth =
          std::min(captured.capacity(), captured.max_size() - captured.capacity());
      captured.reserve(std::max(count, captured.capacity() + growth));
    }

    std::vector<FaultRuleStats> result;
    result.reserve(captured.size());
    for (auto& observation : captured) {
      result.push_back(std::move(observation).Detach());
    }
    std::sort(result.begin(), result.end(),
              [](const FaultRuleStats& lhs, const FaultRuleStats& rhs) noexcept {
                return lhs.point_name < rhs.point_name;
              });
    return result;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate fault rule snapshot");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Fault rule snapshot exceeds container capacity");
  }
}

std::vector<FaultRuleStats> FaultInjector::SnapshotRules() const {
  auto snapshot = TrySnapshotRules();
  if (snapshot.ok()) {
    return std::move(snapshot).value();
  }
  const Status& error = snapshot.status();
  if (error.IsOutOfMemory()) {
    throw std::bad_alloc();
  }
  if (error.IsOutOfRange()) {
    throw std::length_error(error.ToString());
  }
  throw std::runtime_error(error.ToString());
}

Status FaultInjector::ValidateInvariants() const noexcept {
  auto lock = Acquire();
  if (!lock) {
    return LockFailure();
  }
  if (IsEnabled() != static_cast<bool>(directory_) ||
      (directory_ && directory_->entries.empty())) {
    return Status::InternalError("Fault injector gate disagrees with installed rules");
  }
  const auto [first, second] = prng_.State();
  if ((first | second) == 0U) {
    return Status::InternalError("Fault injector random stream has a zero state");
  }
  return directory_ ? directory_->Validate() : Status::Ok();
}

}  // namespace aether::common
