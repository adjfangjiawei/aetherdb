#include "aether/common/status.h"

#include <array>
#include <cerrno>
#include <cstring>
#include <new>
#include <ostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace aether::common {

namespace {

struct ErrorCodeDescriptor {
  ErrorCode code;
  std::string_view name;
  std::string_view sql_state;
};

constexpr std::array<ErrorCodeDescriptor, kErrorCodeCount> kErrorDescriptors{{
    {ErrorCode::kOk, "OK", "00000"},
    {ErrorCode::kIoError, "IO_ERROR", "58030"},
    {ErrorCode::kCorruption, "CORRUPTION", "XX001"},
    {ErrorCode::kChecksumMismatch, "CHECKSUM_MISMATCH", "XX001"},
    {ErrorCode::kOutOfMemory, "OUT_OF_MEMORY", "53200"},
    {ErrorCode::kNotFound, "NOT_FOUND", "02000"},
    {ErrorCode::kAlreadyExists, "ALREADY_EXISTS", "42710"},
    {ErrorCode::kInvalidArgument, "INVALID_ARGUMENT", "22023"},
    {ErrorCode::kOutOfRange, "OUT_OF_RANGE", "22003"},
    {ErrorCode::kNotSupported, "NOT_SUPPORTED", "0A000"},
    {ErrorCode::kBusy, "BUSY", "55P03"},
    {ErrorCode::kTimedOut, "TIMED_OUT", "57014"},
    {ErrorCode::kAborted, "ABORTED", "40000"},
    {ErrorCode::kCancelled, "CANCELLED", "57014"},
    {ErrorCode::kEndOfFile, "END_OF_FILE", "08006"},
    {ErrorCode::kSyntaxError, "SYNTAX_ERROR", "42601"},
    {ErrorCode::kSemanticError, "SEMANTIC_ERROR", "42000"},
    {ErrorCode::kTypeMismatch, "TYPE_MISMATCH", "42804"},
    {ErrorCode::kDivisionByZero, "DIVISION_BY_ZERO", "22012"},
    {ErrorCode::kNumericOverflow, "NUMERIC_OVERFLOW", "22003"},
    {ErrorCode::kConstraintViolation, "CONSTRAINT_VIOLATION", "23000"},
    {ErrorCode::kUniqueViolation, "UNIQUE_VIOLATION", "23505"},
    {ErrorCode::kForeignKeyViolation, "FOREIGN_KEY_VIOLATION", "23503"},
    {ErrorCode::kNotNullViolation, "NOT_NULL_VIOLATION", "23502"},
    {ErrorCode::kCheckViolation, "CHECK_VIOLATION", "23514"},
    {ErrorCode::kDeadlockDetected, "DEADLOCK_DETECTED", "40P01"},
    {ErrorCode::kSerializationFailure, "SERIALIZATION_FAILURE", "40001"},
    {ErrorCode::kLockTimeout, "LOCK_TIMEOUT", "55P03"},
    {ErrorCode::kTxnAborted, "TXN_ABORTED", "25P02"},
    {ErrorCode::kRaftNotLeader, "RAFT_NOT_LEADER", "25006"},
    {ErrorCode::kRaftStepDown, "RAFT_STEP_DOWN", "40001"},
    {ErrorCode::kRaftSnapshotInProgress, "RAFT_SNAPSHOT_IN_PROGRESS", "55000"},
    {ErrorCode::kProtocolError, "PROTOCOL_ERROR", "08P01"},
    {ErrorCode::kSimulatedCrash, "SIMULATED_CRASH", "57P01"},
    {ErrorCode::kInternalError, "INTERNAL_ERROR", "XX000"},
}};

constexpr bool ValidateDescriptorTable() noexcept {
  for (std::size_t i = 0; i < kErrorDescriptors.size(); ++i) {
    if (static_cast<std::size_t>(kErrorDescriptors[i].code) != i) {
      return false;
    }
    if (kErrorDescriptors[i].name.empty()) {
      return false;
    }
    if (kErrorDescriptors[i].sql_state.size() != 5U) {
      return false;
    }
  }
  return true;
}

static_assert(
    ValidateDescriptorTable(),
    "kErrorDescriptors must match ErrorCode ordinals and 5-char SQLSTATEs");

constexpr std::string_view kUnknownErrorName = "UNKNOWN_ERROR";
constexpr std::string_view kInternalSqlState = "XX000";
constexpr std::string_view kLeaderDetailPrefix = "LEADER=";

[[maybe_unused]] std::string ResolveStrerrorR(const char* msg,
                                              const char* /*buf*/,
                                              int err_num) {
  if (msg != nullptr && msg[0] != '\0') {
    return std::string(msg);
  }
  return "Unknown errno " + std::to_string(err_num);
}

[[maybe_unused]] std::string ResolveStrerrorR(int rc, const char* buf,
                                              int err_num) {
  if (rc == 0 && buf != nullptr && buf[0] != '\0') {
    return std::string(buf);
  }
  return "Unknown errno " + std::to_string(err_num);
}

void AppendUint32(std::string& out, uint32_t value) {
  char digits[16];
  std::size_t len = 0;
  do {
    digits[len++] = static_cast<char>('0' + (value % 10U));
    value /= 10U;
  } while (value != 0U);
  for (std::size_t i = len; i > 0U; --i) {
    out.push_back(digits[i - 1U]);
  }
}

}  // namespace

struct Status::ErrorState {
  ErrorCode code{ErrorCode::kInternalError};
  uint32_t sql_line{0};
  uint32_t sql_column{0};
  uint32_t sql_offset{0};
  uint32_t dropped_context_frames{0};
  SourceLocationInfo origin{};
  std::string message{};
  std::string detail{};
  std::vector<StatusContextFrame> context_chain{};
};

std::string_view ErrorCodeName(ErrorCode code) noexcept {
  const auto idx = static_cast<std::size_t>(code);
  if (idx >= kErrorDescriptors.size()) [[unlikely]] {
    return kUnknownErrorName;
  }
  return kErrorDescriptors[idx].name;
}

std::string_view ErrorCodeToSqlState(ErrorCode code) noexcept {
  const auto idx = static_cast<std::size_t>(code);
  if (idx >= kErrorDescriptors.size()) [[unlikely]] {
    return kInternalSqlState;
  }
  return kErrorDescriptors[idx].sql_state;
}

std::string_view SqlStateClass(ErrorCode code) noexcept {
  return ErrorCodeToSqlState(code).substr(0U, 2U);
}

ErrorCode ErrnoToErrorCode(int err_num) noexcept {
  switch (err_num) {
    case 0:
      return ErrorCode::kOk;
    case ENOENT:
      return ErrorCode::kNotFound;
    case EEXIST:
      return ErrorCode::kAlreadyExists;
    case ENOMEM:
      return ErrorCode::kOutOfMemory;
    case EAGAIN:
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case EBUSY:
    case ETXTBSY:
      return ErrorCode::kBusy;
    case ETIMEDOUT:
      return ErrorCode::kTimedOut;
    case EINTR:
#if defined(ECANCELED)
    case ECANCELED:
#endif
      return ErrorCode::kCancelled;
    case EINVAL:
    case EDOM:
    case ENAMETOOLONG:
    case EFAULT:
    case EISDIR:
    case ENOTDIR:
    case ENOTEMPTY:
      return ErrorCode::kInvalidArgument;
    case ERANGE:
    case EOVERFLOW:
    case EFBIG:
      return ErrorCode::kOutOfRange;
    case ENOSYS:
    case ENOTSUP:
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
    case EOPNOTSUPP:
#endif
      return ErrorCode::kNotSupported;
    case EDEADLK:
      return ErrorCode::kDeadlockDetected;
    default:
      return ErrorCode::kIoError;
  }
}

std::string ErrnoMessage(int err_num) {
  char buf[256];
  buf[0] = '\0';
  return ResolveStrerrorR(::strerror_r(err_num, buf, sizeof(buf)), buf,
                          err_num);
}

// Immortal SSO-resident OOM fallback state (13-byte message fits inline SSO
// with zero dynamic memory allocation) so Status never throws std::bad_alloc.
Status::ErrorState* Status::StaticOomState() noexcept {
  alignas(Status::ErrorState) static unsigned char
      storage[sizeof(Status::ErrorState)];
  static Status::ErrorState* const instance =
      ::new (storage) Status::ErrorState{
          ErrorCode::kOutOfMemory,
          0U,
          0U,
          0U,
          0U,
          SourceLocationInfo{},
          std::string("Out of memory"),
          std::string(),
          {}};
  return instance;
}

bool Status::IsStaticState(const ErrorState* state) noexcept {
  return state == StaticOomState();
}

Status::ErrorState* Status::CloneState(const ErrorState* src) noexcept {
  if (src == nullptr) {
    return nullptr;
  }
  if (IsStaticState(src)) {
    return StaticOomState();
  }
  try {
    auto* copy = new (std::nothrow) ErrorState(*src);
    return (copy != nullptr) ? copy : StaticOomState();
  } catch (...) {
    return StaticOomState();
  }
}

void Status::DestroyState(ErrorState* state) noexcept {
  if (state == nullptr || IsStaticState(state)) {
    return;
  }
  delete state;
}

Status::ErrorState* Status::EnsureMutableState() noexcept {
  if (state_ == nullptr) {
    return nullptr;
  }
  if (!IsStaticState(state_)) {
    return state_;
  }
  try {
    auto* fresh = new (std::nothrow) ErrorState(*state_);
    if (fresh != nullptr) {
      state_ = fresh;
      return state_;
    }
  } catch (...) {
  }
  return nullptr;
}

const Status& Status::OkRef() noexcept {
  static constexpr Status kOkSingleton{};
  return kOkSingleton;
}

Status::Status(ErrorCode code, std::string_view message,
               std::source_location loc) noexcept {
  if (code == ErrorCode::kOk) {
    state_ = nullptr;
    return;
  }
  try {
    auto* st = new (std::nothrow) ErrorState{};
    if (st == nullptr) {
      state_ = StaticOomState();
      return;
    }
    st->code = code;
    st->origin = SourceLocationInfo(loc);
    st->message.assign(message.data(), message.size());
    state_ = st;
  } catch (...) {
    state_ = StaticOomState();
  }
}

Status::Status(const Status& other) noexcept
    : state_(CloneState(other.state_)) {}

Status& Status::operator=(const Status& other) noexcept {
  if (this != &other) {
    ErrorState* cloned = CloneState(other.state_);
    if (state_ != nullptr) [[unlikely]] {
      DestroyState(state_);
    }
    state_ = cloned;
  }
  return *this;
}

Status Status::SyntaxError(std::string_view message, uint32_t sql_line,
                           uint32_t sql_column,
                           std::source_location loc) noexcept {
  return Status(ErrorCode::kSyntaxError, message, loc)
      .WithSqlLocation(sql_line, sql_column);
}

Status Status::RaftNotLeader(std::string_view message,
                             std::string_view leader_sql_addr,
                             std::source_location loc) noexcept {
  Status status(ErrorCode::kRaftNotLeader, message, loc);
  if (!leader_sql_addr.empty()) {
    try {
      std::string hint;
      hint.reserve(kLeaderDetailPrefix.size() + leader_sql_addr.size());
      hint.append(kLeaderDetailPrefix);
      hint.append(leader_sql_addr);
      return std::move(status).WithDetail(hint);
    } catch (...) {
      return Status(StaticOomState());
    }
  }
  return status;
}

Status Status::RaftStepDown(std::string_view message,
                            std::string_view leader_sql_addr,
                            std::source_location loc) noexcept {
  Status status(ErrorCode::kRaftStepDown, message, loc);
  if (!leader_sql_addr.empty()) {
    try {
      std::string hint;
      hint.reserve(kLeaderDetailPrefix.size() + leader_sql_addr.size());
      hint.append(kLeaderDetailPrefix);
      hint.append(leader_sql_addr);
      return std::move(status).WithDetail(hint);
    } catch (...) {
      return Status(StaticOomState());
    }
  }
  return status;
}

Status Status::FromErrno(int err_num, std::string_view syscall_op,
                         std::string_view target_path,
                         std::source_location loc) noexcept {
  if (err_num == 0) {
    return Status::Ok();
  }
  const ErrorCode mapped = ErrnoToErrorCode(err_num);
  try {
    const std::string err_text = ErrnoMessage(err_num);
    std::string msg;
    msg.reserve(syscall_op.size() + target_path.size() + err_text.size() + 8U);
    msg.append(syscall_op);
    if (!target_path.empty()) {
      msg.append(" '");
      msg.append(target_path);
      msg.push_back('\'');
    }
    msg.append(": ");
    msg.append(err_text);

    std::string detail_str = "errno=";
    AppendUint32(detail_str,
                 err_num > 0 ? static_cast<uint32_t>(err_num) : 0U);
    return Status(mapped, msg, loc).WithDetail(detail_str);
  } catch (...) {
    return Status(StaticOomState());
  }
}

Status Status::WithContext(std::string_view ctx,
                           std::source_location loc) const& noexcept {
  if (state_ == nullptr) {
    return Status::Ok();
  }
  Status copy(*this);
  return std::move(copy).WithContext(ctx, loc);
}

Status Status::WithContext(std::string_view ctx,
                           std::source_location loc) && noexcept {
  if (state_ == nullptr) {
    return Status::Ok();
  }
  ErrorState* mutable_state = EnsureMutableState();
  if (mutable_state != nullptr) {
    try {
      if (mutable_state->context_chain.size() < kMaxContextFrames) {
        mutable_state->context_chain.push_back(
            StatusContextFrame{std::string(ctx), SourceLocationInfo(loc)});
      } else {
        ++mutable_state->dropped_context_frames;
      }
    } catch (...) {
      // Preserve primary error state even if context frame allocation fails.
    }
  }
  return std::move(*this);
}

Status Status::WithDetail(std::string_view detail) const& noexcept {
  if (state_ == nullptr) {
    return Status::Ok();
  }
  Status copy(*this);
  return std::move(copy).WithDetail(detail);
}

Status Status::WithDetail(std::string_view detail) && noexcept {
  if (state_ == nullptr) {
    return Status::Ok();
  }
  ErrorState* mutable_state = EnsureMutableState();
  if (mutable_state != nullptr) {
    try {
      mutable_state->detail.assign(detail.data(), detail.size());
    } catch (...) {
    }
  }
  return std::move(*this);
}

Status Status::WithSqlLocation(uint32_t line, uint32_t column,
                               uint32_t offset) const& noexcept {
  if (state_ == nullptr) {
    return Status::Ok();
  }
  Status copy(*this);
  return std::move(copy).WithSqlLocation(line, column, offset);
}

Status Status::WithSqlLocation(uint32_t line, uint32_t column,
                               uint32_t offset) && noexcept {
  if (state_ == nullptr) {
    return Status::Ok();
  }
  ErrorState* mutable_state = EnsureMutableState();
  if (mutable_state != nullptr) {
    mutable_state->sql_line = line;
    mutable_state->sql_column = column;
    mutable_state->sql_offset = offset;
  }
  return std::move(*this);
}

ErrorCode Status::code() const noexcept {
  return (state_ == nullptr) ? ErrorCode::kOk : state_->code;
}

std::string_view Status::severity() const noexcept {
  const ErrorCode c = code();
  if (c == ErrorCode::kOk) {
    return "OK";
  }
  if (c == ErrorCode::kCorruption || c == ErrorCode::kChecksumMismatch ||
      c == ErrorCode::kSimulatedCrash) {
    return "FATAL";
  }
  return "ERROR";
}

std::string_view Status::message() const noexcept {
  return (state_ == nullptr) ? std::string_view{} : state_->message;
}

std::string_view Status::detail() const noexcept {
  return (state_ == nullptr) ? std::string_view{} : state_->detail;
}

std::string_view Status::leader_hint() const noexcept {
  const std::string_view det = detail();
  const std::size_t pos = det.find(kLeaderDetailPrefix);
  if (pos == std::string_view::npos) {
    return {};
  }
  std::string_view tail = det.substr(pos + kLeaderDetailPrefix.size());
  const std::size_t end = tail.find_first_of(" ;\t\r\n");
  return (end == std::string_view::npos) ? tail : tail.substr(0U, end);
}

uint32_t Status::sql_line() const noexcept {
  return (state_ == nullptr) ? 0U : state_->sql_line;
}

uint32_t Status::sql_column() const noexcept {
  return (state_ == nullptr) ? 0U : state_->sql_column;
}

uint32_t Status::sql_offset() const noexcept {
  return (state_ == nullptr) ? 0U : state_->sql_offset;
}

SourceLocationInfo Status::origin_location() const noexcept {
  return (state_ == nullptr) ? SourceLocationInfo{} : state_->origin;
}

const std::vector<StatusContextFrame>& Status::context_chain() const noexcept {
  static const std::vector<StatusContextFrame> kEmptyChain{};
  return (state_ == nullptr) ? kEmptyChain : state_->context_chain;
}

uint32_t Status::dropped_context_frames() const noexcept {
  return (state_ == nullptr) ? 0U : state_->dropped_context_frames;
}

std::string Status::ToString() const {
  if (state_ == nullptr) {
    return "OK";
  }

  const std::string_view sql_st = sql_state();
  const std::string_view name = code_name();

  std::size_t approx = 16U + sql_st.size() + name.size() +
                       state_->message.size() + state_->detail.size();
  if (state_->sql_line > 0U) {
    approx += 32U;
  }
  for (const auto& frame : state_->context_chain) {
    approx += frame.context.size() + 4U;
  }

  std::string out;
  out.reserve(approx);
  out.append("[SQLSTATE ");
  out.append(sql_st);
  out.append(" / ");
  out.append(name);
  out.append("] ");
  out.append(state_->message);

  if (state_->sql_line > 0U) {
    out.append(" (at line ");
    AppendUint32(out, state_->sql_line);
    out.append(", col ");
    AppendUint32(out, state_->sql_column);
    out.push_back(')');
  }

  if (!state_->detail.empty()) {
    out.append(" | detail: ");
    out.append(state_->detail);
  }

  if (!state_->context_chain.empty()) {
    out.append(" | context: ");
    for (std::size_t i = 0; i < state_->context_chain.size(); ++i) {
      if (i > 0U) {
        out.append(" <- ");
      }
      out.append(state_->context_chain[i].context);
    }
    if (state_->dropped_context_frames > 0U) {
      out.append(" (+");
      AppendUint32(out, state_->dropped_context_frames);
      out.append(" dropped)");
    }
  }

  return out;
}

std::string Status::ToDebugString() const {
  if (state_ == nullptr) {
    return "OK";
  }

  std::string out = ToString();
  if (state_->origin.has_location()) {
    out.append(" [origin: ");
    out.append(state_->origin.Basename());
    out.push_back(':');
    AppendUint32(out, state_->origin.line);
    if (state_->origin.function_name != nullptr &&
        state_->origin.function_name[0] != '\0') {
      out.append(" in ");
      out.append(state_->origin.function_name);
    }
    out.push_back(']');
  }

  if (!state_->context_chain.empty()) {
    out.append(" [trace: ");
    for (std::size_t i = 0; i < state_->context_chain.size(); ++i) {
      if (i > 0U) {
        out.append(" <- ");
      }
      out.append(state_->context_chain[i].context);
      if (state_->context_chain[i].location.has_location()) {
        out.append(" @");
        out.append(state_->context_chain[i].location.Basename());
        out.push_back(':');
        AppendUint32(out, state_->context_chain[i].location.line);
      }
    }
    out.push_back(']');
  }

  return out;
}

bool operator==(const Status& lhs, const Status& rhs) noexcept {
  if (lhs.state_ == rhs.state_) {
    return true;
  }
  if (lhs.state_ == nullptr || rhs.state_ == nullptr) {
    return false;
  }
  return lhs.state_->code == rhs.state_->code &&
         lhs.state_->message == rhs.state_->message &&
         lhs.state_->detail == rhs.state_->detail &&
         lhs.state_->sql_line == rhs.state_->sql_line &&
         lhs.state_->sql_column == rhs.state_->sql_column;
}

std::ostream& operator<<(std::ostream& os, const Status& status) {
  return os << status.ToString();
}

}  // namespace aether::common
