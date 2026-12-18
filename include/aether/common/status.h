#pragma once

#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <source_location>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace aether::common {

enum class ErrorCode : uint16_t {
  kOk = 0,
  kIoError,
  kCorruption,
  kChecksumMismatch,
  kOutOfMemory,
  kNotFound,
  kAlreadyExists,
  kInvalidArgument,
  kOutOfRange,
  kNotSupported,
  kBusy,
  kTimedOut,
  kAborted,
  kCancelled,
  kEndOfFile,
  kSyntaxError,
  kSemanticError,
  kTypeMismatch,
  kDivisionByZero,
  kNumericOverflow,
  kConstraintViolation,
  kUniqueViolation,
  kForeignKeyViolation,
  kNotNullViolation,
  kCheckViolation,
  kDeadlockDetected,
  kSerializationFailure,
  kLockTimeout,
  kTxnAborted,
  kRaftNotLeader,
  kRaftStepDown,
  kRaftSnapshotInProgress,
  kProtocolError,
  kSimulatedCrash,
  kInternalError,
};

inline constexpr std::size_t kErrorCodeCount =
    static_cast<std::size_t>(ErrorCode::kInternalError) + 1U;

[[nodiscard]] constexpr bool IsValidErrorCode(ErrorCode code) noexcept {
  return static_cast<std::size_t>(code) < kErrorCodeCount;
}

[[nodiscard]] std::string_view ErrorCodeName(ErrorCode code) noexcept;
[[nodiscard]] std::string_view ErrorCodeToSqlState(ErrorCode code) noexcept;
[[nodiscard]] std::string_view SqlStateClass(ErrorCode code) noexcept;
[[nodiscard]] ErrorCode ErrnoToErrorCode(int err_num) noexcept;
[[nodiscard]] std::string ErrnoMessage(int err_num);

struct SourceLocationInfo {
  const char* file_name{nullptr};
  const char* function_name{nullptr};
  uint32_t line{0};
  uint32_t column{0};

  constexpr SourceLocationInfo() noexcept = default;

  constexpr SourceLocationInfo(const char* file, const char* func,
                               uint32_t ln, uint32_t col = 0) noexcept
      : file_name(file), function_name(func), line(ln), column(col) {}

  explicit constexpr SourceLocationInfo(
      const std::source_location& loc) noexcept
      : file_name(loc.file_name()),
        function_name(loc.function_name()),
        line(loc.line()),
        column(loc.column()) {}

  [[nodiscard]] constexpr bool has_location() const noexcept {
    return file_name != nullptr && file_name[0] != '\0' && line > 0;
  }

  [[nodiscard]] constexpr std::string_view Basename() const noexcept {
    if (file_name == nullptr) {
      return {};
    }
    std::string_view full(file_name);
    const std::size_t slash = full.find_last_of("/\\");
    return (slash == std::string_view::npos) ? full : full.substr(slash + 1U);
  }
};

struct StatusContextFrame {
  std::string context;
  SourceLocationInfo location;
};

class [[nodiscard]] Status final {
 public:
  static constexpr std::size_t kMaxContextFrames = 128U;

  constexpr Status() noexcept = default;

  Status(ErrorCode code, std::string_view message,
         std::source_location loc = std::source_location::current()) noexcept;

  Status(const Status& other) noexcept;
  Status& operator=(const Status& other) noexcept;

  constexpr Status(Status&& other) noexcept : state_(other.state_) {
    other.state_ = nullptr;
  }

  constexpr Status& operator=(Status&& other) noexcept {
    if (this != &other) {
      if (state_ != nullptr) [[unlikely]] {
        DestroyState(state_);
      }
      state_ = other.state_;
      other.state_ = nullptr;
    }
    return *this;
  }

  constexpr ~Status() noexcept {
    if (state_ != nullptr) [[unlikely]] {
      DestroyState(state_);
    }
  }

  [[nodiscard]] static constexpr Status Ok() noexcept { return Status{}; }
  [[nodiscard]] static const Status& OkRef() noexcept;

  [[nodiscard]] static Status IoError(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kIoError, message, loc);
  }

  [[nodiscard]] static Status Corruption(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kCorruption, message, loc);
  }

  [[nodiscard]] static Status ChecksumMismatch(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kChecksumMismatch, message, loc);
  }

  [[nodiscard]] static Status OutOfMemory(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kOutOfMemory, message, loc);
  }

  [[nodiscard]] static Status NotFound(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kNotFound, message, loc);
  }

  [[nodiscard]] static Status AlreadyExists(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kAlreadyExists, message, loc);
  }

  [[nodiscard]] static Status InvalidArgument(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kInvalidArgument, message, loc);
  }

  [[nodiscard]] static Status OutOfRange(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kOutOfRange, message, loc);
  }

  [[nodiscard]] static Status NotSupported(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kNotSupported, message, loc);
  }

  [[nodiscard]] static Status Busy(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kBusy, message, loc);
  }

  [[nodiscard]] static Status TimedOut(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kTimedOut, message, loc);
  }

  [[nodiscard]] static Status Aborted(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kAborted, message, loc);
  }

  [[nodiscard]] static Status Cancelled(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kCancelled, message, loc);
  }

  [[nodiscard]] static Status EndOfFile(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kEndOfFile, message, loc);
  }

  [[nodiscard]] static Status SyntaxError(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kSyntaxError, message, loc);
  }

  [[nodiscard]] static Status SyntaxError(
      std::string_view message, uint32_t sql_line, uint32_t sql_column,
      std::source_location loc = std::source_location::current()) noexcept;

  [[nodiscard]] static Status SemanticError(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kSemanticError, message, loc);
  }

  [[nodiscard]] static Status TypeMismatch(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kTypeMismatch, message, loc);
  }

  [[nodiscard]] static Status DivisionByZero(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kDivisionByZero, message, loc);
  }

  [[nodiscard]] static Status NumericOverflow(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kNumericOverflow, message, loc);
  }

  [[nodiscard]] static Status ConstraintViolation(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kConstraintViolation, message, loc);
  }

  [[nodiscard]] static Status UniqueViolation(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kUniqueViolation, message, loc);
  }

  [[nodiscard]] static Status ForeignKeyViolation(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kForeignKeyViolation, message, loc);
  }

  [[nodiscard]] static Status NotNullViolation(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kNotNullViolation, message, loc);
  }

  [[nodiscard]] static Status CheckViolation(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kCheckViolation, message, loc);
  }

  [[nodiscard]] static Status DeadlockDetected(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kDeadlockDetected, message, loc);
  }

  [[nodiscard]] static Status SerializationFailure(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kSerializationFailure, message, loc);
  }

  [[nodiscard]] static Status LockTimeout(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kLockTimeout, message, loc);
  }

  [[nodiscard]] static Status TxnAborted(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kTxnAborted, message, loc);
  }

  [[nodiscard]] static Status RaftNotLeader(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kRaftNotLeader, message, loc);
  }

  [[nodiscard]] static Status RaftNotLeader(
      std::string_view message, std::string_view leader_sql_addr,
      std::source_location loc = std::source_location::current()) noexcept;

  [[nodiscard]] static Status RaftStepDown(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kRaftStepDown, message, loc);
  }

  [[nodiscard]] static Status RaftStepDown(
      std::string_view message, std::string_view leader_sql_addr,
      std::source_location loc = std::source_location::current()) noexcept;

  [[nodiscard]] static Status RaftSnapshotInProgress(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kRaftSnapshotInProgress, message, loc);
  }

  [[nodiscard]] static Status ProtocolError(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kProtocolError, message, loc);
  }

  [[nodiscard]] static Status SimulatedCrash(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kSimulatedCrash, message, loc);
  }

  [[nodiscard]] static Status InternalError(
      std::string_view message,
      std::source_location loc = std::source_location::current()) noexcept {
    return Status(ErrorCode::kInternalError, message, loc);
  }

  [[nodiscard]] static Status FromErrno(
      int err_num, std::string_view syscall_op,
      std::string_view target_path = {},
      std::source_location loc = std::source_location::current()) noexcept;

  // Fluent context/metadata mutators (no-op on Status::Ok(); in-place on &&)
  [[nodiscard]] Status WithContext(
      std::string_view ctx,
      std::source_location loc =
          std::source_location::current()) const& noexcept;
  [[nodiscard]] Status WithContext(
      std::string_view ctx,
      std::source_location loc = std::source_location::current()) && noexcept;

  [[nodiscard]] Status WithDetail(std::string_view detail) const& noexcept;
  [[nodiscard]] Status WithDetail(std::string_view detail) && noexcept;

  [[nodiscard]] Status WithSqlLocation(uint32_t line, uint32_t column,
                                       uint32_t offset = 0) const& noexcept;
  [[nodiscard]] Status WithSqlLocation(uint32_t line, uint32_t column,
                                       uint32_t offset = 0) && noexcept;

  // Core inspectors
  [[nodiscard]] constexpr bool ok() const noexcept { return state_ == nullptr; }
  [[nodiscard]] ErrorCode code() const noexcept;
  [[nodiscard]] std::string_view code_name() const noexcept {
    return ErrorCodeName(code());
  }
  [[nodiscard]] std::string_view sql_state() const noexcept {
    return ErrorCodeToSqlState(code());
  }
  [[nodiscard]] std::string_view severity() const noexcept;
  [[nodiscard]] std::string_view message() const noexcept;
  [[nodiscard]] std::string_view detail() const noexcept;
  [[nodiscard]] std::string_view leader_hint() const noexcept;
  [[nodiscard]] uint32_t sql_line() const noexcept;
  [[nodiscard]] uint32_t sql_column() const noexcept;
  [[nodiscard]] uint32_t sql_offset() const noexcept;
  [[nodiscard]] bool has_sql_location() const noexcept {
    return sql_line() > 0;
  }
  [[nodiscard]] SourceLocationInfo origin_location() const noexcept;
  [[nodiscard]] const std::vector<StatusContextFrame>& context_chain()
      const noexcept;
  [[nodiscard]] uint32_t dropped_context_frames() const noexcept;

  // Category & code predicates
  [[nodiscard]] bool IsIoError() const noexcept {
    return code() == ErrorCode::kIoError;
  }
  [[nodiscard]] bool IsCorruption() const noexcept {
    const ErrorCode c = code();
    return c == ErrorCode::kCorruption || c == ErrorCode::kChecksumMismatch;
  }
  [[nodiscard]] bool IsChecksumMismatch() const noexcept {
    return code() == ErrorCode::kChecksumMismatch;
  }
  [[nodiscard]] bool IsOutOfMemory() const noexcept {
    return code() == ErrorCode::kOutOfMemory;
  }
  [[nodiscard]] bool IsNotFound() const noexcept {
    return code() == ErrorCode::kNotFound;
  }
  [[nodiscard]] bool IsAlreadyExists() const noexcept {
    return code() == ErrorCode::kAlreadyExists;
  }
  [[nodiscard]] bool IsInvalidArgument() const noexcept {
    return code() == ErrorCode::kInvalidArgument;
  }
  [[nodiscard]] bool IsOutOfRange() const noexcept {
    return code() == ErrorCode::kOutOfRange;
  }
  [[nodiscard]] bool IsNotSupported() const noexcept {
    return code() == ErrorCode::kNotSupported;
  }
  [[nodiscard]] bool IsBusy() const noexcept {
    return code() == ErrorCode::kBusy;
  }
  [[nodiscard]] bool IsTimedOut() const noexcept {
    return code() == ErrorCode::kTimedOut;
  }
  [[nodiscard]] bool IsEndOfFile() const noexcept {
    return code() == ErrorCode::kEndOfFile;
  }
  [[nodiscard]] bool IsSyntaxError() const noexcept {
    return code() == ErrorCode::kSyntaxError;
  }
  [[nodiscard]] bool IsSemanticError() const noexcept {
    return code() == ErrorCode::kSemanticError;
  }
  [[nodiscard]] bool IsTypeMismatch() const noexcept {
    return code() == ErrorCode::kTypeMismatch;
  }
  [[nodiscard]] bool IsConstraintViolation() const noexcept {
    const ErrorCode c = code();
    return c == ErrorCode::kConstraintViolation ||
           c == ErrorCode::kUniqueViolation ||
           c == ErrorCode::kForeignKeyViolation ||
           c == ErrorCode::kNotNullViolation || c == ErrorCode::kCheckViolation;
  }
  [[nodiscard]] bool IsUniqueViolation() const noexcept {
    return code() == ErrorCode::kUniqueViolation;
  }
  [[nodiscard]] bool IsForeignKeyViolation() const noexcept {
    return code() == ErrorCode::kForeignKeyViolation;
  }
  [[nodiscard]] bool IsNotNullViolation() const noexcept {
    return code() == ErrorCode::kNotNullViolation;
  }
  [[nodiscard]] bool IsCheckViolation() const noexcept {
    return code() == ErrorCode::kCheckViolation;
  }
  [[nodiscard]] bool IsDeadlock() const noexcept {
    return code() == ErrorCode::kDeadlockDetected;
  }
  [[nodiscard]] bool IsSerializationFailure() const noexcept {
    return code() == ErrorCode::kSerializationFailure;
  }
  [[nodiscard]] bool IsLockTimeout() const noexcept {
    return code() == ErrorCode::kLockTimeout;
  }
  [[nodiscard]] bool IsRetryable() const noexcept {
    const ErrorCode c = code();
    return c == ErrorCode::kSerializationFailure ||
           c == ErrorCode::kDeadlockDetected || c == ErrorCode::kLockTimeout ||
           c == ErrorCode::kBusy || c == ErrorCode::kRaftNotLeader ||
           c == ErrorCode::kRaftStepDown ||
           c == ErrorCode::kRaftSnapshotInProgress;
  }
  [[nodiscard]] bool IsRaftNotLeader() const noexcept {
    return code() == ErrorCode::kRaftNotLeader;
  }
  [[nodiscard]] bool IsRaftStepDown() const noexcept {
    return code() == ErrorCode::kRaftStepDown;
  }
  [[nodiscard]] bool IsProtocolError() const noexcept {
    return code() == ErrorCode::kProtocolError;
  }
  [[nodiscard]] bool IsSimulatedCrash() const noexcept {
    return code() == ErrorCode::kSimulatedCrash;
  }
  [[nodiscard]] bool IsInternalError() const noexcept {
    return code() == ErrorCode::kInternalError;
  }

  // Diagnostic formatters
  [[nodiscard]] std::string ToString() const;
  [[nodiscard]] std::string ToDebugString() const;

  constexpr void Swap(Status& other) noexcept {
    ErrorState* tmp = state_;
    state_ = other.state_;
    other.state_ = tmp;
  }

  friend bool operator==(const Status& lhs, const Status& rhs) noexcept;
  [[nodiscard]] friend bool operator!=(const Status& lhs,
                                       const Status& rhs) noexcept {
    return !(lhs == rhs);
  }

  friend std::ostream& operator<<(std::ostream& os, const Status& status);

 private:
  struct ErrorState;

  explicit constexpr Status(ErrorState* state) noexcept : state_(state) {}

  static ErrorState* StaticOomState() noexcept;
  static ErrorState* CloneState(const ErrorState* src) noexcept;
  static void DestroyState(ErrorState* state) noexcept;
  static bool IsStaticState(const ErrorState* state) noexcept;
  ErrorState* EnsureMutableState() noexcept;

  ErrorState* state_{nullptr};
};

[[nodiscard]] bool operator==(const Status& lhs, const Status& rhs) noexcept;

static_assert(sizeof(Status) == sizeof(void*),
              "Status must be strictly pointer-sized (zero hot-path overhead)");

template <typename T>
class [[nodiscard]] Result;

namespace detail {

template <typename T>
struct IsResultInstance : std::false_type {};

template <typename T>
struct IsResultInstance<Result<T>> : std::true_type {};

[[nodiscard]] inline Status NormalizeErrorStatus(const Status& status) noexcept {
  if (status.ok()) [[unlikely]] {
    return Status::InternalError(
        "Result constructed with Status::Ok() as error");
  }
  return status;
}

[[nodiscard]] inline Status NormalizeErrorStatus(Status&& status) noexcept {
  if (status.ok()) [[unlikely]] {
    return Status::InternalError(
        "Result constructed with Status::Ok() as error");
  }
  return std::move(status);
}

}  // namespace detail

template <typename T>
class [[nodiscard]] Result final {
  static_assert(!std::is_same_v<std::decay_t<T>, Status>,
                "Result<Status> is forbidden; use Status directly");
  static_assert(!std::is_reference_v<T>,
                "Result<T&> is forbidden; use pointer or value wrapper");
  static_assert(!std::is_const_v<T> && !std::is_volatile_v<T>,
                "Result<cv T> is forbidden; use unqualified value type T");

 public:
  using value_type = T;

  Result() noexcept(std::is_nothrow_default_constructible_v<T>)
    requires std::is_default_constructible_v<T>
      : storage_(std::in_place_index<0>) {}

  Result(const T& value)
    requires std::is_copy_constructible_v<T>
      : storage_(std::in_place_index<0>, value) {}

  Result(T&& value) noexcept(std::is_nothrow_move_constructible_v<T>)
    requires std::is_move_constructible_v<T>
      : storage_(std::in_place_index<0>, std::move(value)) {}

  template <typename U>
    requires(!std::is_same_v<std::remove_cvref_t<U>, Result> &&
             !std::is_same_v<std::remove_cvref_t<U>, T> &&
             !std::is_same_v<std::remove_cvref_t<U>, Status> &&
             !std::is_same_v<std::remove_cvref_t<U>, std::in_place_t> &&
             !detail::IsResultInstance<std::remove_cvref_t<U>>::value &&
             std::is_constructible_v<T, U&&>)
  explicit(!std::is_convertible_v<U&&, T>)
      Result(U&& value) noexcept(std::is_nothrow_constructible_v<T, U&&>)
      : storage_(std::in_place_index<0>, std::forward<U>(value)) {}

  template <typename... Args>
    requires std::is_constructible_v<T, Args&&...>
  explicit Result(std::in_place_t, Args&&... args) noexcept(
      std::is_nothrow_constructible_v<T, Args&&...>)
      : storage_(std::in_place_index<0>, std::forward<Args>(args)...) {}

  Result(const Status& error) noexcept
      : storage_(std::in_place_index<1>, detail::NormalizeErrorStatus(error)) {}

  Result(Status&& error) noexcept
      : storage_(std::in_place_index<1>,
                 detail::NormalizeErrorStatus(std::move(error))) {}

  template <typename U>
    requires(!std::is_same_v<T, U> && std::is_constructible_v<T, const U&>)
  explicit(!std::is_convertible_v<const U&, T>) Result(const Result<U>& other)
      : storage_(other.ok()
                     ? StorageType(std::in_place_index<0>, other.value())
                     : StorageType(std::in_place_index<1>, other.status())) {}

  template <typename U>
    requires(!std::is_same_v<T, U> && std::is_constructible_v<T, U&&>)
  explicit(!std::is_convertible_v<U&&, T>) Result(Result<U>&& other) noexcept(
      std::is_nothrow_constructible_v<T, U&&>)
      : storage_(other.ok() ? StorageType(std::in_place_index<0>,
                                          std::move(other).value())
                            : StorageType(std::in_place_index<1>,
                                          std::move(other).status())) {}

  Result(const Result&) = default;
  Result& operator=(const Result&) = default;
  Result(Result&&) noexcept(std::is_nothrow_move_constructible_v<T>) = default;
  Result& operator=(Result&&) noexcept(
      std::is_nothrow_move_constructible_v<T> &&
      std::is_nothrow_move_assignable_v<T>) = default;
  ~Result() = default;

  [[nodiscard]] constexpr bool ok() const noexcept {
    return storage_.index() == 0U;
  }

  [[nodiscard]] explicit constexpr operator bool() const noexcept {
    return ok();
  }

  [[nodiscard]] const Status& status() const& noexcept {
    if (ok()) [[likely]] {
      return Status::OkRef();
    }
    return std::get<1>(storage_);
  }

  [[nodiscard]] Status status() && noexcept {
    if (ok()) [[likely]] {
      return Status::Ok();
    }
    return std::move(std::get<1>(storage_));
  }

  [[nodiscard]] ErrorCode code() const noexcept {
    return ok() ? ErrorCode::kOk : std::get<1>(storage_).code();
  }

  [[nodiscard]] T& value() & { return std::get<0>(storage_); }
  [[nodiscard]] const T& value() const& { return std::get<0>(storage_); }
  [[nodiscard]] T&& value() && { return std::move(std::get<0>(storage_)); }
  [[nodiscard]] const T&& value() const&& {
    return std::move(std::get<0>(storage_));
  }

  [[nodiscard]] T& operator*() & { return std::get<0>(storage_); }
  [[nodiscard]] const T& operator*() const& { return std::get<0>(storage_); }
  [[nodiscard]] T&& operator*() && { return std::move(std::get<0>(storage_)); }
  [[nodiscard]] const T&& operator*() const&& {
    return std::move(std::get<0>(storage_));
  }

  [[nodiscard]] T* operator->() { return &std::get<0>(storage_); }
  [[nodiscard]] const T* operator->() const { return &std::get<0>(storage_); }

  template <typename U = T>
    requires(std::is_copy_constructible_v<T> && std::is_convertible_v<U&&, T>)
  [[nodiscard]] T ValueOr(U&& fallback) const& {
    if (ok()) {
      return std::get<0>(storage_);
    }
    return static_cast<T>(std::forward<U>(fallback));
  }

  template <typename U = T>
    requires(std::is_move_constructible_v<T> && std::is_convertible_v<U&&, T>)
  [[nodiscard]] T ValueOr(U&& fallback) && {
    if (ok()) {
      return std::move(std::get<0>(storage_));
    }
    return static_cast<T>(std::forward<U>(fallback));
  }

  [[nodiscard]] Result WithContext(
      std::string_view ctx,
      std::source_location loc = std::source_location::current()) const&
    requires std::is_copy_constructible_v<T>
  {
    if (ok()) {
      return *this;
    }
    return std::get<1>(storage_).WithContext(ctx, loc);
  }

  [[nodiscard]] Result WithContext(
      std::string_view ctx,
      std::source_location loc = std::source_location::current()) && {
    if (ok()) {
      return std::move(*this);
    }
    return std::move(std::get<1>(storage_)).WithContext(ctx, loc);
  }

 private:
  using StorageType = std::variant<T, Status>;
  StorageType storage_;
};

template <>
class [[nodiscard]] Result<void> final {
 public:
  using value_type = void;

  constexpr Result() noexcept = default;
  Result(const Status& status) noexcept : status_(status) {}
  constexpr Result(Status&& status) noexcept : status_(std::move(status)) {}

  Result(const Result&) = default;
  Result& operator=(const Result&) = default;
  constexpr Result(Result&& other) noexcept
      : status_(std::move(other.status_)) {}
  constexpr Result& operator=(Result&& other) noexcept {
    status_ = std::move(other.status_);
    return *this;
  }
  constexpr ~Result() noexcept = default;

  [[nodiscard]] static constexpr Result Ok() noexcept { return Result{}; }

  [[nodiscard]] constexpr bool ok() const noexcept { return status_.ok(); }
  [[nodiscard]] explicit constexpr operator bool() const noexcept {
    return status_.ok();
  }

  [[nodiscard]] constexpr const Status& status() const& noexcept {
    return status_;
  }
  [[nodiscard]] constexpr Status status() && noexcept {
    return std::move(status_);
  }
  [[nodiscard]] ErrorCode code() const noexcept { return status_.code(); }

  constexpr void value() const noexcept {}

  [[nodiscard]] Result WithContext(
      std::string_view ctx,
      std::source_location loc =
          std::source_location::current()) const& noexcept {
    return status_.WithContext(ctx, loc);
  }

  [[nodiscard]] Result WithContext(
      std::string_view ctx,
      std::source_location loc = std::source_location::current()) && noexcept {
    return std::move(status_).WithContext(ctx, loc);
  }

 private:
  Status status_;
};

static_assert(sizeof(Result<void>) == sizeof(void*),
              "Result<void> must be pointer-sized");

namespace detail {

[[nodiscard]] inline const Status& AsStatusRef(const Status& s) noexcept {
  return s;
}

template <typename T>
[[nodiscard]] inline const Status& AsStatusRef(const Result<T>& r) noexcept {
  return r.status();
}

[[nodiscard]] inline Status IntoStatus(const Status& s) noexcept { return s; }

[[nodiscard]] inline Status IntoStatus(Status&& s) noexcept {
  return std::move(s);
}

template <typename T>
[[nodiscard]] inline Status IntoStatus(const Result<T>& r) noexcept {
  return r.status();
}

template <typename T>
[[nodiscard]] inline Status IntoStatus(Result<T>&& r) noexcept {
  return std::move(r).status();
}

template <typename T>
[[nodiscard]] inline const T& ExtractValue(const Result<T>& r) {
  return r.value();
}

template <typename T>
[[nodiscard]] inline T& ExtractValue(Result<T>& r) {
  return r.value();
}

template <typename T>
[[nodiscard]] inline T&& ExtractValue(Result<T>&& r) {
  return std::move(r).value();
}

}  // namespace detail

}  // namespace aether::common

namespace aether {

using common::ErrnoMessage;
using common::ErrnoToErrorCode;
using common::ErrorCode;
using common::ErrorCodeName;
using common::ErrorCodeToSqlState;
using common::IsValidErrorCode;
using common::Result;
using common::SourceLocationInfo;
using common::SqlStateClass;
using common::Status;
using common::StatusContextFrame;

}  // namespace aether

#define AETHER_STATUS_IMPL_CONCAT_INNER(x, y) x##y
#define AETHER_STATUS_IMPL_CONCAT(x, y) AETHER_STATUS_IMPL_CONCAT_INNER(x, y)

#define AETHER_RETURN_IF_ERROR_IMPL(tmp_var, ...)                            \
  do {                                                                       \
    auto&& tmp_var = (__VA_ARGS__);                                          \
    if (!::aether::common::detail::AsStatusRef(tmp_var).ok()) [[unlikely]] { \
      return ::aether::common::detail::IntoStatus(                           \
          std::forward<decltype(tmp_var)>(tmp_var));                         \
    }                                                                        \
  } while (false)

#define AETHER_RETURN_IF_ERROR(...)                                         \
  AETHER_RETURN_IF_ERROR_IMPL(                                              \
      AETHER_STATUS_IMPL_CONCAT(_aether_status_guard_, __COUNTER__),        \
      __VA_ARGS__)

#define AETHER_RETURN_IF_ERROR_CTX_IMPL(tmp_var, expr, ctx_msg)              \
  do {                                                                       \
    auto&& tmp_var = (expr);                                                 \
    if (!::aether::common::detail::AsStatusRef(tmp_var).ok()) [[unlikely]] { \
      return ::aether::common::detail::IntoStatus(                           \
                 std::forward<decltype(tmp_var)>(tmp_var))                   \
          .WithContext(ctx_msg);                                             \
    }                                                                        \
  } while (false)

#define AETHER_RETURN_IF_ERROR_CTX(expr, ctx_msg)                           \
  AETHER_RETURN_IF_ERROR_CTX_IMPL(                                          \
      AETHER_STATUS_IMPL_CONCAT(_aether_status_ctx_guard_, __COUNTER__),    \
      expr, ctx_msg)

#define AETHER_ASSIGN_OR_RETURN_CORE(tmp_var, rexpr)                         \
  auto&& tmp_var = (rexpr);                                                  \
  if (::aether::common::detail::AsStatusRef(tmp_var).ok()) [[likely]] {      \
  } else                                                                     \
    return ::aether::common::detail::IntoStatus(                             \
        std::forward<decltype(tmp_var)>(tmp_var));

#define AETHER_ASSIGN_OR_RETURN_A2(tmp, l1, rexpr)                           \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1 = ::aether::common::detail::ExtractValue(                               \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_A3(tmp, l1, l2, rexpr)                       \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1, l2 = ::aether::common::detail::ExtractValue(                           \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_A4(tmp, l1, l2, l3, rexpr)                   \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1, l2, l3 = ::aether::common::detail::ExtractValue(                       \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_A5(tmp, l1, l2, l3, l4, rexpr)               \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1, l2, l3, l4 = ::aether::common::detail::ExtractValue(                   \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_A6(tmp, l1, l2, l3, l4, l5, rexpr)           \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1, l2, l3, l4, l5 = ::aether::common::detail::ExtractValue(               \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_A7(tmp, l1, l2, l3, l4, l5, l6, rexpr)       \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1, l2, l3, l4, l5, l6 = ::aether::common::detail::ExtractValue(           \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_A8(tmp, l1, l2, l3, l4, l5, l6, l7, rexpr)   \
  AETHER_ASSIGN_OR_RETURN_CORE(tmp, rexpr)                                   \
  l1, l2, l3, l4, l5, l6, l7 = ::aether::common::detail::ExtractValue(       \
      std::forward<decltype(tmp)>(tmp))

#define AETHER_ASSIGN_OR_RETURN_SELECT(_1, _2, _3, _4, _5, _6, _7, _8, NAME, \
                                       ...)                                  \
  NAME

#define AETHER_ASSIGN_OR_RETURN_DISPATCH(tmp, ...)                           \
  AETHER_ASSIGN_OR_RETURN_SELECT(                                            \
      __VA_ARGS__, AETHER_ASSIGN_OR_RETURN_A8, AETHER_ASSIGN_OR_RETURN_A7,   \
      AETHER_ASSIGN_OR_RETURN_A6, AETHER_ASSIGN_OR_RETURN_A5,                \
      AETHER_ASSIGN_OR_RETURN_A4, AETHER_ASSIGN_OR_RETURN_A3,                \
      AETHER_ASSIGN_OR_RETURN_A2, _aether_unused_arity1,                     \
      _aether_unused_sentinel)(tmp, __VA_ARGS__)

#define AETHER_ASSIGN_OR_RETURN(...)                                         \
  AETHER_ASSIGN_OR_RETURN_DISPATCH(                                          \
      AETHER_STATUS_IMPL_CONCAT(_aether_assign_or_, __COUNTER__),            \
      __VA_ARGS__)
