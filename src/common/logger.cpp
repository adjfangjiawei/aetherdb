#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "aether/common/logger.h"

#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <limits>
#include <new>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace aether::common {
namespace {

constexpr std::array<std::string_view, 7> kLevelNames{
    "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL", "OFF"};
static_assert(kLevelNames.size() == static_cast<std::size_t>(LogLevel::kOff) + 1U);

constexpr uint8_t kTextBit = 1U;
constexpr uint8_t kJsonBit = 2U;
constexpr uint64_t kMaxCount = std::numeric_limits<uint64_t>::max();
constexpr char kHex[] = "0123456789abcdef";

constexpr bool ValidFormat(LogFormat format) noexcept {
  return format == LogFormat::kText || format == LogFormat::kJsonLines;
}

constexpr uint8_t FormatBit(LogFormat format) noexcept {
  return format == LogFormat::kText ? kTextBit : kJsonBit;
}

class PreserveErrno final {
 public:
  PreserveErrno() noexcept : saved_(errno) {}
  PreserveErrno(const PreserveErrno&) = delete;
  PreserveErrno& operator=(const PreserveErrno&) = delete;
  ~PreserveErrno() noexcept { errno = saved_; }

 private:
  int saved_;
};

void Increment(std::atomic<uint64_t>& counter) noexcept {
  uint64_t current = counter.load(std::memory_order_relaxed);
  while (current != kMaxCount) {
    if (counter.compare_exchange_weak(current, current + 1U, std::memory_order_relaxed)) {
      break;
    }
  }
}

void Accumulate(uint64_t& counter, uint64_t delta = 1U) noexcept {
  counter = delta > kMaxCount - counter ? kMaxCount : counter + delta;
}

// Keep the first failure code even when cleanup or another destination fails.
void RememberFailure(Status& first, Status failure) noexcept {
  if (!failure.ok()) {
    if (first.ok()) {
      first = std::move(failure);
    } else {
      first = std::move(first).WithContext(failure.message());
    }
  }
}

template <typename T>
T UnwrapLogResult(Result<T>&& result) {
  if (result.ok()) {
    return std::move(result).value();
  }
  const Status& error = result.status();
  if (error.IsOutOfMemory()) {
    throw std::bad_alloc();
  }
  if (error.IsOutOfRange()) {
    throw std::length_error(error.ToString());
  }
  throw std::runtime_error(error.ToString());
}

template <typename Number>
void AppendNumber(std::string& output, Number value) {
  // General formatting bounds the significand by max_digits10 and uses a
  // decimal exponent for extreme magnitudes, including extended precision.
  char buffer[std::numeric_limits<Number>::max_digits10 + 32U];
  std::to_chars_result converted;
  if constexpr (std::floating_point<Number>) {
    if (std::isnan(value)) {
      output.append("nan");
      return;
    }
    if (std::isinf(value)) {
      output.append(std::signbit(value) ? "-inf" : "inf");
      return;
    }
    converted = std::to_chars(buffer, buffer + sizeof(buffer), value,
                              std::chars_format::general);
  } else {
    converted = std::to_chars(buffer, buffer + sizeof(buffer), value);
  }
  if (converted.ec != std::errc{}) [[unlikely]] {
    throw std::runtime_error("Log number conversion failed");
  }
  output.append(buffer, static_cast<std::size_t>(converted.ptr - buffer));
}

template <typename Number>
std::string NumberString(Number value) {
  std::string result;
  AppendNumber(result, value);
  return result;
}

}  // namespace

std::string_view LogLevelName(LogLevel level) noexcept {
  const auto index = static_cast<std::size_t>(level);
  return index < kLevelNames.size() ? kLevelNames[index] : "UNKNOWN";
}

namespace detail {

std::string FormatSignedLogValue(int64_t value) {
  return NumberString(value);
}

std::string FormatUnsignedLogValue(uint64_t value) {
  return NumberString(value);
}

}  // namespace detail

LogField KV(std::string_view key, float value) {
  return {std::string(key), NumberString(value)};
}

LogField KV(std::string_view key, double value) {
  return {std::string(key), NumberString(value)};
}

LogField KV(std::string_view key, long double value) {
  return {std::string(key), NumberString(value)};
}

LogField KV(std::string_view key, ErrorCode value) {
  return {std::string(key), std::string(ErrorCodeName(value))};
}

LogField KV(std::string_view key, Slice value) {
  std::string encoded;
  if (value.size() > (encoded.max_size() - 2U) / 2U) [[unlikely]] {
    throw std::length_error("Binary log field exceeds string capacity");
  }
  encoded.reserve(2U + value.size() * 2U);
  encoded.append("0x");
  for (const uint8_t byte : value) {
    encoded.push_back(kHex[byte >> 4U]);
    encoded.push_back(kHex[byte & 15U]);
  }
  return {std::string(key), std::move(encoded)};
}

namespace {

enum class EscapeContext : uint8_t { kComponent, kMessage, kTextField, kJson };

// For a non-ASCII lead byte, return zero on malformed input. The caller then
// escapes exactly that octet and examines the following byte independently.
std::size_t DecodeScalar(std::string_view tail, uint32_t& scalar) noexcept {
  const auto lead = static_cast<uint8_t>(tail[0]);
  if (lead < 0xC2U || lead > 0xF4U) {
    return 0U;
  }
  const unsigned width = lead < 0xE0U ? 2U : (lead < 0xF0U ? 3U : 4U);
  if (tail.size() < width) {
    return 0U;
  }
  const auto second = static_cast<uint8_t>(tail[1]);
  if ((lead == 0xE0U && second < 0xA0U) ||
      (lead == 0xEDU && second >= 0xA0U) ||
      (lead == 0xF0U && second < 0x90U) ||
      (lead == 0xF4U && second >= 0x90U)) {
    return 0U;
  }
  uint32_t code = lead & (0x7FU >> width);
  for (unsigned i = 1U; i < width; ++i) {
    const auto byte = static_cast<uint8_t>(tail[i]);
    if ((byte & 0xC0U) != 0x80U) {
      return 0U;
    }
    code = (code << 6U) | (byte & 0x3FU);
  }
  scalar = code;
  return width;
}

void AppendUnicodeEscape(std::string& output, uint32_t code) {
  // Only controls, delimiters, and invalid single octets reach this path.
  const char escaped[] = {'\\', 'u', kHex[(code >> 12U) & 15U],
                          kHex[(code >> 8U) & 15U], kHex[(code >> 4U) & 15U],
                          kHex[code & 15U]};
  output.append(escaped, sizeof(escaped));
}

void AppendEscaped(std::string& output, std::string_view value, EscapeContext context) {
  const bool quoted = context == EscapeContext::kTextField ||
                      context == EscapeContext::kJson;
  if (quoted) {
    output.push_back('"');
  }
  std::size_t start = 0U;
  std::size_t pos = 0U;
  while (pos < value.size()) {
    const auto byte = static_cast<uint8_t>(value[pos]);
    uint32_t code = byte;
    std::size_t width = 1U;
    if (byte < 0x80U) {
      const bool bracket = context == EscapeContext::kComponent &&
                           (byte == '[' || byte == ']');
      if (byte >= 0x20U && byte != 0x7FU && byte != '"' && byte != '\\' && !bracket) {
        ++pos;
        continue;
      }
    } else {
      width = DecodeScalar(value.substr(pos), code);
      // Preserve printable Unicode, but never let control or direction
      // overrides alter the display of surrounding metadata.
      if (width != 0U && code > 0x9FU && !(code >= 0x2028U && code <= 0x202EU) &&
          !(code >= 0x2066U && code <= 0x2069U)) {
        pos += width;
        continue;
      }
    }

    output.append(value.substr(start, pos - start));
    if (width == 0U) {
      if (context == EscapeContext::kJson) {
        AppendUnicodeEscape(output, byte);
      } else {
        const char escaped[] = {'\\', 'x', kHex[byte >> 4U], kHex[byte & 15U]};
        output.append(escaped, sizeof(escaped));
      }
      width = 1U;
    } else {
      switch (code) {
        case '"': output.append("\\\""); break;
        case '\\': output.append("\\\\"); break;
        case '\b': output.append("\\b"); break;
        case '\f': output.append("\\f"); break;
        case '\n': output.append("\\n"); break;
        case '\r': output.append("\\r"); break;
        case '\t': output.append("\\t"); break;
        default: AppendUnicodeEscape(output, code); break;
      }
    }
    pos += width;
    start = pos;
  }
  output.append(value.substr(start));
  if (quoted) {
    output.push_back('"');
  }
}

void AppendPadded(std::string& output, uint32_t value, std::size_t width) {
  char digits[std::numeric_limits<uint32_t>::digits10 + 1U];
  const auto result = std::to_chars(digits, digits + sizeof(digits), value);
  if (result.ec != std::errc{}) [[unlikely]] {
    throw std::runtime_error("Log calendar conversion failed");
  }
  const auto length = static_cast<std::size_t>(result.ptr - digits);
  if (length < width) {
    output.append(width - length, '0');
  }
  output.append(digits, length);
}

void AppendUtc(std::string& output, int64_t micros) {
  if (micros < kMinTimestampMicros || micros > kMaxTimestampMicros) [[unlikely]] {
    output.append("epoch_us=");
    AppendNumber(output, micros);
    return;
  }
  const DateTimeParts parts = Timestamp::FromEpochMicros(micros).Split();
  const int64_t year = parts.year;
  if (year < 0) {
    output.push_back('-');
  }
  AppendPadded(output, static_cast<uint32_t>(year < 0 ? -year : year), 4U);
  output.push_back('-');
  AppendPadded(output, parts.month, 2U);
  output.push_back('-');
  AppendPadded(output, parts.day, 2U);
  output.push_back(' ');
  AppendPadded(output, parts.hour, 2U);
  output.push_back(':');
  AppendPadded(output, parts.minute, 2U);
  output.push_back(':');
  AppendPadded(output, parts.second, 2U);
  output.push_back('.');
  AppendPadded(output, parts.microsecond, 6U);
}

constexpr bool IsDigit(char c) noexcept {
  return c >= '0' && c <= '9';
}

constexpr bool KeyInitial(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}

bool IsSimpleKey(std::string_view value) noexcept {
  if (value.empty() || !KeyInitial(value.front())) {
    return false;
  }
  for (const char c : value.substr(1U)) {
    if (!KeyInitial(c) && !IsDigit(c) && c != '.' && c != '-') {
      return false;
    }
  }
  return true;
}

// Recognize a complete decimal token. The record stores strings; recognition
// affects display only and must not coerce a field's JSON type.
bool IsBareValue(std::string_view value) noexcept {
  if (value == "true" || value == "false") {
    return true;
  }
  if (value.empty()) {
    return false;
  }
  std::size_t pos = value.front() == '-' ? 1U : 0U;
  const auto digits = [&]() noexcept {
    const std::size_t begin = pos;
    while (pos < value.size() && IsDigit(value[pos])) {
      ++pos;
    }
    return begin != pos;
  };
  if (pos < value.size() && value[pos] == '0') {
    ++pos;
  } else if (!digits()) {
    return false;
  }
  if (pos == value.size()) {
    return true;
  }
  if (value[pos] == '.') {
    ++pos;
    if (!digits()) {
      return false;
    }
  }
  if (pos < value.size() && (value[pos] == 'e' || value[pos] == 'E')) {
    ++pos;
    if (pos < value.size() && (value[pos] == '+' || value[pos] == '-')) {
      ++pos;
    }
    if (!digits()) {
      return false;
    }
  }
  if (pos != value.size()) {
    return false;
  }
  long double parsed = 0.0L;
  const char* end = value.data() + value.size();
  const auto conversion = std::from_chars(value.data(), end, parsed,
                                           std::chars_format::general);
  return conversion.ec == std::errc{} && conversion.ptr == end && std::isfinite(parsed);
}

void RenderTextLine(std::string& output, const LogEntryRecord& entry) {
  AppendUtc(output, entry.timestamp_us);
  output.append(" [");
  output.append(LogLevelName(entry.level));
  output.append("] [tid=");
  AppendNumber(output, entry.thread_id);
  output.append("] [");
  AppendEscaped(output, entry.component, EscapeContext::kComponent);
  output.append("] ");
  AppendEscaped(output, entry.message, EscapeContext::kMessage);
  for (const auto& field : entry.fields) {
    output.push_back(' ');
    if (IsSimpleKey(field.key)) {
      output.append(field.key);
    } else {
      AppendEscaped(output, field.key, EscapeContext::kTextField);
    }
    output.push_back('=');
    if (IsBareValue(field.value)) {
      output.append(field.value);
    } else {
      AppendEscaped(output, field.value, EscapeContext::kTextField);
    }
  }
  output.push_back('\n');
}

void RenderJsonLine(std::string& output, const LogEntryRecord& entry) {
  output.append("{\"seq_no\":");
  AppendNumber(output, entry.seq_no);
  output.append(",\"timestamp_us\":");
  AppendNumber(output, entry.timestamp_us);
  output.append(",\"level\":\"");
  output.append(LogLevelName(entry.level));
  output.append("\",\"thread_id\":");
  AppendNumber(output, entry.thread_id);
  output.append(",\"component\":");
  AppendEscaped(output, entry.component, EscapeContext::kJson);
  output.append(",\"message\":");
  AppendEscaped(output, entry.message, EscapeContext::kJson);
  output.append(",\"fields\":[");
  bool first = true;
  for (const auto& field : entry.fields) {
    if (!first) {
      output.push_back(',');
    }
    first = false;
    output.append("{\"key\":");
    AppendEscaped(output, field.key, EscapeContext::kJson);
    output.append(",\"value\":");
    AppendEscaped(output, field.value, EscapeContext::kJson);
    output.push_back('}');
  }
  output.append("]}\n");
}

Result<std::string> FormatLine(const LogEntryRecord& entry, LogFormat format) noexcept {
  PreserveErrno saved;
  try {
    std::string output;
    // Reserve a lower bound only. Escaped spans grow through checked string
    // appends, without multiplying arbitrary field sizes by an expansion ratio.
    std::size_t estimate = format == LogFormat::kText ? 48U : 96U;
    const auto add = [&](std::size_t size) noexcept {
      if (size > output.max_size() - estimate) {
        return false;
      }
      estimate += size;
      return true;
    };
    if (!add(entry.component.size()) || !add(entry.message.size())) {
      return Status::OutOfRange("Log record exceeds string capacity");
    }
    for (const auto& field : entry.fields) {
      if (!add(field.key.size()) || !add(field.value.size()) ||
          !add(format == LogFormat::kText ? 2U : 20U)) {
        return Status::OutOfRange("Log fields exceed string capacity");
      }
    }
    output.reserve(estimate);
    if (format == LogFormat::kText) {
      RenderTextLine(output, entry);
    } else {
      RenderJsonLine(output, entry);
    }
    return output;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate formatted log line");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Escaped log line exceeds string capacity");
  } catch (const std::runtime_error& failure) {
    return Status::InternalError(failure.what());
  }
}

}  // namespace

Result<std::string> RingBufferLogger::TryFormatTextLine(const LogEntryRecord& entry) noexcept {
  return FormatLine(entry, LogFormat::kText);
}

Result<std::string> RingBufferLogger::TryFormatJsonLine(const LogEntryRecord& entry) noexcept {
  return FormatLine(entry, LogFormat::kJsonLines);
}

std::string RingBufferLogger::FormatTextLine(const LogEntryRecord& entry) {
  return UnwrapLogResult(TryFormatTextLine(entry));
}

std::string RingBufferLogger::FormatJsonLine(const LogEntryRecord& entry) {
  return UnwrapLogResult(TryFormatJsonLine(entry));
}

namespace {

uint64_t OriginThreadId() noexcept {
  const long tid = ::syscall(SYS_gettid);
  return tid > 0 ? static_cast<uint64_t>(tid) : 0U;
}

// Never change process-wide dispositions. Block only for the calling thread,
// remember preexisting pending signals, and consume at most the new signal
// corresponding to a matching write error before restoring the original mask.
class WriteSignals final {
 public:
  WriteSignals() noexcept = default;
  WriteSignals(const WriteSignals&) = delete;
  WriteSignals& operator=(const WriteSignals&) = delete;

  [[nodiscard]] Status Block() noexcept {
    if (::sigemptyset(&blocked_) != 0 || ::sigaddset(&blocked_, SIGPIPE) != 0 ||
        ::sigaddset(&blocked_, SIGXFSZ) != 0) {
      return Status::FromErrno(errno, "prepare log write signal set");
    }
    const int error = ::pthread_sigmask(SIG_BLOCK, &blocked_, &original_);
    if (error != 0) {
      return Status::FromErrno(error, "block log write signals");
    }
    active_ = true;
    if (::sigpending(&pending_) != 0) {
      return Status::FromErrno(errno, "inspect pending log write signals");
    }
    return Status::Ok();
  }

  [[nodiscard]] Status Restore(int write_error) noexcept {
    if (!active_) {
      return Status::Ok();
    }
    Status result;
    if (write_error == EPIPE || write_error == EFBIG) {
      const int signal = write_error == EPIPE ? SIGPIPE : SIGXFSZ;
      const int was_pending = ::sigismember(&pending_, signal);
      if (was_pending < 0) {
        result = Status::FromErrno(errno, "inspect prior log write signal");
      } else if (was_pending == 0) {
        result = Consume(signal);
      }
    }
    const int error = ::pthread_sigmask(SIG_SETMASK, &original_, nullptr);
    if (error == 0) {
      active_ = false;
    } else {
      RememberFailure(result, Status::FromErrno(error, "restore log write signal mask"));
    }
    return result;
  }

  ~WriteSignals() noexcept {
    if (active_) {
      (void)Restore(0);
    }
  }

 private:
  [[nodiscard]] static Status Consume(int signal) noexcept {
    sigset_t one{};
    if (::sigemptyset(&one) != 0 || ::sigaddset(&one, signal) != 0) {
      return Status::FromErrno(errno, "prepare pending log signal");
    }
    const timespec immediate{};
    for (;;) {
      const int selected = ::sigtimedwait(&one, nullptr, &immediate);
      if (selected == signal) {
        return Status::Ok();
      }
      const int error = errno;
      if (selected < 0 && error == EINTR) {
        continue;
      }
      // An ignored disposition need not enqueue a pending signal.
      if (selected < 0 && error == EAGAIN) {
        return Status::Ok();
      }
      return selected < 0 ? Status::FromErrno(error, "consume log write signal")
                          : Status::InternalError("Unexpected log write signal");
    }
  }

  sigset_t blocked_{};
  sigset_t original_{};
  sigset_t pending_{};
  bool active_{false};
};

class FileDescriptor final {
 public:
  explicit FileDescriptor(int fd) noexcept : fd_(fd) {}
  FileDescriptor(const FileDescriptor&) = delete;
  FileDescriptor& operator=(const FileDescriptor&) = delete;
  FileDescriptor(FileDescriptor&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
  FileDescriptor& operator=(FileDescriptor&&) = delete;

  ~FileDescriptor() noexcept {
    if (fd_ >= 0) {
      PreserveErrno saved;
      (void)Close({});
    }
  }

  [[nodiscard]] int Get() const noexcept { return fd_; }

  [[nodiscard]] Status RelocateIfReserved(std::string_view path) noexcept {
    if (fd_ > STDERR_FILENO) {
      return Status::Ok();
    }
    int relocated;
    do {
      relocated = ::fcntl(fd_, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    } while (relocated < 0 && errno == EINTR);
    if (relocated < 0) {
      return Status::FromErrno(errno, "relocate log descriptor", path);
    }
    const int original = std::exchange(fd_, relocated);
    if (::close(original) != 0) {
      return Status::FromErrno(errno, "release reserved log descriptor", path);
    }
    return Status::Ok();
  }

  [[nodiscard]] Status Close(std::string_view path) noexcept {
    // Linux may already have reused the number even when close reports EINTR.
    const int detached = std::exchange(fd_, -1);
    if (detached >= 0 && ::close(detached) != 0) {
      return Status::FromErrno(errno, "close log file", path);
    }
    return Status::Ok();
  }

 private:
  int fd_;
};

Status ValidateFile(FileDescriptor& descriptor, std::string_view path) noexcept {
  AETHER_RETURN_IF_ERROR(descriptor.RelocateIfReserved(path));
  struct stat metadata {};
  int rc;
  do {
    rc = ::fstat(descriptor.Get(), &metadata);
  } while (rc < 0 && errno == EINTR);
  if (rc < 0) {
    return Status::FromErrno(errno, "stat log file", path);
  }
  if (!S_ISREG(metadata.st_mode)) {
    return Status::InvalidArgument("Log file destination must be a regular file");
  }

  // Acquisition must not block on a FIFO. Restore ordinary blocking semantics
  // only after validating the opened object, not a pre-open path observation.
  int flags;
  do {
    flags = ::fcntl(descriptor.Get(), F_GETFL);
  } while (flags < 0 && errno == EINTR);
  if (flags < 0) {
    return Status::FromErrno(errno, "get log file flags", path);
  }
  do {
    rc = ::fcntl(descriptor.Get(), F_SETFL, flags & ~O_NONBLOCK);
  } while (rc < 0 && errno == EINTR);
  if (rc < 0) {
    return Status::FromErrno(errno, "set log file flags", path);
  }
  return Status::Ok();
}

struct WriteProgress final {
  std::size_t bytes{0U};
  int error{0};
};

WriteProgress WriteAll(int fd, std::string_view bytes) noexcept {
  constexpr auto limit = static_cast<std::size_t>(std::numeric_limits<ssize_t>::max());
  WriteProgress progress;
  while (progress.bytes < bytes.size()) {
    const auto request = std::min(limit, bytes.size() - progress.bytes);
    const ssize_t completed = ::write(fd, bytes.data() + progress.bytes, request);
    if (completed > 0) {
      progress.bytes += static_cast<std::size_t>(completed);
      continue;
    }
    const int error = completed < 0 ? errno : EIO;
    if (error != EINTR) {
      progress.error = error;
      break;
    }
  }
  return progress;
}

bool CompleteLine(std::string_view line) noexcept {
  return !line.empty() && line.back() == '\n' &&
         line.substr(0U, line.size() - 1U).find_first_of("\r\n") == std::string_view::npos;
}

Status FailedWrite(LogSinkStats& stats, Status error) noexcept {
  Accumulate(stats.failed_writes);
  stats.last_error = error;
  return error;
}

// Caller holds the destination lock for both the initial complete-line
// attempt and any remaining suffix. Progress is never resubmitted.
Status EmitLine(int fd, std::string_view path, std::string_view line,
                bool& unfinished, LogSinkStats& stats, bool* dirty) noexcept {
  if (!CompleteLine(line)) [[unlikely]] {
    return FailedWrite(stats, Status::InvalidArgument("Expected one LF-terminated log line"));
  }
  WriteSignals signals;
  Status status = signals.Block();
  if (!status.ok()) {
    RememberFailure(status, signals.Restore(0));
    return FailedWrite(stats, std::move(status));
  }

  const auto account = [&](std::size_t bytes) noexcept {
    Accumulate(stats.successful_bytes, bytes);
    if (dirty != nullptr && bytes != 0U) {
      *dirty = true;
    }
  };
  int error = 0;
  if (unfinished) {
    // A prior call wrote a prefix and failed. Do not concatenate a new
    // event onto that prefix; keep the recovery flag if even LF fails.
    const WriteProgress boundary = WriteAll(fd, "\n");
    account(boundary.bytes);
    error = boundary.error;
    unfinished = error != 0;
  }
  if (error == 0) {
    const WriteProgress progress = WriteAll(fd, line);
    account(progress.bytes);
    error = progress.error;
    if (error == 0) {
      Accumulate(stats.successful_lines);
    } else if (progress.bytes != 0U) {
      unfinished = true;
      Accumulate(stats.partial_writes);
    }
  }
  Status restored = signals.Restore(error);
  if (error != 0) {
    status = Status::FromErrno(error, "write log line", path);
  }
  RememberFailure(status, std::move(restored));
  if (!status.ok()) {
    return FailedWrite(stats, std::move(status));
  }
  return Status::Ok();
}

struct ConsoleDestination final {
  std::mutex mutex;
  bool unfinished{false};
};

ConsoleDestination& Console() noexcept {
  static ConsoleDestination destination;
  return destination;
}

}  // namespace

Status LogSink::TryWrite(const LogEntryRecord& entry, std::string_view formatted_line) {
  Write(entry, formatted_line);
  return Status::Ok();
}

Status LogSink::TryFlush() {
  Flush();
  return Status::Ok();
}

void StderrLogSink::Write(const LogEntryRecord& entry, std::string_view formatted_line) {
  (void)TryWrite(entry, formatted_line);
}

void StderrLogSink::Flush() {
  (void)TryFlush();
}

Status StderrLogSink::TryWrite(const LogEntryRecord&, std::string_view formatted_line) {
  PreserveErrno saved;
  auto& destination = Console();
  std::lock_guard lock(destination.mutex);
  return EmitLine(STDERR_FILENO, {}, formatted_line, destination.unfinished, stats_, nullptr);
}

Status StderrLogSink::TryFlush() {
  // Descriptor writes are unbuffered. Acquiring the destination lock is a
  // completion barrier; terminals and pipes have no file durability operation.
  std::lock_guard lock(Console().mutex);
  return Status::Ok();
}

LogSinkStats StderrLogSink::GetStats() const {
  std::lock_guard lock(Console().mutex);
  return stats_;
}

struct FileLogSink::State final {
  State(const std::string& destination, bool sync, FileDescriptor&& owner)
      : path(destination), sync_on_error(sync), descriptor(std::move(owner)) {}

  [[nodiscard]] Status SyncLocked() noexcept {
    if (descriptor.Get() < 0) {
      return Status::IoError("Cannot flush a closed log file");
    }
    if (!dirty) {
      return Status::Ok();
    }
    Accumulate(stats.sync_attempts);
    int rc;
    do {
      rc = ::fsync(descriptor.Get());
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
      const int error = errno;
      Accumulate(stats.sync_failures);
      stats.last_error = Status::FromErrno(error, "synchronize log file", path);
      return stats.last_error;
    }
    dirty = false;
    return Status::Ok();
  }

  const std::string path;
  const bool sync_on_error;
  FileDescriptor descriptor;
  mutable std::mutex mutex;
  bool dirty{false};
  bool unfinished{false};
  LogSinkStats stats{};
  Status close_outcome{};
};

FileLogSink::FileLogSink(std::unique_ptr<State> state) noexcept : state_(std::move(state)) {}

Result<std::shared_ptr<FileLogSink>> FileLogSink::Open(
    const std::string& path, bool sync_on_error) noexcept {
  PreserveErrno saved;
  if (path.empty() || path.find('\0') != std::string::npos) {
    return Status::InvalidArgument("Log path is empty or contains a NUL byte");
  }
  constexpr int flags = O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC |
                        O_NOFOLLOW | O_NOCTTY | O_NONBLOCK;
  int fd;
  do {
    fd = ::open(path.c_str(), flags, S_IRUSR | S_IWUSR);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) {
    return Status::FromErrno(errno, "open log file", path);
  }
  FileDescriptor owner(fd);
  Status validation = ValidateFile(owner, path);
  if (!validation.ok()) {
    RememberFailure(validation, owner.Close(path));
    return validation;
  }
  try {
    // The descriptor stays owned across the path copy, object allocation
    // and shared control-block allocation, including each failure path.
    auto state = std::make_unique<State>(path, sync_on_error, std::move(owner));
    return std::shared_ptr<FileLogSink>(new FileLogSink(std::move(state)));
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate file log sink");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Log path exceeds string capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to initialize file log synchronization");
  }
}

FileLogSink::~FileLogSink() noexcept {
  (void)TryClose();
}

void FileLogSink::Write(const LogEntryRecord& entry, std::string_view formatted_line) {
  (void)TryWrite(entry, formatted_line);
}

void FileLogSink::Flush() {
  (void)TryFlush();
}

Status FileLogSink::TryWrite(const LogEntryRecord& entry, std::string_view formatted_line) {
  PreserveErrno saved;
  std::lock_guard lock(state_->mutex);
  if (!state_->stats.open) {
    return FailedWrite(state_->stats, Status::IoError("Cannot write to a closed log file"));
  }
  Status status = EmitLine(state_->descriptor.Get(), state_->path, formatted_line,
                           state_->unfinished, state_->stats, &state_->dirty);
  if (state_->sync_on_error &&
      (entry.level == LogLevel::kError || entry.level == LogLevel::kFatal)) {
    // Even a failed append may have made dirty progress.
    RememberFailure(status, state_->SyncLocked());
  }
  if (!status.ok()) {
    state_->stats.last_error = status;
  }
  return status;
}

Status FileLogSink::TryFlush() {
  PreserveErrno saved;
  std::lock_guard lock(state_->mutex);
  Status status = state_->SyncLocked();
  if (!status.ok()) {
    state_->stats.last_error = status;
  }
  return status;
}

Status FileLogSink::TryClose() noexcept {
  PreserveErrno saved;
  try {
    std::lock_guard lock(state_->mutex);
    if (state_->stats.open) {
      state_->close_outcome = state_->SyncLocked();
      RememberFailure(state_->close_outcome, state_->descriptor.Close(state_->path));
      state_->stats.open = false;
      if (!state_->close_outcome.ok()) {
        state_->stats.last_error = state_->close_outcome;
      }
    }
    return state_->close_outcome;
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to serialize log file close");
  }
}

LogSinkStats FileLogSink::GetStats() const {
  std::lock_guard lock(state_->mutex);
  return state_->stats;
}

bool FileLogSink::sync_on_error() const noexcept {
  return state_->sync_on_error;
}

namespace {

constexpr std::size_t NextSlot(std::size_t position, std::size_t capacity) noexcept {
  return position + 1U == capacity ? 0U : position + 1U;
}

constexpr std::size_t StartSlot(std::size_t next, std::size_t count,
                                std::size_t capacity) noexcept {
  return next >= count ? next - count : capacity - (count - next);
}

// Both rings have immutable slot storage. The two cursor references are read
// only under mutex. Reserve outside the lock and retry if a producer filled
// more slots; geometric growth bounds retries by the requested capacity.
template <typename T>
Result<std::vector<T>> CaptureRecent(
    std::span<const std::shared_ptr<const T>> slots, std::mutex& mutex,
    const std::size_t& next, const std::size_t& retained,
    std::size_t max_entries) noexcept {
  try {
    const std::size_t bound = max_entries == 0U ? slots.size()
                                                : std::min(max_entries, slots.size());
    std::vector<std::shared_ptr<const T>> pins;
    for (;;) {
      std::size_t count;
      {
        std::lock_guard lock(mutex);
        count = std::min(bound, retained);
        if (count <= pins.capacity()) {
          std::size_t index = StartSlot(next, count, slots.size());
          for (std::size_t i = 0U; i < count; ++i) {
            pins.push_back(slots[index]);
            index = NextSlot(index, slots.size());
          }
          break;
        }
      }
      const std::size_t growth = std::min(pins.capacity(), bound - pins.capacity());
      pins.reserve(std::max(count, pins.capacity() + growth));
    }
    std::vector<T> result;
    result.reserve(pins.size());
    for (const auto& pin : pins) {
      if (!pin) [[unlikely]] {
        return Status::InternalError("An occupied log ring slot is empty");
      }
      result.push_back(*pin);
    }
    return result;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate log ring snapshot");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Log ring snapshot exceeds container capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to synchronize log ring snapshot");
  }
}

}  // namespace

MemoryLogSink::MemoryLogSink(std::size_t capacity)
    : slots_(std::max<std::size_t>(1U, capacity)) {}

void MemoryLogSink::Write(const LogEntryRecord& entry, std::string_view formatted_line) {
  (void)TryWrite(entry, formatted_line);
}

void MemoryLogSink::Flush() {
  (void)TryFlush();
}

Status MemoryLogSink::TryWrite(const LogEntryRecord&, std::string_view formatted_line) {
  PreserveErrno saved;
  std::shared_ptr<const std::string> candidate;
  Status error;
  if (!CompleteLine(formatted_line)) {
    error = Status::InvalidArgument("Expected one LF-terminated memory log line");
  } else {
    try {
      candidate = std::make_shared<const std::string>(formatted_line);
    } catch (const std::bad_alloc&) {
      error = Status::OutOfMemory("Unable to own memory log line");
    } catch (const std::length_error&) {
      error = Status::OutOfRange("Memory log line exceeds string capacity");
    }
  }
  {
    std::lock_guard lock(mutex_);
    if (!error.ok()) {
      return FailedWrite(stats_, std::move(error));
    }
    slots_[write_pos_].swap(candidate);
    write_pos_ = NextSlot(write_pos_, Capacity());
    if (retained_count_ == Capacity()) {
      Accumulate(dropped_count_);
    } else {
      ++retained_count_;
    }
    Accumulate(stats_.successful_lines);
    Accumulate(stats_.successful_bytes, formatted_line.size());
  }
  // The displaced line is reclaimed only after unlocking.
  return Status::Ok();
}

Status MemoryLogSink::TryFlush() {
  std::lock_guard lock(mutex_);
  return Status::Ok();
}

Result<std::vector<std::string>> MemoryLogSink::TrySnapshotRecent(
    std::size_t max_entries) const noexcept {
  return CaptureRecent<std::string>(slots_, mutex_, write_pos_, retained_count_, max_entries);
}

std::vector<std::string> MemoryLogSink::SnapshotRecent(std::size_t max_entries) const {
  return UnwrapLogResult(TrySnapshotRecent(max_entries));
}

void MemoryLogSink::Clear() noexcept {
  std::lock_guard lock(mutex_);
  for (std::size_t i = 0U; i < retained_count_; ++i) {
    slots_[i].reset();
  }
  write_pos_ = 0U;
  retained_count_ = 0U;
}

std::size_t MemoryLogSink::RetainedCount() const noexcept {
  std::lock_guard lock(mutex_);
  return retained_count_;
}

uint64_t MemoryLogSink::TotalWritten() const noexcept {
  std::lock_guard lock(mutex_);
  return stats_.successful_lines;
}

uint64_t MemoryLogSink::DroppedCount() const noexcept {
  std::lock_guard lock(mutex_);
  return dropped_count_;
}

LogSinkStats MemoryLogSink::GetStats() const {
  std::lock_guard lock(mutex_);
  return stats_;
}

namespace {

// Applies across logger instances, so A -> B -> A callback cycles cannot
// wait for their own outstanding ticket on the same thread.
thread_local unsigned dispatch_depth = 0U;

// Construct this after all shared owners in the caller. Its destructor then
// advances the turn before a detached sink's last reference can be released.
class DeliveryTurn final {
 public:
  explicit DeliveryTurn(std::atomic<uint64_t>& serving) noexcept : serving_(serving) {}
  DeliveryTurn(const DeliveryTurn&) = delete;
  DeliveryTurn& operator=(const DeliveryTurn&) = delete;

  // Called once under the publication lock. There is no throwing operation
  // between issuance and the guard assuming completion responsibility.
  void Reserve(uint64_t& next) noexcept {
    ticket_ = next++;
    reserved_ = true;
  }

  [[nodiscard]] bool Reserved() const noexcept { return reserved_; }

  void Enter() noexcept {
    uint64_t observed = serving_.load(std::memory_order_acquire);
    while (observed != ticket_) {
      serving_.wait(observed, std::memory_order_acquire);
      observed = serving_.load(std::memory_order_acquire);
    }
    entered_ = true;
    ++dispatch_depth;
  }

  ~DeliveryTurn() noexcept {
    if (reserved_) {
      if (!entered_) {
        Enter();
      }
      serving_.store(ticket_ + 1U, std::memory_order_release);
      // A waiter for any later ticket can wake first; notify_one could leave
      // the actual successor asleep indefinitely.
      serving_.notify_all();
      --dispatch_depth;
    }
  }

 private:
  std::atomic<uint64_t>& serving_;
  uint64_t ticket_{0U};
  bool reserved_{false};
  bool entered_{false};
};

Status InvokeSink(LogSink& sink, const LogEntryRecord* entry,
                  std::string_view line) noexcept {
  try {
    return entry != nullptr ? sink.TryWrite(*entry, line) : sink.TryFlush();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Log sink ran out of memory");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Log sink exceeded container capacity");
  } catch (...) {
    // Only user callback execution is a catch-all boundary. Caller expressions
    // for a logging macro are evaluated before entering the logger.
    return Status::InternalError("Log sink callback threw an exception");
  }
}

}  // namespace

void RingBufferLogger::Configuration::Include(LogLevel minimum, LogFormat format) noexcept {
  for (auto i = static_cast<std::size_t>(minimum); i < format_masks.size(); ++i) {
    format_masks[i] |= FormatBit(format);
  }
}

uint8_t RingBufferLogger::Routes::Formats(LogLevel level) const noexcept {
  uint8_t result = console != nullptr ? kTextBit : 0U;
  if (configured) {
    result |= configured->format_masks[static_cast<std::size_t>(level)];
  }
  return result;
}

RingBufferLogger::RingBufferLogger(std::size_t capacity, LogLevel min_level,
                                   const Clock* clock)
    : owned_slots_(std::max(capacity, kMinimumCapacity)), slots_(owned_slots_) {
  SetLevel(min_level);
  SetClock(clock);
}

RingBufferLogger::RingBufferLogger(std::span<Slot> storage,
                                   StderrLogSink& console) noexcept
    : slots_(storage), routes_{&console, {}}, min_level_(LogLevel::kWarn),
      clock_(&SystemClock::Instance()) {}

RingBufferLogger::~RingBufferLogger() noexcept {
  // Quiescence is the owner's responsibility. Do not invoke user flush
  // callbacks during destruction; final file owners close their descriptors.
  ClearSinks();
}

RingBufferLogger& RingBufferLogger::Global() noexcept {
  // Neither a vector allocation nor an owning control block is needed for
  // the initial binding. The logger is destroyed before its borrowed storage.
  static std::array<Slot, kDefaultCapacity> slots{};
  static StderrLogSink console;
  static RingBufferLogger logger(std::span<Slot>(slots), console);
  return logger;
}

void RingBufferLogger::SetClock(const Clock* clock) noexcept {
  clock_.store(clock != nullptr ? clock : &SystemClock::Instance(),
               std::memory_order_release);
}

Status RingBufferLogger::AddSink(std::shared_ptr<LogSink> sink,
                                 LogLevel min_level, LogFormat format) noexcept {
  PreserveErrno saved;
  if (!sink || min_level > LogLevel::kOff || !ValidFormat(format)) {
    return Status::InvalidArgument("Invalid log sink, threshold or format");
  }
  try {
    for (;;) {
      Routes previous;
      {
        std::lock_guard lock(publication_mutex_);
        previous = routes_;
      }
      const auto& old = previous.configured;
      if (previous.console == sink.get() ||
          (old && std::any_of(old->sinks.begin(), old->sinks.end(),
                              [&](const auto& binding) {
                                return binding.sink.get() == sink.get();
                              }))) {
        return Status::AlreadyExists("Log sink already attached to this logger");
      }

      auto next = std::make_shared<Configuration>();
      const std::size_t count = old ? old->sinks.size() : 0U;
      if (count >= next->sinks.max_size()) {
        return Status::OutOfRange("Too many log sink bindings");
      }
      next->sinks.reserve(count + 1U);
      if (old) {
        next->sinks.insert(next->sinks.end(), old->sinks.begin(), old->sinks.end());
        next->format_masks = old->format_masks;
      }
      next->sinks.push_back({sink, min_level, format});
      next->Include(min_level, format);
      {
        std::lock_guard lock(publication_mutex_);
        // The old reference remains pinned, ruling out address reuse. A
        // concurrent clear of the static binding must also invalidate the copy.
        if (routes_.configured != old || routes_.console != previous.console) {
          continue;
        }
        routes_.configured = std::move(next);
      }
      return Status::Ok();
    }
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to allocate log sink configuration");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Log sink configuration exceeds container capacity");
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to synchronize log sink registration");
  }
}

void RingBufferLogger::ClearSinks() noexcept {
  PreserveErrno saved;
  std::shared_ptr<const Configuration> retired;
  {
    std::lock_guard lock(publication_mutex_);
    routes_.console = nullptr;
    retired = std::move(routes_.configured);
  }
  // Custom sink destructors can reenter the logger after the lock is released.
}

Status RingBufferLogger::TryLog(LogLevel level, std::string_view component,
                                std::string_view message,
                                std::span<const LogField> fields) noexcept {
  if (!ShouldLog(level)) {
    return level > LogLevel::kOff ? Status::InvalidArgument("Invalid event severity")
                                  : Status::Ok();
  }
  PreserveErrno saved;
  Slot published;
  Slot retired;
  Routes routes;
  DeliveryTurn turn(serving_ticket_);
  uint8_t formats = 0U;
  try {
    auto candidate = std::make_shared<LogEntryRecord>();
    const Clock* clock = clock_.load(std::memory_order_acquire);
    candidate->timestamp_us = clock->NowWallTimeUs();
    candidate->thread_id = OriginThreadId();
    if (candidate->thread_id == 0U) [[unlikely]] {
      Increment(thread_id_failures_);
    }
    candidate->level = level;
    candidate->component.assign(component);
    candidate->message.assign(message);
    if (!fields.empty()) {
      candidate->fields.assign(fields.begin(), fields.end());
    }

    std::lock_guard lock(publication_mutex_);
    if (!ShouldLog(level)) {
      return Status::Ok();
    }
    const uint64_t sequence = total_logged_.load(std::memory_order_relaxed);
    if (sequence == kMaxCount) [[unlikely]] {
      Increment(sequence_exhaustion_failures_);
      return Status::OutOfRange("Log sequence space exhausted");
    }
    candidate->seq_no = sequence;
    published = std::move(candidate);
    if (dispatch_depth != 0U) [[unlikely]] {
      Increment(recursive_suppressions_);
    } else {
      formats = routes_.Formats(level);
      if (formats != 0U) {
        routes = routes_;
        turn.Reserve(next_ticket_);
      }
    }

    // From reservation through publication only nonthrowing operations remain.
    retired = std::move(slots_[write_pos_]);
    slots_[write_pos_] = published;
    write_pos_ = NextSlot(write_pos_, Capacity());
    if (retained_count_ < Capacity()) {
      ++retained_count_;
    }
    total_logged_.store(sequence + 1U, std::memory_order_release);
  } catch (const std::bad_alloc&) {
    Increment(preparation_failures_);
    return Status::OutOfMemory("Unable to own structured log event");
  } catch (const std::length_error&) {
    Increment(preparation_failures_);
    return Status::OutOfRange("Structured log event exceeds container capacity");
  } catch (const std::system_error&) {
    Increment(preparation_failures_);
    return Status::InternalError("Unable to synchronize log event publication");
  }

  retired.reset();
  if (turn.Reserved()) {
    turn.Enter();
    (void)Dispatch(routes, published.get(), formats);
  }
  return Status::Ok();
}

Status RingBufferLogger::Dispatch(const Routes& routes, const LogEntryRecord* entry,
                                  uint8_t formats) noexcept {
  // Only the serving ticket builds output. One failing format must not prevent
  // delivery to sinks using the other format.
  Status first_error;
  Result<std::string> text;
  Result<std::string> json;
  if (entry != nullptr) {
    if ((formats & kTextBit) != 0U) {
      text = TryFormatTextLine(*entry);
      if (!text.ok()) {
        Increment(formatting_failures_);
        RememberFailure(first_error, text.status());
      }
    }
    if ((formats & kJsonBit) != 0U) {
      json = TryFormatJsonLine(*entry);
      if (!json.ok()) {
        Increment(formatting_failures_);
        RememberFailure(first_error, json.status());
      }
    }
  }

  const auto deliver = [&](LogSink& sink, LogFormat format) noexcept {
    std::string_view line;
    if (entry != nullptr) {
      const auto& rendered = format == LogFormat::kText ? text : json;
      if (!rendered.ok()) {
        return;
      }
      line = rendered.value();
    }
    Status outcome = InvokeSink(sink, entry, line);
    if (!outcome.ok()) {
      Increment(entry == nullptr ? flush_failures_ : sink_failures_);
      RememberFailure(first_error, std::move(outcome));
    }
  };

  if (routes.console != nullptr) {
    deliver(*routes.console, LogFormat::kText);
  }
  if (routes.configured) {
    for (const auto& binding : routes.configured->sinks) {
      if (entry == nullptr || entry->level >= binding.min_level) {
        deliver(*binding.sink, binding.format);
      }
    }
  }
  return first_error;
}

Status RingBufferLogger::TryFlush() noexcept {
  PreserveErrno saved;
  if (dispatch_depth != 0U) {
    Increment(flush_failures_);
    return Status::Busy("Cannot flush from a log sink callback");
  }
  Routes routes;
  DeliveryTurn turn(serving_ticket_);
  try {
    std::lock_guard lock(publication_mutex_);
    routes = routes_;
    // Even an empty configuration can have earlier detached turns in flight.
    turn.Reserve(next_ticket_);
  } catch (const std::system_error&) {
    Increment(flush_failures_);
    return Status::InternalError("Unable to synchronize log flush");
  }
  turn.Enter();
  return Dispatch(routes, nullptr, 0U);
}

Result<std::vector<LogEntryRecord>> RingBufferLogger::TrySnapshotRecent(
    std::size_t max_entries) const noexcept {
  return CaptureRecent<LogEntryRecord>(slots_, publication_mutex_, write_pos_,
                                       retained_count_, max_entries);
}

std::vector<LogEntryRecord> RingBufferLogger::SnapshotRecent(std::size_t max_entries) const {
  return UnwrapLogResult(TrySnapshotRecent(max_entries));
}

RingBufferLoggerStats RingBufferLogger::GetStats() const noexcept {
  RingBufferLoggerStats result;
  result.capacity = Capacity();
  result.total_logged = TotalLoggedCount();
  result.retained_events = static_cast<std::size_t>(
      std::min<uint64_t>(result.total_logged, result.capacity));
  result.dropped_ring_events = result.total_logged - result.retained_events;
  result.preparation_failures = preparation_failures_.load(std::memory_order_relaxed);
  result.formatting_failures = formatting_failures_.load(std::memory_order_relaxed);
  result.sink_failures = sink_failures_.load(std::memory_order_relaxed);
  result.flush_failures = flush_failures_.load(std::memory_order_relaxed);
  result.recursive_suppressions = recursive_suppressions_.load(std::memory_order_relaxed);
  result.thread_id_failures = thread_id_failures_.load(std::memory_order_relaxed);
  result.sequence_exhaustion_failures =
      sequence_exhaustion_failures_.load(std::memory_order_relaxed);
  return result;
}

Status RingBufferLogger::ValidateInvariants() const noexcept {
  try {
    std::lock_guard lock(publication_mutex_);
    const uint64_t total = total_logged_.load(std::memory_order_relaxed);
    if (Capacity() < kMinimumCapacity || write_pos_ >= Capacity() ||
        write_pos_ != total % Capacity() ||
        retained_count_ != std::min<uint64_t>(total, Capacity())) {
      return Status::InternalError("Inconsistent log ring cursor or retention count");
    }
    std::size_t index = StartSlot(write_pos_, retained_count_, Capacity());
    const uint64_t oldest = total - retained_count_;
    for (std::size_t i = 0U; i < Capacity(); ++i) {
      const auto& slot = slots_[index];
      if (i < retained_count_) {
        if (!slot || slot->seq_no != oldest + i || slot->level >= LogLevel::kOff) {
          return Status::InternalError("Inconsistent retained event order or severity");
        }
      } else if (slot) {
        return Status::InternalError("Unoccupied log slot retains an event");
      }
      index = NextSlot(index, Capacity());
    }
    if (routes_.configured) {
      Configuration expected;
      for (const auto& binding : routes_.configured->sinks) {
        if (!binding.sink || !ValidFormat(binding.format) ||
            binding.min_level > LogLevel::kOff) {
          return Status::InternalError("Invalid published log sink binding");
        }
        expected.Include(binding.min_level, binding.format);
      }
      if (expected.format_masks != routes_.configured->format_masks) {
        return Status::InternalError("Log sink eligibility cache mismatch");
      }
    }
    return Status::Ok();
  } catch (const std::system_error&) {
    return Status::InternalError("Unable to inspect log ring invariants");
  }
}

}  // namespace aether::common
