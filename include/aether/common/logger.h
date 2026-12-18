#pragma once

#include <array>
#include <atomic>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "aether/common/clock.h"
#include "aether/common/slice.h"
#include "aether/common/status.h"
#include "aether/common/temporal.h"

namespace aether::common {

enum class LogLevel : uint8_t {
  kTrace = 0,
  kDebug = 1,
  kInfo = 2,
  kWarn = 3,
  kError = 4,
  kFatal = 5,
  kOff = 6
};

enum class LogFormat : uint8_t { kText = 0, kJsonLines = 1 };

static_assert(std::atomic<LogLevel>::is_always_lock_free);
static_assert(static_cast<uint8_t>(LogLevel::kFatal) + 1U ==
              static_cast<uint8_t>(LogLevel::kOff));

[[nodiscard]] std::string_view LogLevelName(LogLevel level) noexcept;

struct LogField final {
  std::string key;
  std::string value;
};

namespace detail {
[[nodiscard]] std::string FormatSignedLogValue(int64_t value);
[[nodiscard]] std::string FormatUnsignedLogValue(uint64_t value);
}  // namespace detail

// Constraining the boolean path prevents unrelated pointers from silently
// turning into "true". Character-sized integers are numerical fields too.
template <std::integral T>
[[nodiscard]] LogField KV(std::string_view key, T value) {
  static_assert(sizeof(T) <= sizeof(uint64_t));
  if constexpr (std::same_as<T, bool>) {
    return {std::string(key), value ? "true" : "false"};
  } else if constexpr (std::is_signed_v<T>) {
    return {std::string(key), detail::FormatSignedLogValue(static_cast<int64_t>(value))};
  } else {
    return {std::string(key), detail::FormatUnsignedLogValue(static_cast<uint64_t>(value))};
  }
}

[[nodiscard]] LogField KV(std::string_view key, float value);
[[nodiscard]] LogField KV(std::string_view key, double value);
[[nodiscard]] LogField KV(std::string_view key, long double value);
[[nodiscard]] LogField KV(std::string_view key, Slice value);
[[nodiscard]] LogField KV(std::string_view key, ErrorCode value);

[[nodiscard]] inline LogField KV(std::string_view key, std::string_view value) {
  return {std::string(key), std::string(value)};
}

[[nodiscard]] inline LogField KV(std::string_view key, const std::string& value) {
  return KV(key, std::string_view(value));
}

[[nodiscard]] inline LogField KV(std::string_view key, std::nullptr_t) {
  return {std::string(key), "null"};
}

// Do not decay arrays into pointers: literals can contain embedded zeroes.
template <std::size_t N>
[[nodiscard]] LogField KV(std::string_view key, const char (&value)[N]) {
  return KV(key, std::string_view(value, value[N - 1U] == '\0' ? N - 1U : N));
}

template <typename T>
  requires(std::same_as<std::remove_cvref_t<T>, const char*> ||
           std::same_as<std::remove_cvref_t<T>, char*>)
[[nodiscard]] LogField KV(std::string_view key, T&& value) {
  return value == nullptr ? KV(key, nullptr) : KV(key, std::string_view(value));
}

// An independently owned event. Only the order of publication is monotonic;
// wall time can move backwards. Repeated keys retain their insertion order.
struct LogEntryRecord final {
  uint64_t seq_no{0U};
  int64_t timestamp_us{0};
  LogLevel level{LogLevel::kInfo};
  uint64_t thread_id{0U};
  std::string component;
  std::string message;
  std::vector<LogField> fields;
};

struct LogSinkStats final {
  uint64_t successful_lines{0U};
  uint64_t successful_bytes{0U};
  uint64_t failed_writes{0U};
  uint64_t partial_writes{0U};
  uint64_t sync_attempts{0U};
  uint64_t sync_failures{0U};
  bool open{true};
  Status last_error{};
};

struct RingBufferLoggerStats final {
  std::size_t capacity{0U};
  std::size_t retained_events{0U};
  uint64_t total_logged{0U};
  uint64_t dropped_ring_events{0U};
  uint64_t preparation_failures{0U};
  uint64_t formatting_failures{0U};
  uint64_t sink_failures{0U};
  uint64_t flush_failures{0U};
  uint64_t recursive_suppressions{0U};
  uint64_t thread_id_failures{0U};
  uint64_t sequence_exhaustion_failures{0U};
};

// Both callback arguments are borrowed until return. A sink shared by several
// loggers must synchronize its destination. Callbacks must not wait on work
// that requires their own delivery turn. Nested logging retains records only.
class LogSink {
 public:
  virtual ~LogSink() noexcept = default;
  virtual void Write(const LogEntryRecord& entry, std::string_view formatted_line) = 0;
  virtual void Flush() = 0;

  // Custom sinks need implement only the two ordinary callbacks. Built-ins
  // override the checked operations and preserve failures in their diagnostics.
  [[nodiscard]] virtual Status TryWrite(const LogEntryRecord& entry,
                                        std::string_view formatted_line);
  [[nodiscard]] virtual Status TryFlush();
};

class StderrLogSink final : public LogSink {
 public:
  StderrLogSink() noexcept = default;
  StderrLogSink(const StderrLogSink&) = delete;
  StderrLogSink& operator=(const StderrLogSink&) = delete;

  void Write(const LogEntryRecord& entry, std::string_view formatted_line) override;
  void Flush() override;
  [[nodiscard]] Status TryWrite(const LogEntryRecord& entry,
                                std::string_view formatted_line) override;
  [[nodiscard]] Status TryFlush() override;
  [[nodiscard]] LogSinkStats GetStats() const;

 private:
  // Protected by the same process-wide lock as the physical destination.
  LogSinkStats stats_{};
};

class FileLogSink final : public LogSink {
 public:
  [[nodiscard]] static Result<std::shared_ptr<FileLogSink>> Open(
      const std::string& path, bool sync_on_error = true) noexcept;

  FileLogSink(const FileLogSink&) = delete;
  FileLogSink& operator=(const FileLogSink&) = delete;
  ~FileLogSink() noexcept override;

  void Write(const LogEntryRecord& entry, std::string_view formatted_line) override;
  void Flush() override;
  [[nodiscard]] Status TryWrite(const LogEntryRecord& entry,
                                std::string_view formatted_line) override;
  [[nodiscard]] Status TryFlush() override;
  // Serializes with writes. Repeated closes return the original close result.
  [[nodiscard]] Status TryClose() noexcept;
  [[nodiscard]] LogSinkStats GetStats() const;
  [[nodiscard]] bool sync_on_error() const noexcept;

 private:
  struct State;
  explicit FileLogSink(std::unique_ptr<State> state) noexcept;
  std::unique_ptr<State> state_;
};

class MemoryLogSink final : public LogSink {
 public:
  explicit MemoryLogSink(std::size_t capacity = 2048U);
  MemoryLogSink(const MemoryLogSink&) = delete;
  MemoryLogSink& operator=(const MemoryLogSink&) = delete;

  void Write(const LogEntryRecord& entry, std::string_view formatted_line) override;
  void Flush() override;
  [[nodiscard]] Status TryWrite(const LogEntryRecord& entry,
                                std::string_view formatted_line) override;
  [[nodiscard]] Status TryFlush() override;

  [[nodiscard]] std::vector<std::string> SnapshotRecent(
      std::size_t max_entries = 0U) const;
  [[nodiscard]] Result<std::vector<std::string>> TrySnapshotRecent(
      std::size_t max_entries = 0U) const noexcept;
  // Clear retained lines only. Lifetime successful and overwrite counts survive.
  void Clear() noexcept;
  [[nodiscard]] std::size_t Capacity() const noexcept { return slots_.size(); }
  [[nodiscard]] std::size_t RetainedCount() const noexcept;
  [[nodiscard]] uint64_t TotalWritten() const noexcept;
  [[nodiscard]] uint64_t DroppedCount() const noexcept;
  [[nodiscard]] LogSinkStats GetStats() const;

 private:
  mutable std::mutex mutex_;
  std::vector<std::shared_ptr<const std::string>> slots_;
  std::size_t write_pos_{0U};
  std::size_t retained_count_{0U};
  uint64_t dropped_count_{0U};
  LogSinkStats stats_{};
};

// Synchronous delivery; capture and inspection do not hold the publication
// lock during I/O. Capacity bounds retained records, not their byte sizes.
// Never supply credentials: the ring retains events even without sinks.
// Stop producers and observers before destruction. Not async-signal-safe.
class RingBufferLogger final {
 public:
  static constexpr std::size_t kDefaultCapacity = 2048U;
  static constexpr std::size_t kMinimumCapacity = 16U;

  // Standalone instances have no external sinks. The global instance starts
  // at warning level with a built-in diagnostic sink and static slot storage.
  explicit RingBufferLogger(std::size_t capacity = kDefaultCapacity,
                            LogLevel min_level = LogLevel::kTrace,
                            const Clock* clock = nullptr);
  RingBufferLogger(const RingBufferLogger&) = delete;
  RingBufferLogger& operator=(const RingBufferLogger&) = delete;
  RingBufferLogger(RingBufferLogger&&) = delete;
  RingBufferLogger& operator=(RingBufferLogger&&) = delete;
  ~RingBufferLogger() noexcept;

  [[nodiscard]] static RingBufferLogger& Global() noexcept;

  [[nodiscard]] bool ShouldLog(LogLevel level) const noexcept {
    return level < LogLevel::kOff && level >= min_level_.load(std::memory_order_relaxed);
  }
  void SetLevel(LogLevel level) noexcept {
    min_level_.store(level < LogLevel::kOff ? level : LogLevel::kOff,
                     std::memory_order_relaxed);
  }
  [[nodiscard]] LogLevel Level() const noexcept {
    return min_level_.load(std::memory_order_relaxed);
  }

  // Borrowed. Keep the old clock alive until overlapping calls have finished.
  // Passing nullptr restores the system clock.
  void SetClock(const Clock* clock) noexcept;

  // A filtered event is a successful no-op. After publication delivery failures
  // are counted, not reported as a rejection that might prompt a duplicate retry.
  [[nodiscard]] Status TryLog(LogLevel level, std::string_view component,
                              std::string_view message,
                              std::span<const LogField> fields = {}) noexcept;
  [[nodiscard]] Status TryLog(LogLevel level, std::string_view component,
                              std::string_view message,
                              std::initializer_list<LogField> fields) noexcept {
    return TryLog(level, component, message,
                  std::span<const LogField>(fields.begin(), fields.size()));
  }
  void Log(LogLevel level, std::string_view component, std::string_view message,
           std::span<const LogField> fields = {}) noexcept {
    (void)TryLog(level, component, message, fields);
  }
  void Log(LogLevel level, std::string_view component, std::string_view message,
           std::initializer_list<LogField> fields) noexcept {
    (void)TryLog(level, component, message, fields);
  }

  [[nodiscard]] Status AddSink(std::shared_ptr<LogSink> sink,
                               LogLevel min_level = LogLevel::kTrace,
                               LogFormat format = LogFormat::kText) noexcept;
  // Already published events keep their bindings. Flush before detaching if
  // persistence of the old destinations is required.
  void ClearSinks() noexcept;
  [[nodiscard]] Status TryFlush() noexcept;
  void Flush() noexcept { (void)TryFlush(); }

  // Zero selects all retained events. A nonzero bound selects the newest
  // suffix; results always own their data in ascending sequence order.
  [[nodiscard]] std::vector<LogEntryRecord> SnapshotRecent(
      std::size_t max_entries = 0U) const;
  [[nodiscard]] Result<std::vector<LogEntryRecord>> TrySnapshotRecent(
      std::size_t max_entries = 0U) const noexcept;

  [[nodiscard]] uint64_t TotalLoggedCount() const noexcept {
    return total_logged_.load(std::memory_order_acquire);
  }
  [[nodiscard]] uint64_t DroppedRingCount() const noexcept {
    const uint64_t total = TotalLoggedCount();
    return total > Capacity() ? total - Capacity() : 0U;
  }
  [[nodiscard]] std::size_t Capacity() const noexcept { return slots_.size(); }
  [[nodiscard]] RingBufferLoggerStats GetStats() const noexcept;
  [[nodiscard]] Status ValidateInvariants() const noexcept;

  // Each result has one final LF. The allocating convenience forms throw on
  // failure; the checked forms do not publish partially formatted lines.
  [[nodiscard]] static std::string FormatTextLine(const LogEntryRecord& entry);
  [[nodiscard]] static std::string FormatJsonLine(const LogEntryRecord& entry);
  [[nodiscard]] static Result<std::string> TryFormatTextLine(
      const LogEntryRecord& entry) noexcept;
  [[nodiscard]] static Result<std::string> TryFormatJsonLine(
      const LogEntryRecord& entry) noexcept;

 private:
  using Slot = std::shared_ptr<const LogEntryRecord>;

  struct SinkBinding final {
    std::shared_ptr<LogSink> sink;
    LogLevel min_level;
    LogFormat format;
  };

  struct Configuration final {
    std::vector<SinkBinding> sinks;
    std::array<uint8_t, static_cast<std::size_t>(LogLevel::kOff)> format_masks{};
    void Include(LogLevel minimum, LogFormat format) noexcept;
  };

  struct Routes final {
    // Only the static global instance can install this process-lifetime sink.
    StderrLogSink* console{nullptr};
    std::shared_ptr<const Configuration> configured{};
    [[nodiscard]] uint8_t Formats(LogLevel level) const noexcept;
  };

  RingBufferLogger(std::span<Slot> storage, StderrLogSink& console) noexcept;
  // A null entry denotes a flush barrier. Caller owns the delivery turn.
  [[nodiscard]] Status Dispatch(const Routes& routes, const LogEntryRecord* entry,
                                uint8_t formats) noexcept;

  std::vector<Slot> owned_slots_{};
  const std::span<Slot> slots_;
  mutable std::mutex publication_mutex_;
  std::size_t write_pos_{0U};
  std::size_t retained_count_{0U};
  Routes routes_{};
  uint64_t next_ticket_{0U};

  alignas(64) std::atomic<LogLevel> min_level_{LogLevel::kTrace};
  std::atomic<const Clock*> clock_{nullptr};
  alignas(64) std::atomic<uint64_t> serving_ticket_{0U};
  std::atomic<uint64_t> total_logged_{0U};
  std::atomic<uint64_t> preparation_failures_{0U};
  std::atomic<uint64_t> formatting_failures_{0U};
  std::atomic<uint64_t> sink_failures_{0U};
  std::atomic<uint64_t> flush_failures_{0U};
  std::atomic<uint64_t> recursive_suppressions_{0U};
  std::atomic<uint64_t> thread_id_failures_{0U};
  std::atomic<uint64_t> sequence_exhaustion_failures_{0U};
};

namespace detail {

[[nodiscard]] inline RingBufferLogger* LoggerPointer(RingBufferLogger& logger) noexcept {
  return &logger;
}

[[nodiscard]] inline RingBufferLogger* LoggerPointer(RingBufferLogger* logger) noexcept {
  return logger;
}

}  // namespace detail
}  // namespace aether::common

namespace aether {

using common::FileLogSink;
using common::KV;
using common::LogEntryRecord;
using common::LogField;
using common::LogFormat;
using common::LogLevel;
using common::LogLevelName;
using common::LogSink;
using common::LogSinkStats;
using common::MemoryLogSink;
using common::RingBufferLogger;
using common::RingBufferLoggerStats;
using common::StderrLogSink;

}  // namespace aether

// Caller expressions, including KV construction, run only after admission.
// Exceptions from caller expressions are not swallowed by the logging macros.
#define AETHER_DETAIL_LOG_IMPL(target, severity, logger, component, message, ...)  \
  do {                                                                             \
    if (auto* target = ::aether::common::detail::LoggerPointer((logger));           \
        target != nullptr && target->ShouldLog(severity)) {                        \
      target->Log(severity, (component), (message) __VA_OPT__(,                    \
          ::std::initializer_list<::aether::common::LogField>{__VA_ARGS__}));      \
    }                                                                              \
  } while (false)

#define AETHER_DETAIL_LOG_AT(severity, ...)                                       \
  AETHER_DETAIL_LOG_IMPL(AETHER_STATUS_IMPL_CONCAT(_aether_log_, __COUNTER__),    \
                         ::aether::common::LogLevel::severity, __VA_ARGS__)

#define AETHER_LOG_TRACE(...) AETHER_DETAIL_LOG_AT(kTrace, __VA_ARGS__)
#define AETHER_LOG_DEBUG(...) AETHER_DETAIL_LOG_AT(kDebug, __VA_ARGS__)
#define AETHER_LOG_INFO(...) AETHER_DETAIL_LOG_AT(kInfo, __VA_ARGS__)
#define AETHER_LOG_WARN(...) AETHER_DETAIL_LOG_AT(kWarn, __VA_ARGS__)
#define AETHER_LOG_ERROR(...) AETHER_DETAIL_LOG_AT(kError, __VA_ARGS__)
#define AETHER_LOG_FATAL(...) AETHER_DETAIL_LOG_AT(kFatal, __VA_ARGS__)
