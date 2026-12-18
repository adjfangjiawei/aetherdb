#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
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

enum class LogFormat : uint8_t {
  kText = 0,
  kJsonLines = 1
};

[[nodiscard]] std::string_view LogLevelName(LogLevel level) noexcept;

struct LogField final {
  std::string key;
  std::string value;

  LogField() = default;
  LogField(std::string field_key, std::string field_value)
      : key(std::move(field_key)), value(std::move(field_value)) {}
};

namespace detail {
[[nodiscard]] std::string FormatSignedLogValue(int64_t value);
[[nodiscard]] std::string FormatUnsignedLogValue(uint64_t value);
[[nodiscard]] std::string FormatFloatingLogValue(double value);
[[nodiscard]] std::string FormatSliceLogValue(Slice value);
[[nodiscard]] std::string FormatErrorCodeLogValue(ErrorCode value);
[[nodiscard]] std::string FormatTextLogValue(std::string_view value);
[[nodiscard]] std::string FormatNullLogValue();

template <typename T>
concept SignedLogInteger =
    std::is_integral_v<std::remove_cvref_t<T>> &&
    std::is_signed_v<std::remove_cvref_t<T>> &&
    !std::is_same_v<std::remove_cvref_t<T>, bool>;

template <typename T>
concept UnsignedLogInteger =
    std::is_integral_v<std::remove_cvref_t<T>> &&
    std::is_unsigned_v<std::remove_cvref_t<T>> &&
    !std::is_same_v<std::remove_cvref_t<T>, bool>;

class RingBufferLogger;
[[nodiscard]] RingBufferLogger* LoggerPointer(RingBufferLogger& logger) noexcept;
[[nodiscard]] RingBufferLogger* LoggerPointer(RingBufferLogger* logger) noexcept;
}  // namespace detail

[[nodiscard]] inline LogField KV(std::string_view key, bool value) {
  return {std::string(key), value ? "true" : "false"};
}

template <detail::SignedLogInteger T>
[[nodiscard]] LogField KV(std::string_view key, T value) {
  return {std::string(key), detail::FormatSignedLogValue(static_cast<int64_t>(value))};
}

template <detail::UnsignedLogInteger T>
[[nodiscard]] LogField KV(std::string_view key, T value) {
  return {std::string(key), detail::FormatUnsignedLogValue(static_cast<uint64_t>(value))};
}

template <typename T>
  requires std::is_floating_point_v<std::remove_cvref_t<T>>
[[nodiscard]] LogField KV(std::string_view key, T value) {
  return {std::string(key), detail::FormatFloatingLogValue(static_cast<double>(value))};
}

[[nodiscard]] inline LogField KV(std::string_view key, std::string_view value) {
  return {std::string(key), detail::FormatTextLogValue(value)};
}

[[nodiscard]] inline LogField KV(std::string_view key, const std::string& value) {
  return KV(key, std::string_view(value));
}

[[nodiscard]] inline LogField KV(std::string_view key, const char* value) {
  return {std::string(key), value != nullptr
                                 ? detail::FormatTextLogValue(std::string_view(value))
                                 : detail::FormatNullLogValue()};
}

template <std::size_t N>
[[nodiscard]] LogField KV(std::string_view key, const char (&value)[N]) {
  const std::size_t length = N > 0U && value[N - 1U] == '\0' ? N - 1U : N;
  return {std::string(key), detail::FormatTextLogValue(std::string_view(value, length))};
}

[[nodiscard]] inline LogField KV(std::string_view key, Slice value) {
  return {std::string(key), detail::FormatSliceLogValue(value)};
}

[[nodiscard]] inline LogField KV(std::string_view key, ErrorCode value) {
  return {std::string(key), detail::FormatErrorCodeLogValue(value)};
}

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
  uint64_t recursive_suppressions{0U};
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

class LogSink {
 public:
  virtual ~LogSink() noexcept = default;

  virtual void Write(const LogEntryRecord& entry, std::string_view formatted_line) = 0;
  virtual void Flush() = 0;

  // Default adapters preserve compatibility for simple custom sinks. Built-in
  // sinks override these methods to provide checked POSIX and allocation errors.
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
  mutable std::mutex stats_mutex_;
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
  ~MemoryLogSink() noexcept override = default;

  void Write(const LogEntryRecord& entry, std::string_view formatted_line) override;
  void Flush() override;
  [[nodiscard]] Status TryWrite(const LogEntryRecord& entry,
                                std::string_view formatted_line) override;
  [[nodiscard]] Status TryFlush() override;

  [[nodiscard]] std::vector<std::string> SnapshotRecent(std::size_t max_entries = 0U) const;
  [[nodiscard]] Result<std::vector<std::string>> TrySnapshotRecent(
      std::size_t max_entries = 0U) const noexcept;
  void Clear() noexcept;
  [[nodiscard]] std::size_t Capacity() const noexcept { return capacity_; }
  [[nodiscard]] std::size_t RetainedCount() const noexcept;
  [[nodiscard]] uint64_t TotalWritten() const noexcept;
  [[nodiscard]] uint64_t DroppedCount() const noexcept;
  [[nodiscard]] LogSinkStats GetStats() const;

 private:
  const std::size_t capacity_;
  mutable std::mutex mutex_;
  std::vector<std::shared_ptr<const std::string>> slots_;
  std::size_t write_pos_{0U};
  std::size_t retained_count_{0U};
  uint64_t total_written_{0U};
  uint64_t dropped_count_{0U};
  LogSinkStats stats_{};
};

class RingBufferLogger final {
 public:
  static constexpr std::size_t kDefaultCapacity = 2048U;
  static constexpr std::size_t kMinimumCapacity = 16U;

  explicit RingBufferLogger(
      std::size_t capacity = kDefaultCapacity,
      LogLevel min_level = LogLevel::kTrace,
      const Clock* clock = nullptr);
  RingBufferLogger(const RingBufferLogger&) = delete;
  RingBufferLogger& operator=(const RingBufferLogger&) = delete;
  RingBufferLogger(RingBufferLogger&&) = delete;
  RingBufferLogger& operator=(RingBufferLogger&&) = delete;
  ~RingBufferLogger() noexcept;

  [[nodiscard]] static RingBufferLogger& Global() noexcept;

  [[nodiscard]] bool ShouldLog(LogLevel level) const noexcept;
  void SetLevel(LogLevel level) noexcept;
  [[nodiscard]] LogLevel Level() const noexcept;
  void SetClock(const Clock* clock) noexcept;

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
           std::span<const LogField> fields = {}) noexcept;
  void Log(LogLevel level, std::string_view component, std::string_view message,
           std::initializer_list<LogField> fields) noexcept {
    Log(level, component, message,
        std::span<const LogField>(fields.begin(), fields.size()));
  }

  [[nodiscard]] Status AddSink(std::shared_ptr<LogSink> sink,
                               LogLevel min_level = LogLevel::kTrace,
                               LogFormat format = LogFormat::kText) noexcept;
  void ClearSinks() noexcept;
  [[nodiscard]] Status TryFlush() noexcept;
  void Flush() noexcept;

  [[nodiscard]] std::vector<LogEntryRecord> SnapshotRecent(
      std::size_t max_entries = 0U) const;
  [[nodiscard]] Result<std::vector<LogEntryRecord>> TrySnapshotRecent(
      std::size_t max_entries = 0U) const noexcept;

  [[nodiscard]] uint64_t TotalLoggedCount() const noexcept;
  [[nodiscard]] uint64_t DroppedRingCount() const noexcept;
  [[nodiscard]] std::size_t Capacity() const noexcept { return capacity_; }
  [[nodiscard]] RingBufferLoggerStats GetStats() const noexcept;

  [[nodiscard]] static std::string FormatTextLine(const LogEntryRecord& entry);
  [[nodiscard]] static std::string FormatJsonLine(const LogEntryRecord& entry);
  [[nodiscard]] static Result<std::string> TryFormatTextLine(
      const LogEntryRecord& entry) noexcept;
  [[nodiscard]] static Result<std::string> TryFormatJsonLine(
      const LogEntryRecord& entry) noexcept;

 private:
  struct SinkBinding final {
    std::shared_ptr<LogSink> sink;
    LogLevel min_level{LogLevel::kTrace};
    LogFormat format{LogFormat::kText};
  };

  struct Configuration final {
    std::vector<SinkBinding> sinks;
    std::array<uint8_t, 6> format_masks{};
    bool include_default_stderr{false};
  };

  using Slot = std::shared_ptr<const LogEntryRecord>;

  RingBufferLogger(Slot* static_slots, std::size_t capacity, LogLevel min_level,
                   const Clock* clock, bool include_default_stderr) noexcept;
  [[nodiscard]] Status Deliver(uint64_t ticket,
                               const std::shared_ptr<const LogEntryRecord>& entry,
                               const std::shared_ptr<const Configuration>& configuration,
                               bool include_default_stderr,
                               uint8_t format_mask) noexcept;
  [[nodiscard]] Status FinishTicket(uint64_t ticket,
                                    const std::shared_ptr<const LogEntryRecord>& entry,
                                    const std::shared_ptr<const Configuration>& configuration,
                                    bool include_default_stderr,
                                    uint8_t format_mask) noexcept;
  [[nodiscard]] Status FlushTicket(
      uint64_t ticket, const std::shared_ptr<const Configuration>& configuration,
      bool include_default_stderr) noexcept;
  void CompleteTicket(uint64_t ticket) noexcept;
  [[nodiscard]] Result<std::vector<std::shared_ptr<const LogEntryRecord>>>
  CaptureHandles(std::size_t max_entries) const noexcept;

  const std::size_t capacity_;
  std::unique_ptr<Slot[]> owned_slots_{};
  Slot* slots_{nullptr};
  mutable std::mutex publication_mutex_;
  std::size_t write_pos_{0U};
  std::size_t retained_count_{0U};
  uint64_t next_sequence_{0U};
  bool sequence_exhausted_{false};

  std::shared_ptr<const Configuration> configuration_{};
  bool include_default_stderr_{false};
  uint64_t next_ticket_{0U};
  std::atomic<uint64_t> serving_ticket_{0U};

  std::atomic<LogLevel> min_level_{LogLevel::kTrace};
  std::atomic<const Clock*> clock_{nullptr};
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
[[nodiscard]] RingBufferLogger* LoggerPointer(RingBufferLogger& logger) noexcept;
[[nodiscard]] RingBufferLogger* LoggerPointer(RingBufferLogger* logger) noexcept;
}  // namespace detail

}  // namespace aether::common

namespace aether {
using common::FileLogSink;
using common::LogEntryRecord;
using common::LogField;
using common::LogFormat;
using common::LogLevel;
using common::LogSink;
using common::LogSinkStats;
using common::MemoryLogSink;
using common::RingBufferLogger;
using common::RingBufferLoggerStats;
using common::StderrLogSink;
using common::KV;
}  // namespace aether

#define AETHER_DETAIL_LOG_IMPL(logger_expr, level_value, component_expr, message_expr, ...) \
  do {                                                                                     \
    auto* _aether_log_target =                                                            \
        ::aether::common::detail::LoggerPointer((logger_expr));                            \
    if (_aether_log_target != nullptr && _aether_log_target->ShouldLog(level_value)) {      \
      (void)_aether_log_target->TryLog(                                                     \
          level_value, (component_expr), (message_expr),                                  \
          {__VA_ARGS__});                                                                  \
    }                                                                                      \
  } while (false)

#define AETHER_LOG_TRACE(logger_expr, component_expr, message_expr, ...) \
  AETHER_DETAIL_LOG_IMPL(logger_expr, ::aether::common::LogLevel::kTrace, \
                         component_expr, message_expr __VA_OPT__(,) __VA_ARGS__)
#define AETHER_LOG_DEBUG(logger_expr, component_expr, message_expr, ...) \
  AETHER_DETAIL_LOG_IMPL(logger_expr, ::aether::common::LogLevel::kDebug, \
                         component_expr, message_expr __VA_OPT__(,) __VA_ARGS__)
#define AETHER_LOG_INFO(logger_expr, component_expr, message_expr, ...) \
  AETHER_DETAIL_LOG_IMPL(logger_expr, ::aether::common::LogLevel::kInfo, \
                         component_expr, message_expr __VA_OPT__(,) __VA_ARGS__)
#define AETHER_LOG_WARN(logger_expr, component_expr, message_expr, ...) \
  AETHER_DETAIL_LOG_IMPL(logger_expr, ::aether::common::LogLevel::kWarn, \
                         component_expr, message_expr __VA_OPT__(,) __VA_ARGS__)
#define AETHER_LOG_ERROR(logger_expr, component_expr, message_expr, ...) \
  AETHER_DETAIL_LOG_IMPL(logger_expr, ::aether::common::LogLevel::kError, \
                         component_expr, message_expr __VA_OPT__(,) __VA_ARGS__)
#define AETHER_LOG_FATAL(logger_expr, component_expr, message_expr, ...) \
  AETHER_DETAIL_LOG_IMPL(logger_expr, ::aether::common::LogLevel::kFatal, \
                         component_expr, message_expr __VA_OPT__(,) __VA_ARGS__)
