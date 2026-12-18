#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "aether/common/fs.h"

#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <filesystem>
#include <functional>
#include <limits>
#include <mutex>
#include <new>
#include <span>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace aether::common {
namespace {

static_assert(std::numeric_limits<off_t>::is_signed &&
              std::numeric_limits<off_t>::digits == 63);
static_assert(sizeof(std::size_t) == sizeof(uint64_t));
static_assert(std::atomic<uint64_t>::is_always_lock_free);

constexpr uint64_t kMaxOffset = std::numeric_limits<off_t>::max();
constexpr std::size_t kMaxTransfer =
    std::min<std::size_t>(0x7ffff000U, std::numeric_limits<ssize_t>::max());
constexpr uint64_t kMaxCounter = std::numeric_limits<uint64_t>::max();
constexpr int kDirectoryFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
constexpr int kRegularFlags = O_CLOEXEC | O_NOFOLLOW | O_NOCTTY | O_NONBLOCK;
constexpr mode_t kFileMode = S_IRUSR | S_IWUSR;
constexpr mode_t kDirMode = S_IRWXU;
constexpr unsigned long kNinePFileSystem = 0x01021997UL;

using AtomicCount = std::atomic<uint64_t>;

void Add(AtomicCount& counter, uint64_t amount = 1U) noexcept {
  if (amount == 0U) {
    return;
  }
  uint64_t old = counter.load(std::memory_order_relaxed);
  while (old != kMaxCounter) {
    const uint64_t next = amount > kMaxCounter - old ? kMaxCounter : old + amount;
    if (counter.compare_exchange_weak(old, next, std::memory_order_relaxed)) {
      return;
    }
  }
}

void MergeFailure(Status& first, Status other) noexcept {
  if (other.ok()) {
    return;
  }
  if (first.ok()) {
    first = std::move(other);
    return;
  }
  first = std::move(first).WithContext(other.message());
  if (!other.detail().empty()) {
    first = std::move(first).WithContext(other.detail());
  }
}

// Translate allocation and standard-library operating errors only. In
// particular, a configured SimulatedCrashException must leave this boundary.
template <typename Function>
auto Checked(Function&& operation) -> decltype(operation()) {
  try {
    return operation();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Filesystem allocation failed");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Filesystem path or collection exceeds capacity");
  } catch (const std::system_error& failure) {
    if (failure.code().value() != 0) {
      return Status::FromErrno(failure.code().value(), "filesystem operation")
          .WithContext(failure.what());
    }
    return Status::InternalError(failure.what());
  }
}

Status CheckPath(std::string_view path) noexcept {
  if (path.empty() || path.find('\0') != std::string_view::npos) [[unlikely]] {
    return Status::InvalidArgument("Filesystem path is empty or contains a NUL byte");
  }
  return Status::Ok();
}

std::string_view TrimTrailingSeparators(std::string_view path) noexcept {
  while (path.size() > 1U && path.back() == '/') {
    path.remove_suffix(1U);
  }
  return path;
}

bool SpecialName(std::string_view leaf) noexcept {
  return leaf.empty() || leaf == "." || leaf == ".." || leaf == "/";
}

bool ContainsPath(std::string_view root, std::string_view candidate) noexcept {
  return root == candidate ||
         (candidate.size() > root.size() && candidate.starts_with(root) &&
          (root == "/" || candidate[root.size()] == '/'));
}

Status CheckExtent(uint64_t offset, uint64_t length) noexcept {
  if (offset > kMaxOffset || length > kMaxOffset - offset) [[unlikely]] {
    return Status::OutOfRange("File extent exceeds the native signed offset range");
  }
  return Status::Ok();
}

Status WithProgress(Status error, std::string_view path, uint64_t offset,
                    std::size_t requested, std::size_t selected,
                    std::size_t completed) noexcept {
  if (error.ok()) {
    return error;
  }
  char description[160];
  char* cursor = description;
  const auto field = [&](std::string_view label, uint64_t value) noexcept {
    cursor = std::copy(label.begin(), label.end(), cursor);
    const auto result = std::to_chars(cursor, description + sizeof(description), value);
    if (result.ec != std::errc{}) {
      return false;
    }
    cursor = result.ptr;
    return true;
  };
  if (field("offset=", offset) && field(" requested=", requested) &&
      field(" selected=", selected) && field(" completed=", completed)) {
    error = std::move(error).WithContext(
        std::string_view(description, static_cast<std::size_t>(cursor - description)));
  }
  return std::move(error).WithContext(path);
}

}  // namespace

std::string JoinPath(std::string_view left, std::string_view right) {
  if (left.empty() || (!right.empty() && right.front() == '/')) {
    return std::string(right);
  }
  if (right.empty()) {
    return std::string(left);
  }
  std::string result(TrimTrailingSeparators(left));
  if (result.back() != '/') {
    result.push_back('/');
  }
  result.append(right);
  return result;
}

std::string ParentDir(std::string_view path) {
  path = TrimTrailingSeparators(path);
  const auto slash = path.rfind('/');
  if (slash == std::string_view::npos) {
    return ".";
  }
  return slash == 0U ? "/" : std::string(TrimTrailingSeparators(path.substr(0U, slash)));
}

std::string BaseName(std::string_view path) {
  path = TrimTrailingSeparators(path);
  if (path == "/") {
    return "/";
  }
  const auto slash = path.rfind('/');
  return std::string(slash == std::string_view::npos ? path : path.substr(slash + 1U));
}

namespace detail {

struct FileSystemContext final {
  explicit FileSystemContext(FileSystemOptions policy) noexcept : options(policy) {}

  [[nodiscard]] Status Check(std::string_view point, std::string_view path) const {
    return CheckFault(options.fault_injector, point, path);
  }

  [[nodiscard]] Status Failure(int error, std::string_view operation,
                               std::string_view path) noexcept {
    Add(physical_io_failures);
    return Status::FromErrno(error, operation, path);
  }

  void Cleanup(Status& primary, Status cleanup) noexcept {
    if (!cleanup.ok()) {
      Add(cleanup_failures);
      MergeFailure(primary, std::move(cleanup));
    }
  }

  const FileSystemOptions options;

#define AETHER_FS_COUNTS(X)              \
  X(open_attempts)                       \
  X(successful_opens)                    \
  X(open_handles)                        \
  X(close_failures)                      \
  X(read_operations)                     \
  X(write_operations)                    \
  X(bytes_read)                          \
  X(bytes_written)                       \
  X(short_reads)                         \
  X(short_writes)                        \
  X(interrupted_operations)              \
  X(physical_io_failures)                \
  X(sync_requests)                       \
  X(data_syncs)                          \
  X(full_syncs)                          \
  X(virtualized_syncs)                   \
  X(directory_sync_requests)             \
  X(directory_syncs)                     \
  X(virtualized_directory_syncs)         \
  X(tolerated_directory_syncs)           \
  X(preallocation_fallbacks)             \
  X(atomic_write_attempts)               \
  X(atomic_publications)                 \
  X(atomic_durable_completions)          \
  X(atomic_cleanup_failures)             \
  X(directory_lock_conflicts)            \
  X(cleanup_failures)

#define AETHER_FS_DECLARE(name) AtomicCount name{0U};
  AETHER_FS_COUNTS(AETHER_FS_DECLARE)
#undef AETHER_FS_DECLARE

  [[nodiscard]] FileSystemStats Snapshot() const noexcept {
    FileSystemStats result;
#define AETHER_FS_SAMPLE(name) result.name = name.load(std::memory_order_relaxed);
    AETHER_FS_COUNTS(AETHER_FS_SAMPLE)
#undef AETHER_FS_SAMPLE
    return result;
  }
#undef AETHER_FS_COUNTS
};

}  // namespace detail

namespace {

using Context = detail::FileSystemContext;
namespace fs = std::filesystem;

// Only for calls with the POSIX negative-result/errno convention. close,
// closedir, readdir, pthread calls and posix_fallocate have separate rules.
template <typename Function>
auto Retry(Context& context, Function&& operation) noexcept -> decltype(operation()) {
  for (;;) {
    const auto result = operation();
    if (result >= 0 || errno != EINTR) {
      return result;
    }
    Add(context.interrupted_operations);
  }
}

Status CloseNative(Context& context, int fd, std::string_view path) noexcept {
  // On Linux the descriptor number can be reused even after an interrupted
  // close. The caller has already detached it. Never retry this number.
  if (fd >= 0 && ::close(fd) != 0) {
    const int error = errno;
    Add(context.close_failures);
    return context.Failure(error, "close", path);
  }
  return Status::Ok();
}

class NativeFd final {
 public:
  explicit NativeFd(Context& context) noexcept : context_(&context) {}
  NativeFd(const NativeFd&) = delete;
  NativeFd& operator=(const NativeFd&) = delete;
  NativeFd(NativeFd&& other) noexcept
      : context_(other.context_), fd_(std::exchange(other.fd_, -1)) {}
  NativeFd& operator=(NativeFd&&) = delete;

  ~NativeFd() noexcept {
    if (fd_ >= 0 && !Close({}).ok()) {
      Add(context_->cleanup_failures);
    }
  }

  [[nodiscard]] int Get() const noexcept { return fd_; }
  [[nodiscard]] int Release() noexcept { return std::exchange(fd_, -1); }

  [[nodiscard]] Status Close(std::string_view path) noexcept {
    return CloseNative(*context_, Release(), path);
  }

  // The negative result leaves errno at the failing openat. Exclusive
  // creators can establish pathname ownership BEFORE further fallible work.
  [[nodiscard]] int AcquireAt(int parent, const char* leaf, int flags,
                              mode_t mode = kFileMode) noexcept {
    if (fd_ >= 0) [[unlikely]] {
      errno = EBUSY;
      return -1;
    }
    fd_ = Retry(*context_, [&] { return ::openat(parent, leaf, flags, mode); });
    return fd_;
  }

  [[nodiscard]] Status Relocate(std::string_view path) noexcept {
    if (fd_ > STDERR_FILENO) {
      return Status::Ok();
    }
    const int fd = Retry(*context_, [&] {
      return ::fcntl(fd_, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    });
    if (fd < 0) {
      return context_->Failure(errno, "fcntl(F_DUPFD_CLOEXEC)", path);
    }
    return CloseNative(*context_, std::exchange(fd_, fd), path);
  }

  [[nodiscard]] Status OpenAt(int parent, const char* leaf, int flags,
                              std::string_view path, mode_t mode = kFileMode) noexcept {
    if (AcquireAt(parent, leaf, flags, mode) < 0) {
      return context_->Failure(errno, "openat", path);
    }
    return Relocate(path);
  }

  [[nodiscard]] Status Duplicate(int source, std::string_view path) noexcept {
    if (fd_ >= 0) {
      return Status::InternalError("Directory stream descriptor already owned");
    }
    fd_ = Retry(*context_, [&] {
      return ::fcntl(source, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    });
    if (fd_ < 0) {
      return context_->Failure(errno, "duplicate directory descriptor", path);
    }
    return Status::Ok();
  }

 private:
  Context* context_;
  int fd_{-1};
};

struct FileId final {
  dev_t device;
  ino_t inode;
  [[nodiscard]] bool operator==(const FileId&) const noexcept = default;
};

FileId Identity(const struct stat& info) noexcept {
  return {info.st_dev, info.st_ino};
}

struct FileIdHash final {
  [[nodiscard]] std::size_t operator()(const FileId& id) const noexcept {
    const std::size_t left = std::hash<dev_t>{}(id.device);
    const std::size_t right = std::hash<ino_t>{}(id.inode);
    return left ^ (right + 0x9e3779b97f4a7c15ULL + (left << 6U) + (left >> 2U));
  }
};

Status StatFd(Context& context, int fd, std::string_view path, struct stat& info) noexcept {
  if (Retry(context, [&] { return ::fstat(fd, &info); }) < 0) {
    return context.Failure(errno, "fstat", path);
  }
  return Status::Ok();
}

Status RegularFile(Context& context, int fd, std::string_view path,
                   struct stat& info) noexcept {
  AETHER_RETURN_IF_ERROR(StatFd(context, fd, path, info));
  if (!S_ISREG(info.st_mode)) {
    return Status::InvalidArgument("Expected a regular database file").WithContext(path);
  }
  // Nonblocking acquisition avoids waiting on a FIFO before fstat can reject
  // it. Do not change append flags or share status flags between descriptions.
  const int flags = Retry(context, [&] { return ::fcntl(fd, F_GETFL); });
  if (flags < 0) {
    return context.Failure(errno, "fcntl(F_GETFL)", path);
  }
  if ((flags & O_NONBLOCK) != 0 &&
      Retry(context, [&] { return ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK); }) < 0) {
    return context.Failure(errno, "fcntl(F_SETFL)", path);
  }
  return Status::Ok();
}

Result<uint64_t> SizeFromStat(const struct stat& info, std::string_view path) noexcept {
  if (!S_ISREG(info.st_mode)) {
    return Status::InvalidArgument("File size requires a regular file").WithContext(path);
  }
  if (info.st_size < 0) {
    return Status::Corruption("Negative regular file size").WithContext(path);
  }
  return static_cast<uint64_t>(info.st_size);
}

Result<uint64_t> SizeOfFd(Context& context, int fd, std::string_view path) noexcept {
  struct stat info {};
  AETHER_RETURN_IF_ERROR(StatFd(context, fd, path, info));
  return SizeFromStat(info, path);
}

Status VerifyName(Context& context, int parent, const char* leaf, FileId expected,
                  std::string_view path) noexcept {
  struct stat current {};
  if (Retry(context, [&] {
        return ::fstatat(parent, leaf, &current, AT_SYMLINK_NOFOLLOW);
      }) < 0) {
    return context.Failure(errno, "fstatat", path);
  }
  if (Identity(current) != expected) {
    return Status::IoError("Filesystem entry changed identity").WithContext(path);
  }
  return Status::Ok();
}

Status RenameAt(Context& context, int parent, const char* src, const char* dst,
                std::string_view source, std::string_view destination) noexcept {
  if (Retry(context, [&] { return ::renameat(parent, src, parent, dst); }) < 0) {
    return context.Failure(errno, "renameat", source).WithContext(destination);
  }
  return Status::Ok();
}

Status UnlinkAt(Context& context, int parent, const char* leaf, int flags,
                std::string_view path, bool ignore_missing) noexcept {
  if (Retry(context, [&] { return ::unlinkat(parent, leaf, flags); }) < 0) {
    const int error = errno;
    if (ignore_missing && error == ENOENT) {
      return Status::Ok();
    }
    return context.Failure(error, flags == AT_REMOVEDIR ? "rmdir" : "unlink", path);
  }
  return Status::Ok();
}

// A write crossing RLIMIT_FSIZE can otherwise terminate the embedding process.
// Never change process-wide dispositions or consume a known preexisting signal.
class SizeLimitMask final {
 public:
  explicit SizeLimitMask(Context& context) noexcept : context_(context) {}
  SizeLimitMask(const SizeLimitMask&) = delete;
  SizeLimitMask& operator=(const SizeLimitMask&) = delete;

  [[nodiscard]] Status Begin(std::string_view path) noexcept {
    if (::sigemptyset(&one_) != 0 || ::sigaddset(&one_, SIGXFSZ) != 0) {
      return context_.Failure(errno, "prepare file size signal mask", path);
    }
    const int error = ::pthread_sigmask(SIG_BLOCK, &one_, &original_);
    if (error != 0) {
      return context_.Failure(error, "block file size signal", path);
    }
    active_ = true;
    sigset_t pending{};
    if (::sigpending(&pending) != 0) {
      return context_.Failure(errno, "inspect pending file size signal", path);
    }
    const int present = ::sigismember(&pending, SIGXFSZ);
    if (present < 0) {
      return context_.Failure(errno, "inspect file size signal set", path);
    }
    already_pending_ = present != 0;
    return Status::Ok();
  }

  [[nodiscard]] Status Restore(int transfer_error, std::string_view path) noexcept {
    if (!active_) {
      return Status::Ok();
    }
    Status result;
    if (transfer_error == EFBIG && !already_pending_) {
      const timespec immediate{};
      const int received = Retry(context_, [&] {
        return ::sigtimedwait(&one_, nullptr, &immediate);
      });
      if (received < 0 && errno != EAGAIN) {
        result = context_.Failure(errno, "consume file size signal", path);
      }
    }
    const int error = ::pthread_sigmask(SIG_SETMASK, &original_, nullptr);
    if (error == 0) {
      active_ = false;
    } else {
      MergeFailure(result, context_.Failure(error, "restore file size signal mask", path));
    }
    return result;
  }

  ~SizeLimitMask() noexcept {
    if (active_ && !Restore(0, {}).ok()) {
      Add(context_.cleanup_failures);
    }
  }

 private:
  Context& context_;
  sigset_t one_{};
  sigset_t original_{};
  bool already_pending_{true};
  bool active_{false};
};

template <typename Operation>
Status SizeChangingCall(Context& context, std::string_view path,
                        std::string_view operation, Operation&& run) noexcept {
  SizeLimitMask mask(context);
  Status result = mask.Begin(path);
  if (!result.ok()) {
    context.Cleanup(result, mask.Restore(0, path));
    return result;
  }
  // The operation returns an error number, not an unchecked syscall result.
  const int error = run();
  Status restored = mask.Restore(error, path);
  if (error != 0) {
    result = context.Failure(error, operation, path);
  }
  context.Cleanup(result, std::move(restored));
  return result;
}

void WaitFor(const AtomicCount& word, uint64_t desired) noexcept {
  uint64_t observed = word.load(std::memory_order_acquire);
  while (observed != desired) {
    word.wait(observed, std::memory_order_acquire);
    observed = word.load(std::memory_order_acquire);
  }
}

// Each descriptor lifecycle is monotonic. Closing bars further admission in
// the same atomic word as the pin count. A caller cannot copy a descriptor
// number before it has obtained a pin against that exact lifetime.
class Lifetime final {
 public:
  [[nodiscard]] bool Open() const noexcept {
    return (word_.load(std::memory_order_acquire) & kClosing) == 0U;
  }

  [[nodiscard]] Status Pin(std::string_view path) noexcept {
    uint64_t observed = word_.load(std::memory_order_acquire);
    for (;;) {
      if ((observed & kClosing) != 0U) {
        return Status::IoError("File is closing or closed").WithContext(path);
      }
      if (observed == kPopulation) [[unlikely]] {
        return Status::Busy("File operation population exhausted").WithContext(path);
      }
      if (word_.compare_exchange_weak(observed, observed + 1U,
                                      std::memory_order_acquire,
                                      std::memory_order_relaxed)) {
        return Status::Ok();
      }
    }
  }

  void Unpin() noexcept {
    const uint64_t old = word_.fetch_sub(1U, std::memory_order_release);
    if (old == kClosing + 1U) {
      word_.notify_all();
    }
  }

  template <typename Reclaim>
  [[nodiscard]] Status Finish(Reclaim&& reclaim) noexcept {
    const uint64_t previous = word_.fetch_or(kClosing, std::memory_order_acq_rel);
    if ((previous & kClosing) == 0U) {
      if ((previous & kPopulation) != 0U) {
        WaitFor(word_, kClosing);
      }
      result_ = reclaim();
      word_.store(kClosing | kClosed, std::memory_order_release);
      word_.notify_all();
    } else if ((previous & kClosed) == 0U) {
      WaitFor(word_, kClosing | kClosed);
    }
    return result_;
  }

 private:
  static constexpr uint64_t kClosing = uint64_t{1} << 62U;
  static constexpr uint64_t kClosed = uint64_t{1} << 63U;
  static constexpr uint64_t kPopulation = kClosing - 1U;
  AtomicCount word_{0U};
  Status result_{};
};

class DescriptorPin final {
 public:
  explicit DescriptorPin(Lifetime& owner) noexcept : owner_(owner) {}
  DescriptorPin(const DescriptorPin&) = delete;
  DescriptorPin& operator=(const DescriptorPin&) = delete;
  ~DescriptorPin() noexcept { owner_.Unpin(); }

 private:
  Lifetime& owner_;
};

struct FileGate final {
  AtomicCount issued{0U};
  AtomicCount serving{0U};
  AtomicCount active{0U};
};

// Shared tickets release the queue immediately after admission. An exclusive
// ticket holds its position until the earlier cohort drains and its own work
// finishes. Later positional transfers cannot starve an extent or sync barrier.
class FileTurn final {
 public:
  enum class Mode { kShared, kExclusive };

  FileTurn(FileGate& gate, Mode mode) noexcept
      : gate_(gate), ticket_(gate.issued.fetch_add(1U, std::memory_order_relaxed)),
        exclusive_(mode == Mode::kExclusive) {
    WaitFor(gate_.serving, ticket_);
    if (exclusive_) {
      WaitFor(gate_.active, 0U);
    } else {
      gate_.active.fetch_add(1U, std::memory_order_relaxed);
      Advance();
    }
  }

  FileTurn(const FileTurn&) = delete;
  FileTurn& operator=(const FileTurn&) = delete;

  ~FileTurn() noexcept {
    if (exclusive_) {
      Advance();
    } else if (gate_.active.fetch_sub(1U, std::memory_order_release) == 1U) {
      gate_.active.notify_all();
    }
  }

 private:
  void Advance() noexcept {
    gate_.serving.store(ticket_ + 1U, std::memory_order_release);
    // Waiters have distinct tickets: waking an arbitrary single waiter
    // would not necessarily wake our successor.
    gate_.serving.notify_all();
  }

  FileGate& gate_;
  const uint64_t ticket_;
  const bool exclusive_;
};

struct GateRegistry final {
  std::mutex mutex;
  std::unordered_map<FileId, std::weak_ptr<FileGate>, FileIdHash> gates;
};

std::shared_ptr<GateRegistry> FileGates() {
  static const auto registry = std::make_shared<GateRegistry>();
  return registry;
}

class FileCoordination final {
 public:
  FileCoordination() noexcept = default;
  FileCoordination(const FileCoordination&) = delete;
  FileCoordination& operator=(const FileCoordination&) = delete;

  void Bind(FileId identity) {
    identity_ = identity;
    registry_ = FileGates();
    {
      std::lock_guard lock(registry_->mutex);
      const auto found = registry_->gates.find(identity_);
      if (found != registry_->gates.end()) {
        gate_ = found->second.lock();
        if (gate_) {
          return;
        }
      }
    }
    auto candidate = std::make_shared<FileGate>();
    std::lock_guard lock(registry_->mutex);
    auto& published = registry_->gates[identity_];
    gate_ = published.lock();
    if (!gate_) {
      gate_ = std::move(candidate);
      published = gate_;
    }
  }

  [[nodiscard]] FileGate& Gate() const noexcept { return *gate_; }

  [[nodiscard]] Status Release() noexcept {
    if (!gate_) {
      return Status::Ok();
    }
    gate_.reset();
    try {
      std::lock_guard lock(registry_->mutex);
      const auto found = registry_->gates.find(identity_);
      // A racing open may have installed a new live generation.
      if (found != registry_->gates.end() && found->second.expired()) {
        registry_->gates.erase(found);
      }
      return Status::Ok();
    } catch (const std::system_error&) {
      return Status::InternalError("Unable to retire file coordination entry");
    }
  }

 private:
  FileId identity_{};
  std::shared_ptr<GateRegistry> registry_;
  std::shared_ptr<FileGate> gate_;
};

struct Progress final {
  uint64_t offset;
  std::size_t completed{0U};
  uint64_t short_transfers{0U};
};

// No native retry re-enters the injector. Read and write kernels advance
// solely by verified positive progress; only reads interpret zero as EOF.
Status ReadPhysical(Context& context, int fd, std::string_view path, uint8_t* dst,
                    std::size_t count, Progress& progress) noexcept {
  while (progress.completed < count) {
    const uint64_t position = progress.offset + progress.completed;
    const auto available = static_cast<std::size_t>(kMaxOffset - position);
    const std::size_t request =
        std::min({count - progress.completed, kMaxTransfer, available});
    if (request == 0U) {
      break;
    }
    const ssize_t received = Retry(context, [&] {
      return ::pread(fd, dst + progress.completed, request, static_cast<off_t>(position));
    });
    if (received < 0) {
      return context.Failure(errno, "pread", path);
    }
    if (received == 0) {
      break;
    }
    const auto bytes = static_cast<std::size_t>(received);
    progress.short_transfers += static_cast<uint64_t>(bytes < request);
    progress.completed += bytes;
  }
  return Status::Ok();
}

Status WritePhysical(Context& context, int fd, std::string_view path, Slice payload,
                     bool kernel_append, Progress& progress) noexcept {
  if (payload.empty()) {
    return Status::Ok();
  }
  return SizeChangingCall(context, path, kernel_append ? "write" : "pwrite",
                          [&]() noexcept -> int {
    while (progress.completed < payload.size()) {
      const std::size_t request = std::min(payload.size() - progress.completed,
                                           kMaxTransfer);
      const uint8_t* input = payload.data() + progress.completed;
      const ssize_t written = Retry(context, [&] {
        if (kernel_append) {
          return ::write(fd, input, request);
        }
        return ::pwrite(fd, input, request,
                        static_cast<off_t>(progress.offset + progress.completed));
      });
      if (written <= 0) {
        return written == 0 ? EIO : errno;
      }
      const auto bytes = static_cast<std::size_t>(written);
      progress.short_transfers += static_cast<uint64_t>(bytes < request);
      progress.completed += bytes;
    }
    return 0;
  });
}

Status SetLength(Context& context, int fd, std::string_view path, uint64_t size) noexcept {
  return SizeChangingCall(context, path, "ftruncate", [&]() noexcept {
    const int rc = Retry(context, [&] { return ::ftruncate(fd, static_cast<off_t>(size)); });
    return rc < 0 ? errno : 0;
  });
}

Status AllocateExtent(Context& context, int fd, std::string_view path,
                      uint64_t offset, uint64_t length) noexcept {
  if (length == 0U) {
    return Status::Ok();
  }
  bool unsupported = false;
  Status result = SizeChangingCall(context, path, "posix_fallocate", [&]() noexcept {
    for (;;) {
      const int error = ::posix_fallocate(fd, static_cast<off_t>(offset),
                                          static_cast<off_t>(length));
      if (error == EINTR) {
        Add(context.interrupted_operations);
        continue;
      }
      unsupported = error == EOPNOTSUPP || error == ENOSYS;
      return unsupported ? 0 : error;
    }
  });
  if (!result.ok() || !unsupported) {
    return result;
  }
  Add(context.preallocation_fallbacks);
  // Already holding the exclusive inode turn. Re-entering the public size
  // or truncate operations here would enqueue behind our own ticket.
  AETHER_ASSIGN_OR_RETURN(const uint64_t current, SizeOfFd(context, fd, path));
  const uint64_t end = offset + length;
  return current >= end ? Status::Ok() : SetLength(context, fd, path, end);
}

Status SyncFileDescriptor(Context& context, int fd, std::string_view path,
                          bool data_only) noexcept {
  const int rc = Retry(context, [&] { return data_only ? ::fdatasync(fd) : ::fsync(fd); });
  if (rc != 0) {
    return context.Failure(errno, data_only ? "fdatasync" : "fsync", path);
  }
  Add(data_only ? context.data_syncs : context.full_syncs);
  return Status::Ok();
}

}  // namespace

namespace detail {

struct FileHandle final {
  FileHandle(std::shared_ptr<FileSystemContext> owner, const std::string& name)
      : context(std::move(owner)), path(name), primary(*context), append(*context) {}

  FileHandle(const FileHandle&) = delete;
  FileHandle& operator=(const FileHandle&) = delete;

  ~FileHandle() noexcept {
    if (lifetime.Open() && !Close().ok()) {
      Add(context->cleanup_failures);
    }
  }

  [[nodiscard]] Status Open(int access, bool create, bool truncate, bool kernel_append) {
    AETHER_RETURN_IF_ERROR(context->Check("fs.open", path));
    const int flags = kRegularFlags | access | (create ? O_CREAT : 0);
    AETHER_RETURN_IF_ERROR(primary.OpenAt(AT_FDCWD, path.c_str(), flags, path));
    struct stat info {};
    AETHER_RETURN_IF_ERROR(RegularFile(*context, primary.Get(), path, info));

    if (kernel_append) {
      // A dup would share file status flags. Linux honors O_APPEND even for
      // pwrite on the same open file description, so open independently.
      AETHER_RETURN_IF_ERROR(append.OpenAt(AT_FDCWD, path.c_str(),
                                           kRegularFlags | O_WRONLY | O_APPEND, path));
      struct stat second {};
      AETHER_RETURN_IF_ERROR(RegularFile(*context, append.Get(), path, second));
      if (Identity(info) != Identity(second)) {
        return Status::IoError("Append and positional file identities differ")
            .WithContext(path);
      }
    }
    coordination.Bind(Identity(info));
    // All wrapper, descriptor and coordination allocations precede truncation.
    if (truncate) {
      AETHER_RETURN_IF_ERROR(Truncate(0U));
    }
    published = true;
    Add(context->successful_opens);
    context->open_handles.fetch_add(1U, std::memory_order_relaxed);
    return Status::Ok();
  }

  [[nodiscard]] Status CheckOpen() const noexcept {
    return lifetime.Open() ? Status::Ok()
                           : Status::IoError("File is closing or closed").WithContext(path);
  }

  [[nodiscard]] Status Close() noexcept {
    return lifetime.Finish([&]() noexcept {
      Status result = append.Close(path);
      MergeFailure(result, primary.Close(path));
      context->Cleanup(result, coordination.Release());
      if (published) {
        context->open_handles.fetch_sub(1U, std::memory_order_relaxed);
      }
      return result;
    });
  }

  [[nodiscard]] Result<uint64_t> Size() const {
    AETHER_RETURN_IF_ERROR(CheckOpen());
    AETHER_RETURN_IF_ERROR(context->Check("fs.stat", path));
    AETHER_RETURN_IF_ERROR(lifetime.Pin(path));
    DescriptorPin pin(lifetime);
    FileTurn turn(coordination.Gate(), FileTurn::Mode::kShared);
    return SizeOfFd(*context, primary.Get(), path);
  }

  [[nodiscard]] Result<std::size_t> Read(uint64_t offset, void* dst,
                                         std::size_t count, bool exact) const {
    if (dst == nullptr && count != 0U) {
      return Status::InvalidArgument("Missing file read destination");
    }
    AETHER_RETURN_IF_ERROR(CheckExtent(offset, 0U));
    Add(context->read_operations);
    auto* bytes = static_cast<uint8_t*>(dst);
    Progress progress{offset};
    Status result;
    {
      AETHER_RETURN_IF_ERROR(lifetime.Pin(path));
      DescriptorPin pin(lifetime);
      FileTurn turn(coordination.Gate(), FileTurn::Mode::kShared);
      result = ReadPhysical(*context, primary.Get(), path, bytes, count, progress);
    }
    Add(context->bytes_read, progress.completed);
    Add(context->short_reads, progress.short_transfers);
    if (result.ok()) {
      // Only initialized bytes participate. Callbacks run after both leases
      // have left; a callback may close this handle without self-deadlock.
      FaultInjector* injector = context->options.fault_injector;
      if (injector != nullptr && injector->IsEnabled()) [[unlikely]] {
        const auto initialized = progress.completed == 0U
                                     ? std::span<uint8_t>{}
                                     : std::span<uint8_t>(bytes, progress.completed);
        result = injector->InterceptBuffer("fs.pread", path, initialized);
      }
    }
    if (result.ok() && exact && progress.completed != count) {
      result = Status::EndOfFile("Unexpected EOF during exact file read");
    }
    if (!result.ok()) {
      return WithProgress(std::move(result), path, offset, count, count, progress.completed);
    }
    return progress.completed;
  }

  [[nodiscard]] Status ReadSlice(uint64_t offset, std::size_t size,
                                 void* dst, Slice* out) const {
    if (out == nullptr) {
      return Status::InvalidArgument("Missing exact read result");
    }
    out->Clear();
    AETHER_ASSIGN_OR_RETURN(const auto completed, Read(offset, dst, size, true));
    *out = Slice(dst, completed);
    return Status::Ok();
  }

  [[nodiscard]] Status Transfer(Slice selected, bool at_end, Progress& progress) noexcept {
    AETHER_RETURN_IF_ERROR(lifetime.Pin(path));
    DescriptorPin pin(lifetime);
    FileTurn turn(coordination.Gate(), at_end ? FileTurn::Mode::kExclusive
                                             : FileTurn::Mode::kShared);
    if (at_end) {
      AETHER_ASSIGN_OR_RETURN(progress.offset, SizeOfFd(*context, primary.Get(), path));
      AETHER_RETURN_IF_ERROR(CheckExtent(progress.offset, selected.size()));
    }
    const bool kernel_append = at_end && append.Get() >= 0;
    return WritePhysical(*context, kernel_append ? append.Get() : primary.Get(),
                         path, selected, kernel_append, progress);
  }

  [[nodiscard]] Status Write(uint64_t offset, Slice input, bool at_end) {
    AETHER_RETURN_IF_ERROR(CheckOpen());
    AETHER_RETURN_IF_ERROR(CheckExtent(offset, input.size()));
    Add(context->write_operations);
    Progress progress{offset};
    auto transfer = [&](Slice selected) noexcept {
      Status result = Transfer(selected, at_end, progress);
      Add(context->bytes_written, progress.completed);
      Add(context->short_writes, progress.short_transfers);
      return result;
    };

    FaultInjector* injector = context->options.fault_injector;
    if (injector == nullptr || !injector->IsEnabled()) [[likely]] {
      Status result = transfer(input);
      return WithProgress(std::move(result), path, progress.offset, input.size(),
                          input.size(), progress.completed);
    }
    AETHER_ASSIGN_OR_RETURN(auto plan, injector->PrepareWrite("fs.pwrite", path, input));
    // An admission failure, an interrupted series of short writes, and even
    // a zero-length tear all reach this single terminal completion.
    Status physical = transfer(plan.payload());
    Status result = plan.Complete(progress.completed, std::move(physical));
    return WithProgress(std::move(result), path, progress.offset, input.size(),
                        plan.selected_size(), progress.completed);
  }

  [[nodiscard]] Status Truncate(uint64_t size) {
    AETHER_RETURN_IF_ERROR(CheckExtent(0U, size));
    AETHER_RETURN_IF_ERROR(CheckOpen());
    AETHER_RETURN_IF_ERROR(context->Check("fs.truncate", path));
    AETHER_RETURN_IF_ERROR(lifetime.Pin(path));
    DescriptorPin pin(lifetime);
    FileTurn turn(coordination.Gate(), FileTurn::Mode::kExclusive);
    return SetLength(*context, primary.Get(), path, size);
  }

  [[nodiscard]] Status Preallocate(uint64_t offset, uint64_t length) {
    AETHER_RETURN_IF_ERROR(CheckExtent(offset, length));
    AETHER_RETURN_IF_ERROR(CheckOpen());
    AETHER_RETURN_IF_ERROR(context->Check("fs.preallocate", path));
    AETHER_RETURN_IF_ERROR(lifetime.Pin(path));
    DescriptorPin pin(lifetime);
    FileTurn turn(coordination.Gate(), FileTurn::Mode::kExclusive);
    return AllocateExtent(*context, primary.Get(), path, offset, length);
  }

  [[nodiscard]] Status Sync(bool data_only) {
    AETHER_RETURN_IF_ERROR(CheckOpen());
    Add(context->sync_requests);
    AETHER_RETURN_IF_ERROR(context->Check("fs.sync", path));
    AETHER_RETURN_IF_ERROR(lifetime.Pin(path));
    DescriptorPin pin(lifetime);
    FileTurn turn(coordination.Gate(), FileTurn::Mode::kExclusive);
    if (context->options.virtualize_sync) {
      Add(context->virtualized_syncs);
      return Status::Ok();
    }
    Status result = SyncFileDescriptor(*context, primary.Get(), path, data_only);
    if (append.Get() >= 0) {
      MergeFailure(result, SyncFileDescriptor(*context, append.Get(), path, data_only));
    }
    return result;
  }

  const std::shared_ptr<FileSystemContext> context;
  const std::string path;
  NativeFd primary;
  NativeFd append;
  FileCoordination coordination;
  mutable Lifetime lifetime;
  bool published{false};
};

}  // namespace detail

RandomAccessFile::RandomAccessFile(std::unique_ptr<detail::FileHandle> handle) noexcept
    : handle_(std::move(handle)) {}
RandomAccessFile::~RandomAccessFile() noexcept = default;

Result<std::size_t> RandomAccessFile::PRead(uint64_t offset, void* buf,
                                           std::size_t count) const {
  return handle_->Read(offset, buf, count, false);
}

Status RandomAccessFile::ReadExact(uint64_t offset, std::size_t n,
                                  void* scratch, Slice* out) const {
  return handle_->ReadSlice(offset, n, scratch, out);
}

Result<uint64_t> RandomAccessFile::FileSize() const { return handle_->Size(); }
const std::string& RandomAccessFile::Path() const noexcept { return handle_->path; }
bool RandomAccessFile::IsOpen() const noexcept { return handle_->lifetime.Open(); }
Status RandomAccessFile::Close() noexcept { return handle_->Close(); }

WritableFile::WritableFile(std::unique_ptr<detail::FileHandle> handle) noexcept
    : handle_(std::move(handle)) {}
WritableFile::~WritableFile() noexcept = default;

Status WritableFile::Append(Slice data) { return handle_->Write(0U, data, true); }
Status WritableFile::PWrite(uint64_t offset, Slice data) {
  return handle_->Write(offset, data, false);
}
Status WritableFile::Truncate(uint64_t size) { return handle_->Truncate(size); }
Status WritableFile::Preallocate(uint64_t offset, uint64_t len) {
  return handle_->Preallocate(offset, len);
}
Status WritableFile::Sync(bool data_only) { return handle_->Sync(data_only); }
Result<uint64_t> WritableFile::FileSize() const { return handle_->Size(); }
const std::string& WritableFile::Path() const noexcept { return handle_->path; }
bool WritableFile::IsOpen() const noexcept { return handle_->lifetime.Open(); }
Status WritableFile::Close() noexcept { return handle_->Close(); }

ReadWriteFile::ReadWriteFile(std::unique_ptr<detail::FileHandle> handle) noexcept
    : file_(std::move(handle)) {}

Status ReadWriteFile::PRead(uint64_t offset, std::size_t count, void* dst,
                            std::size_t* bytes_read) const {
  if (bytes_read == nullptr) {
    return Status::InvalidArgument("Missing positional read count");
  }
  *bytes_read = 0U;
  AETHER_ASSIGN_OR_RETURN(*bytes_read, PRead(offset, dst, count));
  return Status::Ok();
}

Result<std::size_t> ReadWriteFile::PRead(uint64_t offset, void* dst,
                                        std::size_t count) const {
  return file_.handle_->Read(offset, dst, count, false);
}

Status ReadWriteFile::ReadExact(uint64_t offset, std::size_t n, void* dst) const {
  return file_.handle_->Read(offset, dst, n, true).status();
}

Status ReadWriteFile::ReadExact(uint64_t offset, std::size_t n, void* dst,
                                Slice* out) const {
  return file_.handle_->ReadSlice(offset, n, dst, out);
}

FileSystem::FileSystem(FileSystemOptions options)
    : context_(std::make_shared<Context>(options)) {}

FileSystem::FileSystem(detail::FileSystemContext& process_context) noexcept
    : context_(std::shared_ptr<Context>{}, &process_context) {}

FileSystem& FileSystem::Default() noexcept {
  // An empty-owner alias needs no control block. The process context precedes
  // its manager; custom instances instead share actual ownership with handles.
  static Context context(FileSystemOptions{});
  static FileSystem manager(context);
  return manager;
}

const FileSystemOptions& FileSystem::options() const noexcept { return context_->options; }
FileSystemStats FileSystem::GetStats() const noexcept { return context_->Snapshot(); }

template <typename File>
Result<std::unique_ptr<File>> FileSystem::OpenFile(
    const std::string& path, bool create, bool truncate_existing, bool append) {
  Add(context_->open_attempts);
  AETHER_RETURN_IF_ERROR(CheckPath(path));
  constexpr int access = std::is_same_v<File, RandomAccessFile> ? O_RDONLY
                         : std::is_same_v<File, WritableFile> ? O_WRONLY : O_RDWR;
  return Checked([&]() -> Result<std::unique_ptr<File>> {
    auto owner = std::make_unique<detail::FileHandle>(context_, path);
    auto* handle = owner.get();
    std::unique_ptr<File> file(new File(std::move(owner)));
    Status status = handle->Open(access, create, truncate_existing, append);
    if (!status.ok()) {
      context_->Cleanup(status, handle->Close());
      return status;
    }
    return file;
  });
}

Result<std::unique_ptr<RandomAccessFile>> FileSystem::OpenRandomAccess(
    const std::string& path) {
  return OpenFile<RandomAccessFile>(path, false, false, false);
}

Result<std::unique_ptr<WritableFile>> FileSystem::OpenWritable(
    const std::string& path, bool truncate_existing, bool append) {
  return OpenFile<WritableFile>(path, true, truncate_existing, append);
}

Result<std::unique_ptr<ReadWriteFile>> FileSystem::OpenReadWrite(
    const std::string& path, bool create_if_missing, bool truncate_existing) {
  return OpenFile<ReadWriteFile>(path, create_if_missing, truncate_existing, false);
}

Result<ByteBuffer> FileSystem::ReadFileToBuffer(const std::string& path) {
  AETHER_ASSIGN_OR_RETURN(auto file, OpenRandomAccess(path));
  ByteBuffer buffer;
  Status status = Checked([&]() -> Status {
    AETHER_ASSIGN_OR_RETURN(const auto length, file->FileSize());
    if (length > static_cast<uint64_t>(std::numeric_limits<std::ptrdiff_t>::max())) {
      return Status::OutOfRange("Whole file cannot fit into an addressable byte array");
    }
    const auto count = static_cast<std::size_t>(length);
    AETHER_RETURN_IF_ERROR(buffer.TryReserve(count));
    // Private until exact-read and descriptor close both succeed. Avoid
    // touching each page twice through a preliminary zero fill.
    auto* destination = buffer.WriteUninitialized(count);
    Slice initialized;
    return file->ReadExact(0U, count, destination, &initialized);
  });
  context_->Cleanup(status, file->Close());
  if (!status.ok()) {
    return status;
  }
  return buffer;
}

namespace {

Status CreateOne(Context& context, const std::string& path) {
  AETHER_RETURN_IF_ERROR(context.Check("fs.mkdir", path));
  if (Retry(context, [&] { return ::mkdir(path.c_str(), kDirMode); }) == 0) {
    return Status::Ok();
  }
  const int error = errno;
  if (error != EEXIST) {
    return context.Failure(error, "mkdir", path);
  }
  struct stat info {};
  if (Retry(context, [&] { return ::stat(path.c_str(), &info); }) < 0) {
    return context.Failure(errno, "stat existing directory", path);
  }
  if (!S_ISDIR(info.st_mode)) {
    return Status::AlreadyExists("A non-directory blocks directory creation")
        .WithContext(path);
  }
  return Status::Ok();
}

class DirectoryStream final {
 public:
  explicit DirectoryStream(Context& context) noexcept : context_(context) {}
  DirectoryStream(const DirectoryStream&) = delete;
  DirectoryStream& operator=(const DirectoryStream&) = delete;

  ~DirectoryStream() noexcept {
    if (stream_ != nullptr && !Close({}).ok()) {
      Add(context_.cleanup_failures);
    }
  }

  [[nodiscard]] Status Take(NativeFd& fd, std::string_view path) noexcept {
    do {
      stream_ = ::fdopendir(fd.Get());
      if (stream_ != nullptr) {
        (void)fd.Release();
        return Status::Ok();
      }
      const int error = errno;
      if (error != EINTR) {
        return context_.Failure(error, "fdopendir", path);
      }
      Add(context_.interrupted_operations);
    } while (true);
  }

  [[nodiscard]] Status Collect(std::string_view path, std::vector<std::string>& names) {
    for (;;) {
      errno = 0;
      const dirent* entry = ::readdir(stream_);
      if (entry == nullptr) {
        const int error = errno;
        if (error == 0) {
          return Status::Ok();
        }
        if (error == EINTR) {
          Add(context_.interrupted_operations);
          continue;
        }
        return context_.Failure(error, "readdir", path);
      }
      const std::string_view name(entry->d_name);
      if (name != "." && name != "..") {
        names.emplace_back(name);
      }
    }
  }

  [[nodiscard]] Status Close(std::string_view path) noexcept {
    DIR* detached = std::exchange(stream_, nullptr);
    if (detached != nullptr && ::closedir(detached) != 0) {
      const int error = errno;
      Add(context_.close_failures);
      return context_.Failure(error, "closedir", path);
    }
    return Status::Ok();
  }

 private:
  Context& context_;
  DIR* stream_{nullptr};
};

Result<std::vector<std::string>> Enumerate(Context& context, NativeFd& owned,
                                            std::string_view path) {
  DirectoryStream stream(context);
  std::vector<std::string> result;
  Status status = stream.Take(owned, path);
  if (status.ok()) {
    status = Checked([&] { return stream.Collect(path, result); });
  }
  context.Cleanup(status, stream.Close(path));
  context.Cleanup(status, owned.Close(path));
  if (!status.ok()) {
    return status;
  }
  std::sort(result.begin(), result.end());
  return result;
}

enum class Barrier { kPhysical, kVirtual, kUnsupported };

Result<Barrier> DirectoryBarrier(Context& context, int fd, std::string_view path) {
  Add(context.directory_sync_requests);
  AETHER_RETURN_IF_ERROR(context.Check("fs.sync_dir", path));
  if (context.options.virtualize_sync) {
    Add(context.virtualized_directory_syncs);
    return Barrier::kVirtual;
  }
  // All callers opened this pinned descriptor with O_DIRECTORY. Classify
  // only native barrier failures; neither open errors nor injected errors
  // may be mistaken for the DrvFs-over-9P compatibility exception.
  if (Retry(context, [&] { return ::fsync(fd); }) == 0) {
    Add(context.directory_syncs);
    return Barrier::kPhysical;
  }
  const int error = errno;
  if (error == EINVAL || error == EBADF || error == EROFS || error == EPERM) {
    struct statfs mount {};
    if (Retry(context, [&] { return ::fstatfs(fd, &mount); }) == 0 &&
        static_cast<unsigned long>(mount.f_type) == kNinePFileSystem) {
      Add(context.tolerated_directory_syncs);
      return Barrier::kUnsupported;
    }
  }
  return context.Failure(error, "fsync directory", path);
}

}  // namespace

Status FileSystem::CreateDirIfMissing(const std::string& path) {
  AETHER_RETURN_IF_ERROR(CheckPath(path));
  return CreateOne(*context_, path);
}

Status FileSystem::CreateDirRecursive(const std::string& path) {
  AETHER_RETURN_IF_ERROR(CheckPath(path));
  return Checked([&]() -> Status {
    // Do not lexically collapse parent traversal across a possible symlink.
    std::string prefix;
    prefix.reserve(path.size());
    if (path.front() == '/') {
      prefix.push_back('/');
    }
    std::size_t position = 0U;
    while (position < path.size()) {
      position = path.find_first_not_of('/', position);
      if (position == std::string::npos) {
        break;
      }
      const auto end = path.find('/', position);
      const std::string_view part = std::string_view(path).substr(position, end - position);
      position = end;
      if (part == ".") {
        continue;
      }
      if (!prefix.empty() && prefix.back() != '/') {
        prefix.push_back('/');
      }
      prefix.append(part);
      if (part != "..") {
        AETHER_RETURN_IF_ERROR(CreateOne(*context_, prefix));
      }
    }
    struct stat info {};
    if (Retry(*context_, [&] { return ::stat(path.c_str(), &info); }) < 0) {
      return context_->Failure(errno, "stat requested directory", path);
    }
    return S_ISDIR(info.st_mode) ? Status::Ok()
                                 : Status::InvalidArgument("Path is not a directory")
                                       .WithContext(path);
  });
}

Result<bool> FileSystem::TryExists(const std::string& path) const {
  AETHER_RETURN_IF_ERROR(CheckPath(path));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.stat", path));
  struct stat info {};
  if (Retry(*context_, [&] { return ::stat(path.c_str(), &info); }) == 0) {
    return true;
  }
  const int error = errno;
  if (error == ENOENT) {
    return false;
  }
  return context_->Failure(error, "stat", path);
}

bool FileSystem::Exists(const std::string& path) const {
  return TryExists(path).ValueOr(false);
}

Result<uint64_t> FileSystem::GetFileSize(const std::string& path) const {
  AETHER_RETURN_IF_ERROR(CheckPath(path));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.stat", path));
  struct stat info {};
  if (Retry(*context_, [&] { return ::stat(path.c_str(), &info); }) < 0) {
    return context_->Failure(errno, "stat", path);
  }
  return SizeFromStat(info, path);
}

Result<std::vector<std::string>> FileSystem::ListDirectory(
    const std::string& dir_path) const {
  AETHER_RETURN_IF_ERROR(CheckPath(dir_path));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.listdir", dir_path));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.open", dir_path));
  NativeFd directory(*context_);
  AETHER_RETURN_IF_ERROR(directory.OpenAt(AT_FDCWD, dir_path.c_str(),
                                          kDirectoryFlags, dir_path));
  return Enumerate(*context_, directory, dir_path);
}

Status FileSystem::RenameFile(const std::string& src, const std::string& dst) {
  AETHER_RETURN_IF_ERROR(CheckPath(src));
  AETHER_RETURN_IF_ERROR(CheckPath(dst));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.rename", dst));
  return RenameAt(*context_, AT_FDCWD, src.c_str(), dst.c_str(), src, dst);
}

Status FileSystem::RemoveFile(const std::string& path, bool ignore_missing) {
  AETHER_RETURN_IF_ERROR(CheckPath(path));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.unlink", path));
  return UnlinkAt(*context_, AT_FDCWD, path.c_str(), 0, path, ignore_missing);
}

Status FileSystem::SyncDir(const std::string& dir_path) {
  AETHER_RETURN_IF_ERROR(CheckPath(dir_path));
  AETHER_RETURN_IF_ERROR(context_->Check("fs.open", dir_path));
  NativeFd directory(*context_);
  AETHER_RETURN_IF_ERROR(directory.OpenAt(AT_FDCWD, dir_path.c_str(),
                                          kDirectoryFlags, dir_path));
  Status status = DirectoryBarrier(*context_, directory.Get(), dir_path).status();
  context_->Cleanup(status, directory.Close(dir_path));
  return status;
}

namespace {

// Use a process-specific initial range to reduce collisions at startup. The
// exclusive open, not the pid or sequence alone, establishes name ownership.
Result<uint64_t> NextCandidate() noexcept {
  static AtomicCount sequence{static_cast<uint64_t>(::getpid()) << 32U};
  uint64_t value = sequence.load(std::memory_order_relaxed);
  while (value != kMaxCounter) {
    if (sequence.compare_exchange_weak(value, value + 1U, std::memory_order_relaxed)) {
      return value;
    }
  }
  return Status::OutOfRange("Atomic file candidate sequence exhausted");
}

class AtomicReplacement final {
 public:
  AtomicReplacement(const std::shared_ptr<Context>& context, const std::string& target)
      : context_(context), target_(target), parent_path_(ParentDir(target)),
        leaf_(BaseName(target)), parent_(*context) {}

  AtomicReplacement(const AtomicReplacement&) = delete;
  AtomicReplacement& operator=(const AtomicReplacement&) = delete;

  ~AtomicReplacement() noexcept {
    if (!finalized_) {
      // An in-process crash still unwinds C++ owners. Never select another
      // fault while handling that unwind and never erase a published target.
      (void)Finish(Status::Ok());
    }
  }

  [[nodiscard]] Status Publish(Slice content) {
    if (SpecialName(leaf_) || target_.back() == '/') {
      return Status::InvalidArgument("Atomic replacement requires a file basename");
    }
    AETHER_RETURN_IF_ERROR(parent_.OpenAt(AT_FDCWD, parent_path_.c_str(),
                                           kDirectoryFlags, parent_path_));
    AETHER_RETURN_IF_ERROR(ValidateTarget());
    AETHER_RETURN_IF_ERROR(CreateCandidate());
    AETHER_RETURN_IF_ERROR(file_->Write(0U, content, false));
    AETHER_RETURN_IF_ERROR(file_->Sync(false));
    AETHER_RETURN_IF_ERROR(file_->Close());
    AETHER_RETURN_IF_ERROR(context_->Check("fs.rename", target_));
    AETHER_RETURN_IF_ERROR(ValidateTarget());
    AETHER_RETURN_IF_ERROR(VerifyName(*context_, parent_.Get(), temporary_.c_str(),
                                      identity_, file_->path));
    AETHER_RETURN_IF_ERROR(RenameAt(*context_, parent_.Get(), temporary_.c_str(),
                                    leaf_.c_str(), file_->path, target_));
    // The publication point. No callback or allocation may precede disarming
    // rollback once the kernel has moved the name.
    owns_name_ = false;
    published_ = true;
    Add(context_->atomic_publications);
    AETHER_ASSIGN_OR_RETURN(const auto barrier,
                            DirectoryBarrier(*context_, parent_.Get(), parent_path_));
    if (barrier == Barrier::kPhysical) {
      Add(context_->atomic_durable_completions);
    }
    return Status::Ok();
  }

  [[nodiscard]] Status Finish(Status result) noexcept {
    if (finalized_) {
      return result;
    }
    finalized_ = true;
    if (file_) {
      if (file_->lifetime.Open()) {
        context_->Cleanup(result, file_->Close());
      }
      if (owns_name_) {
        Status cleanup = RemoveCandidate();
        if (!cleanup.ok()) {
          Add(context_->atomic_cleanup_failures);
          context_->Cleanup(result, std::move(cleanup));
        }
      }
    }
    context_->Cleanup(result, parent_.Close(parent_path_));
    if (published_ && !result.ok()) {
      result = std::move(result).WithContext(
          "Atomic rename already published the target; final directory durability uncertain");
      result = std::move(result).WithContext(target_);
    }
    return result;
  }

 private:
  [[nodiscard]] Status ValidateTarget() const noexcept {
    struct stat info {};
    if (Retry(*context_, [&] {
          return ::fstatat(parent_.Get(), leaf_.c_str(), &info, AT_SYMLINK_NOFOLLOW);
        }) < 0) {
      const int error = errno;
      if (error == ENOENT) {
        return Status::Ok();
      }
      return context_->Failure(error, "inspect atomic target", target_);
    }
    if (!S_ISREG(info.st_mode)) {
      return Status::InvalidArgument("Atomic target is not a regular file")
          .WithContext(target_);
    }
    return Status::Ok();
  }

  [[nodiscard]] Status CreateCandidate() {
    constexpr unsigned kCandidateAttempts = 128U;
    for (unsigned attempt = 0U; attempt < kCandidateAttempts; ++attempt) {
      AETHER_ASSIGN_OR_RETURN(const auto sequence, NextCandidate());
      char digits[std::numeric_limits<uint64_t>::digits10 + 1U];
      const auto converted = std::to_chars(digits, digits + sizeof(digits), sequence);
      if (converted.ec != std::errc{}) {
        return Status::OutOfRange("Atomic file sequence formatting failed");
      }
      temporary_ = leaf_;
      temporary_.append(".tmp.");
      temporary_.append(digits, static_cast<std::size_t>(converted.ptr - digits));
      const std::string diagnostic = JoinPath(parent_path_, temporary_);
      file_ = std::make_unique<detail::FileHandle>(context_, diagnostic);
      AETHER_RETURN_IF_ERROR(context_->Check("fs.open", file_->path));
      if (file_->primary.AcquireAt(parent_.Get(), temporary_.c_str(),
                                   kRegularFlags | O_CREAT | O_EXCL | O_WRONLY) < 0) {
        const int error = errno;
        if (error == EEXIST) {
          continue;
        }
        return context_->Failure(error, "create exclusive atomic candidate", file_->path);
      }
      owns_name_ = true;
      struct stat info {};
      AETHER_RETURN_IF_ERROR(StatFd(*context_, file_->primary.Get(), file_->path, info));
      identity_ = Identity(info);
      identified_ = true;
      if (!S_ISREG(info.st_mode)) {
        return Status::InvalidArgument("Atomic candidate is not a regular file");
      }
      AETHER_RETURN_IF_ERROR(file_->primary.Relocate(file_->path));
      file_->coordination.Bind(identity_);
      return Status::Ok();
    }
    return Status::AlreadyExists("Atomic candidate collision budget exhausted")
        .WithContext(target_);
  }

  [[nodiscard]] Status RemoveCandidate() noexcept {
    // Exclusive creation established ownership. Where fstat succeeded,
    // revalidate the directory entry even after a rename callback ran.
    if (identified_) {
      Status same = VerifyName(*context_, parent_.Get(), temporary_.c_str(),
                               identity_, file_->path);
      if (!same.ok()) {
        return same.IsNotFound() ? Status::Ok() : std::move(same);
      }
    }
    return UnlinkAt(*context_, parent_.Get(), temporary_.c_str(), 0, file_->path, true);
  }

  const std::shared_ptr<Context> context_;
  const std::string target_;
  const std::string parent_path_;
  const std::string leaf_;
  NativeFd parent_;
  std::string temporary_;
  std::unique_ptr<detail::FileHandle> file_;
  FileId identity_{};
  bool identified_{false};
  bool owns_name_{false};
  bool published_{false};
  bool finalized_{false};
};

}  // namespace

Status FileSystem::WriteFileAtomic(const std::string& target_path, Slice content) {
  Add(context_->atomic_write_attempts);
  AETHER_RETURN_IF_ERROR(CheckPath(target_path));
  AETHER_RETURN_IF_ERROR(CheckExtent(0U, content.size()));
  return Checked([&]() -> Status {
    AtomicReplacement transaction(context_, target_path);
    Status status = Checked([&] { return transaction.Publish(content); });
    return transaction.Finish(std::move(status));
  });
}

namespace {

Result<std::string> CanonicalPath(Context& context, const std::string& path) {
  for (;;) {
    std::error_code error;
    const auto absolute = fs::absolute(fs::path(path), error);
    if (!error) {
      const auto canonical = fs::weakly_canonical(absolute, error);
      if (!error) {
        return std::string(TrimTrailingSeparators(canonical.native()));
      }
    }
    if (error.value() != EINTR) {
      return context.Failure(error.value(), "canonicalize", path);
    }
    Add(context.interrupted_operations);
  }
}

// This registry protects pending as well as held database locks. Removal
// reservations close the same-process gap between checking a quiescent tree
// and deleting it. No filesystem operation runs under this mutex.
struct ActiveLocksRegistry final {
  std::mutex mutex;
  pid_t process{::getpid()};
  std::unordered_set<std::string> locks;
  std::unordered_set<std::string> removals;

  void ObserveProcess(pid_t current) noexcept {
    if (current != process) {
      // A single-threaded fork copied the directory, not its ownership.
      // Fresh acquisition must still prove exclusion through the kernel.
      locks.clear();
      removals.clear();
      process = current;
    }
  }
};

std::shared_ptr<ActiveLocksRegistry> ActiveLocks() {
  static const auto registry = std::make_shared<ActiveLocksRegistry>();
  return registry;
}

Status LockConflict(Context& context, const std::string& path,
                    bool local, int error = 0) noexcept {
  Add(context.directory_lock_conflicts);
  try {
    std::string message = local ? "Database directory lock already held in-process: "
                                : "Database directory lock held by another process: ";
    message.append(path);
    Status result = Status::IoError(message);
    if (error != 0) {
      const Status native = Status::FromErrno(error, "flock", path);
      result = std::move(result).WithDetail(native.detail()).WithContext(native.message());
    }
    return result;
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("Unable to describe directory lock conflict");
  } catch (const std::length_error&) {
    return Status::OutOfRange("Directory lock diagnostic exceeds string capacity");
  }
}

class Reservation final {
 public:
  enum class Kind { kLock, kRemoval };

  Reservation(Context& context, std::string identity, Kind kind)
      : context_(context), registry_(ActiveLocks()), identity_(std::move(identity)),
        process_(::getpid()), kind_(kind) {}

  Reservation(const Reservation&) = delete;
  Reservation& operator=(const Reservation&) = delete;

  ~Reservation() noexcept {
    if (held_ && !Release().ok()) {
      Add(context_.cleanup_failures);
    }
  }

  [[nodiscard]] const std::string& Key() const noexcept { return identity_; }
  [[nodiscard]] bool InOwnerProcess() const noexcept { return process_ == ::getpid(); }

  [[nodiscard]] Status Acquire() {
    bool duplicate = false;
    {
      std::lock_guard lock(registry_->mutex);
      registry_->ObserveProcess(process_);
      for (const auto& tree : registry_->removals) {
        if (ContainsPath(tree, identity_) ||
            (kind_ == Kind::kRemoval && ContainsPath(identity_, tree))) {
          return Status::Busy("Directory tree is already being removed")
              .WithContext(identity_);
        }
      }
      if (kind_ == Kind::kRemoval) {
        for (const auto& active : registry_->locks) {
          if (ContainsPath(identity_, active)) {
            return Status::Busy("Cannot remove a tree containing an active database lock")
                .WithContext(active);
          }
        }
        held_ = registry_->removals.insert(identity_).second;
      } else {
        held_ = registry_->locks.insert(identity_).second;
        duplicate = !held_;
      }
    }
    if (duplicate) {
      return LockConflict(context_, identity_, true);
    }
    return held_ ? Status::Ok() : Status::Busy("Directory already reserved");
  }

  [[nodiscard]] Status Release() noexcept {
    if (!held_) {
      return Status::Ok();
    }
    if (!InOwnerProcess()) {
      held_ = false;
      return Status::Ok();
    }
    try {
      std::lock_guard lock(registry_->mutex);
      auto& set = kind_ == Kind::kLock ? registry_->locks : registry_->removals;
      const auto count = set.erase(identity_);
      held_ = false;
      return count == 1U ? Status::Ok()
                         : Status::InternalError("Missing active directory reservation");
    } catch (const std::system_error&) {
      return Status::InternalError("Unable to release directory reservation");
    }
  }

 private:
  Context& context_;
  const std::shared_ptr<ActiveLocksRegistry> registry_;
  const std::string identity_;
  const pid_t process_;
  const Kind kind_;
  bool held_{false};
};

}  // namespace

namespace detail {

struct DirectoryLockState final {
  DirectoryLockState(std::shared_ptr<FileSystemContext> owner, std::string identity)
      : context(std::move(owner)),
        reservation(*context, std::move(identity), Reservation::Kind::kLock),
        descriptor(*context) {}

  DirectoryLockState(const DirectoryLockState&) = delete;
  DirectoryLockState& operator=(const DirectoryLockState&) = delete;

  ~DirectoryLockState() noexcept {
    if (lifetime.Open() && !Unlock().ok()) {
      Add(context->cleanup_failures);
    }
  }

  [[nodiscard]] Status Acquire() {
    // The canonical parent plus literal leaf is the only acceptable identity.
    // A duplicate loses before probing or opening the final component.
    AETHER_RETURN_IF_ERROR(reservation.Acquire());
    const std::string& path = reservation.Key();
    AETHER_ASSIGN_OR_RETURN(const auto resolved, CanonicalPath(*context, path));
    if (resolved != path) {
      return Status::InvalidArgument("Database lock path resolves through an alias")
          .WithContext(path);
    }

    AETHER_RETURN_IF_ERROR(context->Check("fs.lock", path));
    AETHER_RETURN_IF_ERROR(context->Check("fs.open", path));
    AETHER_RETURN_IF_ERROR(descriptor.OpenAt(AT_FDCWD, path.c_str(),
                                              kRegularFlags | O_CREAT | O_RDWR,
                                              path, 0644));
    struct stat info {};
    AETHER_RETURN_IF_ERROR(RegularFile(*context, descriptor.Get(), path, info));
    if (Retry(*context, [&] { return ::flock(descriptor.Get(), LOCK_EX | LOCK_NB); }) < 0) {
      const int error = errno;
      if (error == EWOULDBLOCK || error == EAGAIN) {
        return LockConflict(*context, path, false, error);
      }
      return context->Failure(error, "flock(LOCK_EX | LOCK_NB)", path);
    }
    kernel_held = true;
    return VerifyName(*context, AT_FDCWD, path.c_str(), Identity(info), path);
  }

  [[nodiscard]] Status Unlock() noexcept {
    return lifetime.Finish([&]() noexcept {
      Status result;
      const auto& path = reservation.Key();
      // An inherited descriptor refers to the parent's open file description.
      // Close the child's reference but do not unlock the parent's lock.
      if (kernel_held && reservation.InOwnerProcess() &&
          Retry(*context, [&] { return ::flock(descriptor.Get(), LOCK_UN); }) < 0) {
        result = context->Failure(errno, "flock(LOCK_UN)", path);
      }
      kernel_held = false;
      context->Cleanup(result, descriptor.Close(path));
      context->Cleanup(result, reservation.Release());
      // Deliberately leave the inode in the namespace for future contenders.
      return result;
    });
  }

  const std::shared_ptr<FileSystemContext> context;
  Reservation reservation;
  NativeFd descriptor;
  Lifetime lifetime;
  bool kernel_held{false};
};

}  // namespace detail

DirectoryLock::DirectoryLock(std::unique_ptr<detail::DirectoryLockState> state) noexcept
    : state_(std::move(state)) {}
DirectoryLock::~DirectoryLock() noexcept = default;

const std::string& DirectoryLock::Path() const noexcept {
  return state_->reservation.Key();
}

bool DirectoryLock::IsHeld() const noexcept {
  return state_->lifetime.Open() && state_->reservation.InOwnerProcess();
}

Status DirectoryLock::Unlock() noexcept { return state_->Unlock(); }

Result<std::unique_ptr<DirectoryLock>> FileSystem::LockDirectory(
    const std::string& db_dir) {
  AETHER_RETURN_IF_ERROR(CheckPath(db_dir));
  return Checked([&]() -> Result<std::unique_ptr<DirectoryLock>> {
    AETHER_ASSIGN_OR_RETURN(const auto parent, CanonicalPath(*context_, db_dir));
    auto state = std::make_unique<detail::DirectoryLockState>(
        context_, JoinPath(parent, "LOCK"));
    std::unique_ptr<DirectoryLock> owner(new DirectoryLock(std::move(state)));
    Status result = owner->state_->Acquire();
    if (!result.ok()) {
      context_->Cleanup(result, owner->Unlock());
      return result;
    }
    return owner;
  });
}

namespace {

// st_dev alone cannot distinguish a bind mount. Prefer the kernel mount ID
// when available, with a device boundary also enforced on older kernels.
Result<uint64_t> MountIdentity(Context& context, int fd, std::string_view path) noexcept {
#if defined(STATX_MNT_ID) && defined(AT_EMPTY_PATH)
  struct statx info {};
  if (Retry(context, [&] {
        return ::statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &info);
      }) == 0) {
    return (info.stx_mask & STATX_MNT_ID) != 0U ? info.stx_mnt_id : 0U;
  }
  const int error = errno;
  if (error != ENOSYS && error != EINVAL && error != EOPNOTSUPP) {
    return context.Failure(error, "statx mount identity", path);
  }
#else
  (void)context;
  (void)fd;
  (void)path;
#endif
  return uint64_t{0U};
}

struct RemovalFrame final {
  RemovalFrame(Context& context, std::string basename, std::string diagnostic,
               FileId expected)
      : directory(context), name(std::move(basename)), path(std::move(diagnostic)),
        identity(expected) {}

  NativeFd directory;
  std::string name;
  std::string path;
  FileId identity;
  std::vector<std::string> children;
  std::size_t next{0U};
};

class TreeRemoval final {
 public:
  explicit TreeRemoval(Context& context) noexcept : context_(context), parent_(context) {}

  [[nodiscard]] Status Run(const std::string& parent_path, const std::string& leaf,
                           const std::string& path) {
    if (parent_.AcquireAt(AT_FDCWD, parent_path.c_str(), kDirectoryFlags) < 0) {
      const int error = errno;
      return error == ENOENT ? Status::Ok()
                             : context_.Failure(error, "open removal parent", parent_path);
    }
    AETHER_RETURN_IF_ERROR(parent_.Relocate(parent_path));
    struct stat parent_info {};
    AETHER_RETURN_IF_ERROR(StatFd(context_, parent_.Get(), parent_path, parent_info));
    device_ = parent_info.st_dev;
    AETHER_ASSIGN_OR_RETURN(mount_, MountIdentity(context_, parent_.Get(), parent_path));
    struct stat cwd_info {};
    if (Retry(context_, [&] { return ::stat(".", &cwd_info); }) < 0) {
      return context_.Failure(errno, "stat working directory", ".");
    }
    working_directory_ = Identity(cwd_info);
    AETHER_RETURN_IF_ERROR(Visit(parent_.Get(), leaf, path));

    while (!frames_.empty()) {
      auto& frame = frames_.back();
      if (frame.next < frame.children.size()) {
        const auto& name = frame.children[frame.next++];
        // Visit constructs its own frame before the vector can reallocate.
        AETHER_RETURN_IF_ERROR(Visit(frame.directory.Get(), name, JoinPath(frame.path, name)));
        continue;
      }
      const int parent = frames_.size() == 1U
                             ? parent_.Get()
                             : frames_[frames_.size() - 2U].directory.Get();
      AETHER_RETURN_IF_ERROR(frame.directory.Close(frame.path));
      AETHER_RETURN_IF_ERROR(RemoveEntry(parent, frame.name, frame.path, frame.identity,
                                         AT_REMOVEDIR));
      frames_.pop_back();
    }
    return Status::Ok();
  }

  [[nodiscard]] Status Finish(Status status, std::string_view parent_path) noexcept {
    while (!frames_.empty()) {
      auto& frame = frames_.back();
      context_.Cleanup(status, frame.directory.Close(frame.path));
      frames_.pop_back();
    }
    context_.Cleanup(status, parent_.Close(parent_path));
    return status;
  }

 private:
  [[nodiscard]] Status RemoveEntry(int parent, const std::string& name,
                                   const std::string& path, FileId expected,
                                   int flags) {
    AETHER_RETURN_IF_ERROR(context_.Check(flags == AT_REMOVEDIR ? "fs.rmdir" : "fs.unlink",
                                          path));
    Status same = VerifyName(context_, parent, name.c_str(), expected, path);
    if (!same.ok()) {
      return same.IsNotFound() ? Status::Ok() : std::move(same);
    }
    return UnlinkAt(context_, parent, name.c_str(), flags, path, true);
  }

  [[nodiscard]] Status Visit(int parent, const std::string& leaf,
                            const std::string& path) {
    struct stat before {};
    if (Retry(context_, [&] {
          return ::fstatat(parent, leaf.c_str(), &before, AT_SYMLINK_NOFOLLOW);
        }) < 0) {
      const int error = errno;
      return error == ENOENT ? Status::Ok() : context_.Failure(error, "fstatat", path);
    }
    if (!S_ISDIR(before.st_mode)) {
      return RemoveEntry(parent, leaf, path, Identity(before), 0);
    }
    if (before.st_dev != device_ || Identity(before) == working_directory_) {
      return Status::InvalidArgument("Refusing to traverse a mount or working directory")
          .WithContext(path);
    }
    RemovalFrame frame(context_, leaf, path, Identity(before));
    if (frame.directory.AcquireAt(parent, leaf.c_str(), kDirectoryFlags | O_NOFOLLOW) < 0) {
      const int error = errno;
      return error == ENOENT ? Status::Ok() : context_.Failure(error, "open child", path);
    }
    AETHER_RETURN_IF_ERROR(frame.directory.Relocate(path));
    struct stat opened {};
    AETHER_RETURN_IF_ERROR(StatFd(context_, frame.directory.Get(), path, opened));
    if (Identity(opened) != frame.identity) {
      return Status::IoError("Directory was replaced before traversal").WithContext(path);
    }
    AETHER_ASSIGN_OR_RETURN(const auto mount, MountIdentity(context_, frame.directory.Get(), path));
    if (mount != mount_) {
      return Status::InvalidArgument("Refusing to remove across a mount boundary")
          .WithContext(path);
    }
    AETHER_RETURN_IF_ERROR(context_.Check("fs.listdir", path));
    NativeFd stream_fd(context_);
    AETHER_RETURN_IF_ERROR(stream_fd.Duplicate(frame.directory.Get(), path));
    AETHER_ASSIGN_OR_RETURN(frame.children, Enumerate(context_, stream_fd, path));
    frames_.push_back(std::move(frame));
    return Status::Ok();
  }

  Context& context_;
  NativeFd parent_;
  dev_t device_{};
  uint64_t mount_{0U};
  FileId working_directory_{};
  std::vector<RemovalFrame> frames_;
};

}  // namespace

Status FileSystem::RemoveDirAll(const std::string& dir_path) {
  AETHER_RETURN_IF_ERROR(CheckPath(dir_path));
  return Checked([&]() -> Status {
    const std::string leaf = BaseName(dir_path);
    if (SpecialName(leaf)) {
      return Status::InvalidArgument("Refusing recursive removal of a special path");
    }
    // Canonicalize the parent only: a symlink at the requested leaf is
    // itself an unlink target, never a path to descend through.
    // A missing component followed by '..' must not be collapsed by weak
    // canonicalization into a different, existing removal target.
    const std::string requested_parent = ParentDir(dir_path);
    struct stat parent_info {};
    if (Retry(*context_, [&] { return ::stat(requested_parent.c_str(), &parent_info); }) < 0) {
      const int error = errno;
      return error == ENOENT ? Status::Ok()
                             : context_->Failure(error, "stat removal parent", requested_parent);
    }
    if (!S_ISDIR(parent_info.st_mode)) {
      return Status::InvalidArgument("Removal parent is not a directory")
          .WithContext(requested_parent);
    }
    AETHER_ASSIGN_OR_RETURN(const auto parent, CanonicalPath(*context_, requested_parent));
    const auto path = JoinPath(parent, leaf);
    AETHER_ASSIGN_OR_RETURN(const auto cwd, CanonicalPath(*context_, "."));
    if (path == "/" || ContainsPath(path, cwd)) {
      return Status::InvalidArgument("Refusing to remove the working directory or an ancestor")
          .WithContext(path);
    }
    Reservation reservation(*context_, path, Reservation::Kind::kRemoval);
    AETHER_RETURN_IF_ERROR(reservation.Acquire());
    TreeRemoval removal(*context_);
    Status result = Checked([&] { return removal.Run(parent, leaf, path); });
    result = removal.Finish(std::move(result), parent);
    context_->Cleanup(result, reservation.Release());
    return result;
  });
}

}  // namespace aether::common
