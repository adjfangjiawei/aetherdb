#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "aether/common/fault_injection.h"
#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

struct FileSystemOptions final {
  // Simulation skips hardware barriers only. Transfers, namespace operations
  // and the fault decisions at each barrier are still real.
  bool virtualize_sync{false};
  // Borrowed by the manager and its open handles. Null disables interception.
  FaultInjector* fault_injector{&FaultInjector::Global()};
};

// Cumulative counters saturate. Bytes include progress on failed operations;
// sync requests are logical, while physical syncs count successful descriptors.
// Fields are sampled independently and are not a global transaction snapshot.
struct FileSystemStats final {
  uint64_t open_attempts{0U};
  uint64_t successful_opens{0U};
  uint64_t open_handles{0U};
  uint64_t close_failures{0U};
  uint64_t read_operations{0U};
  uint64_t write_operations{0U};
  uint64_t bytes_read{0U};
  uint64_t bytes_written{0U};
  uint64_t short_reads{0U};
  uint64_t short_writes{0U};
  uint64_t interrupted_operations{0U};
  uint64_t physical_io_failures{0U};
  uint64_t sync_requests{0U};
  uint64_t data_syncs{0U};
  uint64_t full_syncs{0U};
  uint64_t virtualized_syncs{0U};
  uint64_t directory_sync_requests{0U};
  uint64_t directory_syncs{0U};
  uint64_t virtualized_directory_syncs{0U};
  uint64_t tolerated_directory_syncs{0U};
  uint64_t preallocation_fallbacks{0U};
  uint64_t atomic_write_attempts{0U};
  uint64_t atomic_publications{0U};
  uint64_t atomic_durable_completions{0U};
  uint64_t atomic_cleanup_failures{0U};
  uint64_t directory_lock_conflicts{0U};
  uint64_t cleanup_failures{0U};
};

namespace detail {
struct FileSystemContext;
struct FileHandle;
struct DirectoryLockState;
}  // namespace detail

class FileSystem;
class ReadWriteFile;

// Handles keep the filesystem context alive. Keep the handle object and any
// borrowed injector alive through all callers. Close may race with operations:
// it bars new physical work, drains pins, then publishes one cached outcome.
// No close implies a durability barrier. Instrumented operations can unwind
// with SimulatedCrashException; destruction and close never select faults.
class RandomAccessFile final {
 public:
  RandomAccessFile(const RandomAccessFile&) = delete;
  RandomAccessFile& operator=(const RandomAccessFile&) = delete;
  RandomAccessFile(RandomAccessFile&&) = delete;
  RandomAccessFile& operator=(RandomAccessFile&&) = delete;
  ~RandomAccessFile() noexcept;

  // A successful partial read stops only at EOF. The exact form clears out
  // on failure; the successful slice borrows scratch, never the descriptor.
  [[nodiscard]] Result<std::size_t> PRead(uint64_t offset, void* buf,
                                          std::size_t count) const;
  [[nodiscard]] Status ReadExact(uint64_t offset, std::size_t n,
                                 void* scratch, Slice* out) const;
  [[nodiscard]] Result<uint64_t> FileSize() const;
  [[nodiscard]] const std::string& Path() const noexcept;
  [[nodiscard]] bool IsOpen() const noexcept;
  [[nodiscard]] Status Close() noexcept;

 private:
  friend class FileSystem;
  explicit RandomAccessFile(std::unique_ptr<detail::FileHandle> handle) noexcept;
  std::unique_ptr<detail::FileHandle> handle_;
};

class WritableFile final {
 public:
  WritableFile(const WritableFile&) = delete;
  WritableFile& operator=(const WritableFile&) = delete;
  WritableFile(WritableFile&&) = delete;
  WritableFile& operator=(WritableFile&&) = delete;
  ~WritableFile() noexcept;

  // Append selects the current EOF. PWrite always honors its explicit offset,
  // including on a handle opened in kernel append mode. A failed operation
  // may have transferred a prefix; neither method implicitly synchronizes it.
  [[nodiscard]] Status Append(Slice data);
  [[nodiscard]] Status PWrite(uint64_t offset, Slice data);
  [[nodiscard]] Status Truncate(uint64_t size);
  // On filesystems without block reservation, guarantees logical extent only.
  [[nodiscard]] Status Preallocate(uint64_t offset, uint64_t len);
  [[nodiscard]] Status Sync(bool data_only = true);
  [[nodiscard]] Result<uint64_t> FileSize() const;
  [[nodiscard]] const std::string& Path() const noexcept;
  [[nodiscard]] bool IsOpen() const noexcept;
  [[nodiscard]] Status Close() noexcept;

 private:
  friend class FileSystem;
  friend class ReadWriteFile;
  explicit WritableFile(std::unique_ptr<detail::FileHandle> handle) noexcept;
  std::unique_ptr<detail::FileHandle> handle_;
};

// One descriptor lifecycle for both directions. Disjoint positional transfers
// can run concurrently; callers serialize overlapping logical page mutations.
class ReadWriteFile final {
 public:
  ReadWriteFile(const ReadWriteFile&) = delete;
  ReadWriteFile& operator=(const ReadWriteFile&) = delete;
  ReadWriteFile(ReadWriteFile&&) = delete;
  ReadWriteFile& operator=(ReadWriteFile&&) = delete;
  ~ReadWriteFile() noexcept = default;

  [[nodiscard]] Status PRead(uint64_t offset, std::size_t count, void* dst,
                             std::size_t* bytes_read) const;
  [[nodiscard]] Result<std::size_t> PRead(uint64_t offset, void* dst,
                                          std::size_t count) const;
  [[nodiscard]] Status ReadExact(uint64_t offset, std::size_t n, void* dst) const;
  [[nodiscard]] Status ReadExact(uint64_t offset, std::size_t n, void* dst,
                                 Slice* out) const;

  [[nodiscard]] Status PWrite(uint64_t offset, Slice data) {
    return file_.PWrite(offset, data);
  }
  [[nodiscard]] Status Append(Slice data) { return file_.Append(data); }
  [[nodiscard]] Status Truncate(uint64_t size) { return file_.Truncate(size); }
  [[nodiscard]] Status Preallocate(uint64_t offset, uint64_t len) {
    return file_.Preallocate(offset, len);
  }
  [[nodiscard]] Status Sync(bool data_only = true) { return file_.Sync(data_only); }
  [[nodiscard]] Result<uint64_t> FileSize() const { return file_.FileSize(); }
  [[nodiscard]] const std::string& Path() const noexcept { return file_.Path(); }
  [[nodiscard]] bool IsOpen() const noexcept { return file_.IsOpen(); }
  [[nodiscard]] Status Close() noexcept { return file_.Close(); }

 private:
  friend class FileSystem;
  explicit ReadWriteFile(std::unique_ptr<detail::FileHandle> handle) noexcept;
  WritableFile file_;
};

// Owns a process reservation and a nonblocking kernel advisory lock. Releasing
// never unlinks the LOCK inode. An inherited child must not release the
// parent's advisory lock. As usual, exec before using C++ after threaded fork.
class DirectoryLock final {
 public:
  DirectoryLock(const DirectoryLock&) = delete;
  DirectoryLock& operator=(const DirectoryLock&) = delete;
  DirectoryLock(DirectoryLock&&) = delete;
  DirectoryLock& operator=(DirectoryLock&&) = delete;
  ~DirectoryLock() noexcept;

  [[nodiscard]] const std::string& Path() const noexcept;
  [[nodiscard]] bool IsHeld() const noexcept;
  [[nodiscard]] Status Unlock() noexcept;

 private:
  friend class FileSystem;
  explicit DirectoryLock(std::unique_ptr<detail::DirectoryLockState> state) noexcept;
  std::unique_ptr<detail::DirectoryLockState> state_;
};

// Lexical POSIX operations, not canonicalization. An absolute right component
// replaces the left. ParentDir of a bare filename is ".".
[[nodiscard]] std::string JoinPath(std::string_view left, std::string_view right);
[[nodiscard]] std::string ParentDir(std::string_view path);
[[nodiscard]] std::string BaseName(std::string_view path);

class FileSystem final {
 public:
  explicit FileSystem(FileSystemOptions options = {});
  FileSystem(const FileSystem&) = delete;
  FileSystem& operator=(const FileSystem&) = delete;
  FileSystem(FileSystem&&) = delete;
  FileSystem& operator=(FileSystem&&) = delete;
  ~FileSystem() noexcept = default;

  [[nodiscard]] static FileSystem& Default() noexcept;
  [[nodiscard]] const FileSystemOptions& options() const noexcept;
  [[nodiscard]] FileSystemStats GetStats() const noexcept;

  [[nodiscard]] Result<std::unique_ptr<RandomAccessFile>> OpenRandomAccess(
      const std::string& path);
  [[nodiscard]] Result<std::unique_ptr<WritableFile>> OpenWritable(
      const std::string& path, bool truncate_existing = true, bool append = false);
  [[nodiscard]] Result<std::unique_ptr<ReadWriteFile>> OpenReadWrite(
      const std::string& path, bool create_if_missing = true,
      bool truncate_existing = false);

  // A failure after rename reports that publication has occurred. It does
  // not roll back a visible target. Unsupported 9P directory barriers and
  // virtual barriers are accounted separately from durable completions.
  [[nodiscard]] Status WriteFileAtomic(const std::string& target_path, Slice content);
  [[nodiscard]] Result<ByteBuffer> ReadFileToBuffer(const std::string& path);
  [[nodiscard]] Status CreateDirIfMissing(const std::string& path);
  [[nodiscard]] Status CreateDirRecursive(const std::string& path);
  [[nodiscard]] Result<bool> TryExists(const std::string& path) const;
  // Convenience projection only. Use TryExists before acting on absence.
  [[nodiscard]] bool Exists(const std::string& path) const;
  [[nodiscard]] Result<uint64_t> GetFileSize(const std::string& path) const;
  [[nodiscard]] Result<std::vector<std::string>> ListDirectory(
      const std::string& dir_path) const;
  [[nodiscard]] Status RenameFile(const std::string& src, const std::string& dst);
  [[nodiscard]] Status RemoveFile(const std::string& path, bool ignore_missing = false);
  // For owned, quiescent trees only. Does not follow child symlinks. Removal
  // is idempotent for absence, but is not transactional on a later failure.
  [[nodiscard]] Status RemoveDirAll(const std::string& dir_path);
  [[nodiscard]] Status SyncDir(const std::string& dir_path);
  [[nodiscard]] Result<std::unique_ptr<DirectoryLock>> LockDirectory(
      const std::string& db_dir);

  [[nodiscard]] static std::string JoinPath(std::string_view left,
                                             std::string_view right) {
    return common::JoinPath(left, right);
  }
  [[nodiscard]] static std::string ParentDir(std::string_view path) {
    return common::ParentDir(path);
  }
  [[nodiscard]] static std::string BaseName(std::string_view path) {
    return common::BaseName(path);
  }

 private:
  explicit FileSystem(detail::FileSystemContext& process_context) noexcept;

  template <typename File>
  [[nodiscard]] Result<std::unique_ptr<File>> OpenFile(
      const std::string& path, bool create, bool truncate_existing, bool append);

  std::shared_ptr<detail::FileSystemContext> context_;
};

}  // namespace aether::common

namespace aether {

using common::BaseName;
using common::DirectoryLock;
using common::FileSystem;
using common::FileSystemOptions;
using common::FileSystemStats;
using common::JoinPath;
using common::ParentDir;
using common::RandomAccessFile;
using common::ReadWriteFile;
using common::WritableFile;

}  // namespace aether
