#pragma once

#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>

#include "aether/common/aligned_buffer.h"
#include "aether/common/fault_injection.h"
#include "aether/common/fs.h"
#include "aether/common/slice.h"
#include "aether/common/status.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::wal {

inline constexpr std::size_t kWalBlockSize = 4096U;
inline constexpr std::size_t kWalFragmentHeaderSize = 8U;
inline constexpr std::size_t kDefaultWalSegmentCapacity = 64U * 1024U * 1024U;
inline constexpr std::size_t kMaxWalFragmentPayloadBytes =
    kWalBlockSize - kWalFragmentHeaderSize;
inline constexpr uint32_t kWalSegmentHeaderVersion = 1U;
inline constexpr uint32_t kSegmentFlagClosed = 0x01U;
inline constexpr uint8_t kFragFlagExplicitBlockPad = 0x01U;

static_assert(std::has_single_bit(kWalBlockSize) &&
              kWalBlockSize == common::kWalBlockAlignment &&
              kWalBlockSize == kMinWalRecordLSN);
static_assert(kWalFragmentHeaderSize == 8U &&
              kMaxWalFragmentPayloadBytes == 4088U &&
              kMaxWalFragmentPayloadBytes <= std::numeric_limits<uint16_t>::max());
static_assert(kDefaultWalSegmentCapacity >= 2U * kWalBlockSize &&
              kDefaultWalSegmentCapacity % kWalBlockSize == 0U);

enum class WalFragmentType : uint8_t {
  kZeroPad = 0,
  kFull = 1,
  kFirst = 2,
  kMiddle = 3,
  kLast = 4,
};

// Block 0: AETHWAL1, LE32 version/flags, LE64 sequence/base/capacity,
// LE32 CRC32C of bytes [0,40), then canonical zeros from byte 44 onward.
// The checksum follows *all eight* capacity bytes. Never persist native structs.
struct WalSegmentHeader final {
  uint32_t version{kWalSegmentHeaderVersion};
  uint32_t flags{0U};
  uint64_t segment_seq{0ULL};
  LSN base_lsn{kInvalidLSN};
  uint64_t segment_capacity{kDefaultWalSegmentCapacity};
};

enum class WalReadEventKind : uint8_t {
  kRecord,
  kCleanEof,
  kTornTail,
  kCorrupted,
};

// A record owns its payload and survives all subsequent reads/seeks. Its
// offsets are the FULL/FIRST header and the raw end of FULL/LAST. On damage,
// file_offset locates detection; next_valid_offset rolls back the *entire*
// incomplete chain. Only kTornTail can authorize final-segment repair.
// kCorrupted also carries operational failures (e.g. I/O, busy or OOM);
// inspect error_status, never interpret those as permission to truncate.
struct WalReadEvent final {
  WalReadEventKind kind{WalReadEventKind::kCleanEof};
  WalRecord record{};
  uint64_t file_offset{0ULL};
  uint64_t next_valid_offset{0ULL};
  Status error_status{};
};

// The owner holds the database directory lock and allocates unique segment
// names. Exactly one writer may own a segment. Calls that mutate this instance
// are single-flight (kBusy on overlap or callback reentry). Quiesce callers
// before destruction. File operations may propagate SimulatedCrashException.
// An explicit injector overrides the filesystem injector for wal_segment_*
// points only. Both injectors are borrowed through their last operation.
class WalSegmentWriter final {
 public:
  [[nodiscard]] static Result<std::unique_ptr<WalSegmentWriter>> Create(
      common::FileSystem* fs, const std::string& path, uint64_t segment_seq,
      LSN base_lsn, uint64_t segment_capacity = kDefaultWalSegmentCapacity,
      common::FaultInjector* fault_injector = nullptr);

  // The caller certifies this is the final, exclusively owned active segment.
  // write_offset must agree with the verified history, not the file size.
  // A torn suffix at precisely that boundary is truncated and synchronized;
  // no rewind over a complete record, closed segment or interior damage.
  [[nodiscard]] static Result<std::unique_ptr<WalSegmentWriter>> OpenForAppend(
      common::FileSystem* fs, const std::string& path, uint64_t write_offset,
      common::FaultInjector* fault_injector = nullptr);

  WalSegmentWriter(const WalSegmentWriter&) = delete;
  WalSegmentWriter& operator=(const WalSegmentWriter&) = delete;
  WalSegmentWriter(WalSegmentWriter&&) = delete;
  WalSegmentWriter& operator=(WalSegmentWriter&&) = delete;
  // Resource release only: never flush, sync, or seal during crash unwinding.
  ~WalSegmentWriter() noexcept;

  // Advisory snapshots, not reservations. Size includes the M26 fixed prefix.
  // NextWriteLsn is invalid if even a minimum record cannot fit or the writer
  // is unavailable. CurrentFileOffset never includes provisional continuations.
  [[nodiscard]] bool CanFitRecord(std::size_t encoded_record_len) const noexcept;
  [[nodiscard]] LSN NextWriteLsn() const noexcept;
  [[nodiscard]] uint64_t CurrentFileOffset() const noexcept;

  // The caller supplies exclusive access to the record. On success its LSN
  // and the result both name the FULL/FIRST header. On failure the original
  // LSN is restored. Append success alone is not a durability barrier.
  [[nodiscard]] Result<LSN> AppendRecord(WalRecord* io_record);

  // Nonzero targets are segment-local fences in the global record-start LSN
  // domain. Zero covers all accepted records; Sync(0) forces a barrier.
  // FlushToOs only submits bytes. Both operations retain the active block
  // and leave its unused tail available for the next append.
  [[nodiscard]] Status FlushToOs(LSN target_lsn);
  [[nodiscard]] Status Sync(LSN target_lsn);

  // Data barrier precedes the closed-header write and its own barrier.
  // Repeated calls return the original outcome. Failed writers only close.
  [[nodiscard]] Status SealAndClose();

 private:
  WalSegmentWriter() noexcept = default;

  enum class State : uint8_t { kOpen, kSealing, kFailed, kClosed };

  struct Horizon final {
    uint64_t end{kWalBlockSize};
    LSN last{kInvalidLSN};
  };

  // File offsets are in the nonnegative signed POSIX offset domain. One
  // release store publishes a coherent advisory cursor and availability bit.
  static constexpr uint64_t kUnavailable = uint64_t{1} << 63U;

  [[nodiscard]] Status CheckOpen() const noexcept;
  void Fail(const Status& cause) noexcept;
  template <typename Operation>
  [[nodiscard]] Status Mutate(Operation&& operation);

  [[nodiscard]] Status SubmitActive();
  [[nodiscard]] Status AdvanceBlock();
  [[nodiscard]] Status Barrier(LSN target_lsn, bool synchronize);
  [[nodiscard]] Status SyncData();

  WalSegmentHeader header_{};
  std::unique_ptr<common::ReadWriteFile> file_{};
  common::FaultInjector* injector_{nullptr};

  // block_base_ is the generation of the reusable aligned image. Within one
  // generation [0, submitted_prefix_) is immutable; any occupied bytes past
  // it are dirty. A short restored image has no full-block publication yet.
  common::AlignedBuffer block_{};
  uint64_t block_base_{kWalBlockSize};
  std::size_t occupied_{0U};
  std::size_t submitted_prefix_{0U};
  common::ByteBuffer encoded_{};

  Horizon accepted_{};
  Horizon submitted_{};
  Horizon synchronized_{};
  State state_{State::kOpen};
  Status failure_{};
  Status close_outcome_{};
  std::atomic_flag admission_ = ATOMIC_FLAG_INIT;
  std::atomic<uint64_t> position_{kWalBlockSize};
};

namespace detail {

// Both read-only scanning and append restoration use this storage against
// their own open descriptor. Bytes past initialized never count as evidence.
struct WalScanStorage final {
  static constexpr uint64_t kInvalidBlock = std::numeric_limits<uint64_t>::max();

  common::AlignedBuffer block{};
  common::ByteBuffer assembly{};
  uint64_t file_size{0ULL};
  uint64_t block_base{kInvalidBlock};
  std::size_t initialized{0U};
};

}  // namespace detail

// Read-only, fixed file-size snapshot. The owner must prevent overlapping
// rewrites of the scanned bytes. Use independent readers for parallel cursors;
// ReadNext and SeekToOffset reject overlapping use of a single cursor.
class WalSegmentReader final {
 public:
  [[nodiscard]] static Result<std::unique_ptr<WalSegmentReader>> Open(
      common::FileSystem* fs, const std::string& path);

  WalSegmentReader(const WalSegmentReader&) = delete;
  WalSegmentReader& operator=(const WalSegmentReader&) = delete;
  WalSegmentReader(WalSegmentReader&&) = delete;
  WalSegmentReader& operator=(WalSegmentReader&&) = delete;
  ~WalSegmentReader() noexcept;

  [[nodiscard]] const WalSegmentHeader& Header() const noexcept { return header_; }

  // Validate enclosing-block framing, not the complete earlier history.
  // A failed seek preserves the old logical cursor. A continuation fragment
  // cannot be selected as an independent record.
  [[nodiscard]] Status SeekToOffset(uint64_t file_offset);

  // Pass true if any later segment exists, including an empty one. A failed
  // operation never skips over damage. Operational failures may be retried.
  [[nodiscard]] WalReadEvent ReadNext(bool has_subsequent_segments);

 private:
  WalSegmentReader() noexcept = default;

  struct Terminal final {
    WalReadEventKind kind;
    uint64_t offset;
    uint64_t restart;
    bool later;
    Status cause;
  };

  WalSegmentHeader header_{};
  std::unique_ptr<common::RandomAccessFile> file_{};
  detail::WalScanStorage scan_{};
  uint64_t cursor_{kWalBlockSize};
  std::optional<Terminal> terminal_{};
  std::atomic_flag admission_ = ATOMIC_FLAG_INIT;
};

}  // namespace aether::wal
