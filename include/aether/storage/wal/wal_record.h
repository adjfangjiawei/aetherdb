#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::wal {

using LSN = uint64_t;
using TxnId = uint64_t;

inline constexpr LSN kInvalidLSN = 0ULL;
inline constexpr TxnId kInvalidTxnId = 0ULL;
inline constexpr uint64_t kInvalidWalPageId = std::numeric_limits<uint64_t>::max();

// Block zero is reserved for the segment header. A record position need not
// itself be block-aligned. Only the WAL manager assigns positions.
inline constexpr LSN kMinWalRecordLSN = 4096ULL;
inline constexpr uint16_t kWalRecordHeaderVersion = 1U;
inline constexpr std::size_t kWalRecordWireHeaderSize = 48U;
inline constexpr std::size_t kWalRecordFixedPrefixSize = 52U;
inline constexpr std::size_t kMaxWalRecordPayloadBytes = 256U * 1024U * 1024U;
inline constexpr std::size_t kMaxGlobalTxnIdLen = 256U;

static_assert(std::numeric_limits<uint8_t>::digits == 8 &&
              sizeof(uint16_t) == 2U && sizeof(uint32_t) == 4U &&
              sizeof(LSN) == 8U && sizeof(TxnId) == 8U);
static_assert(kWalRecordFixedPrefixSize ==
              kWalRecordWireHeaderSize + sizeof(uint32_t));
static_assert(kMaxWalRecordPayloadBytes <= std::numeric_limits<uint32_t>::max());
static_assert(kMaxWalRecordPayloadBytes <=
              std::numeric_limits<std::size_t>::max() - kWalRecordFixedPrefixSize);

// These numbers are part of the v1 disk format, not dispatch table indices
// that may be reassigned when another engine or operation is introduced.
enum class WalEngineKind : uint8_t {
  kNone = 0,
  kHeap = 1,
  kBTree = 2,
  kLsm = 3,
  kClog = 4,
  kCatalog = 5,
};

enum class WalRecordType : uint8_t {
  kBegin = 1,
  kCommit = 2,
  kAbort = 3,
  kPrepare = 4,
  kInsert = 5,
  kUpdate = 6,
  kDelete = 7,
  kClr = 8,
  kPageSplit = 9,
  kCheckpointBegin = 10,
  kCheckpointEnd = 11,
  kDdl = 12,
};

enum class AttStatus : uint8_t {
  kRunning = 0,
  kPrepared = 1,
  kCommitting = 2,
  kAborting = 3,
};

enum WalRecordFlags : uint16_t {
  kWalFlagNone = 0x0000,
  kWalFlagAbortComplete = 0x0001,    // ABORT follows all loser compensation.
  kWalFlagNestedTopAction = 0x0002,  // Structural action closed by a dummy CLR.
};

static_assert(sizeof(WalEngineKind) == 1U && sizeof(WalRecordType) == 1U &&
              sizeof(AttStatus) == 1U && sizeof(WalRecordFlags) == 2U);
static_assert(kWalFlagNone == 0U && kWalFlagAbortComplete == 1U &&
              kWalFlagNestedTopAction == 2U &&
              (kWalFlagAbortComplete & kWalFlagNestedTopAction) == 0U);

// Snapshots own their identifiers. No live transaction, page, or latch is
// needed to serialize a detached snapshot. Never persist native object bytes.
struct AttEntry final {
  TxnId txn_id{kInvalidTxnId};
  AttStatus status{AttStatus::kRunning};
  LSN first_lsn{kInvalidLSN};      // Retention horizon for this transaction.
  LSN last_lsn{kInvalidLSN};       // Head of the transaction's log chain.
  LSN undo_next_lsn{kInvalidLSN};  // Independent compensation continuation.
  std::string global_txn_id{};

  [[nodiscard]] bool operator==(const AttEntry&) const = default;
};

struct DptEntry final {
  uint64_t page_id{kInvalidWalPageId};
  LSN rec_lsn{kInvalidLSN};  // First dirtying record, not the current page LSN.

  [[nodiscard]] constexpr bool operator==(const DptEntry&) const noexcept = default;
};

// A default record is an unassigned draft. Zero in a historical link is a
// sentinel, including the terminal undo_next_lsn of a CLR. Neither link is
// inferred from the other. Engine-local subtypes and all flag bits are opaque
// to framing; recovery must check their semantics before applying an action.
struct WalRecord final {
  LSN lsn{kInvalidLSN};
  LSN prev_lsn{kInvalidLSN};
  LSN undo_next_lsn{kInvalidLSN};
  TxnId txn_id{kInvalidTxnId};
  uint64_t page_id{kInvalidWalPageId};
  WalRecordType type{WalRecordType::kBegin};
  WalEngineKind engine_kind{WalEngineKind::kNone};
  uint16_t sub_type{0U};
  uint16_t flags{kWalFlagNone};
  common::ByteBuffer payload{};

  [[nodiscard]] bool operator==(const WalRecord&) const = default;
};

struct CommitPayload final {
  uint64_t commit_csn{0ULL};
  uint64_t commit_ts_us{0ULL};

  [[nodiscard]] constexpr bool operator==(const CommitPayload&) const noexcept = default;
};

struct PreparePayload final {
  // Counted bytes, including any embedded NULs. No terminator or transcoding.
  std::string global_txn_id{};

  [[nodiscard]] bool operator==(const PreparePayload&) const = default;
};

struct CheckpointEndPayload final {
  LSN checkpoint_begin_lsn{kInvalidLSN};
  TxnId max_txn_id{kInvalidTxnId};
  uint64_t max_csn{0ULL};
  std::vector<AttEntry> att{};
  std::vector<DptEntry> dpt{};

  [[nodiscard]] bool operator==(const CheckpointEndPayload&) const = default;
};

struct PhysiologicalSlicePayload final {
  uint16_t slot_id{0U};
  uint16_t offset{0U};
  common::ByteBuffer before_image{};
  common::ByteBuffer after_image{};

  [[nodiscard]] bool operator==(const PhysiologicalSlicePayload&) const = default;
};

static_assert(std::is_nothrow_move_constructible_v<WalRecord> &&
              std::is_nothrow_move_constructible_v<AttEntry> &&
              std::is_nothrow_move_constructible_v<PreparePayload> &&
              std::is_nothrow_move_constructible_v<CheckpointEndPayload> &&
              std::is_nothrow_move_constructible_v<PhysiologicalSlicePayload>);

// Stateless and reentrant. Keep input immutable for the entire call (including
// both checkpoint passes) and synchronize access to each output externally.
// Encoders replace *out, never append. On failure its contents are unchanged.
// An output may be the source record's payload or either source image: in that
// case replacement occurs only after consuming all original bytes.
//
// Decoders require exactly one complete value and return independent owners.
// They validate structure, not transaction history or engine-specific rules.
// The segment layer owns fragment checksums, reassembly and crash-tail policy;
// this codec performs no I/O and makes no durability decision.
class WalRecordCodec final {
 public:
  WalRecordCodec() = delete;

  // Placement may size a draft before assigning its LSN. This is arithmetic
  // only: zero denotes size_t overflow, not a valid record or a policy check.
  [[nodiscard]] static std::size_t SerializedSize(const WalRecord& rec) noexcept;

  // Little-endian v1: five u64s in field order, type:u8, engine:u8,
  // sub_type:u16, flags:u16, version:u16, payload_len:u32, then opaque bytes.
  // Only the record's own LSN must be assigned here.
  [[nodiscard]] static Status Encode(const WalRecord& rec,
                                     common::ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<WalRecord> Decode(common::Slice raw_bytes) noexcept;

  // All typed payloads are little-endian, with no padding or trailing data.
  // COMMIT: commit_csn:u64, commit_ts_us:u64.
  [[nodiscard]] static Status EncodeCommitPayload(
      const CommitPayload& payload, common::ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<CommitPayload> DecodeCommitPayload(
      common::Slice bytes) noexcept;

  // PREPARE: id_len:u32, id[id_len]. The limit is in bytes, not characters.
  [[nodiscard]] static Status EncodePreparePayload(
      const PreparePayload& payload, common::ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<PreparePayload> DecodePreparePayload(
      common::Slice bytes) noexcept;

  // CHECKPOINT_END: begin_lsn:u64, max_txn_id:u64, max_csn:u64, two u32
  // counts (ATT, DPT), then ATT entries followed by DPT entries.
  // ATT: txn_id:u64, status:u8, first/last/undo_next:u64, id_len:u32, id.
  // DPT: page_id:u64, rec_lsn:u64. Preserve vector order and multiplicity;
  // providers collecting unordered entries establish their order beforehand.
  [[nodiscard]] static Status EncodeCheckpointEndPayload(
      const CheckpointEndPayload& payload, common::ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<CheckpointEndPayload> DecodeCheckpointEndPayload(
      common::Slice bytes) noexcept;

  // slot_id:u16, offset:u16, before_len:u32, after_len:u32, before, after.
  // Images are independently sized; the engine validates page placement.
  [[nodiscard]] static Status EncodePhysiologicalPayload(
      const PhysiologicalSlicePayload& payload, common::ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<PhysiologicalSlicePayload> DecodePhysiologicalPayload(
      common::Slice bytes) noexcept;
};

// Static-lifetime views. Invalid diagnostic values render as "UNKNOWN" but
// are never accepted as valid ordinals by the wire decoder.
[[nodiscard]] std::string_view ToString(WalRecordType type) noexcept;
[[nodiscard]] std::string_view ToString(WalEngineKind kind) noexcept;
[[nodiscard]] std::string_view ToString(AttStatus status) noexcept;

}  // namespace aether::wal
