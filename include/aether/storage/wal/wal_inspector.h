#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <vector>

#include "aether/common/fs.h"
#include "aether/common/status.h"
#include "aether/storage/wal/wal_manager.h"
#include "aether/storage/wal/wal_record.h"

namespace aether::wal {

// One owning trace per selected logical record. file_offset is the segment-local
// FULL/FIRST header. detail_summary can contain counted bytes including NUL.
struct WalInspectedRecord final {
  uint64_t segment_seq{0U};
  uint64_t file_offset{0U};
  LSN lsn{kInvalidLSN};
  LSN prev_lsn{kInvalidLSN};
  LSN undo_next_lsn{kInvalidLSN};
  TxnId txn_id{kInvalidTxnId};
  uint64_t page_id{kInvalidWalPageId};
  WalRecordType type{WalRecordType::kBegin};
  WalEngineKind engine_kind{WalEngineKind::kNone};
  uint16_t sub_type{0U};
  uint16_t flags{0U};
  uint32_t payload_bytes{0U};
  std::string detail_summary{};
};

struct WalSegmentInspection final {
  uint64_t segment_seq{0U};
  std::string path{};
  LSN base_lsn{kInvalidLSN};
  uint64_t file_size_bytes{0U};
  std::size_t record_count{0U};
  bool has_torn_tail{false};
  // Local detection offset. error_message also gives the local and global
  // restart positions for the entire incomplete fragment chain.
  uint64_t torn_tail_offset{0U};
  bool has_corruption{false};
  std::string error_message{};
};

// Totals cover the whole verified history. A healthy prefix can have a torn
// final tail. With no live segments only the master image itself is verified.
struct WalInspectionReport final {
  std::string wal_dir{};
  bool master_meta_present{false};
  WalMasterMeta master_meta{};
  std::size_t total_segments{0U};
  std::size_t total_records{0U};
  std::map<WalRecordType, uint64_t> counts_by_type{};
  std::map<WalEngineKind, uint64_t> counts_by_engine{};
  bool healthy{true};
  bool has_torn_tail{false};
  std::vector<WalSegmentInspection> segments{};
  std::vector<WalInspectedRecord> records{};
};

// The inclusive window and global cap select only the retained traces.
// Verification, checkpoint linkage and aggregate counts are independent.
struct WalInspectOptions final {
  bool include_records{true};
  std::size_t max_records{10000U};
  LSN min_lsn{kInvalidLSN};
  LSN max_lsn{std::numeric_limits<LSN>::max()};
};

// Read-only offline inspection. Quiesce writers or supply a stable snapshot.
// Observable membership, extent or master changes can yield kBusy. Same-size
// concurrent rewrites cannot be reliably detected with these file interfaces.
// Independent calls may overlap. Keep the borrowed filesystem and its services
// alive through return and synchronize shared mutable destinations externally.
class WalInspector final {
 public:
  // Null selects FileSystem::Default().
  explicit WalInspector(common::FileSystem* fs) noexcept;

  // Fatal integrity damage returns a contextual failure. Only a final
  // unsealed segment can carry a successful torn-tail warning.
  [[nodiscard]] Result<WalInspectionReport> InspectDirectory(
      const std::string& wal_dir, const WalInspectOptions& options = {}) const;

  // Standalone media damage is reported in has_corruption and error_message.
  // Append the verified prefix within the remaining cap, counting any existing
  // entries. Null selects count-only inspection. Operational failures leave
  // the destination unchanged. Pass false if any later segment exists.
  [[nodiscard]] Result<WalSegmentInspection> InspectSegmentFile(
      const std::string& segment_path, bool is_final_segment,
      const WalInspectOptions& options,
      std::vector<WalInspectedRecord>* out_records) const;

  // Pure owning renderers. Allocation and string capacity failures propagate.
  // Invalid UTF-8 bytes are escaped individually for display.
  [[nodiscard]] static std::string FormatText(const WalInspectionReport& report);
  [[nodiscard]] static std::string FormatJson(const WalInspectionReport& report);

 private:
  common::FileSystem* const fs_;
};

}  // namespace aether::wal
