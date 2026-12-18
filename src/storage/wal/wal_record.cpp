#include "aether/storage/wal/wal_record.h"

#include <charconv>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <new>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <utility>

namespace aether::wal {
namespace {

using common::ByteBuffer;
using common::Slice;
namespace le = common::endian;

// Both directions use these offsets. No native object, including a checkpoint
// entry, is overlaid on possibly unaligned segment or reassembly storage.
namespace record {
constexpr std::size_t kLsn = 0U;
constexpr std::size_t kPrevLsn = kLsn + sizeof(LSN);
constexpr std::size_t kUndoNext = kPrevLsn + sizeof(LSN);
constexpr std::size_t kTxn = kUndoNext + sizeof(LSN);
constexpr std::size_t kPage = kTxn + sizeof(TxnId);
constexpr std::size_t kType = kPage + sizeof(uint64_t);
constexpr std::size_t kEngine = kType + sizeof(uint8_t);
constexpr std::size_t kSubtype = kEngine + sizeof(uint8_t);
constexpr std::size_t kFlags = kSubtype + sizeof(uint16_t);
constexpr std::size_t kVersion = kFlags + sizeof(uint16_t);
constexpr std::size_t kLength = kVersion + sizeof(uint16_t);
constexpr std::size_t kPayload = kLength + sizeof(uint32_t);
static_assert(kType == 40U && kEngine == 41U && kSubtype == 42U &&
              kFlags == 44U && kVersion == 46U);
static_assert(kLength == kWalRecordWireHeaderSize &&
              kPayload == kWalRecordFixedPrefixSize);
}  // namespace record

namespace commit {
constexpr std::size_t kCsn = 0U;
constexpr std::size_t kTime = kCsn + sizeof(uint64_t);
constexpr std::size_t kBytes = kTime + sizeof(uint64_t);
static_assert(kBytes == 16U);
}  // namespace commit

constexpr std::size_t kIdLengthBytes = sizeof(uint32_t);
static_assert(kMaxGlobalTxnIdLen <= kMaxWalRecordPayloadBytes - kIdLengthBytes);

namespace checkpoint {
constexpr std::size_t kBegin = 0U;
constexpr std::size_t kMaxTxn = kBegin + sizeof(LSN);
constexpr std::size_t kMaxCsn = kMaxTxn + sizeof(TxnId);
constexpr std::size_t kAttCount = kMaxCsn + sizeof(uint64_t);
constexpr std::size_t kDptCount = kAttCount + sizeof(uint32_t);
constexpr std::size_t kPrefix = kDptCount + sizeof(uint32_t);
static_assert(kPrefix == 32U);
}  // namespace checkpoint

namespace att {
constexpr std::size_t kTxn = 0U;
constexpr std::size_t kStatus = kTxn + sizeof(TxnId);
constexpr std::size_t kFirst = kStatus + sizeof(uint8_t);
constexpr std::size_t kLast = kFirst + sizeof(LSN);
constexpr std::size_t kUndoNext = kLast + sizeof(LSN);
constexpr std::size_t kIdLength = kUndoNext + sizeof(LSN);
constexpr std::size_t kFixed = kIdLength + kIdLengthBytes;
static_assert(kFirst == 9U && kLast == 17U && kUndoNext == 25U &&
              kIdLength == 33U && kFixed == 37U);
}  // namespace att

namespace dpt {
constexpr std::size_t kPage = 0U;
constexpr std::size_t kRecLsn = kPage + sizeof(uint64_t);
constexpr std::size_t kBytes = kRecLsn + sizeof(LSN);
static_assert(kBytes == 16U);
}  // namespace dpt

namespace image {
constexpr std::size_t kSlot = 0U;
constexpr std::size_t kOffset = kSlot + sizeof(uint16_t);
constexpr std::size_t kBeforeLength = kOffset + sizeof(uint16_t);
constexpr std::size_t kAfterLength = kBeforeLength + sizeof(uint32_t);
constexpr std::size_t kPrefix = kAfterLength + sizeof(uint32_t);
static_assert(kPrefix == 12U);
}  // namespace image

// The same closed domains drive admission, reconstruction and display.
// Indexing relative to the first ordinal keeps zero invalid only for type.
template <typename Enum>
struct WireName final {
  Enum value;
  std::string_view name;
};

constexpr WireName<WalRecordType> kTypes[] = {
    {WalRecordType::kBegin, "BEGIN"},
    {WalRecordType::kCommit, "COMMIT"},
    {WalRecordType::kAbort, "ABORT"},
    {WalRecordType::kPrepare, "PREPARE"},
    {WalRecordType::kInsert, "INSERT"},
    {WalRecordType::kUpdate, "UPDATE"},
    {WalRecordType::kDelete, "DELETE"},
    {WalRecordType::kClr, "CLR"},
    {WalRecordType::kPageSplit, "PAGE_SPLIT"},
    {WalRecordType::kCheckpointBegin, "CHECKPOINT_BEGIN"},
    {WalRecordType::kCheckpointEnd, "CHECKPOINT_END"},
    {WalRecordType::kDdl, "DDL"},
};

constexpr WireName<WalEngineKind> kEngines[] = {
    {WalEngineKind::kNone, "NONE"},
    {WalEngineKind::kHeap, "HEAP"},
    {WalEngineKind::kBTree, "BTREE"},
    {WalEngineKind::kLsm, "LSM"},
    {WalEngineKind::kClog, "CLOG"},
    {WalEngineKind::kCatalog, "CATALOG"},
};

constexpr WireName<AttStatus> kAttStatuses[] = {
    {AttStatus::kRunning, "RUNNING"},
    {AttStatus::kPrepared, "PREPARED"},
    {AttStatus::kCommitting, "COMMITTING"},
    {AttStatus::kAborting, "ABORTING"},
};

template <typename Enum, std::size_t N>
consteval bool HasWireDomain(const WireName<Enum> (&table)[N],
                             std::size_t first, std::size_t last) noexcept {
  if (last < first || N != last - first + 1U) {
    return false;
  }
  for (std::size_t i = 0U; i < N; ++i) {
    if (static_cast<std::size_t>(table[i].value) != first + i ||
        table[i].name.empty()) {
      return false;
    }
  }
  return true;
}

static_assert(HasWireDomain(kTypes, 1U, 12U));
static_assert(HasWireDomain(kEngines, 0U, 5U));
static_assert(HasWireDomain(kAttStatuses, 0U, 3U));

template <typename Enum, std::size_t N>
[[nodiscard]] constexpr const WireName<Enum>* Lookup(
    const WireName<Enum> (&table)[N], uint8_t ordinal) noexcept {
  const auto first = static_cast<uint8_t>(table[0].value);
  if (ordinal < first) {
    return nullptr;
  }
  const auto index = static_cast<std::size_t>(ordinal - first);
  return index < N ? &table[index] : nullptr;
}

template <typename Enum, std::size_t N>
[[nodiscard]] std::string_view DisplayName(
    const WireName<Enum> (&table)[N], Enum value) noexcept {
  const auto* entry = Lookup(table, static_cast<uint8_t>(value));
  return entry != nullptr ? entry->name : std::string_view{"UNKNOWN"};
}

// Only numeric metadata and fixed labels enter diagnostics. In particular,
// never copy arbitrary row bytes or a prepared transaction ID into a status.
struct NumericField final {
  std::string_view label;
  uint64_t value;
};

static_assert(std::numeric_limits<std::size_t>::digits <=
              std::numeric_limits<uint64_t>::digits);

[[nodiscard]] Status WithFields(
    Status error, std::initializer_list<NumericField> fields) noexcept {
  char text[192];
  char* pos = text;
  char* const end = text + sizeof(text);
  for (const auto& field : fields) {
    if (pos != text) {
      if (pos == end) {
        return error;
      }
      *pos++ = ' ';
    }
    if (field.label.size() >= static_cast<std::size_t>(end - pos)) {
      return error;
    }
    std::memcpy(pos, field.label.data(), field.label.size());
    pos += field.label.size();
    *pos++ = '=';
    const auto converted = std::to_chars(pos, end, field.value);
    if (converted.ec != std::errc{}) {
      return error;
    }
    pos = converted.ptr;
  }
  return std::move(error).WithContext(
      std::string_view(text, static_cast<std::size_t>(pos - text)));
}

// Called only with the standard owning containers and ByteBuffer. The
// callable returns either Status or a Result with a nonthrowing value move.
template <typename Operation>
[[nodiscard]] auto WithStorageErrors(std::string_view context,
                                     Operation&& operation) noexcept
    -> decltype(operation()) {
  try {
    return operation();
  } catch (const std::bad_alloc&) {
    return Status::OutOfMemory("WAL storage allocation failed").WithContext(context);
  } catch (const std::length_error&) {
    return Status::OutOfRange("WAL value exceeds host container capacity")
        .WithContext(context);
  }
}

// Debit before multiplying. The caller retains the unmodified available
// byte count on failure, including for an untrusted UINT32_MAX count.
template <std::size_t Width>
[[nodiscard]] constexpr bool Debit(std::size_t count,
                                   std::size_t& remaining) noexcept {
  static_assert(Width != 0U);
  if (count > remaining / Width) {
    return false;
  }
  remaining -= count * Width;
  return true;
}

[[nodiscard]] Status CheckExtent(Slice bytes, std::size_t minimum,
                                 std::size_t maximum,
                                 std::string_view message) noexcept {
  if (bytes.size() < minimum || bytes.size() > maximum) [[unlikely]] {
    return WithFields(Status::Corruption(message),
                      {{"bytes", bytes.size()}, {"minimum", minimum},
                       {"maximum", maximum}});
  }
  return Status::Ok();
}

void CopyBytes(uint8_t* dst, Slice bytes) noexcept {
  if (!bytes.empty()) {
    std::memcpy(dst, bytes.data(), bytes.size());
  }
}

// All fallible, source-dependent validation has finished at this point.
// Growing an already-reserved logical tail requires no allocation or fill;
// WriteUninitialized checks the extent before changing the size. Nothing
// after that transition can fail. Staging also protects an aliased source
// from both prefix stores and reallocation until its last byte is consumed.
template <typename Emit>
[[nodiscard]] Status Publish(ByteBuffer& out, std::size_t size, bool aliased,
                             const Emit& emit) noexcept {
  static_assert(std::is_nothrow_invocable_v<const Emit&, uint8_t*>);
  return WithStorageErrors("encoding WAL bytes", [&]() -> Status {
    if (!aliased && size <= out.capacity()) [[likely]] {
      if (size > out.size()) {
        (void)out.WriteUninitialized(size - out.size());
      }
      emit(out.data());
      out.Truncate(size);
      return Status::Ok();
    }

    ByteBuffer staged;
    AETHER_RETURN_IF_ERROR_CTX(staged.TryReserve(size), "reserving WAL output");
    emit(staged.WriteUninitialized(size));
    out.Swap(staged);
    return Status::Ok();
  });
}

// PREPARE and the tail of an ATT descriptor use the same counted byte string.
// The caller has already proved both the uint32_t bound and the ID limit.
void StoreId(uint8_t* dst, const std::string& id) noexcept {
  le::StoreLE32(dst, static_cast<uint32_t>(id.size()));
  CopyBytes(dst + kIdLengthBytes, Slice(id));
}

[[nodiscard]] Result<std::size_t> MeasureCheckpoint(
    const CheckpointEndPayload& payload) noexcept {
  const std::size_t transactions = payload.att.size();
  const std::size_t pages = payload.dpt.size();
  if (transactions > std::numeric_limits<uint32_t>::max() ||
      pages > std::numeric_limits<uint32_t>::max()) [[unlikely]] {
    return WithFields(Status::InvalidArgument("WAL checkpoint count exceeds LE32"),
                      {{"att", transactions}, {"dpt", pages}});
  }

  std::size_t remaining = kMaxWalRecordPayloadBytes - checkpoint::kPrefix;
  if (!Debit<att::kFixed>(transactions, remaining) ||
      !Debit<dpt::kBytes>(pages, remaining)) [[unlikely]] {
    return WithFields(
        Status::InvalidArgument("WAL checkpoint tables exceed payload limit"),
        {{"att", transactions}, {"dpt", pages}, {"limit", kMaxWalRecordPayloadBytes}});
  }

  for (std::size_t i = 0U; i < transactions; ++i) {
    const auto& entry = payload.att[i];
    const auto status = static_cast<uint8_t>(entry.status);
    if (Lookup(kAttStatuses, status) == nullptr) [[unlikely]] {
      return WithFields(Status::InvalidArgument("WAL checkpoint invalid ATT status"),
                        {{"entry", i}, {"status", status}});
    }
    const std::size_t length = entry.global_txn_id.size();
    if (length > kMaxGlobalTxnIdLen) [[unlikely]] {
      return WithFields(
          Status::InvalidArgument("WAL checkpoint ATT identifier too long"),
          {{"entry", i}, {"length", length}, {"limit", kMaxGlobalTxnIdLen}});
    }
    if (!Debit<1U>(length, remaining)) [[unlikely]] {
      return WithFields(
          Status::InvalidArgument("WAL checkpoint identifiers exceed payload limit"),
          {{"entry", i}, {"length", length}, {"remaining", remaining}});
    }
  }
  return kMaxWalRecordPayloadBytes - remaining;
}

void StoreCheckpoint(uint8_t* dst, const CheckpointEndPayload& payload) noexcept {
  le::StoreLE64(dst + checkpoint::kBegin, payload.checkpoint_begin_lsn);
  le::StoreLE64(dst + checkpoint::kMaxTxn, payload.max_txn_id);
  le::StoreLE64(dst + checkpoint::kMaxCsn, payload.max_csn);
  le::StoreLE32(dst + checkpoint::kAttCount,
                static_cast<uint32_t>(payload.att.size()));
  le::StoreLE32(dst + checkpoint::kDptCount,
                static_cast<uint32_t>(payload.dpt.size()));
  dst += checkpoint::kPrefix;

  for (const auto& entry : payload.att) {
    le::StoreLE64(dst + att::kTxn, entry.txn_id);
    dst[att::kStatus] = static_cast<uint8_t>(entry.status);
    le::StoreLE64(dst + att::kFirst, entry.first_lsn);
    le::StoreLE64(dst + att::kLast, entry.last_lsn);
    le::StoreLE64(dst + att::kUndoNext, entry.undo_next_lsn);
    StoreId(dst + att::kIdLength, entry.global_txn_id);
    dst += att::kFixed + entry.global_txn_id.size();
  }
  for (const auto& entry : payload.dpt) {
    le::StoreLE64(dst + dpt::kPage, entry.page_id);
    le::StoreLE64(dst + dpt::kRecLsn, entry.rec_lsn);
    dst += dpt::kBytes;
  }
}

struct CheckpointRegions final {
  std::size_t transactions;
  std::size_t pages;
  Slice att_bytes;
  Slice dpt_bytes;
};

// Equivalent to bytes <= count * limit, without the potentially overflowing
// product. With no identifiers left, even one surplus byte is inadmissible.
[[nodiscard]] constexpr bool CanDistributeIds(std::size_t bytes,
                                             std::size_t count) noexcept {
  return bytes / kMaxGlobalTxnIdLen +
             static_cast<std::size_t>(bytes % kMaxGlobalTxnIdLen != 0U) <=
         count;
}

[[nodiscard]] Result<CheckpointRegions> SplitCheckpoint(Slice bytes) noexcept {
  AETHER_RETURN_IF_ERROR(CheckExtent(bytes, checkpoint::kPrefix,
                                     kMaxWalRecordPayloadBytes,
                                     "WAL checkpoint invalid payload extent"));
  const auto* p = bytes.data();
  const std::size_t transactions = le::LoadLE32(p + checkpoint::kAttCount);
  const std::size_t pages = le::LoadLE32(p + checkpoint::kDptCount);
  const std::size_t body_size = bytes.size() - checkpoint::kPrefix;

  // DPT is a fixed-width suffix. Carve it out first so that a corrupt
  // variable-length ATT entry can never consume a page ID or recovery LSN.
  std::size_t att_size = body_size;
  if (!Debit<dpt::kBytes>(pages, att_size)) [[unlikely]] {
    return WithFields(Status::Corruption("WAL checkpoint DPT exceeds body"),
                      {{"offset", checkpoint::kDptCount}, {"count", pages},
                       {"available", body_size}, {"width", dpt::kBytes}});
  }
  std::size_t id_bytes = att_size;
  if (!Debit<att::kFixed>(transactions, id_bytes)) [[unlikely]] {
    return WithFields(Status::Corruption("WAL checkpoint ATT exceeds its region"),
                      {{"offset", checkpoint::kAttCount}, {"count", transactions},
                       {"available", att_size}, {"minimum_width", att::kFixed}});
  }
  if (!CanDistributeIds(id_bytes, transactions)) [[unlikely]] {
    return WithFields(
        Status::Corruption("WAL checkpoint impossible ATT identifier extent"),
        {{"offset", checkpoint::kAttCount}, {"count", transactions},
         {"identifier_bytes", id_bytes}, {"per_entry_limit", kMaxGlobalTxnIdLen}});
  }

  const auto* const body = p + checkpoint::kPrefix;
  return CheckpointRegions{transactions, pages, Slice(body, att_size),
                           Slice(body + att_size, body_size - att_size)};
}

// This view lives only for the current iteration. No array of views, native
// ATT allocation, or string construction is needed in the validation pass.
struct BorrowedAtt final {
  TxnId txn_id;
  AttStatus status;
  LSN first_lsn;
  LSN last_lsn;
  LSN undo_next_lsn;
  Slice id;
};

[[nodiscard]] Result<BorrowedAtt> ReadAtt(
    Slice& cursor, std::size_t index, std::size_t entries_left,
    std::size_t offset) noexcept {
  // Reserve the fixed part of *every* outstanding entry, including this one.
  // The remainder is exactly the shared budget for their identifiers.
  std::size_t variable = cursor.size();
  if (entries_left == 0U || !Debit<att::kFixed>(entries_left, variable))
      [[unlikely]] {
    return WithFields(Status::Corruption("WAL checkpoint truncated ATT entry"),
                      {{"entry", index}, {"offset", offset},
                       {"entries_left", entries_left}, {"available", cursor.size()}});
  }
  const auto* p = cursor.data();
  const auto* status = Lookup(kAttStatuses, p[att::kStatus]);
  if (status == nullptr) [[unlikely]] {
    return WithFields(Status::Corruption("WAL checkpoint unknown ATT status"),
                      {{"entry", index}, {"offset", offset + att::kStatus},
                       {"status", p[att::kStatus]}});
  }
  const std::size_t length = le::LoadLE32(p + att::kIdLength);
  if (length > kMaxGlobalTxnIdLen || length > variable) [[unlikely]] {
    return WithFields(
        Status::Corruption("WAL checkpoint invalid ATT identifier length"),
        {{"entry", index}, {"offset", offset + att::kIdLength},
         {"declared", length}, {"available", variable}, {"limit", kMaxGlobalTxnIdLen}});
  }
  if (!CanDistributeIds(variable - length, entries_left - 1U)) [[unlikely]] {
    return WithFields(
        Status::Corruption("WAL checkpoint ATT identifier leaves excess bytes"),
        {{"entry", index}, {"offset", offset + att::kIdLength},
         {"declared", length}, {"remaining_id_bytes", variable - length},
         {"remaining_entries", entries_left - 1U}});
  }

  const BorrowedAtt entry{
      le::LoadLE64(p + att::kTxn), status->value,
      le::LoadLE64(p + att::kFirst), le::LoadLE64(p + att::kLast),
      le::LoadLE64(p + att::kUndoNext), Slice(p + att::kFixed, length)};
  cursor.RemovePrefix(att::kFixed + length);
  return entry;
}

// Both passes run the very same parser. Only the second pass supplies a
// destination, pre-reserved after *all* entries have passed the first pass.
[[nodiscard]] Status WalkAtt(const CheckpointRegions& regions,
                             std::vector<AttEntry>* destination) {
  Slice cursor = regions.att_bytes;
  for (std::size_t i = 0U; i < regions.transactions; ++i) {
    const std::size_t offset =
        checkpoint::kPrefix + (regions.att_bytes.size() - cursor.size());
    AETHER_ASSIGN_OR_RETURN(const auto entry,
                            ReadAtt(cursor, i, regions.transactions - i, offset));
    if (destination != nullptr) {
      auto& owned = destination->emplace_back();
      owned.txn_id = entry.txn_id;
      owned.status = entry.status;
      owned.first_lsn = entry.first_lsn;
      owned.last_lsn = entry.last_lsn;
      owned.undo_next_lsn = entry.undo_next_lsn;
      if (!entry.id.empty()) {
        owned.global_txn_id.assign(entry.id.char_data(), entry.id.size());
      }
    }
  }
  if (!cursor.empty()) [[unlikely]] {
    return WithFields(Status::Corruption("WAL checkpoint trailing ATT bytes"),
                      {{"offset", checkpoint::kPrefix +
                                      (regions.att_bytes.size() - cursor.size())},
                       {"remaining", cursor.size()}});
  }
  return Status::Ok();
}

}  // namespace

std::string_view ToString(WalRecordType type) noexcept {
  return DisplayName(kTypes, type);
}

std::string_view ToString(WalEngineKind kind) noexcept {
  return DisplayName(kEngines, kind);
}

std::string_view ToString(AttStatus status) noexcept {
  return DisplayName(kAttStatuses, status);
}

std::size_t WalRecordCodec::SerializedSize(const WalRecord& rec) noexcept {
  const std::size_t length = rec.payload.size();
  if (length > std::numeric_limits<std::size_t>::max() - record::kPayload)
      [[unlikely]] {
    return 0U;
  }
  return record::kPayload + length;
}

Status WalRecordCodec::Encode(const WalRecord& rec, ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("WAL record requires an output buffer");
  }
  const auto type = static_cast<uint8_t>(rec.type);
  const auto engine = static_cast<uint8_t>(rec.engine_kind);
  if (Lookup(kTypes, type) == nullptr) [[unlikely]] {
    return WithFields(Status::InvalidArgument("WAL record invalid type"),
                      {{"type", type}});
  }
  if (Lookup(kEngines, engine) == nullptr) [[unlikely]] {
    return WithFields(Status::InvalidArgument("WAL record invalid engine kind"),
                      {{"engine", engine}});
  }
  if (rec.lsn < kMinWalRecordLSN) [[unlikely]] {
    return WithFields(Status::InvalidArgument("WAL record needs an assigned LSN"),
                      {{"lsn", rec.lsn}, {"minimum", kMinWalRecordLSN}});
  }
  const std::size_t length = rec.payload.size();
  const std::size_t size = SerializedSize(rec);
  if (length > kMaxWalRecordPayloadBytes || size == 0U) [[unlikely]] {
    return WithFields(Status::InvalidArgument("WAL record payload too large"),
                      {{"length", length}, {"limit", kMaxWalRecordPayloadBytes}});
  }

  return Publish(*out, size, out == &rec.payload, [&](uint8_t* p) noexcept {
    le::StoreLE64(p + record::kLsn, rec.lsn);
    le::StoreLE64(p + record::kPrevLsn, rec.prev_lsn);
    le::StoreLE64(p + record::kUndoNext, rec.undo_next_lsn);
    le::StoreLE64(p + record::kTxn, rec.txn_id);
    le::StoreLE64(p + record::kPage, rec.page_id);
    p[record::kType] = type;
    p[record::kEngine] = engine;
    le::StoreLE16(p + record::kSubtype, rec.sub_type);
    le::StoreLE16(p + record::kFlags, rec.flags);
    le::StoreLE16(p + record::kVersion, kWalRecordHeaderVersion);
    le::StoreLE32(p + record::kLength, static_cast<uint32_t>(length));
    CopyBytes(p + record::kPayload, rec.payload.AsSlice());
  });
}

Result<WalRecord> WalRecordCodec::Decode(Slice raw_bytes) noexcept {
  if (raw_bytes.size() < record::kPayload) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record truncated fixed prefix"),
                      {{"available", raw_bytes.size()}, {"required", record::kPayload}});
  }
  const auto* p = raw_bytes.data();
  const uint16_t version = le::LoadLE16(p + record::kVersion);
  if (version != kWalRecordHeaderVersion) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record unsupported header version"),
                      {{"offset", record::kVersion}, {"version", version},
                       {"expected", kWalRecordHeaderVersion}});
  }
  const auto* type = Lookup(kTypes, p[record::kType]);
  if (type == nullptr) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record unknown type"),
                      {{"offset", record::kType}, {"type", p[record::kType]}});
  }
  const auto* engine = Lookup(kEngines, p[record::kEngine]);
  if (engine == nullptr) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record unknown engine kind"),
                      {{"offset", record::kEngine}, {"engine", p[record::kEngine]}});
  }

  const std::size_t length = le::LoadLE32(p + record::kLength);
  if (length > kMaxWalRecordPayloadBytes) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record payload exceeds limit"),
                      {{"offset", record::kLength}, {"declared", length},
                       {"limit", kMaxWalRecordPayloadBytes}});
  }
  const std::size_t available = raw_bytes.size() - record::kPayload;
  if (length != available) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record payload length mismatch"),
                      {{"offset", record::kLength}, {"declared", length},
                       {"available", available}});
  }
  const LSN lsn = le::LoadLE64(p + record::kLsn);
  if (lsn < kMinWalRecordLSN) [[unlikely]] {
    return WithFields(Status::Corruption("WAL record invalid persisted LSN"),
                      {{"offset", record::kLsn}, {"lsn", lsn},
                       {"minimum", kMinWalRecordLSN}});
  }

  WalRecord rec;
  rec.lsn = lsn;
  rec.prev_lsn = le::LoadLE64(p + record::kPrevLsn);
  rec.undo_next_lsn = le::LoadLE64(p + record::kUndoNext);
  rec.txn_id = le::LoadLE64(p + record::kTxn);
  rec.page_id = le::LoadLE64(p + record::kPage);
  rec.type = type->value;
  rec.engine_kind = engine->value;
  rec.sub_type = le::LoadLE16(p + record::kSubtype);
  rec.flags = le::LoadLE16(p + record::kFlags);
  if (length != 0U) {
    AETHER_RETURN_IF_ERROR_CTX(rec.payload.TryAppend(p + record::kPayload, length),
                               "copying WAL record payload");
  }
  return rec;
}

Status WalRecordCodec::EncodeCommitPayload(const CommitPayload& payload,
                                           ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("WAL COMMIT requires an output buffer");
  }
  return Publish(*out, commit::kBytes, false, [&](uint8_t* p) noexcept {
    le::StoreLE64(p + commit::kCsn, payload.commit_csn);
    le::StoreLE64(p + commit::kTime, payload.commit_ts_us);
  });
}

Result<CommitPayload> WalRecordCodec::DecodeCommitPayload(Slice bytes) noexcept {
  AETHER_RETURN_IF_ERROR(CheckExtent(bytes, commit::kBytes, commit::kBytes,
                                     "WAL COMMIT requires exactly 16 bytes"));
  return CommitPayload{le::LoadLE64(bytes.data() + commit::kCsn),
                       le::LoadLE64(bytes.data() + commit::kTime)};
}

Status WalRecordCodec::EncodePreparePayload(const PreparePayload& payload,
                                            ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("WAL PREPARE requires an output buffer");
  }
  const std::size_t length = payload.global_txn_id.size();
  if (length > kMaxGlobalTxnIdLen) [[unlikely]] {
    return WithFields(Status::InvalidArgument("WAL PREPARE identifier too long"),
                      {{"length", length}, {"limit", kMaxGlobalTxnIdLen}});
  }
  return Publish(*out, kIdLengthBytes + length, false, [&](uint8_t* p) noexcept {
    StoreId(p, payload.global_txn_id);
  });
}

Result<PreparePayload> WalRecordCodec::DecodePreparePayload(Slice bytes) noexcept {
  AETHER_RETURN_IF_ERROR(CheckExtent(bytes, kIdLengthBytes,
                                     kIdLengthBytes + kMaxGlobalTxnIdLen,
                                     "WAL PREPARE invalid payload extent"));
  const std::size_t length = le::LoadLE32(bytes.data());
  const std::size_t available = bytes.size() - kIdLengthBytes;
  if (length > kMaxGlobalTxnIdLen || length != available) [[unlikely]] {
    return WithFields(Status::Corruption("WAL PREPARE invalid identifier length"),
                      {{"offset", 0U}, {"declared", length}, {"available", available},
                       {"limit", kMaxGlobalTxnIdLen}});
  }
  return WithStorageErrors("copying WAL PREPARE identifier",
                           [&]() -> Result<PreparePayload> {
    PreparePayload payload;
    if (length != 0U) {
      payload.global_txn_id.assign(bytes.char_data() + kIdLengthBytes, length);
    }
    return payload;
  });
}

Status WalRecordCodec::EncodeCheckpointEndPayload(
    const CheckpointEndPayload& payload, ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("WAL checkpoint requires an output buffer");
  }
  AETHER_ASSIGN_OR_RETURN(const auto size, MeasureCheckpoint(payload));
  return Publish(*out, size, false, [&](uint8_t* p) noexcept {
    StoreCheckpoint(p, payload);
  });
}

Result<CheckpointEndPayload> WalRecordCodec::DecodeCheckpointEndPayload(
    Slice bytes) noexcept {
  AETHER_ASSIGN_OR_RETURN(const auto regions, SplitCheckpoint(bytes));
  return WithStorageErrors("reconstructing WAL checkpoint tables",
                           [&]() -> Result<CheckpointEndPayload> {
    // A valid wire size need not imply a cheap native ATT: each entry owns
    // a string. Reject even a malformed *last* ID before reserving either table.
    AETHER_RETURN_IF_ERROR(WalkAtt(regions, nullptr));
    CheckpointEndPayload payload;
    if (regions.transactions > payload.att.max_size() ||
        regions.pages > payload.dpt.max_size()) [[unlikely]] {
      return WithFields(
          Status::OutOfRange("WAL checkpoint tables exceed host vector capacity"),
          {{"att", regions.transactions}, {"dpt", regions.pages}});
    }

    const auto* p = bytes.data();
    payload.checkpoint_begin_lsn = le::LoadLE64(p + checkpoint::kBegin);
    payload.max_txn_id = le::LoadLE64(p + checkpoint::kMaxTxn);
    payload.max_csn = le::LoadLE64(p + checkpoint::kMaxCsn);
    payload.att.reserve(regions.transactions);
    payload.dpt.reserve(regions.pages);
    AETHER_RETURN_IF_ERROR(WalkAtt(regions, &payload.att));

    // SplitCheckpoint proved that exactly pages * kBytes remain. There are
    // no variable-length or enumerated fields in this suffix.
    const auto* page = regions.dpt_bytes.data();
    for (std::size_t i = 0U; i < regions.pages; ++i) {
      payload.dpt.push_back(DptEntry{le::LoadLE64(page + dpt::kPage),
                                     le::LoadLE64(page + dpt::kRecLsn)});
      page += dpt::kBytes;
    }
    return payload;
  });
}

Status WalRecordCodec::EncodePhysiologicalPayload(
    const PhysiologicalSlicePayload& payload, ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument("WAL physiological images require an output buffer");
  }
  const std::size_t before = payload.before_image.size();
  const std::size_t after = payload.after_image.size();
  std::size_t remaining = kMaxWalRecordPayloadBytes - image::kPrefix;
  if (!Debit<1U>(before, remaining) || !Debit<1U>(after, remaining)) [[unlikely]] {
    return WithFields(
        Status::InvalidArgument("WAL physiological images exceed payload limit"),
        {{"before", before}, {"after", after}, {"limit", kMaxWalRecordPayloadBytes}});
  }
  const bool aliased = out == &payload.before_image || out == &payload.after_image;
  return Publish(*out, kMaxWalRecordPayloadBytes - remaining, aliased,
                 [&](uint8_t* p) noexcept {
    le::StoreLE16(p + image::kSlot, payload.slot_id);
    le::StoreLE16(p + image::kOffset, payload.offset);
    le::StoreLE32(p + image::kBeforeLength, static_cast<uint32_t>(before));
    le::StoreLE32(p + image::kAfterLength, static_cast<uint32_t>(after));
    CopyBytes(p + image::kPrefix, payload.before_image.AsSlice());
    CopyBytes(p + image::kPrefix + before, payload.after_image.AsSlice());
  });
}

Result<PhysiologicalSlicePayload> WalRecordCodec::DecodePhysiologicalPayload(
    Slice bytes) noexcept {
  AETHER_RETURN_IF_ERROR(CheckExtent(bytes, image::kPrefix,
                                     kMaxWalRecordPayloadBytes,
                                     "WAL physiological payload invalid extent"));
  const auto* p = bytes.data();
  const std::size_t before = le::LoadLE32(p + image::kBeforeLength);
  const std::size_t after = le::LoadLE32(p + image::kAfterLength);
  const std::size_t available = bytes.size() - image::kPrefix;
  if (before > available) [[unlikely]] {
    return WithFields(Status::Corruption("WAL before image exceeds payload"),
                      {{"offset", image::kBeforeLength}, {"declared", before},
                       {"available", available}});
  }
  if (after != available - before) [[unlikely]] {
    return WithFields(Status::Corruption("WAL after image length mismatch"),
                      {{"offset", image::kAfterLength}, {"declared", after},
                       {"available", available - before}});
  }

  PhysiologicalSlicePayload payload;
  payload.slot_id = le::LoadLE16(p + image::kSlot);
  payload.offset = le::LoadLE16(p + image::kOffset);
  if (before != 0U) {
    AETHER_RETURN_IF_ERROR_CTX(
        payload.before_image.TryAppend(p + image::kPrefix, before),
        "copying WAL before image");
  }
  if (after != 0U) {
    AETHER_RETURN_IF_ERROR_CTX(
        payload.after_image.TryAppend(p + image::kPrefix + before, after),
        "copying WAL after image");
  }
  return payload;
}

}  // namespace aether::wal
