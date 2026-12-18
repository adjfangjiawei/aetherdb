#include "aether/common/lz4_codec.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <new>
#include <span>
#include <utility>

#include "aether/common/hashes.h"

namespace aether::common {
namespace {

constexpr uint32_t kLz4HashLog = 12U;
constexpr std::size_t kLz4HashTableEntries = 1U << kLz4HashLog;  // 4096 (16 KiB)
constexpr uint32_t kLz4SkipTrigger = 6U;
constexpr std::size_t kLz4MinInputToCompress = kLz4MfLimit + 1U;  // 13 bytes
constexpr uint32_t kLz4UncompressedBlockBit = 0x80000000U;

// LZ4 Frame Descriptor Flag Bits (LZ4 Frame Format v1.6.1)
constexpr uint8_t kFlgVersionMask = 0xC0U;
constexpr uint8_t kFlgVersion01 = 0x40U;
constexpr uint8_t kFlgBlockIndep = 0x20U;
constexpr uint8_t kFlgBlockChecksum = 0x10U;
constexpr uint8_t kFlgContentSize = 0x08U;
constexpr uint8_t kFlgContentChecksum = 0x04U;
constexpr uint8_t kFlgReservedBit = 0x02U;
constexpr uint8_t kFlgDictId = 0x01U;

constexpr uint8_t kBdReservedMask = 0x8FU;
constexpr uint8_t kBdBlockMaxShift = 4U;
constexpr uint8_t kBdBlockMaxMask = 0x07U;

// Thread-local 16 KiB L1d-resident match table (zero heap churn, lock-free).
alignas(64) thread_local std::array<uint32_t, kLz4HashTableEntries> tl_lz4_hash_table{};

[[nodiscard]] constexpr uint32_t HashSequence4(uint32_t seq_le) noexcept {
  return (seq_le * 2654435761U) >> (32U - kLz4HashLog);
}

[[nodiscard]] constexpr std::size_t SaturatingMul(std::size_t a,
                                                  std::size_t b) noexcept {
  if (a == 0U || b == 0U) {
    return 0U;
  }
  if (a > std::numeric_limits<std::size_t>::max() / b) {
    return std::numeric_limits<std::size_t>::max();
  }
  return a * b;
}

[[nodiscard]] constexpr std::size_t SaturatingAdd(std::size_t a,
                                                  std::size_t b) noexcept {
  if (a > std::numeric_limits<std::size_t>::max() - b) {
    return std::numeric_limits<std::size_t>::max();
  }
  return a + b;
}

[[nodiscard]] bool SliceAliasesBuffer(Slice s, const ByteBuffer& buf) noexcept {
  if (s.empty() || buf.capacity() == 0U) {
    return false;
  }
  const auto s_addr = reinterpret_cast<uintptr_t>(s.data());
  const auto b_addr = reinterpret_cast<uintptr_t>(buf.data());
  return s_addr >= b_addr && (s_addr - b_addr) < buf.capacity();
}

// Transactional output guard: reuses caller's pre-allocated empty ByteBuffer
// directly when non-aliased, or stages into an isolated ByteBuffer when
// `*caller_out` is non-empty or aliases `input`. Rolls back cleanly on error.
class ScopedOutputTarget final {
 public:
  ScopedOutputTarget(Slice input, ByteBuffer* caller_out) noexcept
      : caller_out_(caller_out),
        direct_reuse_(caller_out != nullptr && caller_out->empty() &&
                      !SliceAliasesBuffer(input, *caller_out)),
        active_(direct_reuse_ ? caller_out : &staged_) {}

  ScopedOutputTarget(const ScopedOutputTarget&) = delete;
  ScopedOutputTarget& operator=(const ScopedOutputTarget&) = delete;

  ~ScopedOutputTarget() noexcept {
    if (!committed_ && direct_reuse_ && caller_out_ != nullptr) {
      caller_out_->Clear();
    }
  }

  [[nodiscard]] ByteBuffer* buffer() noexcept { return active_; }

  void Commit() noexcept {
    if (!direct_reuse_ && caller_out_ != nullptr) {
      *caller_out_ = std::move(staged_);
    }
    committed_ = true;
  }

 private:
  ByteBuffer* caller_out_{nullptr};
  ByteBuffer staged_{};
  bool direct_reuse_{false};
  bool committed_{false};
  ByteBuffer* active_{nullptr};
};

// Appends uninitialized space to `buf` without zero-filling, returning OutOfMemory
// instead of throwing if allocation fails.
[[nodiscard]] Result<uint8_t*> TryGrowUninitialized(ByteBuffer* buf,
                                                    std::size_t add_bytes) noexcept {
  if (add_bytes > std::numeric_limits<std::size_t>::max() - buf->size()) [[unlikely]] {
    return Status::OutOfMemory("LZ4 ByteBuffer size overflow");
  }
  AETHER_RETURN_IF_ERROR(buf->TryReserve(buf->size() + add_bytes));
  if (add_bytes == 0U) {
    return buf->data() + buf->size();
  }
  try {
    return buf->WriteUninitialized(add_bytes);
  } catch (...) {
    return Status::OutOfMemory("LZ4 ByteBuffer::WriteUninitialized failed");
  }
}

[[nodiscard]] Result<std::size_t> EmitFinalLiteralSequence(
    const uint8_t* anchor,
    std::size_t lit_len,
    uint8_t* op,
    uint8_t* oend,
    const uint8_t* dst_begin) noexcept {
  const std::size_t ext_bytes =
      (lit_len >= 15U) ? (((lit_len - 15U) / 255U) + 1U) : 0U;
  const std::size_t needed = 1U + ext_bytes + lit_len;
  if (static_cast<std::size_t>(oend - op) < needed) [[unlikely]] {
    return Status::OutOfRange(
        "LZ4 destination span too small for final literal sequence");
  }

  if (lit_len >= 15U) {
    *op++ = 0xF0U;
    std::size_t rem = lit_len - 15U;
    while (rem >= 255U) {
      *op++ = 0xFFU;
      rem -= 255U;
    }
    *op++ = static_cast<uint8_t>(rem);
  } else {
    *op++ = static_cast<uint8_t>(lit_len << 4U);
  }

  if (lit_len > 0U) {
    std::memcpy(op, anchor, lit_len);
    op += lit_len;
  }
  return static_cast<std::size_t>(op - dst_begin);
}

// Core standard LZ4 block compressor supporting optional contiguous prefix
// dictionary window (`0 <= prefix_dict_len <= 65535`) for linked frames.
[[nodiscard]] Result<std::size_t> CompressRawBlockWithDictCore(
    const uint8_t* chunk_ptr,
    std::size_t chunk_len,
    std::size_t prefix_dict_len,
    std::span<uint8_t> dst,
    int acceleration) noexcept {
  if (acceleration < 1) [[unlikely]] {
    return Status::InvalidArgument("LZ4 acceleration factor must be >= 1");
  }
  if (chunk_len > kLz4MaxRawInputBytes) [[unlikely]] {
    return Status::InvalidArgument(
        "LZ4 raw block input exceeds kLz4MaxRawInputBytes (0x7E000000)");
  }

  if (dst.empty()) [[unlikely]] {
    return Status::OutOfRange("LZ4 destination span cannot be empty");
  }

  uint8_t* const dst_begin = dst.data();
  uint8_t* op = dst_begin;
  uint8_t* const oend = dst_begin + dst.size();

  if (chunk_len == 0U) {
    *op = 0x00U;
    return std::size_t{1U};
  }

  if (chunk_len < kLz4MinInputToCompress) {
    return EmitFinalLiteralSequence(chunk_ptr, chunk_len, op, oend, dst_begin);
  }

  const std::size_t dict_len = std::min<std::size_t>(prefix_dict_len, kLz4MaxOffset);
  const uint8_t* const window_base = chunk_ptr - dict_len;
  const uint8_t* const iend = chunk_ptr + chunk_len;
  const uint8_t* const matchlimit = iend - kLz4LastLiterals;
  const uint8_t* const mflimit_plus_one = iend - kLz4MfLimit + 1U;

  std::memset(tl_lz4_hash_table.data(), 0, sizeof(tl_lz4_hash_table));

  if (dict_len > 0U) {
    const std::size_t seed_start =
        (dict_len > kLz4HashTableEntries) ? (dict_len - kLz4HashTableEntries) : 0U;
    for (std::size_t pos = seed_start; pos < dict_len; ++pos) {
      const uint32_t seq = endian::LoadLE32(window_base + pos);
      tl_lz4_hash_table[HashSequence4(seq)] = static_cast<uint32_t>(pos);
    }
  }

  const uint8_t* anchor = chunk_ptr;
  const uint8_t* ip = chunk_ptr;
  if (dict_len == 0U) {
    tl_lz4_hash_table[HashSequence4(endian::LoadLE32(ip))] = 0U;
    ++ip;
  }

  const uint32_t accel = static_cast<uint32_t>(std::min(acceleration, 65536));

  for (;;) {
    const uint8_t* match = nullptr;
    const uint8_t* forward_ip = ip;
    uint32_t step = 1U;
    uint32_t search_match_nb = accel << kLz4SkipTrigger;

    do {
      if (forward_ip >= mflimit_plus_one) {
        return EmitFinalLiteralSequence(
            anchor, static_cast<std::size_t>(iend - anchor), op, oend, dst_begin);
      }
      ip = forward_ip;
      const std::size_t rem_to_mflimit =
          static_cast<std::size_t>(mflimit_plus_one - ip);
      if (step >= rem_to_mflimit) {
        forward_ip = mflimit_plus_one;
      } else {
        forward_ip = ip + step;
      }
      step = (search_match_nb++) >> kLz4SkipTrigger;

      const uint32_t seq = endian::LoadLE32(ip);
      const uint32_t h = HashSequence4(seq);
      const uint32_t match_pos = tl_lz4_hash_table[h];
      const uint32_t cur_pos = static_cast<uint32_t>(ip - window_base);
      tl_lz4_hash_table[h] = cur_pos;

      if ((cur_pos - match_pos) <= kLz4MaxOffset) {
        const uint8_t* const candidate = window_base + match_pos;
        if (endian::LoadLE32(candidate) == seq) {
          match = candidate;
          break;
        }
      }
    } while (true);

    // Recover any matching bytes immediately preceding the stepped 4-byte probe.
    while (ip > anchor && match > window_base && ip[-1] == match[-1]) {
      --ip;
      --match;
    }

    for (;;) {
      const std::size_t lit_len = static_cast<std::size_t>(ip - anchor);
      const uint16_t offset = static_cast<uint16_t>(ip - match);

      const uint8_t* const match_origin_ip = ip;
      ip += kLz4MinMatch;
      const uint8_t* match_cur = match + kLz4MinMatch;

      while (ip + 8U <= matchlimit) {
        const uint64_t diff = endian::LoadLE64(ip) ^ endian::LoadLE64(match_cur);
        if (diff != 0ULL) {
          ip += static_cast<std::size_t>(std::countr_zero(diff) >> 3U);
          goto match_length_finalized;
        }
        ip += 8U;
        match_cur += 8U;
      }
      if (ip + 4U <= matchlimit &&
          endian::LoadLE32(ip) == endian::LoadLE32(match_cur)) {
        ip += 4U;
        match_cur += 4U;
      }
      if (ip + 2U <= matchlimit &&
          endian::LoadLE16(ip) == endian::LoadLE16(match_cur)) {
        ip += 2U;
        match_cur += 2U;
      }
      if (ip < matchlimit && *ip == *match_cur) {
        ++ip;
      }

    match_length_finalized:
      const std::size_t match_len_minus_min =
          static_cast<std::size_t>(ip - (match_origin_ip + kLz4MinMatch));

      const std::size_t lit_ext_bytes =
          (lit_len >= 15U) ? (((lit_len - 15U) / 255U) + 1U) : 0U;
      const std::size_t match_ext_bytes =
          (match_len_minus_min >= 15U)
              ? (((match_len_minus_min - 15U) / 255U) + 1U)
              : 0U;
      const std::size_t seq_bytes =
          1U + lit_ext_bytes + lit_len + 2U + match_ext_bytes;
      if (static_cast<std::size_t>(oend - op) < seq_bytes) [[unlikely]] {
        return Status::OutOfRange(
            "LZ4 destination span capacity exhausted during block compression");
      }

      uint8_t* const token_ptr = op++;
      uint8_t token =
          (lit_len >= 15U) ? 0xF0U : static_cast<uint8_t>(lit_len << 4U);

      if (lit_len >= 15U) {
        std::size_t rem = lit_len - 15U;
        while (rem >= 255U) {
          *op++ = 0xFFU;
          rem -= 255U;
        }
        *op++ = static_cast<uint8_t>(rem);
      }

      if (lit_len > 0U) {
        std::memcpy(op, anchor, lit_len);
        op += lit_len;
      }

      endian::StoreLE16(op, offset);
      op += 2U;

      if (match_len_minus_min >= 15U) {
        token |= 0x0FU;
        std::size_t rem = match_len_minus_min - 15U;
        while (rem >= 255U) {
          *op++ = 0xFFU;
          rem -= 255U;
        }
        *op++ = static_cast<uint8_t>(rem);
      } else {
        token |= static_cast<uint8_t>(match_len_minus_min);
      }
      *token_ptr = token;

      anchor = ip;
      if (ip >= mflimit_plus_one) {
        return EmitFinalLiteralSequence(
            anchor, static_cast<std::size_t>(iend - anchor), op, oend, dst_begin);
      }

      // Index boundary of just-completed match and check for immediate back-to-back match.
      tl_lz4_hash_table[HashSequence4(endian::LoadLE32(ip - 2))] =
          static_cast<uint32_t>((ip - 2) - window_base);

      const uint32_t next_seq = endian::LoadLE32(ip);
      const uint32_t next_h = HashSequence4(next_seq);
      const uint32_t next_match_pos = tl_lz4_hash_table[next_h];
      const uint32_t next_cur_pos = static_cast<uint32_t>(ip - window_base);
      tl_lz4_hash_table[next_h] = next_cur_pos;

      if ((next_cur_pos - next_match_pos) <= kLz4MaxOffset) {
        const uint8_t* const next_candidate = window_base + next_match_pos;
        if (endian::LoadLE32(next_candidate) == next_seq) {
          match = next_candidate;
          continue;
        }
      }

      ++ip;
      if (ip >= mflimit_plus_one) {
        return EmitFinalLiteralSequence(
            anchor, static_cast<std::size_t>(iend - anchor), op, oend, dst_begin);
      }
      break;
    }
  }
}

// Overflow-proof variable-length LZ4 run-length reader.
// Fails immediately as soon as accumulated length exceeds `max_allowed`,
// preventing size_t wraparound on malicious 0xFF-bomb inputs.
[[nodiscard]] constexpr bool ReadExtendedLz4Length(
    const uint8_t*& ip,
    const uint8_t* iend,
    std::size_t initial_len,
    std::size_t max_allowed,
    std::size_t* out_len) noexcept {
  if (initial_len > max_allowed) [[unlikely]] {
    return false;
  }
  std::size_t total = initial_len;
  for (;;) {
    if (ip >= iend) [[unlikely]] {
      return false;
    }
    const uint8_t ext = *ip++;
    if (ext > (max_allowed - total)) [[unlikely]] {
      return false;
    }
    total += ext;
    if (ext != 0xFFU) {
      *out_len = total;
      return true;
    }
  }
}

// UB-free, vectorized-friendly LZ4 match copier:
// 1. Disjoint (`match_len <= offset`): single `std::memcpy`.
// 2. Single-byte RLE (`offset == 1`): `std::memset`.
// 3. Periodic overlap (`2 <= offset < match_len`): copy initial disjoint period
//    `offset`, then exponentially double copied prefix inside `op` via disjoint
//    `std::memcpy` steps.
inline void CopyMatchOverlapSafe(uint8_t* op,
                                 const uint8_t* match_src,
                                 std::size_t offset,
                                 std::size_t match_len) noexcept {
  if (match_len <= offset) [[likely]] {
    std::memcpy(op, match_src, match_len);
    return;
  }
  if (offset == 1U) {
    std::memset(op, *match_src, match_len);
    return;
  }
  std::memcpy(op, match_src, offset);
  std::size_t copied = offset;
  while (copied < match_len) {
    const std::size_t chunk = std::min(copied, match_len - copied);
    std::memcpy(op + copied, op, chunk);
    copied += chunk;
  }
}

// Window-aware, hardened LZ4 raw block decoder.
// `window_base[0 .. block_offset)` holds prior accessible history in the current
// frame (0 when decoding standalone or B.Indep=1 blocks).
// Output is written to `window_base[block_offset .. block_offset + max_block_bytes)`.
[[nodiscard]] Result<std::size_t> DecompressBlockKernel(
    Slice compressed,
    uint8_t* window_base,
    std::size_t block_offset,
    std::size_t max_block_bytes,
    bool require_exact_size) noexcept {
  if (max_block_bytes == 0U && require_exact_size) {
    if (compressed.empty() ||
        (compressed.size() == 1U && compressed[0] == 0x00U)) {
      return std::size_t{0U};
    }
    return Status::Corruption(
        "Corrupt LZ4 raw block: non-empty payload for expected 0-byte output");
  }

  if (compressed.empty()) [[unlikely]] {
    return Status::Corruption("Truncated empty LZ4 raw block");
  }

  const uint8_t* ip = compressed.data();
  const uint8_t* const iend = ip + compressed.size();
  uint8_t* const block_dst = window_base + block_offset;
  std::size_t written = 0U;

  for (;;) {
    if (ip >= iend) [[unlikely]] {
      return Status::Corruption(
          "Corrupt LZ4 raw block: missing mandatory trailing literal sequence");
    }

    const uint8_t token = *ip++;
    const std::size_t lit_code = static_cast<std::size_t>(token >> 4U);
    const std::size_t ml_code = static_cast<std::size_t>(token & 0x0FU);

    const std::size_t max_lit_allowed =
        std::min(static_cast<std::size_t>(iend - ip), max_block_bytes - written);
    std::size_t lit_len = lit_code;
    if (lit_code == 15U) {
      if (!ReadExtendedLz4Length(ip, iend, 15U, max_lit_allowed, &lit_len))
          [[unlikely]] {
        return Status::Corruption(
            "Corrupt LZ4 raw block: literal length overflows input or output bounds");
      }
    }

    if (lit_len > static_cast<std::size_t>(iend - ip) ||
        lit_len > (max_block_bytes - written)) [[unlikely]] {
      return Status::Corruption(
          "Corrupt LZ4 raw block: literal run exceeds remaining input or output");
    }

    if (lit_len > 0U) {
      std::memcpy(block_dst + written, ip, lit_len);
      ip += lit_len;
      written += lit_len;
    }

    if (ip == iend) {
      if (ml_code != 0U) [[unlikely]] {
        return Status::Corruption(
            "Corrupt LZ4 raw block: non-zero match nibble on terminal sequence");
      }
      if (require_exact_size && written != max_block_bytes) [[unlikely]] {
        return Status::Corruption(
            "Corrupt LZ4 raw block: decoded size mismatches expected_uncompressed_size");
      }
      return written;
    }

    if (static_cast<std::size_t>(iend - ip) < 2U) [[unlikely]] {
      return Status::Corruption(
          "Corrupt LZ4 raw block: truncated 16-bit match offset");
    }
    const uint16_t offset = endian::LoadLE16(ip);
    ip += 2U;

    const std::size_t available_history = block_offset + written;
    if (offset == 0U || static_cast<std::size_t>(offset) > available_history)
        [[unlikely]] {
      return Status::Corruption(
          "Corrupt LZ4 raw block: zero or out-of-bounds match lookback offset");
    }

    const std::size_t out_rem = max_block_bytes - written;
    std::size_t match_len = ml_code + kLz4MinMatch;
    if (ml_code == 15U) {
      if (!ReadExtendedLz4Length(
              ip, iend, 15U + kLz4MinMatch, out_rem, &match_len)) [[unlikely]] {
        return Status::Corruption(
            "Corrupt LZ4 raw block: match length overflows output capacity");
      }
    } else if (match_len > out_rem) [[unlikely]] {
      return Status::Corruption(
          "Corrupt LZ4 raw block: match copy exceeds output capacity");
    }

    uint8_t* const op = block_dst + written;
    const uint8_t* const match_src = op - offset;
    CopyMatchOverlapSafe(op, match_src, offset, match_len);
    written += match_len;
  }
}

// =============================================================================
// Compile-Time Consteval Self-Verification of LZ4 Format & Bounds Invariants
// =============================================================================
consteval bool ConstexprDecompressCheck(const uint8_t* comp,
                                        std::size_t comp_len,
                                        uint8_t* out,
                                        std::size_t expected_len) noexcept {
  if (expected_len == 0U) {
    return comp_len == 0U || (comp_len == 1U && comp[0] == 0x00U);
  }
  if (comp_len == 0U) {
    return false;
  }
  const uint8_t* ip = comp;
  const uint8_t* const iend = comp + comp_len;
  std::size_t written = 0U;
  for (;;) {
    if (ip >= iend) {
      return false;
    }
    const uint8_t token = *ip++;
    std::size_t lit_len = static_cast<std::size_t>(token >> 4U);
    const std::size_t ml_code = static_cast<std::size_t>(token & 0x0FU);
    if (lit_len == 15U) {
      if (!ReadExtendedLz4Length(ip, iend, 15U, expected_len - written, &lit_len)) {
        return false;
      }
    }
    if (lit_len > static_cast<std::size_t>(iend - ip) ||
        lit_len > (expected_len - written)) {
      return false;
    }
    for (std::size_t i = 0U; i < lit_len; ++i) {
      out[written++] = *ip++;
    }
    if (ip == iend) {
      return ml_code == 0U && written == expected_len;
    }
    if (static_cast<std::size_t>(iend - ip) < 2U) {
      return false;
    }
    const uint16_t offset =
        static_cast<uint16_t>(ip[0]) | (static_cast<uint16_t>(ip[1]) << 8U);
    ip += 2U;
    if (offset == 0U || offset > written) {
      return false;
    }
    std::size_t match_len = ml_code + 4U;
    if (ml_code == 15U) {
      if (!ReadExtendedLz4Length(ip, iend, 19U, expected_len - written, &match_len)) {
        return false;
      }
    } else if (match_len > (expected_len - written)) {
      return false;
    }
    for (std::size_t i = 0U; i < match_len; ++i) {
      out[written + i] = out[written - offset + i];
    }
    written += match_len;
  }
}

consteval bool VerifyLz4CompileTimeInvariants() noexcept {
  if (Lz4Codec::CompressBound(0U) != 16U) {
    return false;
  }
  if (Lz4Codec::CompressBound(255U) != 272U) {
    return false;
  }
  if (Lz4Codec::CompressBound(kLz4MaxRawInputBytes + 1U) != 0U) {
    return false;
  }
  if (Lz4BlockMaxBytes(Lz4BlockMaxSize::kMax64KB) != 65536U ||
      Lz4BlockMaxBytes(Lz4BlockMaxSize::kMax4MB) != 4194304U) {
    return false;
  }

  // 1. Verify RLE offset=1 sequence: 1B 'A' + 7B match (offset=1, ml_code=3) + 5B "AAAAA" -> 13x 'A'
  constexpr std::array<uint8_t, 10> kRle13 = {
      0x13U, 'A', 0x01U, 0x00U, 0x50U, 'A', 'A', 'A', 'A', 'A'};
  std::array<uint8_t, 13> dec13{};
  if (!ConstexprDecompressCheck(kRle13.data(), kRle13.size(), dec13.data(), 13U)) {
    return false;
  }
  for (uint8_t b : dec13) {
    if (b != 'A') {
      return false;
    }
  }

  // 2. Reject offset == 0
  constexpr std::array<uint8_t, 5> kZeroOffset = {0x10U, 'A', 0x00U, 0x00U, 0x00U};
  std::array<uint8_t, 5> scratch{};
  if (ConstexprDecompressCheck(kZeroOffset.data(), kZeroOffset.size(), scratch.data(), 5U)) {
    return false;
  }

  // 3. Reject offset > current_decompressed_pos (offset == 2 after 1 byte)
  constexpr std::array<uint8_t, 5> kOobOffset = {0x10U, 'A', 0x02U, 0x00U, 0x00U};
  if (ConstexprDecompressCheck(kOobOffset.data(), kOobOffset.size(), scratch.data(), 5U)) {
    return false;
  }

  // 4. Reject non-zero terminal match nibble
  constexpr std::array<uint8_t, 2> kBadTailNibble = {0x11U, 'A'};
  if (ConstexprDecompressCheck(kBadTailNibble.data(), kBadTailNibble.size(), scratch.data(), 1U)) {
    return false;
  }

  return true;
}

static_assert(VerifyLz4CompileTimeInvariants(),
              "Compile-time LZ4 format invariant verification failed");

}  // namespace

// =============================================================================
// Pure Raw LZ4 Block API
// =============================================================================

Result<std::size_t> Lz4Codec::CompressBlock(Slice src,
                                            std::span<uint8_t> dst,
                                            int acceleration) noexcept {
  return CompressRawBlockWithDictCore(
      src.data(), src.size(), 0U, dst, acceleration);
}

Result<std::size_t> Lz4Codec::CompressRawBlock(Slice src,
                                               std::span<uint8_t> dst,
                                               int acceleration) noexcept {
  return CompressRawBlockWithDictCore(
      src.data(), src.size(), 0U, dst, acceleration);
}

Status Lz4Codec::CompressRawBlock(Slice src,
                                  ByteBuffer* out,
                                  int acceleration) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to Lz4Codec::CompressRawBlock");
  }
  if (acceleration < 1) [[unlikely]] {
    return Status::InvalidArgument("LZ4 acceleration factor must be >= 1");
  }
  const std::size_t bound = CompressBound(src.size());
  if (bound == 0U) [[unlikely]] {
    return Status::InvalidArgument(
        "LZ4 raw block input exceeds kLz4MaxRawInputBytes");
  }

  ScopedOutputTarget target(src, out);
  ByteBuffer* const buf = target.buffer();
  buf->Clear();
  AETHER_ASSIGN_OR_RETURN(uint8_t* dst_ptr, TryGrowUninitialized(buf, bound));
  AETHER_ASSIGN_OR_RETURN(
      const std::size_t compressed_len,
      CompressRawBlockWithDictCore(
          src.data(), src.size(), 0U, std::span<uint8_t>(dst_ptr, bound), acceleration));
  buf->Truncate(compressed_len);
  target.Commit();
  return Status::Ok();
}

Result<ByteBuffer> Lz4Codec::CompressRawBlock(Slice src) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(CompressRawBlock(src, &out, 1));
  return out;
}

Result<std::size_t> Lz4Codec::DecompressRawBlock(
    Slice compressed, std::span<uint8_t> dst) noexcept {
  uint8_t dummy = 0U;
  uint8_t* const base = dst.empty() ? &dummy : dst.data();
  return DecompressBlockKernel(compressed, base, 0U, dst.size(), true);
}

Result<std::size_t> Lz4Codec::DecompressRawBlockUpTo(
    Slice compressed, std::span<uint8_t> dst_capacity) noexcept {
  uint8_t dummy = 0U;
  uint8_t* const base = dst_capacity.empty() ? &dummy : dst_capacity.data();
  return DecompressBlockKernel(compressed, base, 0U, dst_capacity.size(), false);
}

Status Lz4Codec::DecompressRawBlock(Slice compressed,
                                    std::size_t expected_uncompressed_size,
                                    ByteBuffer* out,
                                    std::size_t max_output_bytes) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to Lz4Codec::DecompressRawBlock");
  }
  if (expected_uncompressed_size > max_output_bytes) [[unlikely]] {
    return Status::Corruption(
        "LZ4 raw block expected_uncompressed_size exceeds max_output_bytes");
  }

  // Any valid non-empty LZ4 raw block of C bytes decodes to strictly < 255 * C bytes.
  if (expected_uncompressed_size > 0U) {
    if (compressed.empty()) [[unlikely]] {
      return Status::Corruption("Truncated empty LZ4 raw block");
    }
    const std::size_t theoretical_max =
        SaturatingAdd(SaturatingMul(compressed.size(), 255U), 64U);
    if (expected_uncompressed_size > theoretical_max) [[unlikely]] {
      return Status::Corruption(
          "LZ4 raw block expected_uncompressed_size exceeds maximum possible LZ4 expansion");
    }
  }

  ScopedOutputTarget target(compressed, out);
  ByteBuffer* const buf = target.buffer();
  buf->Clear();
  AETHER_ASSIGN_OR_RETURN(
      uint8_t* dst_ptr, TryGrowUninitialized(buf, expected_uncompressed_size));
  AETHER_ASSIGN_OR_RETURN(
      [[maybe_unused]] const std::size_t decoded_len,
      DecompressBlockKernel(
          compressed, dst_ptr, 0U, expected_uncompressed_size, true));
  target.Commit();
  return Status::Ok();
}

Result<ByteBuffer> Lz4Codec::DecompressRawBlock(
    Slice compressed, std::size_t expected_uncompressed_size) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(DecompressRawBlock(
      compressed, expected_uncompressed_size, &out, kMaxDecompressedBlockBytes));
  return out;
}

// =============================================================================
// Self-Describing LZ4 Block API ([4B LE uncompressed_size][raw LZ4 block])
// =============================================================================

Status Lz4Codec::CompressBlock(Slice src, ByteBuffer* out) noexcept {
  return CompressBlockWithSize(src, out);
}

Result<ByteBuffer> Lz4Codec::CompressBlock(Slice src) noexcept {
  return CompressBlockWithSize(src);
}

Status Lz4Codec::CompressBlockWithSize(Slice src, ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to Lz4Codec::CompressBlock");
  }
  const std::size_t total_bound = CompressBlockBound(src.size());
  if (total_bound == 0U) [[unlikely]] {
    return Status::InvalidArgument(
        "LZ4 block input exceeds kLz4MaxRawInputBytes");
  }

  ScopedOutputTarget target(src, out);
  ByteBuffer* const buf = target.buffer();
  buf->Clear();
  AETHER_ASSIGN_OR_RETURN(uint8_t* dst_ptr,
                          TryGrowUninitialized(buf, total_bound));
  endian::StoreLE32(dst_ptr, static_cast<uint32_t>(src.size()));

  const std::size_t raw_cap = total_bound - kLz4BlockSizePrefixBytes;
  AETHER_ASSIGN_OR_RETURN(
      const std::size_t raw_len,
      CompressRawBlockWithDictCore(
          src.data(),
          src.size(),
          0U,
          std::span<uint8_t>(dst_ptr + kLz4BlockSizePrefixBytes, raw_cap),
          1));
  buf->Truncate(kLz4BlockSizePrefixBytes + raw_len);
  target.Commit();
  return Status::Ok();
}

Result<ByteBuffer> Lz4Codec::CompressBlockWithSize(Slice src) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(CompressBlockWithSize(src, &out));
  return out;
}

Status Lz4Codec::DecompressBlock(Slice src,
                                 ByteBuffer* out,
                                 std::size_t max_output_bytes) noexcept {
  return DecompressBlockWithSize(src, out, max_output_bytes);
}

Result<ByteBuffer> Lz4Codec::DecompressBlock(Slice src) noexcept {
  return DecompressBlockWithSize(src);
}

Status Lz4Codec::DecompressBlockWithSize(
    Slice src, ByteBuffer* out, std::size_t max_output_bytes) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to Lz4Codec::DecompressBlock");
  }
  if (src.size() < kLz4BlockSizePrefixBytes) [[unlikely]] {
    return Status::Corruption(
        "Truncated 4-byte size prefix in Lz4Codec::DecompressBlock");
  }

  const std::size_t uncompressed_size =
      static_cast<std::size_t>(endian::LoadLE32(src.data()));
  if (uncompressed_size > max_output_bytes) [[unlikely]] {
    return Status::Corruption(
        "LZ4 block declared uncompressed size exceeds max_output_bytes");
  }

  const Slice raw_compressed = src.SubSlice(kLz4BlockSizePrefixBytes);
  return DecompressRawBlock(
      raw_compressed, uncompressed_size, out, max_output_bytes);
}

Result<ByteBuffer> Lz4Codec::DecompressBlockWithSize(Slice src) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(
      DecompressBlockWithSize(src, &out, kMaxDecompressedBlockBytes));
  return out;
}

// =============================================================================
// Standard LZ4 Frame API (Magic = 0x184D2204 LE + XXHash32 Checksums)
// =============================================================================

Result<Lz4FrameHeaderInfo> Lz4Codec::InspectFrameHeader(Slice frame) noexcept {
  if (frame.size() < 7U) [[unlikely]] {
    return Status::Corruption("Truncated LZ4 frame header (< 7 bytes)");
  }

  const uint32_t magic = endian::LoadLE32(frame.data());
  if (magic != kLz4FrameMagic) [[unlikely]] {
    return Status::Corruption("Invalid LZ4 frame magic number");
  }

  const uint8_t flg = frame[4];
  const uint8_t bd = frame[5];

  const bool has_content_size = (flg & kFlgContentSize) != 0U;
  const bool has_dict_id = (flg & kFlgDictId) != 0U;
  const std::size_t descriptor_bytes =
      2U + (has_content_size ? 8U : 0U) + (has_dict_id ? 4U : 0U);
  const std::size_t total_header_bytes = 4U + descriptor_bytes + 1U;

  if (frame.size() < total_header_bytes) [[unlikely]] {
    return Status::Corruption("Truncated LZ4 frame descriptor fields");
  }

  // Verify 1-byte Header Checksum (HC) BEFORE interpreting descriptor flags
  // so single-bit flips inside FLG/BD/ContentSize deterministically surface
  // ErrorCode::kChecksumMismatch.
  const Slice descriptor(frame.data() + 4U, descriptor_bytes);
  const uint8_t expected_hc = frame[4U + descriptor_bytes];
  const uint8_t actual_hc =
      static_cast<uint8_t>((XXHash32::Hash(descriptor, 0U) >> 8U) & 0xFFU);
  if (actual_hc != expected_hc) [[unlikely]] {
    return Status::ChecksumMismatch(
        "LZ4 frame header descriptor XXHash32 checksum mismatch");
  }

  if ((flg & kFlgVersionMask) != kFlgVersion01) [[unlikely]] {
    return Status::Corruption("Unsupported LZ4 frame descriptor version");
  }
  if ((flg & kFlgReservedBit) != 0U) [[unlikely]] {
    return Status::Corruption("Non-zero reserved bit in LZ4 frame FLG byte");
  }
  if ((bd & kBdReservedMask) != 0U) [[unlikely]] {
    return Status::Corruption("Non-zero reserved bits in LZ4 frame BD byte");
  }

  const uint8_t block_max_raw = (bd >> kBdBlockMaxShift) & kBdBlockMaxMask;
  if (block_max_raw < 4U || block_max_raw > 7U) [[unlikely]] {
    return Status::Corruption("Invalid Block MaxSize ID in LZ4 frame BD byte");
  }

  Lz4FrameHeaderInfo info{};
  info.block_max_id = static_cast<Lz4BlockMaxSize>(block_max_raw);
  info.max_block_bytes = Lz4BlockMaxBytes(info.block_max_id);
  info.header_bytes = total_header_bytes;
  info.independent_blocks = (flg & kFlgBlockIndep) != 0U;
  info.has_block_checksum = (flg & kFlgBlockChecksum) != 0U;
  info.has_content_size = has_content_size;
  info.has_content_checksum = (flg & kFlgContentChecksum) != 0U;
  info.has_dictionary_id = has_dict_id;

  std::size_t cursor_off = 6U;
  if (has_content_size) {
    info.declared_content_size = endian::LoadLE64(frame.data() + cursor_off);
    cursor_off += 8U;
  }
  if (has_dict_id) {
    info.dictionary_id = endian::LoadLE32(frame.data() + cursor_off);
  }
  return info;
}

Status Lz4Codec::CompressFrame(Slice src,
                               ByteBuffer* out,
                               std::size_t max_block_bytes) noexcept {
  Lz4FrameOptions options{};
  options.max_block_bytes = max_block_bytes;
  return CompressFrameWithOptions(src, options, out);
}

Result<ByteBuffer> Lz4Codec::CompressFrame(Slice src) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(CompressFrame(src, &out, kDefaultFrameBlockBytes));
  return out;
}

Status Lz4Codec::CompressFrameWithOptions(Slice src,
                                          const Lz4FrameOptions& options,
                                          ByteBuffer* out) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to Lz4Codec::CompressFrameWithOptions");
  }
  if (options.acceleration < 1) [[unlikely]] {
    return Status::InvalidArgument(
        "Lz4FrameOptions::acceleration must be >= 1");
  }
  AETHER_ASSIGN_OR_RETURN(const Lz4BlockMaxSize bd_id,
                          ResolveLz4BlockMaxId(options.max_block_bytes));

  const std::size_t frame_bound = FrameCompressBound(
      src.size(), options.max_block_bytes, options.block_checksum);
  if (frame_bound == 0U) [[unlikely]] {
    return Status::OutOfMemory("LZ4 frame compressed bound overflows size_t");
  }

  ScopedOutputTarget target(src, out);
  ByteBuffer* const buf = target.buffer();
  buf->Clear();
  AETHER_RETURN_IF_ERROR(buf->TryReserve(frame_bound));

  // Assemble 4B Magic + Descriptor (FLG, BD, [ContentSize]) + 1B HC
  std::array<uint8_t, 15> hdr{};
  endian::StoreLE32(hdr.data(), kLz4FrameMagic);

  uint8_t flg = kFlgVersion01;
  if (options.independent_blocks) {
    flg |= kFlgBlockIndep;
  }
  if (options.block_checksum) {
    flg |= kFlgBlockChecksum;
  }
  if (options.include_content_size) {
    flg |= kFlgContentSize;
  }
  if (options.content_checksum) {
    flg |= kFlgContentChecksum;
  }
  hdr[4] = flg;
  hdr[5] = static_cast<uint8_t>(static_cast<uint8_t>(bd_id) << kBdBlockMaxShift);

  std::size_t desc_len = 2U;
  if (options.include_content_size) {
    endian::StoreLE64(hdr.data() + 6U, static_cast<uint64_t>(src.size()));
    desc_len += 8U;
  }
  hdr[4U + desc_len] = static_cast<uint8_t>(
      (XXHash32::Hash(Slice(hdr.data() + 4U, desc_len), 0U) >> 8U) & 0xFFU);
  const std::size_t total_hdr_len = 4U + desc_len + 1U;
  AETHER_RETURN_IF_ERROR(buf->TryAppend(hdr.data(), total_hdr_len));

  // Compress input in chunks of `options.max_block_bytes`
  std::size_t src_offset = 0U;
  while (src_offset < src.size()) {
    const std::size_t chunk_len =
        std::min(options.max_block_bytes, src.size() - src_offset);
    const uint8_t* const chunk_ptr = src.data() + src_offset;
    const std::size_t prefix_dict_len =
        options.independent_blocks
            ? 0U
            : std::min<std::size_t>(src_offset, kLz4MaxOffset);

    const std::size_t block_start = buf->size();
    bool wrote_compressed = false;

    if (chunk_len >= kLz4MinInputToCompress) {
      const std::size_t probe_cap = chunk_len - 1U;
      AETHER_ASSIGN_OR_RETURN(uint8_t* block_mem,
                              TryGrowUninitialized(buf, 4U + probe_cap));
      const Result<std::size_t> comp_res = CompressRawBlockWithDictCore(
          chunk_ptr,
          chunk_len,
          prefix_dict_len,
          std::span<uint8_t>(block_mem + 4U, probe_cap),
          options.acceleration);

      if (comp_res.ok()) {
        const std::size_t comp_len = comp_res.value();
        endian::StoreLE32(block_mem, static_cast<uint32_t>(comp_len));
        buf->Truncate(block_start + 4U + comp_len);
        if (options.block_checksum) {
          uint8_t b_crc_le[4];
          endian::StoreLE32(
              b_crc_le,
              XXHash32::Hash(Slice(buf->data() + block_start + 4U, comp_len), 0U));
          AETHER_RETURN_IF_ERROR(buf->TryAppend(b_crc_le, 4U));
        }
        wrote_compressed = true;
      } else if (comp_res.code() != ErrorCode::kOutOfRange) [[unlikely]] {
        return comp_res.status();
      } else {
        buf->Truncate(block_start);
      }
    }

    if (!wrote_compressed) {
      AETHER_ASSIGN_OR_RETURN(uint8_t* raw_mem,
                              TryGrowUninitialized(buf, 4U + chunk_len));
      endian::StoreLE32(
          raw_mem, kLz4UncompressedBlockBit | static_cast<uint32_t>(chunk_len));
      std::memcpy(raw_mem + 4U, chunk_ptr, chunk_len);
      if (options.block_checksum) {
        uint8_t b_crc_le[4];
        endian::StoreLE32(b_crc_le,
                          XXHash32::Hash(Slice(chunk_ptr, chunk_len), 0U));
        AETHER_RETURN_IF_ERROR(buf->TryAppend(b_crc_le, 4U));
      }
    }

    src_offset += chunk_len;
  }

  // Append 4B EndMark (0x00000000) and optional 4B XXHash32 Content Checksum
  uint8_t trailer[8];
  endian::StoreLE32(trailer, 0U);
  std::size_t trailer_len = 4U;
  if (options.content_checksum) {
    endian::StoreLE32(trailer + 4U, XXHash32::Hash(src, 0U));
    trailer_len = 8U;
  }
  AETHER_RETURN_IF_ERROR(buf->TryAppend(trailer, trailer_len));

  target.Commit();
  return Status::Ok();
}

Result<ByteBuffer> Lz4Codec::CompressFrameWithOptions(
    Slice src, const Lz4FrameOptions& options) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(CompressFrameWithOptions(src, options, &out));
  return out;
}

Status Lz4Codec::DecompressFrame(Slice frame,
                                 ByteBuffer* out,
                                 std::size_t max_output_bytes) noexcept {
  if (out == nullptr) [[unlikely]] {
    return Status::InvalidArgument(
        "Null ByteBuffer passed to Lz4Codec::DecompressFrame");
  }
  if (frame.empty()) [[unlikely]] {
    return Status::Corruption("Empty input passed to Lz4Codec::DecompressFrame");
  }

  ScopedOutputTarget target(frame, out);
  ByteBuffer* const buf = target.buffer();
  buf->Clear();

  Slice cursor = frame;
  std::size_t total_decoded = 0U;

  while (!cursor.empty()) {
    if (cursor.size() < 4U) [[unlikely]] {
      return Status::Corruption("Truncated magic number in LZ4 frame stream");
    }

    const uint32_t magic = endian::LoadLE32(cursor.data());

    // Handle official LZ4 skippable metadata frames (0x184D2A50..0x184D2A5F)
    if (magic >= kLz4SkippableMagicMin && magic <= kLz4SkippableMagicMax) {
      if (cursor.size() < 8U) [[unlikely]] {
        return Status::Corruption("Truncated LZ4 skippable frame size header");
      }
      const std::size_t skip_len =
          static_cast<std::size_t>(endian::LoadLE32(cursor.data() + 4U));
      cursor.RemovePrefix(8U);
      if (cursor.size() < skip_len) [[unlikely]] {
        return Status::Corruption("Truncated LZ4 skippable frame payload");
      }
      cursor.RemovePrefix(skip_len);
      continue;
    }

    AETHER_ASSIGN_OR_RETURN(const Lz4FrameHeaderInfo hdr,
                            InspectFrameHeader(cursor));
    if (hdr.has_dictionary_id) [[unlikely]] {
      return Status::NotSupported(
          "External preset dictionary IDs are not supported in Lz4Codec::DecompressFrame");
    }

    const std::size_t rem_stream_budget = max_output_bytes - total_decoded;
    if (hdr.has_content_size &&
        hdr.declared_content_size > static_cast<uint64_t>(rem_stream_budget))
        [[unlikely]] {
      return Status::Corruption(
          "LZ4 frame declared content_size exceeds max_output_bytes limit");
    }

    cursor.RemovePrefix(hdr.header_bytes);

    // Pre-reserve bounded capacity to avoid quadratic growth while defeating
    // pre-allocation zip-bombs on tiny truncated frames.
    if (hdr.has_content_size && hdr.declared_content_size > 0ULL) {
      const auto declared_sz = static_cast<std::size_t>(hdr.declared_content_size);
      const std::size_t safe_initial_reserve = std::min(
          declared_sz,
          SaturatingAdd(SaturatingMul(cursor.size(), 16U), 65536U));
      AETHER_RETURN_IF_ERROR(
          buf->TryReserve(SaturatingAdd(buf->size(), safe_initial_reserve)));
    }

    const std::size_t frame_output_start = buf->size();
    std::size_t frame_decoded = 0U;
    bool saw_end_mark = false;

    while (!cursor.empty()) {
      if (cursor.size() < 4U) [[unlikely]] {
        return Status::Corruption("Truncated 4-byte block header in LZ4 frame");
      }
      const uint32_t block_hdr = endian::LoadLE32(cursor.data());
      cursor.RemovePrefix(4U);

      if (block_hdr == 0U) {
        saw_end_mark = true;
        break;
      }

      const bool is_uncompressed = (block_hdr & kLz4UncompressedBlockBit) != 0U;
      const std::size_t block_wire_size =
          static_cast<std::size_t>(block_hdr & ~kLz4UncompressedBlockBit);

      if (block_wire_size == 0U) [[unlikely]] {
        return Status::Corruption(
            "Invalid zero-length uncompressed block header 0x80000000 in LZ4 frame");
      }
      if (block_wire_size > hdr.max_block_bytes) [[unlikely]] {
        return Status::Corruption(
            "LZ4 frame block wire size exceeds descriptor BD max_block_bytes");
      }

      const std::size_t required_wire =
          block_wire_size + (hdr.has_block_checksum ? 4U : 0U);
      if (cursor.size() < required_wire) [[unlikely]] {
        return Status::Corruption("Truncated data block payload in LZ4 frame");
      }

      const Slice block_payload(cursor.data(), block_wire_size);
      cursor.RemovePrefix(block_wire_size);

      if (hdr.has_block_checksum) {
        const uint32_t expected_b_crc = endian::LoadLE32(cursor.data());
        cursor.RemovePrefix(4U);
        if (XXHash32::Hash(block_payload, 0U) != expected_b_crc) [[unlikely]] {
          return Status::ChecksumMismatch(
              "LZ4 frame data block XXHash32 checksum mismatch");
        }
      }

      std::size_t max_this_block =
          std::min(hdr.max_block_bytes, max_output_bytes - total_decoded);
      if (hdr.has_content_size) {
        const std::size_t rem_declared =
            static_cast<std::size_t>(hdr.declared_content_size) - frame_decoded;
        max_this_block = std::min(max_this_block, rem_declared);
      }

      if (is_uncompressed) {
        if (block_wire_size > max_this_block) [[unlikely]] {
          return Status::Corruption(
              "LZ4 uncompressed frame block exceeds maximum allowed output size");
        }
        AETHER_RETURN_IF_ERROR(
            buf->TryAppend(block_payload.data(), block_wire_size));
        frame_decoded += block_wire_size;
        total_decoded += block_wire_size;
      } else {
        // Any valid LZ4 block of C bytes decodes to strictly < 255 * C bytes.
        const std::size_t tight_cap = std::min(
            max_this_block,
            SaturatingAdd(SaturatingMul(block_wire_size, 255U), 64U));

        const std::size_t block_dst_offset_in_buf = buf->size();
        AETHER_ASSIGN_OR_RETURN([[maybe_unused]] uint8_t* grown_ptr,
                                TryGrowUninitialized(buf, tight_cap));

        uint8_t* const window_base =
            hdr.independent_blocks ? (buf->data() + block_dst_offset_in_buf)
                                   : (buf->data() + frame_output_start);
        const std::size_t window_block_offset =
            hdr.independent_blocks ? 0U : frame_decoded;

        const Result<std::size_t> dec_res = DecompressBlockKernel(
            block_payload,
            window_base,
            window_block_offset,
            tight_cap,
            false);
        if (!dec_res.ok()) [[unlikely]] {
          buf->Truncate(block_dst_offset_in_buf);
          return dec_res.status();
        }

        const std::size_t block_decoded = dec_res.value();
        buf->Truncate(block_dst_offset_in_buf + block_decoded);
        frame_decoded += block_decoded;
        total_decoded += block_decoded;
      }
    }

    if (!saw_end_mark) [[unlikely]] {
      return Status::Corruption("Truncated LZ4 frame: missing 4-byte EndMark");
    }

    if (hdr.has_content_size &&
        static_cast<uint64_t>(frame_decoded) != hdr.declared_content_size)
        [[unlikely]] {
      return Status::Corruption(
          "LZ4 frame decoded byte count mismatches declared header content_size");
    }

    if (hdr.has_content_checksum) {
      if (cursor.size() < 4U) [[unlikely]] {
        return Status::Corruption(
            "Truncated 4-byte content checksum trailer in LZ4 frame");
      }
      const uint32_t expected_c_crc = endian::LoadLE32(cursor.data());
      cursor.RemovePrefix(4U);
      const Slice decoded_frame_slice(buf->data() + frame_output_start,
                                      frame_decoded);
      if (XXHash32::Hash(decoded_frame_slice, 0U) != expected_c_crc) [[unlikely]] {
        return Status::ChecksumMismatch(
            "LZ4 frame uncompressed content XXHash32 checksum mismatch");
      }
    }
  }

  target.Commit();
  return Status::Ok();
}

Result<ByteBuffer> Lz4Codec::DecompressFrame(Slice frame) noexcept {
  ByteBuffer out;
  AETHER_RETURN_IF_ERROR(
      DecompressFrame(frame, &out, kDefaultMaxFrameOutputBytes));
  return out;
}

}  // namespace aether::common
