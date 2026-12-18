#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

// Official LZ4 v1.x Frame & Raw Block Format Constants
inline constexpr uint32_t kLz4FrameMagic = 0x184D2204U;
inline constexpr uint32_t kLz4SkippableMagicMin = 0x184D2A50U;
inline constexpr uint32_t kLz4SkippableMagicMax = 0x184D2A5FU;

inline constexpr std::size_t kLz4MaxRawInputBytes = 0x7E000000U;
inline constexpr std::size_t kLz4MinMatch = 4U;
inline constexpr std::size_t kLz4LastLiterals = 5U;
inline constexpr std::size_t kLz4MfLimit = 12U;
inline constexpr std::size_t kLz4MaxOffset = 65535U;
inline constexpr std::size_t kLz4BlockSizePrefixBytes = 4U;

inline constexpr std::size_t kMaxDecompressedBlockBytes = 64U * 1024U * 1024U;
inline constexpr std::size_t kDefaultFrameBlockBytes = 64U * 1024U;
inline constexpr std::size_t kMaxFrameBlockBytes = 4U * 1024U * 1024U;
inline constexpr std::size_t kDefaultMaxFrameOutputBytes = 256U * 1024U * 1024U;

enum class Lz4BlockMaxSize : uint8_t {
  kMax64KB = 4,
  kMax256KB = 5,
  kMax1MB = 6,
  kMax4MB = 7,
};

[[nodiscard]] constexpr std::size_t Lz4BlockMaxBytes(Lz4BlockMaxSize id) noexcept {
  switch (id) {
    case Lz4BlockMaxSize::kMax64KB:
      return 64U * 1024U;
    case Lz4BlockMaxSize::kMax256KB:
      return 256U * 1024U;
    case Lz4BlockMaxSize::kMax1MB:
      return 1024U * 1024U;
    case Lz4BlockMaxSize::kMax4MB:
      return 4U * 1024U * 1024U;
  }
  return 0U;
}

[[nodiscard]] inline Result<Lz4BlockMaxSize> ResolveLz4BlockMaxId(
    std::size_t max_block_bytes) noexcept {
  if (max_block_bytes == 0U || max_block_bytes > kMaxFrameBlockBytes) {
    return Status::InvalidArgument(
        "LZ4 frame max_block_bytes must be in range [1, 4194304]");
  }
  if (max_block_bytes <= 64U * 1024U) {
    return Lz4BlockMaxSize::kMax64KB;
  }
  if (max_block_bytes <= 256U * 1024U) {
    return Lz4BlockMaxSize::kMax256KB;
  }
  if (max_block_bytes <= 1024U * 1024U) {
    return Lz4BlockMaxSize::kMax1MB;
  }
  return Lz4BlockMaxSize::kMax4MB;
}

struct Lz4FrameOptions final {
  std::size_t max_block_bytes{kDefaultFrameBlockBytes};
  int acceleration{1};
  bool independent_blocks{true};
  bool block_checksum{false};
  bool include_content_size{true};
  bool content_checksum{true};
};

struct Lz4FrameHeaderInfo final {
  uint64_t declared_content_size{0ULL};
  std::size_t max_block_bytes{0U};
  std::size_t header_bytes{0U};
  uint32_t dictionary_id{0U};
  Lz4BlockMaxSize block_max_id{Lz4BlockMaxSize::kMax64KB};
  bool independent_blocks{true};
  bool has_block_checksum{false};
  bool has_content_size{false};
  bool has_content_checksum{false};
  bool has_dictionary_id{false};
};

class Lz4Codec final {
 public:
  Lz4Codec() = delete;

  static constexpr std::size_t kMaxBlockBytes = kMaxDecompressedBlockBytes;
  static constexpr std::size_t kDefaultMaxFrameBytes = kDefaultMaxFrameOutputBytes;

  // Worst-case compressed byte bound for a single standard raw LZ4 block.
  // Returns 0 if input_size > kLz4MaxRawInputBytes (0x7E000000).
  [[nodiscard]] static constexpr std::size_t CompressBound(
      std::size_t input_size) noexcept {
    if (input_size > kLz4MaxRawInputBytes) {
      return 0U;
    }
    return input_size + (input_size / 255U) + 16U;
  }

  // Worst-case byte bound for a 4-byte-size-prefixed self-describing LZ4 block.
  [[nodiscard]] static constexpr std::size_t CompressBlockBound(
      std::size_t input_size) noexcept {
    const std::size_t raw_bound = CompressBound(input_size);
    return (raw_bound == 0U) ? 0U : (kLz4BlockSizePrefixBytes + raw_bound);
  }

  // Worst-case byte bound for a complete LZ4 frame (header + blocks + EndMark + checksums).
  // Returns 0 on invalid max_block_bytes or size_t overflow.
  [[nodiscard]] static constexpr std::size_t FrameCompressBound(
      std::size_t input_size,
      std::size_t max_block_bytes = kDefaultFrameBlockBytes,
      bool block_checksum = false) noexcept {
    if (max_block_bytes == 0U || max_block_bytes > kMaxFrameBlockBytes) {
      return 0U;
    }
    // 15B max header (4B magic + FLG + BD + 8B content size + 1B HC) + 4B EndMark + 4B C.Checksum = 23B
    constexpr std::size_t kBaseFrameOverhead = 23U;
    if (input_size == 0U) {
      return kBaseFrameOverhead;
    }
    const std::size_t num_blocks =
        (input_size / max_block_bytes) + ((input_size % max_block_bytes != 0U) ? 1U : 0U);
    const std::size_t per_block_overhead = 4U + (block_checksum ? 4U : 0U);
    if (num_blocks > (std::numeric_limits<std::size_t>::max() - kBaseFrameOverhead) /
                         per_block_overhead) {
      return 0U;
    }
    const std::size_t total_overhead =
        kBaseFrameOverhead + (num_blocks * per_block_overhead);
    if (input_size > std::numeric_limits<std::size_t>::max() - total_overhead) {
      return 0U;
    }
    return input_size + total_overhead;
  }

  // ===========================================================================
  // Pure Raw LZ4 Block API (wire-compatible with official LZ4 block format)
  // ===========================================================================

  // Compresses `src` as a raw LZ4 block into caller-supplied `dst` span,
  // returning the exact number of compressed bytes written.
  [[nodiscard]] static Result<std::size_t> CompressBlock(
      Slice src, std::span<uint8_t> dst, int acceleration = 1) noexcept;

  [[nodiscard]] static Result<std::size_t> CompressRawBlock(
      Slice src, std::span<uint8_t> dst, int acceleration = 1) noexcept;

  [[nodiscard]] static Status CompressRawBlock(
      Slice src, ByteBuffer* out, int acceleration = 1) noexcept;

  [[nodiscard]] static Result<ByteBuffer> CompressRawBlock(Slice src) noexcept;

  // Decompresses a raw LZ4 block into `dst`, requiring the decoded length to
  // equal `dst.size()` exactly (returns ErrorCode::kCorruption otherwise).
  [[nodiscard]] static Result<std::size_t> DecompressRawBlock(
      Slice compressed, std::span<uint8_t> dst) noexcept;

  // Decompresses a raw LZ4 block of unknown exact output size (<= dst_capacity.size()),
  // returning the actual number of uncompressed bytes written.
  [[nodiscard]] static Result<std::size_t> DecompressRawBlockUpTo(
      Slice compressed, std::span<uint8_t> dst_capacity) noexcept;

  [[nodiscard]] static Status DecompressRawBlock(
      Slice compressed,
      std::size_t expected_uncompressed_size,
      ByteBuffer* out,
      std::size_t max_output_bytes = kMaxDecompressedBlockBytes) noexcept;

  [[nodiscard]] static Result<ByteBuffer> DecompressRawBlock(
      Slice compressed, std::size_t expected_uncompressed_size) noexcept;

  // ===========================================================================
  // Self-Describing LZ4 Block API ([4B LE uncompressed_size][raw LZ4 block])
  // ===========================================================================

  [[nodiscard]] static Status CompressBlock(Slice src, ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<ByteBuffer> CompressBlock(Slice src) noexcept;

  [[nodiscard]] static Status CompressBlockWithSize(
      Slice src, ByteBuffer* out) noexcept;
  [[nodiscard]] static Result<ByteBuffer> CompressBlockWithSize(Slice src) noexcept;

  [[nodiscard]] static Status DecompressBlock(
      Slice src,
      ByteBuffer* out,
      std::size_t max_output_bytes = kMaxDecompressedBlockBytes) noexcept;
  [[nodiscard]] static Result<ByteBuffer> DecompressBlock(Slice src) noexcept;

  [[nodiscard]] static Status DecompressBlockWithSize(
      Slice src,
      ByteBuffer* out,
      std::size_t max_output_bytes = kMaxDecompressedBlockBytes) noexcept;
  [[nodiscard]] static Result<ByteBuffer> DecompressBlockWithSize(Slice src) noexcept;

  // ===========================================================================
  // Standard LZ4 Frame API (Magic = 0x184D2204 LE + XXHash32 Checksums)
  // ===========================================================================

  [[nodiscard]] static Result<Lz4FrameHeaderInfo> InspectFrameHeader(
      Slice frame) noexcept;

  [[nodiscard]] static Status CompressFrame(
      Slice src,
      ByteBuffer* out,
      std::size_t max_block_bytes = kDefaultFrameBlockBytes) noexcept;

  [[nodiscard]] static Result<ByteBuffer> CompressFrame(Slice src) noexcept;

  [[nodiscard]] static Status CompressFrameWithOptions(
      Slice src, const Lz4FrameOptions& options, ByteBuffer* out) noexcept;

  [[nodiscard]] static Result<ByteBuffer> CompressFrameWithOptions(
      Slice src, const Lz4FrameOptions& options) noexcept;

  [[nodiscard]] static Status DecompressFrame(
      Slice frame,
      ByteBuffer* out,
      std::size_t max_output_bytes = kDefaultMaxFrameOutputBytes) noexcept;

  [[nodiscard]] static Result<ByteBuffer> DecompressFrame(Slice frame) noexcept;
};

}  // namespace aether::common

namespace aether {

using common::kDefaultFrameBlockBytes;
using common::kDefaultMaxFrameOutputBytes;
using common::kLz4BlockSizePrefixBytes;
using common::kLz4FrameMagic;
using common::kLz4LastLiterals;
using common::kLz4MaxOffset;
using common::kLz4MaxRawInputBytes;
using common::kLz4MfLimit;
using common::kLz4MinMatch;
using common::kLz4SkippableMagicMax;
using common::kLz4SkippableMagicMin;
using common::kMaxDecompressedBlockBytes;
using common::kMaxFrameBlockBytes;
using common::Lz4BlockMaxBytes;
using common::Lz4BlockMaxSize;
using common::Lz4Codec;
using common::Lz4FrameHeaderInfo;
using common::Lz4FrameOptions;
using common::ResolveLz4BlockMaxId;

}  // namespace aether
