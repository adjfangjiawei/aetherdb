#include "aether/common/sha256.h"

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace aether::common {

namespace {

constexpr char kHexLower[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
constexpr char kHexUpper[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'};

consteval std::array<uint8_t, 256> BuildHexDecodeTable() noexcept {
  std::array<uint8_t, 256> table{};
  table.fill(0xFFU);
  for (uint8_t c = '0'; c <= '9'; ++c) {
    table[c] = static_cast<uint8_t>(c - '0');
  }
  for (uint8_t c = 'a'; c <= 'f'; ++c) {
    table[c] = static_cast<uint8_t>(c - 'a' + 10U);
  }
  for (uint8_t c = 'A'; c <= 'F'; ++c) {
    table[c] = static_cast<uint8_t>(c - 'A' + 10U);
  }
  return table;
}

constexpr std::array<uint8_t, 256> kHexDecodeTable = BuildHexDecodeTable();

// Runtime `endian::LoadBE32` / `StoreBE32` / `StoreBE64` with `consteval`
// compatibility for compile-time FIPS 180-4 & RFC 4231 self-tests.
[[nodiscard]] constexpr uint32_t LoadBE32Compat(const uint8_t* p) noexcept {
  if (!std::is_constant_evaluated()) {
    return endian::LoadBE32(p);
  }
  return (static_cast<uint32_t>(p[0]) << 24U) |
         (static_cast<uint32_t>(p[1]) << 16U) |
         (static_cast<uint32_t>(p[2]) << 8U) | static_cast<uint32_t>(p[3]);
}

constexpr void StoreBE32Compat(uint8_t* dst, uint32_t v) noexcept {
  if (!std::is_constant_evaluated()) {
    endian::StoreBE32(dst, v);
    return;
  }
  dst[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
  dst[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
  dst[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
  dst[3] = static_cast<uint8_t>(v & 0xFFU);
}

constexpr void StoreBE64Compat(uint8_t* dst, uint64_t v) noexcept {
  if (!std::is_constant_evaluated()) {
    endian::StoreBE64(dst, v);
    return;
  }
  for (std::size_t i = 0U; i < 8U; ++i) {
    dst[i] = static_cast<uint8_t>((v >> ((7U - i) * 8U)) & 0xFFULL);
  }
}

constexpr void CopyBytesCompat(uint8_t* dst, const uint8_t* src,
                               std::size_t n) noexcept {
  if (std::is_constant_evaluated()) {
    for (std::size_t i = 0U; i < n; ++i) {
      dst[i] = src[i];
    }
  } else if (n > 0U) {
    std::memcpy(dst, src, n);
  }
}

// ============================================================================
// FIPS PUB 180-4 §4.1.2 Logical Functions & Rolling-16-Word Block Compression
// ============================================================================

[[nodiscard]] constexpr uint32_t Ch(uint32_t x, uint32_t y,
                                    uint32_t z) noexcept {
  return (x & y) ^ (~x & z);
}

[[nodiscard]] constexpr uint32_t Maj(uint32_t x, uint32_t y,
                                     uint32_t z) noexcept {
  return (x & y) ^ (x & z) ^ (y & z);
}

[[nodiscard]] constexpr uint32_t BigSigma0(uint32_t x) noexcept {
  return std::rotr(x, 2) ^ std::rotr(x, 13) ^ std::rotr(x, 22);
}

[[nodiscard]] constexpr uint32_t BigSigma1(uint32_t x) noexcept {
  return std::rotr(x, 6) ^ std::rotr(x, 11) ^ std::rotr(x, 25);
}

[[nodiscard]] constexpr uint32_t SmallSigma0(uint32_t x) noexcept {
  return std::rotr(x, 7) ^ std::rotr(x, 18) ^ (x >> 3U);
}

[[nodiscard]] constexpr uint32_t SmallSigma1(uint32_t x) noexcept {
  return std::rotr(x, 17) ^ std::rotr(x, 19) ^ (x >> 10U);
}

constexpr void Sha256RoundStep(uint32_t a, uint32_t b, uint32_t c, uint32_t& d,
                               uint32_t e, uint32_t f, uint32_t g, uint32_t& h,
                               uint32_t kt_wt) noexcept {
  const uint32_t t1 = h + BigSigma1(e) + Ch(e, f, g) + kt_wt;
  const uint32_t t2 = BigSigma0(a) + Maj(a, b, c);
  d += t1;
  h = t1 + t2;
}

// Compresses `num_blocks` consecutive 64-byte blocks directly from `blocks`
// (zero-copy fast path using unaligned-safe `endian::LoadBE32`).
constexpr void CompressBlocksImpl(std::array<uint32_t, 8>& state,
                                  const uint8_t* blocks,
                                  std::size_t num_blocks) noexcept {
  uint32_t h0 = state[0];
  uint32_t h1 = state[1];
  uint32_t h2 = state[2];
  uint32_t h3 = state[3];
  uint32_t h4 = state[4];
  uint32_t h5 = state[5];
  uint32_t h6 = state[6];
  uint32_t h7 = state[7];

  std::array<uint32_t, 16> w{};

  for (std::size_t blk = 0U; blk < num_blocks; ++blk) {
    const uint8_t* p = blocks + (blk << 6U);
    for (std::size_t i = 0U; i < 16U; ++i) {
      w[i] = LoadBE32Compat(p + (i << 2U));
    }

    uint32_t a = h0;
    uint32_t b = h1;
    uint32_t c = h2;
    uint32_t d = h3;
    uint32_t e = h4;
    uint32_t f = h5;
    uint32_t g = h6;
    uint32_t h = h7;

    // Rounds 0..15 (initial 16 message words).
    for (std::size_t r = 0U; r < 16U; r += 8U) {
      Sha256RoundStep(a, b, c, d, e, f, g, h,
                      Sha256::kRoundConstants[r + 0U] + w[r + 0U]);
      Sha256RoundStep(h, a, b, c, d, e, f, g,
                      Sha256::kRoundConstants[r + 1U] + w[r + 1U]);
      Sha256RoundStep(g, h, a, b, c, d, e, f,
                      Sha256::kRoundConstants[r + 2U] + w[r + 2U]);
      Sha256RoundStep(f, g, h, a, b, c, d, e,
                      Sha256::kRoundConstants[r + 3U] + w[r + 3U]);
      Sha256RoundStep(e, f, g, h, a, b, c, d,
                      Sha256::kRoundConstants[r + 4U] + w[r + 4U]);
      Sha256RoundStep(d, e, f, g, h, a, b, c,
                      Sha256::kRoundConstants[r + 5U] + w[r + 5U]);
      Sha256RoundStep(c, d, e, f, g, h, a, b,
                      Sha256::kRoundConstants[r + 6U] + w[r + 6U]);
      Sha256RoundStep(b, c, d, e, f, g, h, a,
                      Sha256::kRoundConstants[r + 7U] + w[r + 7U]);
    }

    // Rounds 16..63 (rolling 16-word message schedule expansion).
    for (std::size_t r = 16U; r < 64U; r += 8U) {
      for (std::size_t j = 0U; j < 8U; ++j) {
        const std::size_t idx = (r + j) & 15U;
        w[idx] += SmallSigma1(w[(idx + 14U) & 15U]) + w[(idx + 9U) & 15U] +
                  SmallSigma0(w[(idx + 1U) & 15U]);
      }
      const std::size_t base = r & 15U;
      Sha256RoundStep(a, b, c, d, e, f, g, h,
                      Sha256::kRoundConstants[r + 0U] + w[base + 0U]);
      Sha256RoundStep(h, a, b, c, d, e, f, g,
                      Sha256::kRoundConstants[r + 1U] + w[base + 1U]);
      Sha256RoundStep(g, h, a, b, c, d, e, f,
                      Sha256::kRoundConstants[r + 2U] + w[base + 2U]);
      Sha256RoundStep(f, g, h, a, b, c, d, e,
                      Sha256::kRoundConstants[r + 3U] + w[base + 3U]);
      Sha256RoundStep(e, f, g, h, a, b, c, d,
                      Sha256::kRoundConstants[r + 4U] + w[base + 4U]);
      Sha256RoundStep(d, e, f, g, h, a, b, c,
                      Sha256::kRoundConstants[r + 5U] + w[base + 5U]);
      Sha256RoundStep(c, d, e, f, g, h, a, b,
                      Sha256::kRoundConstants[r + 6U] + w[base + 6U]);
      Sha256RoundStep(b, c, d, e, f, g, h, a,
                      Sha256::kRoundConstants[r + 7U] + w[base + 7U]);
    }

    h0 += a;
    h1 += b;
    h2 += c;
    h3 += d;
    h4 += e;
    h5 += f;
    h6 += g;
    h7 += h;
  }

  state[0] = h0;
  state[1] = h1;
  state[2] = h2;
  state[3] = h3;
  state[4] = h4;
  state[5] = h5;
  state[6] = h6;
  state[7] = h7;

  if (!std::is_constant_evaluated()) {
    Sha256::SecureZeroMemory(w.data(), sizeof(w));
  }
}

constexpr void AddProcessedBytes128(uint64_t& lo, uint64_t& hi,
                                    std::size_t added) noexcept {
  const uint64_t prev_lo = lo;
  lo += static_cast<uint64_t>(added);
  if (lo < prev_lo) {
    ++hi;
  }
}

constexpr void Sha256UpdateImpl(std::array<uint32_t, 8>& state,
                                uint64_t& total_bytes_lo,
                                uint64_t& total_bytes_hi,
                                std::array<uint8_t, 64>& block_buf,
                                uint32_t& buffer_len, const uint8_t* p,
                                std::size_t len) noexcept {
  if (len == 0U || p == nullptr) {
    return;
  }

  AddProcessedBytes128(total_bytes_lo, total_bytes_hi, len);

  std::size_t rem = len;
  if (buffer_len > 0U) {
    if (static_cast<std::size_t>(buffer_len) + rem < Sha256::kBlockSize) {
      CopyBytesCompat(block_buf.data() + buffer_len, p, rem);
      buffer_len += static_cast<uint32_t>(rem);
      return;
    }

    const std::size_t fill =
        Sha256::kBlockSize - static_cast<std::size_t>(buffer_len);
    CopyBytesCompat(block_buf.data() + buffer_len, p, fill);
    CompressBlocksImpl(state, block_buf.data(), 1U);
    p += fill;
    rem -= fill;
    buffer_len = 0U;
  }

  // C2: Zero-copy full-block fast path directly over caller buffer.
  if (rem >= Sha256::kBlockSize) {
    const std::size_t full_blocks = rem >> 6U;
    CompressBlocksImpl(state, p, full_blocks);
    const std::size_t consumed = full_blocks << 6U;
    p += consumed;
    rem -= consumed;
  }

  if (rem > 0U) {
    CopyBytesCompat(block_buf.data(), p, rem);
    buffer_len = static_cast<uint32_t>(rem);
  }
}

[[nodiscard]] constexpr Sha256Digest Sha256DigestImpl(
    const std::array<uint32_t, 8>& state_in, uint64_t total_bytes_lo,
    const std::array<uint8_t, 64>& block_buf_in, uint32_t buffer_len) noexcept {
  std::array<uint32_t, 8> state = state_in;
  std::array<uint8_t, 64> pad_block{};
  CopyBytesCompat(pad_block.data(), block_buf_in.data(), buffer_len);
  pad_block[buffer_len] = 0x80U;

  const uint64_t total_bits_be = total_bytes_lo << 3U;

  if (buffer_len >= 56U) {
    CompressBlocksImpl(state, pad_block.data(), 1U);
    pad_block.fill(0U);
  }

  StoreBE64Compat(pad_block.data() + 56U, total_bits_be);
  CompressBlocksImpl(state, pad_block.data(), 1U);

  Sha256Digest out{};
  for (std::size_t i = 0U; i < 8U; ++i) {
    StoreBE32Compat(out.data() + (i << 2U), state[i]);
  }

  if (!std::is_constant_evaluated()) {
    Sha256::SecureZeroMemory(pad_block.data(), sizeof(pad_block));
    Sha256::SecureZeroMemory(state.data(), sizeof(state));
  }
  return out;
}

[[nodiscard]] constexpr Sha256Digest Sha256OneShotImpl(
    const uint8_t* data, std::size_t len) noexcept {
  std::array<uint32_t, 8> state = Sha256::kInitialState;
  uint64_t lo = 0ULL;
  uint64_t hi = 0ULL;
  std::array<uint8_t, 64> buf{};
  uint32_t buf_len = 0U;
  Sha256UpdateImpl(state, lo, hi, buf, buf_len, data, len);
  return Sha256DigestImpl(state, lo, buf, buf_len);
}

[[nodiscard]] constexpr Sha256Digest HmacSha256OneShotImpl(
    const uint8_t* key_ptr, std::size_t key_len, const uint8_t* msg_ptr,
    std::size_t msg_len) noexcept {
  std::array<uint8_t, 64> key_block{};
  if (key_ptr != nullptr && key_len > 0U) {
    if (key_len > Sha256::kBlockSize) {
      const Sha256Digest hashed_key = Sha256OneShotImpl(key_ptr, key_len);
      CopyBytesCompat(key_block.data(), hashed_key.data(), hashed_key.size());
    } else {
      CopyBytesCompat(key_block.data(), key_ptr, key_len);
    }
  }

  std::array<uint8_t, 64> ipad{};
  std::array<uint8_t, 64> opad{};
  for (std::size_t i = 0U; i < 64U; ++i) {
    ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
    opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
  }

  std::array<uint32_t, 8> inner_state = Sha256::kInitialState;
  uint64_t inner_lo = 0ULL;
  uint64_t inner_hi = 0ULL;
  std::array<uint8_t, 64> inner_buf{};
  uint32_t inner_buf_len = 0U;
  Sha256UpdateImpl(inner_state, inner_lo, inner_hi, inner_buf, inner_buf_len,
                   ipad.data(), ipad.size());
  Sha256UpdateImpl(inner_state, inner_lo, inner_hi, inner_buf, inner_buf_len,
                   msg_ptr, msg_len);
  Sha256Digest inner_digest =
      Sha256DigestImpl(inner_state, inner_lo, inner_buf, inner_buf_len);

  std::array<uint32_t, 8> outer_state = Sha256::kInitialState;
  uint64_t outer_lo = 0ULL;
  uint64_t outer_hi = 0ULL;
  std::array<uint8_t, 64> outer_buf{};
  uint32_t outer_buf_len = 0U;
  Sha256UpdateImpl(outer_state, outer_lo, outer_hi, outer_buf, outer_buf_len,
                   opad.data(), opad.size());
  Sha256UpdateImpl(outer_state, outer_lo, outer_hi, outer_buf, outer_buf_len,
                   inner_digest.data(), inner_digest.size());
  const Sha256Digest mac =
      Sha256DigestImpl(outer_state, outer_lo, outer_buf, outer_buf_len);

  if (!std::is_constant_evaluated()) {
    Sha256::SecureZeroMemory(key_block.data(), sizeof(key_block));
    Sha256::SecureZeroMemory(ipad.data(), sizeof(ipad));
    Sha256::SecureZeroMemory(opad.data(), sizeof(opad));
    Sha256::SecureZeroMemory(inner_digest.data(), sizeof(inner_digest));
    Sha256::SecureZeroMemory(inner_state.data(), sizeof(inner_state));
    Sha256::SecureZeroMemory(outer_state.data(), sizeof(outer_state));
  }
  return mac;
}

// ============================================================================
// Compile-Time NIST FIPS 180-4 & RFC 4231 Self-Verification (`static_assert`)
// ============================================================================

consteval bool DigestMatchesHex(const Sha256Digest& digest,
                                std::string_view expected_hex) noexcept {
  if (expected_hex.size() != 64U) {
    return false;
  }
  for (std::size_t i = 0U; i < 32U; ++i) {
    const uint8_t hi =
        kHexDecodeTable[static_cast<uint8_t>(expected_hex[2U * i])];
    const uint8_t lo =
        kHexDecodeTable[static_cast<uint8_t>(expected_hex[2U * i + 1U])];
    if ((hi | lo) == 0xFFU ||
        digest[i] != static_cast<uint8_t>((hi << 4U) | lo)) {
      return false;
    }
  }
  return true;
}

consteval bool VerifyNistFips180AndRfc4231() noexcept {
  // E1: Official NIST FIPS 180-4 vectors.
  if (!DigestMatchesHex(
          Sha256OneShotImpl(nullptr, 0U),
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) {
    return false;
  }

  constexpr uint8_t kAbc[3] = {'a', 'b', 'c'};
  if (!DigestMatchesHex(
          Sha256OneShotImpl(kAbc, 3U),
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
    return false;
  }

  constexpr std::string_view kNist56Sv =
      "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  std::array<uint8_t, 56> nist56{};
  for (std::size_t i = 0U; i < 56U; ++i) {
    nist56[i] = static_cast<uint8_t>(kNist56Sv[i]);
  }
  if (!DigestMatchesHex(
          Sha256OneShotImpl(nist56.data(), 56U),
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) {
    return false;
  }

  constexpr std::string_view kNist112Sv =
      "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
      "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
  std::array<uint8_t, 112> nist112{};
  for (std::size_t i = 0U; i < 112U; ++i) {
    nist112[i] = static_cast<uint8_t>(kNist112Sv[i]);
  }
  if (!DigestMatchesHex(
          Sha256OneShotImpl(nist112.data(), 112U),
          "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1")) {
    return false;
  }

  // E2: Exact padding boundaries (55, 56, 63, 64, 65, 119, 120, 127, 128, 129)
  // fed in 1-byte and 7-byte increments with intermediate non-destructive
  // Digest() verification at every prefix.
  std::array<uint8_t, 132> pattern{};
  for (std::size_t i = 0U; i < pattern.size(); ++i) {
    pattern[i] = static_cast<uint8_t>((i * 131U + 0x5AU) & 0xFFU);
  }

  for (const std::size_t step : {std::size_t{1U}, std::size_t{7U}}) {
    std::array<uint32_t, 8> st = Sha256::kInitialState;
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    std::array<uint8_t, 64> buf{};
    uint32_t buf_len = 0U;

    std::size_t pos = 0U;
    while (pos <= 130U) {
      if (pos == 0U || pos == 1U || pos == 55U || pos == 56U || pos == 63U ||
          pos == 64U || pos == 65U || pos == 119U || pos == 120U ||
          pos == 127U || pos == 128U || pos == 129U) {
        const Sha256Digest d1 = Sha256DigestImpl(st, lo, buf, buf_len);
        const Sha256Digest d2 = Sha256DigestImpl(st, lo, buf, buf_len);
        if (d1 != d2 || d1 != Sha256OneShotImpl(pattern.data(), pos)) {
          return false;
        }
      }
      if (pos == 130U) {
        break;
      }
      const std::size_t chunk = (pos + step <= 130U) ? step : (130U - pos);
      Sha256UpdateImpl(st, lo, hi, buf, buf_len, pattern.data() + pos, chunk);
      pos += chunk;
    }
  }

  // E4: Official RFC 4231 HMAC-SHA256 Test Cases 1, 2 (key <= 64B) & 6 (key >
  // 64B = 131 bytes).
  std::array<uint8_t, 20> tc1_key{};
  tc1_key.fill(0x0BU);
  constexpr uint8_t kTc1Msg[8] = {'H', 'i', ' ', 'T', 'h', 'e', 'r', 'e'};
  if (!DigestMatchesHex(
          HmacSha256OneShotImpl(tc1_key.data(), tc1_key.size(), kTc1Msg, 8U),
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")) {
    return false;
  }

  constexpr uint8_t kTc2Key[4] = {'J', 'e', 'f', 'e'};
  constexpr std::string_view kTc2MsgSv = "what do ya want for nothing?";
  std::array<uint8_t, 28> tc2_msg{};
  for (std::size_t i = 0U; i < 28U; ++i) {
    tc2_msg[i] = static_cast<uint8_t>(kTc2MsgSv[i]);
  }
  if (!DigestMatchesHex(
          HmacSha256OneShotImpl(kTc2Key, 4U, tc2_msg.data(), tc2_msg.size()),
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")) {
    return false;
  }

  std::array<uint8_t, 131> tc6_key{};
  tc6_key.fill(0xAAU);
  constexpr std::string_view kTc6MsgSv =
      "Test Using Larger Than Block-Size Key - Hash Key First";
  std::array<uint8_t, 54> tc6_msg{};
  for (std::size_t i = 0U; i < 54U; ++i) {
    tc6_msg[i] = static_cast<uint8_t>(kTc6MsgSv[i]);
  }
  if (!DigestMatchesHex(
          HmacSha256OneShotImpl(tc6_key.data(), tc6_key.size(), tc6_msg.data(),
                                tc6_msg.size()),
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")) {
    return false;
  }

  return true;
}

static_assert(VerifyNistFips180AndRfc4231(),
              "SHA-256 / HMAC-SHA256 failed NIST FIPS 180-4 / RFC 4231 checks");

}  // namespace

// ============================================================================
// Sha256 Public Out-of-Line Implementations
// ============================================================================

void Sha256::Update(const void* data, std::size_t len) noexcept {
  Sha256UpdateImpl(state_, total_bytes_lo_, total_bytes_hi_, block_buf_,
                   buffer_len_, static_cast<const uint8_t*>(data), len);
}

Sha256Digest Sha256::Digest() const noexcept {
  return Sha256DigestImpl(state_, total_bytes_lo_, block_buf_, buffer_len_);
}

Sha256Digest Sha256::Compute(const void* data, std::size_t len) noexcept {
  return Sha256OneShotImpl(static_cast<const uint8_t*>(data), len);
}

void Sha256::FormatDigestHex(const Sha256Digest& digest, char out[kHexSize],
                             bool uppercase) noexcept {
  const char* alphabet = uppercase ? kHexUpper : kHexLower;
  for (std::size_t i = 0U; i < kDigestSize; ++i) {
    const uint8_t b = digest[i];
    out[2U * i] = alphabet[b >> 4U];
    out[2U * i + 1U] = alphabet[b & 0x0FU];
  }
}

std::string Sha256::DigestToHex(const Sha256Digest& digest, bool uppercase) {
  std::string out(kHexSize, '\0');
  FormatDigestHex(digest, out.data(), uppercase);
  return out;
}

Result<Sha256Digest> Sha256::DigestFromHex(std::string_view hex) noexcept {
  if (hex.size() != kHexSize) [[unlikely]] {
    return Status::InvalidArgument(
        "SHA-256 hex digest must contain exactly 64 hexadecimal digits");
  }

  Sha256Digest out{};
  uint8_t invalid_acc = 0U;
  for (std::size_t i = 0U; i < kDigestSize; ++i) {
    const uint8_t hi = kHexDecodeTable[static_cast<uint8_t>(hex[2U * i])];
    const uint8_t lo = kHexDecodeTable[static_cast<uint8_t>(hex[2U * i + 1U])];
    invalid_acc |= static_cast<uint8_t>(hi | lo);
    out[i] = static_cast<uint8_t>((hi << 4U) | lo);
  }

  if ((invalid_acc & 0xF0U) != 0U) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid non-hexadecimal character in SHA-256 hex digest");
  }
  return out;
}

Sha256Digest Sha256::HmacSha256(Slice key, Slice message) noexcept {
  return HmacSha256OneShotImpl(key.data(), key.size(), message.data(),
                               message.size());
}

bool Sha256::ConstantTimeEquals(const Sha256Digest& a,
                                const Sha256Digest& b) noexcept {
  volatile uint8_t diff = 0U;
  for (std::size_t i = 0U; i < kDigestSize; ++i) {
    diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
  return diff == 0U;
}

bool Sha256::ConstantTimeEquals(Slice a, Slice b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  volatile uint8_t diff = 0U;
  for (std::size_t i = 0U; i < a.size(); ++i) {
    diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(a[i] ^ b[i]));
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
  return diff == 0U;
}

void Sha256::SecureZeroMemory(void* ptr, std::size_t len) noexcept {
  if (ptr == nullptr || len == 0U) {
    return;
  }
  volatile auto* vp = static_cast<volatile uint8_t*>(ptr);
  for (std::size_t i = 0U; i < len; ++i) {
    vp[i] = 0U;
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
}

// ============================================================================
// HmacSha256State Public Out-of-Line Implementations
// ============================================================================

void HmacSha256State::InitKey(Slice key) noexcept {
  std::array<uint8_t, Sha256::kBlockSize> key_block{};
  if (!key.empty()) {
    if (key.size() > Sha256::kBlockSize) {
      const Sha256Digest hashed_key = Sha256::Compute(key);
      std::memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
    } else {
      std::memcpy(key_block.data(), key.data(), key.size());
    }
  }

  std::array<uint8_t, Sha256::kBlockSize> ipad{};
  std::array<uint8_t, Sha256::kBlockSize> opad{};
  for (std::size_t i = 0U; i < Sha256::kBlockSize; ++i) {
    ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
    opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
  }

  inner_base_.Reset();
  inner_base_.Update(ipad.data(), ipad.size());

  outer_base_.Reset();
  outer_base_.Update(opad.data(), opad.size());

  active_inner_ = inner_base_;

  Sha256::SecureZeroMemory(key_block.data(), sizeof(key_block));
  Sha256::SecureZeroMemory(ipad.data(), sizeof(ipad));
  Sha256::SecureZeroMemory(opad.data(), sizeof(opad));
}

Sha256Digest HmacSha256State::Digest() const noexcept {
  Sha256Digest inner_digest = active_inner_.Digest();
  Sha256 outer = outer_base_;
  outer.Update(inner_digest.data(), inner_digest.size());
  Sha256Digest mac = outer.Digest();
  Sha256::SecureZeroMemory(inner_digest.data(), sizeof(inner_digest));
  return mac;
}

}  // namespace aether::common
