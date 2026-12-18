#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

using Sha256Digest = std::array<uint8_t, 32>;

namespace detail {

consteval std::array<uint32_t, 64> First64Primes() noexcept {
  std::array<uint32_t, 64> primes{};
  std::size_t count = 0U;
  for (uint32_t candidate = 2U; count < 64U; ++candidate) {
    bool is_prime = true;
    for (uint32_t d = 2U; d * d <= candidate; ++d) {
      if ((candidate % d) == 0U) {
        is_prime = false;
        break;
      }
    }
    if (is_prime) {
      primes[count++] = candidate;
    }
  }
  return primes;
}

// FIPS PUB 180-4 §5.3.3: fractional 32 bits of sqrt(prime_0..prime_7).
consteval std::array<uint32_t, 8> BuildSha256InitialState() noexcept {
  __extension__ using UInt128 = unsigned __int128;
  const auto primes = First64Primes();
  std::array<uint32_t, 8> out{};
  for (std::size_t i = 0U; i < 8U; ++i) {
    const UInt128 target = static_cast<UInt128>(primes[i]) << 64U;
    uint64_t lo = 1ULL << 32U;
    uint64_t hi = 1ULL << 36U;
    while (lo < hi) {
      const uint64_t mid = lo + ((hi - lo + 1ULL) >> 1U);
      if (static_cast<UInt128>(mid) * static_cast<UInt128>(mid) <= target) {
        lo = mid;
      } else {
        hi = mid - 1ULL;
      }
    }
    out[i] = static_cast<uint32_t>(lo & 0xFFFFFFFFULL);
  }
  return out;
}

// FIPS PUB 180-4 §4.2.2: fractional 32 bits of cbrt(prime_0..prime_63).
consteval std::array<uint32_t, 64> BuildSha256RoundConstants() noexcept {
  __extension__ using UInt128 = unsigned __int128;
  const auto primes = First64Primes();
  std::array<uint32_t, 64> out{};
  for (std::size_t i = 0U; i < 64U; ++i) {
    const UInt128 target = static_cast<UInt128>(primes[i]) << 96U;
    uint64_t lo = 1ULL << 32U;
    uint64_t hi = 1ULL << 35U;
    while (lo < hi) {
      const uint64_t mid = lo + ((hi - lo + 1ULL) >> 1U);
      const UInt128 sq = static_cast<UInt128>(mid) * static_cast<UInt128>(mid);
      const UInt128 cb = sq * static_cast<UInt128>(mid);
      if (cb <= target) {
        lo = mid;
      } else {
        hi = mid - 1ULL;
      }
    }
    out[i] = static_cast<uint32_t>(lo & 0xFFFFFFFFULL);
  }
  return out;
}

}  // namespace detail

// ============================================================================
// FIPS PUB 180-4 SHA-256 Cryptographic Digest & RFC 2104 HMAC-SHA256
// ============================================================================

class alignas(8) Sha256 final {
 public:
  static constexpr std::size_t kBlockSize = 64U;
  static constexpr std::size_t kDigestSize = 32U;
  static constexpr std::size_t kHexSize = 64U;

  static constexpr std::array<uint32_t, 8> kInitialState =
      detail::BuildSha256InitialState();
  static constexpr std::array<uint32_t, 64> kRoundConstants =
      detail::BuildSha256RoundConstants();

  Sha256() noexcept { Reset(); }

  Sha256(const Sha256&) noexcept = default;
  Sha256& operator=(const Sha256&) noexcept = default;
  Sha256(Sha256&&) noexcept = default;
  Sha256& operator=(Sha256&&) noexcept = default;

  ~Sha256() noexcept {
    SecureZeroMemory(state_.data(), sizeof(state_));
    SecureZeroMemory(block_buf_.data(), sizeof(block_buf_));
    total_bytes_lo_ = 0ULL;
    total_bytes_hi_ = 0ULL;
    buffer_len_ = 0U;
  }

  void Reset() noexcept {
    state_ = kInitialState;
    total_bytes_lo_ = 0ULL;
    total_bytes_hi_ = 0ULL;
    block_buf_.fill(0U);
    buffer_len_ = 0U;
  }

  void Update(Slice data) noexcept { Update(data.data(), data.size()); }
  void Update(const void* data, std::size_t len) noexcept;

  // Non-destructive finalization: copies working state & partial block buffer
  // so callers can inspect intermediate digests and continue calling Update().
  [[nodiscard]] Sha256Digest Digest() const noexcept;
  [[nodiscard]] Sha256Digest Finalize() const noexcept { return Digest(); }

  [[nodiscard]] std::string DigestHex(bool uppercase = false) const {
    return DigestToHex(Digest(), uppercase);
  }

  // 128-bit byte and bit-count introspection.
  [[nodiscard]] constexpr uint64_t total_bytes_lo() const noexcept {
    return total_bytes_lo_;
  }
  [[nodiscard]] constexpr uint64_t total_bytes_hi() const noexcept {
    return total_bytes_hi_;
  }
  [[nodiscard]] constexpr uint64_t total_bits_lo() const noexcept {
    return total_bytes_lo_ << 3U;
  }
  [[nodiscard]] constexpr uint64_t total_bits_hi() const noexcept {
    return (total_bytes_hi_ << 3U) | (total_bytes_lo_ >> 61U);
  }
  [[nodiscard]] constexpr std::size_t buffered_bytes() const noexcept {
    return buffer_len_;
  }
  [[nodiscard]] constexpr bool HasExceededFipsMaxLength() const noexcept {
    return total_bits_hi() != 0ULL;
  }
  [[nodiscard]] constexpr bool ValidateInvariants() const noexcept {
    return buffer_len_ < kBlockSize &&
           static_cast<uint32_t>(total_bytes_lo_ & 63ULL) == buffer_len_;
  }

  // One-shot digest & hex helpers.
  [[nodiscard]] static Sha256Digest Compute(Slice data) noexcept {
    return Compute(data.data(), data.size());
  }
  [[nodiscard]] static Sha256Digest Compute(const void* data,
                                            std::size_t len) noexcept;

  [[nodiscard]] static std::string ComputeHex(Slice data,
                                              bool uppercase = false) {
    return DigestToHex(Compute(data), uppercase);
  }
  [[nodiscard]] static std::string ComputeHex(const void* data, std::size_t len,
                                              bool uppercase = false) {
    return DigestToHex(Compute(data, len), uppercase);
  }

  static void FormatDigestHex(const Sha256Digest& digest, char out[kHexSize],
                              bool uppercase = false) noexcept;

  [[nodiscard]] static std::string DigestToHex(const Sha256Digest& digest,
                                               bool uppercase = false);

  [[nodiscard]] static Result<Sha256Digest> DigestFromHex(
      std::string_view hex) noexcept;

  // RFC 2104 HMAC-SHA256 & constant-time security utilities.
  [[nodiscard]] static Sha256Digest HmacSha256(Slice key,
                                               Slice message) noexcept;

  [[nodiscard]] static std::string HmacSha256Hex(Slice key, Slice message,
                                                 bool uppercase = false) {
    return DigestToHex(HmacSha256(key, message), uppercase);
  }

  [[nodiscard]] static bool ConstantTimeEquals(const Sha256Digest& a,
                                               const Sha256Digest& b) noexcept;

  [[nodiscard]] static bool ConstantTimeEquals(Slice a, Slice b) noexcept;

  static void SecureZeroMemory(void* ptr, std::size_t len) noexcept;

 private:
  std::array<uint32_t, 8> state_{kInitialState};
  uint64_t total_bytes_lo_{0ULL};
  uint64_t total_bytes_hi_{0ULL};
  std::array<uint8_t, kBlockSize> block_buf_{};
  uint32_t buffer_len_{0U};
};

static_assert(Sha256::kInitialState[0] == 0x6a09e667U &&
                  Sha256::kInitialState[7] == 0x5be0cd19U,
              "FIPS 180-4 SHA-256 H^(0) mismatch");
static_assert(Sha256::kRoundConstants[0] == 0x428a2f98U &&
                  Sha256::kRoundConstants[63] == 0xc67178f2U,
              "FIPS 180-4 SHA-256 K[0..63] mismatch");

// ============================================================================
// Streaming RFC 2104 HMAC-SHA256 State (Precomputed Key-Pad Contexts)
// ============================================================================

class alignas(8) HmacSha256State final {
 public:
  explicit HmacSha256State(Slice key) noexcept { InitKey(key); }

  HmacSha256State(const HmacSha256State&) noexcept = default;
  HmacSha256State& operator=(const HmacSha256State&) noexcept = default;
  HmacSha256State(HmacSha256State&&) noexcept = default;
  HmacSha256State& operator=(HmacSha256State&&) noexcept = default;
  ~HmacSha256State() noexcept = default;

  void InitKey(Slice key) noexcept;
  void ResetMessage() noexcept { active_inner_ = inner_base_; }

  void Update(Slice data) noexcept { active_inner_.Update(data); }
  void Update(const void* data, std::size_t len) noexcept {
    active_inner_.Update(data, len);
  }

  [[nodiscard]] Sha256Digest Digest() const noexcept;
  [[nodiscard]] Sha256Digest Finalize() const noexcept { return Digest(); }

  [[nodiscard]] std::string DigestHex(bool uppercase = false) const {
    return Sha256::DigestToHex(Digest(), uppercase);
  }

 private:
  Sha256 inner_base_{};
  Sha256 outer_base_{};
  Sha256 active_inner_{};
};

}  // namespace aether::common

namespace aether {

using common::HmacSha256State;
using common::Sha256;
using common::Sha256Digest;

}  // namespace aether
