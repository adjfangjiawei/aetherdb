#pragma once

#include <array>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iosfwd>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "aether/common/slice.h"
#include "aether/common/status.h"

namespace aether::common {

class alignas(8) Uuid final {
 public:
  static constexpr std::size_t kByteLength = 16U;
  static constexpr std::size_t kStringLength = 36U;
  static constexpr std::size_t kBracedStringLength = 38U;

  constexpr Uuid() noexcept = default;

  explicit constexpr Uuid(
      const std::array<uint8_t, kByteLength>& raw) noexcept
      : bytes_(raw) {}

  [[nodiscard]] static constexpr Uuid Nil() noexcept { return Uuid{}; }

  [[nodiscard]] static constexpr Uuid Max() noexcept {
    std::array<uint8_t, kByteLength> all_ones{};
    all_ones.fill(0xFFU);
    return Uuid(all_ones);
  }

  [[nodiscard]] constexpr bool IsNil() const noexcept {
    if (std::is_constant_evaluated()) {
      for (const uint8_t b : bytes_) {
        if (b != 0U) {
          return false;
        }
      }
      return true;
    }
    const auto [hi, lo] = ToWords();
    return (hi | lo) == 0ULL;
  }

  // RFC-4122 4-bit version nibble (octet 6 upper nibble; 4 for v4 UUIDs)
  [[nodiscard]] constexpr uint8_t Version() const noexcept {
    return static_cast<uint8_t>((bytes_[6] >> 4U) & 0x0FU);
  }

  // RFC-4122 variant code:
  //   0 = NCS backward-compatible (0xxx)
  //   1 = RFC-4122 / IETF standard (10xx)
  //   2 = Microsoft backward-compatible (110x)
  //   3 = Reserved future (111x)
  [[nodiscard]] constexpr uint8_t Variant() const noexcept {
    const uint8_t b8 = bytes_[8];
    if ((b8 & 0x80U) == 0x00U) {
      return 0U;
    }
    if ((b8 & 0xC0U) == 0x80U) {
      return 1U;
    }
    if ((b8 & 0xE0U) == 0xC0U) {
      return 2U;
    }
    return 3U;
  }

  [[nodiscard]] constexpr bool IsRfc4122Variant() const noexcept {
    return (bytes_[8] & 0xC0U) == 0x80U;
  }

  [[nodiscard]] constexpr const std::array<uint8_t, kByteLength>& bytes()
      const noexcept {
    return bytes_;
  }

  [[nodiscard]] constexpr const uint8_t* data() const noexcept {
    return bytes_.data();
  }

  [[nodiscard]] static constexpr std::size_t size() noexcept {
    return kByteLength;
  }

  [[nodiscard]] Slice AsSlice() const noexcept {
    return Slice(bytes_.data(), kByteLength);
  }

  [[nodiscard]] std::span<const uint8_t, kByteLength> AsSpan() const noexcept {
    return std::span<const uint8_t, kByteLength>(bytes_);
  }

  [[nodiscard]] static Result<Uuid> FromBytes(Slice raw) noexcept {
    if (raw.size() != kByteLength) [[unlikely]] {
      return Status::InvalidArgument("UUID binary representation must be 16 bytes");
    }
    return FromBytesUnchecked(raw.data());
  }

  [[nodiscard]] static Uuid FromBytesUnchecked(const void* src) noexcept {
    Uuid out{};
    std::memcpy(out.bytes_.data(), src, kByteLength);
    return out;
  }

  void WriteBytes(void* dst) const noexcept {
    std::memcpy(dst, bytes_.data(), kByteLength);
  }

  [[nodiscard]] constexpr std::pair<uint64_t, uint64_t> ToWords()
      const noexcept {
    if (std::is_constant_evaluated()) {
      uint64_t hi = 0ULL;
      uint64_t lo = 0ULL;
      for (std::size_t i = 0U; i < 8U; ++i) {
        hi = (hi << 8U) | static_cast<uint64_t>(bytes_[i]);
        lo = (lo << 8U) | static_cast<uint64_t>(bytes_[i + 8U]);
      }
      return {hi, lo};
    }
    return {endian::LoadBE64(bytes_.data()),
            endian::LoadBE64(bytes_.data() + 8U)};
  }

  [[nodiscard]] static constexpr Uuid FromWords(uint64_t hi,
                                                uint64_t lo) noexcept {
    Uuid out{};
    if (std::is_constant_evaluated()) {
      for (std::size_t i = 0U; i < 8U; ++i) {
        out.bytes_[i] = static_cast<uint8_t>((hi >> ((7U - i) * 8U)) & 0xFFULL);
        out.bytes_[i + 8U] =
            static_cast<uint8_t>((lo >> ((7U - i) * 8U)) & 0xFFULL);
      }
      return out;
    }
    endian::StoreBE64(out.bytes_.data(), hi);
    endian::StoreBE64(out.bytes_.data() + 8U, lo);
    return out;
  }

  [[nodiscard]] constexpr int Compare(const Uuid& other) const noexcept {
    const auto [lhs_hi, lhs_lo] = ToWords();
    const auto [rhs_hi, rhs_lo] = other.ToWords();
    if (lhs_hi != rhs_hi) {
      return (lhs_hi < rhs_hi) ? -1 : 1;
    }
    if (lhs_lo != rhs_lo) {
      return (lhs_lo < rhs_lo) ? -1 : 1;
    }
    return 0;
  }

  [[nodiscard]] uint64_t Hash64() const noexcept {
    auto [hi, lo] = ToWords();
    // SplitMix64 mixing across both 64-bit halves
    uint64_t z = hi ^ (lo + 0x9e3779b97f4a7c15ULL + (hi << 6U) + (hi >> 2U));
    z = (z ^ (z >> 30U)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27U)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31U);
  }

  // Canonical RFC-4122 8-4-4-4-12 string codec
  [[nodiscard]] static Result<Uuid> Parse(std::string_view text) noexcept;
  [[nodiscard]] static Result<Uuid> ParseSqlLiteral(
      std::string_view text) noexcept;

  void FormatTo(char out[36]) const noexcept;
  [[nodiscard]] std::string ToString() const;

  // Deterministic & OS CSPRNG RFC-4122 Version 4 generation
  [[nodiscard]] static constexpr Uuid FromRandomWords(uint64_t r0,
                                                      uint64_t r1) noexcept {
    Uuid out = FromWords(r0, r1);
    out.bytes_[6] = static_cast<uint8_t>((out.bytes_[6] & 0x0FU) | 0x40U);
    out.bytes_[8] = static_cast<uint8_t>((out.bytes_[8] & 0x3FU) | 0x80U);
    return out;
  }

  template <typename Rng>
    requires requires(Rng& r) {
      { r.UniformU64() } -> std::convertible_to<uint64_t>;
    }
  [[nodiscard]] static Uuid GenerateV4(Rng& rng) noexcept {
    // Explicitly sequence the two PRNG draws so UUID generation is 100%
    // compiler/ABI-independent across Raft replicas.
    const auto r0 = static_cast<uint64_t>(rng.UniformU64());
    const auto r1 = static_cast<uint64_t>(rng.UniformU64());
    return FromRandomWords(r0, r1);
  }

  [[nodiscard]] static Result<Uuid> GenerateSystemV4() noexcept;

  [[nodiscard]] friend constexpr bool operator==(const Uuid& lhs,
                                                 const Uuid& rhs) noexcept {
    if (std::is_constant_evaluated()) {
      for (std::size_t i = 0U; i < kByteLength; ++i) {
        if (lhs.bytes_[i] != rhs.bytes_[i]) {
          return false;
        }
      }
      return true;
    }
    const auto [l_hi, l_lo] = lhs.ToWords();
    const auto [r_hi, r_lo] = rhs.ToWords();
    return ((l_hi ^ r_hi) | (l_lo ^ r_lo)) == 0ULL;
  }

  [[nodiscard]] friend constexpr std::strong_ordering operator<=>(
      const Uuid& lhs, const Uuid& rhs) noexcept {
    const int cmp = lhs.Compare(rhs);
    if (cmp < 0) {
      return std::strong_ordering::less;
    }
    if (cmp > 0) {
      return std::strong_ordering::greater;
    }
    return std::strong_ordering::equal;
  }

  friend std::ostream& operator<<(std::ostream& os, const Uuid& uuid);

 private:
  std::array<uint8_t, kByteLength> bytes_{};
};

static_assert(sizeof(Uuid) == 16U, "Uuid must be 16 bytes");
static_assert(std::is_trivially_copyable_v<Uuid>,
              "Uuid must be trivially copyable");

}  // namespace aether::common

namespace aether {

using common::Uuid;

}  // namespace aether

namespace std {

template <>
struct hash<aether::common::Uuid> {
  [[nodiscard]] std::size_t operator()(
      const aether::common::Uuid& uuid) const noexcept {
    return static_cast<std::size_t>(uuid.Hash64());
  }
};

}  // namespace std
