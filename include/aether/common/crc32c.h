#pragma once

#include <cstddef>
#include <cstdint>

#include "aether/common/slice.h"

namespace aether::common {

class Crc32c final {
 public:
  static constexpr uint32_t kCastagnoliPolynomial = 0x82F63B78U;
  static constexpr uint32_t kMaskDelta = 0xA282EAD8U;

  Crc32c() = delete;

  [[nodiscard]] static uint32_t Compute(Slice data) noexcept {
    return Extend(0U, data.data(), data.size());
  }

  [[nodiscard]] static uint32_t Compute(const void* data,
                                        std::size_t len) noexcept {
    return Extend(0U, data, len);
  }

  [[nodiscard]] static uint32_t Extend(uint32_t prev_crc, Slice data) noexcept {
    return Extend(prev_crc, data.data(), data.size());
  }

  [[nodiscard]] static uint32_t Extend(uint32_t prev_crc, const void* data,
                                       std::size_t len) noexcept;

  [[nodiscard]] static uint32_t ExtendSoftware(uint32_t prev_crc,
                                               const uint8_t* data,
                                               std::size_t len) noexcept;

  [[nodiscard]] static uint32_t ExtendSoftware(uint32_t prev_crc,
                                               Slice data) noexcept {
    return ExtendSoftware(prev_crc, data.data(), data.size());
  }

  [[nodiscard]] static bool HasHardwareSupport() noexcept;

  [[nodiscard]] static uint32_t ExtendHardware(uint32_t prev_crc,
                                               const uint8_t* data,
                                               std::size_t len) noexcept;

  [[nodiscard]] static uint32_t ExtendHardware(uint32_t prev_crc,
                                               Slice data) noexcept {
    return ExtendHardware(prev_crc, data.data(), data.size());
  }

  [[nodiscard]] static uint32_t Combine(uint32_t crc_a, uint32_t crc_b,
                                        std::size_t len_b) noexcept;

  [[nodiscard]] static constexpr uint32_t Mask(uint32_t crc) noexcept {
    return ((crc >> 15U) | (crc << 17U)) + kMaskDelta;
  }

  [[nodiscard]] static constexpr uint32_t Unmask(uint32_t masked_crc) noexcept {
    const uint32_t rot = masked_crc - kMaskDelta;
    return (rot >> 17U) | (rot << 15U);
  }

  [[nodiscard]] static uint32_t ComputeMasked(Slice data) noexcept {
    return Mask(Compute(data));
  }

  [[nodiscard]] static uint32_t ComputeMasked(const void* data,
                                              std::size_t len) noexcept {
    return Mask(Compute(data, len));
  }

  [[nodiscard]] static bool Verify(Slice data, uint32_t expected_crc) noexcept {
    return Compute(data) == expected_crc;
  }

  [[nodiscard]] static bool VerifyMasked(
      Slice data, uint32_t expected_masked_crc) noexcept {
    return Unmask(expected_masked_crc) == Compute(data);
  }
};

class Crc32cHasher final {
 public:
  constexpr explicit Crc32cHasher(uint32_t initial_crc = 0U) noexcept
      : crc_(initial_crc) {}

  void Update(Slice data) noexcept {
    crc_ = Crc32c::Extend(crc_, data.data(), data.size());
  }

  void Update(const void* data, std::size_t len) noexcept {
    crc_ = Crc32c::Extend(crc_, data, len);
  }

  [[nodiscard]] constexpr uint32_t Finalize() const noexcept { return crc_; }

  [[nodiscard]] constexpr uint32_t MaskedFinalize() const noexcept {
    return Crc32c::Mask(crc_);
  }

  constexpr void Reset(uint32_t initial_crc = 0U) noexcept {
    crc_ = initial_crc;
  }

 private:
  uint32_t crc_{0U};
};

}  // namespace aether::common

namespace aether {

using common::Crc32c;
using common::Crc32cHasher;

}  // namespace aether
