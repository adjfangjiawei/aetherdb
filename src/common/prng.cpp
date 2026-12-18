#include "aether/common/prng.h"

#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>

namespace aether::common {
namespace {

[[nodiscard]] Status ReadOsEntropyBytes(uint8_t* dst,
                                        std::size_t len) noexcept {
  std::size_t filled = 0U;
  while (filled < len) {
    const ssize_t rc = ::getrandom(dst + filled, len - filled, GRND_NONBLOCK);
    if (rc > 0) {
      filled += static_cast<std::size_t>(rc);
      continue;
    }
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    break;
  }
  if (filled == len) [[likely]] {
    return Status::Ok();
  }

  int fd = -1;
  do {
    fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  } while (fd < 0 && errno == EINTR);
  if (fd < 0) [[unlikely]] {
    return Status::FromErrno(errno, "open", "/dev/urandom");
  }

  while (filled < len) {
    const ssize_t rc = ::read(fd, dst + filled, len - filled);
    if (rc > 0) {
      filled += static_cast<std::size_t>(rc);
      continue;
    }
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    const int saved_err = errno;
    (void)::close(fd);
    if (rc == 0) {
      return Status::IoError("Unexpected EOF reading /dev/urandom");
    }
    return Status::FromErrno(saved_err, "read", "/dev/urandom");
  }

  (void)::close(fd);
  return Status::Ok();
}

// =============================================================================
// Compile-Time Consteval Self-Verification of PRNG Determinism & Boundaries
// =============================================================================
consteval bool VerifyPrngCompileTimeInvariants() noexcept {
  // 1. Official SplitMix64(0) first two outputs:
  // z0 = 0xE220A8397B1DCDAF, z1 = 0x6E789E6AA1B965F4
  SplitMix64 sm(0ULL);
  if (sm.Next() != 0xE220A8397B1DCDAFULL ||
      sm.Next() != 0x6E789E6AA1B965F4ULL) {
    return false;
  }

  // 2. All-zero state immunity (C3)
  const Prng recovered = Prng::FromState(0ULL, 0ULL);
  const auto [rs0, rs1] = recovered.State();
  if ((rs0 | rs1) == 0ULL) {
    return false;
  }

  // 3. Reproducibility & Reseed equivalence (E5)
  Prng a(42ULL);
  Prng b(999ULL);
  b.Reseed(42ULL);
  for (int i = 0; i < 64; ++i) {
    if (a.UniformU64() != b.UniformU64()) {
      return false;
    }
  }

  // 4. Boundary safety for UniformBelow & UniformRange (E1, E2)
  if (a.UniformBelow(0ULL) != 0ULL || a.UniformBelow(1ULL) != 0ULL) {
    return false;
  }
  if (a.UniformRange(77LL, 77LL) != 77LL) {
    return false;
  }
  for (int i = 0; i < 32; ++i) {
    const int64_t r = a.UniformRange(10LL, -10LL);
    if (r < -10LL || r > 10LL) {
      return false;
    }
  }
  // Full 64-bit signed span [INT64_MIN, INT64_MAX] must not wrap to 0
  const int64_t full1 = a.UniformRange(std::numeric_limits<int64_t>::min(),
                                       std::numeric_limits<int64_t>::max());
  const int64_t full2 = a.UniformRange(std::numeric_limits<int64_t>::min(),
                                       std::numeric_limits<int64_t>::max());
  if (full1 == full2) {
    return false;
  }

  // 5. Jump() & LongJump() operator commutativity with step transition T:
  //    T(Jump(s)) == Jump(T(s)) and non-zero distinctness across Fork()
  Prng j1(1234567ULL);
  j1.Jump();
  (void)j1.UniformU64();

  Prng j2(1234567ULL);
  (void)j2.UniformU64();
  j2.Jump();
  if (j1.State() != j2.State()) {
    return false;
  }

  Prng parent(42ULL);
  const Prng child0 = parent.Fork();
  const Prng child1 = parent.Fork();
  if (child0.State() == child1.State() || child1.State() == parent.State()) {
    return false;
  }

  // 6. Fisher-Yates Shuffle bijection check
  std::array<int, 16> perm{};
  int expected_sum = 0;
  for (int i = 0; i < 16; ++i) {
    perm[static_cast<std::size_t>(i)] = i + 1;
    expected_sum += (i + 1);
  }
  a.Shuffle(perm.begin(), perm.end());
  int actual_sum = 0;
  for (int v : perm) {
    actual_sum += v;
  }
  return actual_sum == expected_sum;
}

static_assert(VerifyPrngCompileTimeInvariants(),
              "Prng compile-time determinism & boundary verification failed");

}  // namespace

Result<Prng> Prng::FromSystemEntropy() noexcept {
  std::array<uint8_t, 16> raw{};
  AETHER_RETURN_IF_ERROR(ReadOsEntropyBytes(raw.data(), raw.size()));
  return ReadStateLE16(raw.data());
}

bool Prng::Bernoulli(double probability) noexcept {
  if (std::isnan(probability) || probability <= 0.0) {
    return false;
  }
  if (probability >= 1.0) {
    return true;
  }
  return UniformDouble() < probability;
}

uint64_t Prng::ExponentialJitterUs(double mean_us,
                                   uint64_t max_cap_us) noexcept {
  if (max_cap_us == 0ULL || std::isnan(mean_us) || mean_us <= 0.0) {
    return 0ULL;
  }
  if (std::isinf(mean_us)) {
    return max_cap_us;
  }

  // u is strictly in [0.0, 1.0), so -u is strictly in (-1.0, 0.0] and
  // std::log1p(-u) is strictly finite and in (-36.7368..., 0.0].
  const double u = UniformDouble();
  const double sample = -mean_us * std::log1p(-u);
  if (!(sample > 0.0)) {
    return 0ULL;
  }
  // 0x1.0p64 == 18446744073709551616.0 (exact 2^64 in IEEE-754 binary64).
  // Any value >= 2^64 exceeds UINT64_MAX and clamps directly to max_cap_us
  // without triggering float-to-uint64 overflow UB.
  if (sample >= 0x1.0p64) {
    return max_cap_us;
  }
  const auto truncated = static_cast<uint64_t>(sample);
  return std::min(truncated, max_cap_us);
}

int Prng::GeometricLevel(int max_level, int branching) noexcept {
  if (max_level <= 1) {
    return 1;
  }
  const uint32_t b =
      (branching <= 1) ? 2U : static_cast<uint32_t>(branching);

  int level = 1;
  if (std::has_single_bit(b) && b <= (1U << 16U)) [[likely]] {
    const auto bits_per_trial = static_cast<uint32_t>(std::countr_zero(b));
    const uint32_t trials_per_word = 64U / bits_per_trial;
    const uint32_t usable_bits = trials_per_word * bits_per_trial;

    while (level < max_level) {
      uint64_t word = UniformU64();
      if (usable_bits < 64U) {
        word |= (uint64_t{1} << usable_bits);
      }
      if (word == 0ULL) [[unlikely]] {
        const int64_t advanced =
            static_cast<int64_t>(level) + static_cast<int64_t>(trials_per_word);
        if (advanced >= max_level) {
          return max_level;
        }
        level = static_cast<int>(advanced);
        continue;
      }

      const auto zero_bits = static_cast<uint32_t>(std::countr_zero(word));
      const uint32_t zero_trials = zero_bits / bits_per_trial;
      if (zero_trials == trials_per_word) [[unlikely]] {
        const int64_t advanced =
            static_cast<int64_t>(level) + static_cast<int64_t>(trials_per_word);
        if (advanced >= max_level) {
          return max_level;
        }
        level = static_cast<int>(advanced);
        continue;
      }

      const int64_t final_lvl =
          static_cast<int64_t>(level) + static_cast<int64_t>(zero_trials);
      return (final_lvl >= max_level) ? max_level : static_cast<int>(final_lvl);
    }
    return max_level;
  }

  while (level < max_level && UniformBelow(b) == 0ULL) {
    ++level;
  }
  return level;
}

void Prng::FillBytes(void* dst, std::size_t len) noexcept {
  if (dst == nullptr || len == 0U) {
    return;
  }
  auto* out = static_cast<uint8_t*>(dst);
  while (len >= 8U) {
    endian::StoreLE64(out, UniformU64());
    out += 8U;
    len -= 8U;
  }
  if (len > 0U) {
    uint64_t tail = UniformU64();
    for (std::size_t i = 0U; i < len; ++i) {
      out[i] = static_cast<uint8_t>(tail & 0xFFULL);
      tail >>= 8U;
    }
  }
}

}  // namespace aether::common
