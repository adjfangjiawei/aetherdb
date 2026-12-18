#include "aether/common/uuid.h"

#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ostream>
#include <string>
#include <string_view>

namespace aether::common {

namespace {

consteval std::array<uint8_t, 256> BuildHexNibbleTable() noexcept {
  std::array<uint8_t, 256> table{};
  table.fill(0xFFU);
  for (uint8_t c = '0'; c <= '9'; ++c) {
    table[c] = static_cast<uint8_t>(c - '0');
  }
  for (uint8_t c = 'a'; c <= 'f'; ++c) {
    table[c] = static_cast<uint8_t>(10U + (c - 'a'));
  }
  for (uint8_t c = 'A'; c <= 'F'; ++c) {
    table[c] = static_cast<uint8_t>(10U + (c - 'A'));
  }
  return table;
}

consteval std::array<char, 512> BuildByteHexPairTable() noexcept {
  constexpr char kHex[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                             '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
  std::array<char, 512> table{};
  for (std::size_t b = 0U; b < 256U; ++b) {
    table[b * 2U] = kHex[b >> 4U];
    table[b * 2U + 1U] = kHex[b & 0x0FU];
  }
  return table;
}

constexpr std::array<uint8_t, 256> kHexNibble = BuildHexNibbleTable();
constexpr std::array<char, 512> kByteHexPairs = BuildByteHexPairTable();

// Starting character index in canonical 36-char UUID string for each of the 16
// binary octets (skipping hyphens at positions 8, 13, 18, 23).
constexpr std::array<uint8_t, 16> kUuidHexOffsets = {
    0U, 2U, 4U, 6U, 9U, 11U, 14U, 16U, 19U, 21U, 24U, 26U, 28U, 30U, 32U, 34U};

// Compile-time invariants verifying RFC-4122 bit layout and unsigned ordering.
static_assert(Uuid::Nil().IsNil());
static_assert(Uuid::FromRandomWords(0ULL, 0ULL).Version() == 4U);
static_assert(Uuid::FromRandomWords(0ULL, 0ULL).Variant() == 1U);
static_assert(Uuid::FromRandomWords(~0ULL, ~0ULL).Version() == 4U);
static_assert(Uuid::FromRandomWords(~0ULL, ~0ULL).Variant() == 1U);
static_assert(Uuid::FromWords(0x7FFFFFFFFFFFFFFFULL, 0ULL) <
              Uuid::FromWords(0x8000000000000000ULL, 0ULL));

[[nodiscard]] constexpr bool IsAsciiWhitespace(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' ||
         c == '\v';
}

// Lazily cached O_CLOEXEC /dev/urandom descriptor for environments where
// getrandom(GRND_NONBLOCK) returns EAGAIN/ENOSYS/EPERM.
std::atomic<int> g_cached_urandom_fd{-1};

[[nodiscard]] Result<int> GetOrOpenUrandomFd() noexcept {
  int fd = g_cached_urandom_fd.load(std::memory_order_acquire);
  if (fd >= 0) [[likely]] {
    return fd;
  }

  int opened_fd = -1;
  do {
    opened_fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  } while (opened_fd < 0 && errno == EINTR);

  if (opened_fd < 0) [[unlikely]] {
    return Status::FromErrno(errno, "open", "/dev/urandom");
  }

  int expected = -1;
  if (g_cached_urandom_fd.compare_exchange_strong(
          expected, opened_fd, std::memory_order_acq_rel,
          std::memory_order_acquire)) {
    return opened_fd;
  }

  ::close(opened_fd);
  return expected;
}

[[nodiscard]] Status FillSystemRandomBytes(uint8_t* dst,
                                           std::size_t total_len) noexcept {
  std::size_t filled = 0U;

  while (filled < total_len) {
    const ssize_t rc =
        ::getrandom(dst + filled, total_len - filled, GRND_NONBLOCK);
    if (rc > 0) {
      filled += static_cast<std::size_t>(rc);
      continue;
    }
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    // Fall back to /dev/urandom on EAGAIN / ENOSYS / EPERM or short entropy
    break;
  }

  if (filled == total_len) [[likely]] {
    return Status::Ok();
  }

  AETHER_ASSIGN_OR_RETURN(const int urandom_fd, GetOrOpenUrandomFd());
  while (filled < total_len) {
    const ssize_t rc = ::read(urandom_fd, dst + filled, total_len - filled);
    if (rc > 0) {
      filled += static_cast<std::size_t>(rc);
      continue;
    }
    if (rc < 0 && errno == EINTR) {
      continue;
    }
    if (rc == 0) {
      return Status::IoError("Unexpected EOF while reading /dev/urandom");
    }
    return Status::FromErrno(errno, "read", "/dev/urandom");
  }

  return Status::Ok();
}

}  // namespace

Result<Uuid> Uuid::Parse(std::string_view text) noexcept {
  if (text.size() == kBracedStringLength) {
    if (text.front() != '{' || text.back() != '}') [[unlikely]] {
      return Status::InvalidArgument(
          "38-character UUID string must be enclosed in '{...}' braces");
    }
    text.remove_prefix(1U);
    text.remove_suffix(1U);
  } else if (text.size() != kStringLength) [[unlikely]] {
    return Status::InvalidArgument(
        "UUID string must be exactly 36 characters (8-4-4-4-12)");
  }

  if (text[8] != '-' || text[13] != '-' || text[18] != '-' ||
      text[23] != '-') [[unlikely]] {
    return Status::InvalidArgument(
        "Malformed UUID hyphen placement (expected 8-4-4-4-12)");
  }

  std::array<uint8_t, kByteLength> decoded{};
  uint8_t invalid_acc = 0U;

  for (std::size_t i = 0U; i < kByteLength; ++i) {
    const std::size_t idx = kUuidHexOffsets[i];
    const uint8_t hi = kHexNibble[static_cast<unsigned char>(text[idx])];
    const uint8_t lo = kHexNibble[static_cast<unsigned char>(text[idx + 1U])];
    invalid_acc |= (hi | lo);
    decoded[i] = static_cast<uint8_t>((hi << 4U) | lo);
  }

  if ((invalid_acc & 0xF0U) != 0U) [[unlikely]] {
    return Status::InvalidArgument(
        "Invalid hexadecimal digit in UUID string");
  }

  return Uuid(decoded);
}

Result<Uuid> Uuid::ParseSqlLiteral(std::string_view text) noexcept {
  while (!text.empty() && IsAsciiWhitespace(text.front())) {
    text.remove_prefix(1U);
  }
  while (!text.empty() && IsAsciiWhitespace(text.back())) {
    text.remove_suffix(1U);
  }
  return Parse(text);
}

void Uuid::FormatTo(char out[36]) const noexcept {
  for (std::size_t i = 0U; i < kByteLength; ++i) {
    const std::size_t dst_idx = kUuidHexOffsets[i];
    const std::size_t pair_idx = static_cast<std::size_t>(bytes_[i]) * 2U;
    std::memcpy(out + dst_idx, kByteHexPairs.data() + pair_idx, 2U);
  }
  out[8] = '-';
  out[13] = '-';
  out[18] = '-';
  out[23] = '-';
}

std::string Uuid::ToString() const {
  std::string out(kStringLength, '\0');
  FormatTo(out.data());
  return out;
}

Result<Uuid> Uuid::GenerateSystemV4() noexcept {
  std::array<uint8_t, kByteLength> raw{};
  AETHER_RETURN_IF_ERROR(FillSystemRandomBytes(raw.data(), raw.size()));
  raw[6] = static_cast<uint8_t>((raw[6] & 0x0FU) | 0x40U);
  raw[8] = static_cast<uint8_t>((raw[8] & 0x3FU) | 0x80U);
  return Uuid(raw);
}

std::ostream& operator<<(std::ostream& os, const Uuid& uuid) {
  char buf[Uuid::kStringLength];
  uuid.FormatTo(buf);
  return os.write(buf, static_cast<std::streamsize>(Uuid::kStringLength));
}

}  // namespace aether::common
