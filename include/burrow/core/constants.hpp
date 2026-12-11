#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/protocol/data.hpp>

#include <algorithm>
#include <cstddef>

namespace Burrow {

    // Buffers

    // Size of every I/O buffer (one Context). One packet = one buffer.
    inline constexpr std::size_t kBufferSize  = 1500;

    // Number of Contexts in the pool, and io_uring queue depth.
    inline constexpr std::size_t kRingEntries = 256;

    // Header = type (1) + session id (4) + counter (8) = 13 bytes.
    // It is sent in clear but authenticated (used as AEAD associated data).
    inline constexpr std::size_t kDataHeaderSize = Protocol::Data::BODY_SIZE;

    // Largest authentication tag over all ciphers (AEGIS-256 = 32 bytes).
    // The other three ciphers use 16 bytes.
    inline constexpr std::size_t kMaxTagSize = std::max({Crypto::XCHACHA20_TAG_LEN, Crypto::CHACHA20_TAG_LEN,Crypto::AES256GCM_TAG_LEN, Crypto::AEGIS256_TAG_LEN});

    // Smallest tag over all ciphers (16 bytes).
    inline constexpr std::size_t kMinTagSize = std::min({Crypto::XCHACHA20_TAG_LEN, Crypto::CHACHA20_TAG_LEN,Crypto::AES256GCM_TAG_LEN, Crypto::AEGIS256_TAG_LEN});

    // Smallest valid Data packet: header + smallest tag.
    // A packet with an empty payload is exactly this size.
    // Anything shorter is rejected before any crypto is spent.
    inline constexpr std::size_t kMinDataPacketSize = kDataHeaderSize + kMinTagSize;

    // MTU limits (the MTU is the TUN device's: the size of the INNER IP packet)

    // HARD limit: 1500 - 13 - 32 = 1455.
    // The largest inner IP packet that still fits in one buffer once the
    // header is added in front and the largest tag behind it.
    // A TUN MTU above this lets the kernel hand us packets we cannot encrypt
    // in place, so the config loader must reject it.
    inline constexpr std::size_t kMaxMtu = kBufferSize - kDataHeaderSize - kMaxTagSize;

    // Smallest MTU an IPv4 host must support.
    inline constexpr std::size_t kMinMtu = 576;




} // namespace Burrow