#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/protocol/data.hpp>

#include <algorithm>
#include <cstddef>

namespace Burrow {

    inline constexpr std::size_t kBufferSize  = 1500;
    inline constexpr std::size_t kRingEntries = 256;  

    // data packet header: type + session id + counter.
    inline constexpr std::size_t kDataHeaderSize = Protocol::Data::BODY_SIZE;

    // Biggest and smallest authentication tag over all ciphers.
    inline constexpr std::size_t kMaxTagSize = std::max({Crypto::XCHACHA20_TAG_LEN, Crypto::CHACHA20_TAG_LEN, Crypto::AES256GCM_TAG_LEN, Crypto::AEGIS256_TAG_LEN});
    inline constexpr std::size_t kMinTagSize = std::min({Crypto::XCHACHA20_TAG_LEN, Crypto::CHACHA20_TAG_LEN,Crypto::AES256GCM_TAG_LEN, Crypto::AEGIS256_TAG_LEN});

    // largest IP packet that still fits in one buffer after the header and the biggest tag are added.
    inline constexpr std::size_t kMaxMtu = kBufferSize - kDataHeaderSize - kMaxTagSize;

    // smallest valid Data packet: header + smallest tag (a keep-alive has no payload).
    inline constexpr std::size_t kMinDataPacketSize = kDataHeaderSize + kMinTagSize;

    static_assert(kMaxMtu >= 576, "buffer too small for the minimum IPv4 MTU");

} // namespace Burrow