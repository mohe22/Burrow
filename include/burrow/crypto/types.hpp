#pragma once

#include <burrow/core/bytes.hpp>
#include <burrow/core/result.hpp>

#include <sodium.h>

namespace Burrow::Crypto {
    // Sizes from libsodium.
    
    // public key, 32
    constexpr size_t PK_LEN = crypto_box_PUBLICKEYBYTES;
    constexpr size_t SK_LEN = crypto_box_SECRETKEYBYTES;// secret key, 32
    constexpr size_t NONCE_LEN = crypto_box_NONCEBYTES;// crypto_box nonce, 24
    constexpr size_t MAC_LEN = crypto_box_MACBYTES;  // auth tag, 16
    constexpr size_t KEY_LEN = crypto_kx_SESSIONKEYBYTES;   // one session key, 32

    using PK = std::array<Byte, PK_LEN>;
    using SK = std::array<Byte, SK_LEN>;
    using EPK = PK; // ephemeral public key
    using ESK = SK; // ephemeral secret key (wipe after use)
    using Nonce = std::array<Byte, NONCE_LEN>;
    using SessionKey = std::array<Byte, KEY_LEN>;

    struct EKeyPair {
        EPK e_pk; // sent to the peer
        ESK e_sk; // never sent, wipe after deriving keys
    };

    // One key per direction. client.tx == server.rx and client.rx == server.tx.
    struct SessionKeys {
        SessionKey rx{};  // decrypts incoming traffic
        SessionKey tx{}; // encrypts outgoing traffic
        SessionKeys() = default;
        SessionKeys(const SessionKeys&) = default;
        SessionKeys& operator=(const SessionKeys&) = default;
    };

} // namespace Burrow::Crypto