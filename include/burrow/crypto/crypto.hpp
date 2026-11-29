#pragma once

#include <burrow/core/bytes.hpp>
#include <burrow/core/result.hpp>
#include <burrow/crypto/error.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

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
        ~SessionKeys() {
            sodium_memzero(rx.data(), rx.size());
            sodium_memzero(tx.data(), tx.size());
        }
    };

    // Call once at startup, before anything else here.
    [[nodiscard]] Result<void> init() noexcept;

    // Decodes a hex string into exactly `length` bytes. No file access.
    [[nodiscard]] Result<Bytes> decodeHex(std::string_view hex, size_t length) noexcept;

    // Fresh ephemeral key pair for one handshake.
    [[nodiscard]] Result<EKeyPair> generateEphermalKeyPair() noexcept;

    void addRandomBytes(void* buf, size_t size) noexcept;   // secure random bytes
    void clearBuffer(void* buf, size_t size) noexcept;      // secure wipe

    // Nonce for data packets: the counter in the first 8 bytes, the rest zero.
    inline Nonce makeNonce(uint64_t counter) noexcept {
        Nonce n{};
        std::memcpy(n.data(), &counter, sizeof(counter));
        return n;
    }

    //  crypto_box (handshake, static keys) 
    // Output layout: [ tag 16 ][ ciphertext n ]. The nonce must be unique per key pair.
    // pk = the OTHER side's public key, sk = your own secret key.

    // Encrypts into `ciphertext` (size >= plaintext.size() + MAC_LEN).
    [[nodiscard]] Result<void> cryptoBoxEasy(
        ConstByteSpan plaintext, const Nonce& nonce,
        const PK& pk, const SK& sk, ByteSpan ciphertext) noexcept;

    // Verifies, then decrypts into `plaintext` (size >= ciphertext.size() - MAC_LEN).
    // Any failure is reported as DecryptionFailed, on purpose.
    [[nodiscard]] Result<void> cryptoBoxOpenEasy(
        ConstByteSpan ciphertext, const Nonce& nonce,
        const PK& pk, const SK& sk, ByteSpan plaintext) noexcept;

    // Allocating versions.
    [[nodiscard]] Result<Bytes> cryptoBoxEasy(ConstByteSpan plain, const Nonce& nonce,const PK& pk, const SK& sk) noexcept;
    [[nodiscard]] Result<Bytes> cryptoBoxOpenEasy(ConstByteSpan box, const Nonce& nonce,const PK& pk, const SK& sk) noexcept;

    //  session keys (crypto_kx, ephemeral keys) 
    // Argument order: own key pair, then the OTHER side's ephemeral public key.
    // Wipe e_sk after a successful call.
    [[nodiscard]] Result<SessionKeys> deriveClientSessionKeys(const EKeyPair&, const EPK& serverEpk) noexcept;
    [[nodiscard]] Result<SessionKeys> deriveServerSessionKeys(const EKeyPair&, const EPK& clientEpk) noexcept;

    //  data packets (XChaCha20-Poly1305, session keys) 

    // Encrypts buffer[0 .. plaintextLen) in place and appends the tag.
    // buffer.size() >= plaintextLen + 16. `ad` (the header) is authenticated, not encrypted.
    // Returns the total length (plaintextLen + 16). The nonce must never repeat per key.
    // On EncryptionFailed the whole buffer is wiped.
    [[nodiscard]] Result<size_t> sealPacket(
        const SessionKey& txKey, ByteSpan buffer,
        size_t plaintextLen, ConstByteSpan ad,const Nonce& nonce) noexcept;

    // buffer = ciphertext + tag (NOT the header). Verifies first, then decrypts in place.
    // Returns the plaintext length, which can be 0 (keep-alive). On failure the buffer is wiped.
    // After success, the caller must still run the replay check on the counter.
    [[nodiscard]] Result<size_t> openPacket(const SessionKey& rxKey, ByteSpan buffer,ConstByteSpan ad, const Nonce& nonce) noexcept;

} // namespace Burrow::Crypto