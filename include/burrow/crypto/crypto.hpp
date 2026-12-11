
#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/crypto/error.hpp>
#include <burrow/protocol/packet-type.hpp>
namespace Burrow::Crypto {

    // Call once at startup, before using any cryptographic functions.
    [[nodiscard]] Result<void> init() noexcept;

    // Decode a hex string into exactly `length` bytes. No file access.
    [[nodiscard]] Result<Bytes> decodeHex(std::string_view hex, std::size_t length) noexcept;

    // Generate a fresh ephemeral key pair for one handshake.
    [[nodiscard]] Result<EKeyPair> generateEphemeralKeyPair() noexcept;

    void addRandomBytes(void* buf, std::size_t size) noexcept; // Generate cryptographically secure random bytes.
    void clearBuffer(void* buf, std::size_t size) noexcept;    // Securely wipe sensitive memory.

    // Construct a nonce from a counter using big-endian byte order.
    // Remaining nonce bytes are initialized to zero.
    template<typename Nonce>
    inline Nonce makeNonce(std::uint64_t counter) noexcept {
        static_assert(sizeof(Nonce) >= sizeof(counter),
                      "Nonce must be at least 8 bytes");

        Nonce nonce{};

        for (std::size_t i = 0; i < sizeof(counter); ++i)
            nonce[i] = static_cast<Byte>(counter >> ((7 - i) * 8));

        return nonce;
    }
    inline void clearKeys(AnySessionKeys& keys) noexcept {
        std::visit([](auto& k) noexcept {
            clearBuffer(k.rx.data(), k.rx.size());
            clearBuffer(k.tx.data(), k.tx.size());
        }, keys);
    }

    // crypto_box (handshake, public-key encryption).
    // Output layout: [ authentication tag 16 ][ ciphertext ].
    // pk = peer's public key; sk = your own secret key.
    // The nonce must be unique for each key pair.

    // Encrypt buffer[0 .. plaintextLen) in place.
    // buffer.size() >= plaintextLen + crypto_box_MACBYTES.
    [[nodiscard]] Result<std::size_t> cryptoBoxEasyInPlace(ByteSpan buffer,std::size_t plaintextLen,const BoxNonce& nonce,const PK& pk,const SK& sk) noexcept;

    // Verify and decrypt ciphertext in place.
    // Returns plaintext length.
    // On authentication failure, wipes the buffer.
    [[nodiscard]] Result<std::size_t> cryptoBoxOpenEasyInPlace(ByteSpan buffer,const BoxNonce& nonce,const PK& pk,const SK& sk) noexcept;

    // same layout and rules as cryptoBoxEasyInPlace, but with the precomputed key.
    // buffer.size() >= plaintextLen + BOX_MAC_LEN. Returns plaintextLen + BOX_MAC_LEN.
    // on authentication failure the buffer is wiped.
    [[nodiscard]] Result<std::size_t> cryptoBoxEasyInPlaceAfterPrecomupted(ByteSpan buffer, std::size_t plaintextLen, const BoxNonce& nonce, const BoxSharedKey& key) noexcept;

    // verifies and decrypts in place. Returns the plaintext length.
    // on authentication failure the buffer is wiped.
    [[nodiscard]] Result<std::size_t> cryptoBoxOpenEasyInPlaceAfterPrecomupted(ByteSpan buffer, const BoxNonce& nonce, const BoxSharedKey& key) noexcept;

    // Expensive (one X25519). Call once per peer at startup.
    // pk = peer's public key, sk = your own secret key.
    // Errors: KeyDerivationFailed (low-order / invalid public key).
    [[nodiscard]] Result<BoxSharedKey> boxPrecompute(const PK& pk, const SK& sk) noexcept;



    // crypto_kx (ephemeral key exchange).
    // Argument order: own ephemeral key pair, then the peer's ephemeral public key.
    // Client tx == server rx; client rx == server tx.

    template<AEADKey Key>
    [[nodiscard]] Result<SessionKeys<Key>> deriveClientSessionKeys(const EKeyPair& own,const EPK& serverEpk) noexcept {
        static_assert(sizeof(Key) == crypto_kx_SESSIONKEYBYTES);

        SessionKeys<Key> keys{};

        if (crypto_kx_client_session_keys(
            keys.rx.data(),
            keys.tx.data(),
            own.e_pk.data(),
            own.e_sk.data(),
            serverEpk.data()
        ) != 0) {
            return fail(Error::KeyDerivationFailed);
        }

        return keys;
    }


    template<AEADKey Key>
    [[nodiscard]] Result<SessionKeys<Key>> deriveServerSessionKeys(const EKeyPair& own,const EPK& clientEpk) noexcept {
        static_assert(sizeof(Key) == crypto_kx_SESSIONKEYBYTES);

        SessionKeys<Key> keys{};

        if (crypto_kx_server_session_keys(
            keys.rx.data(),
            keys.tx.data(),
            own.e_pk.data(),
            own.e_sk.data(),
            clientEpk.data()
        ) != 0) {
            return fail(Error::KeyDerivationFailed);
        }

        return keys;
    }

    Result<AnySessionKeys> deriveServerKeys(Protocol::CipherSuite c, const EKeyPair& own, const EPK& peer) noexcept;
    Result<AnySessionKeys> deriveClientKeys(Protocol::CipherSuite c, const EKeyPair& own, const EPK& peer) noexcept;
    // XChaCha20-Poly1305 packet encryption/decryption.
    // AD (packet header) is authenticated but not encrypted.
    // Nonces must never repeat under the same key.

    // Encrypt buffer[0 .. plaintextLen) in place.
    // Appends the authentication tag to the ciphertext.
    // buffer.size() >= plaintextLen + XCHACHA20_TAG_LE
    // Returns ciphertext length including the authentication tag.
    // On encryption failure wipes the buffer.

    [[nodiscard]] Result<std::size_t> encryptXChaCha20(const XChaCha20Key& txKey,ByteSpan buffer,std::size_t plaintextLen,ConstByteSpan ad,const XChaCha20Nonce& nonce) noexcept;

    // Verify and decrypt ciphertext + tag in place.
    // Returns plaintext length (zero is valid for keep-alive packets).
    // On authentication failure wipes the buffer.
    // Caller must perform replay protection after successful authentication.

    [[nodiscard]] Result<std::size_t> decryptXChaCha20(const XChaCha20Key& rxKey,ByteSpan buffer,ConstByteSpan ad,const XChaCha20Nonce& nonce) noexcept;

    // ChaCha20-Poly1305-IETF packet encrypt/decrypt
    [[nodiscard]] Result<std::size_t> encryptChacha20IETF(const ChaCha20Key& txKey,ByteSpan buffer,std::size_t pLength, ConstByteSpan ad, const ChaCha20Nonce& nonce ) noexcept;
    [[nodiscard]] Result<std::size_t> decryptChacha20IETF(const ChaCha20Key& rxKey,ByteSpan buffer, ConstByteSpan ad, const ChaCha20Nonce& nonce ) noexcept;
    
    
    // AES-256-GCM packet encryption/decryption.
    // Requires AES hardware acceleration.

    // Encrypt buffer[0 .. plaintextLen) in place.
    // Appends the 16-byte authentication tag.
    // buffer.size() >= plaintextLen + AES256GCM_TAG_LEN.
    // Returns ciphertext length includig authentication tag.

    [[nodiscard]] Result<std::size_t> encryptAES256GCM(const AES256GCMKey& txKey,ByteSpan buffer,std::size_t plaintextLen,ConstByteSpan ad,const AES256GCMNonce& nonce) noexcept;

    // Verify and decrypt ciphertext + tag in place.
    // Returns plaintext length.
    // On authentication failurewipes the buffer.

    [[nodiscard]] Result<std::size_t> decryptAES256GCM(const AES256GCMKey& rxKey,ByteSpan buffer,ConstByteSpan ad,const AES256GCMNonce& nonce) noexcept;

    // Check whether AES-256-GCM is supported by the CPU.
    [[nodiscard]] bool isAES256Available() noexcept;
    
    
    // AEGIS-256 packet encryption/decryption.
    // Supports AAD and in-place operation.

    // Encrypt buffer[0 .. plaintextLen) in place.
    // Appends the 32-byte authentication tag
    // buffer.size() >= plaintextLen + AEGIS256_TAG_LEN.
    // Returns ciphertext length including authentication tag.

    [[nodiscard]] Result<std::size_t> encryptAEGIS256(const AEGIS256Key& txKey,ByteSpan buffer,std::size_t plaintextLen,ConstByteSpan ad,const AEGIS256Nonce& nonce) noexcept;

    // Verify and decrypt ciphertext + tag in place.
    // Returns plaintext length.
    // On authentication failure, wipes the buffer.

    [[nodiscard]] Result<std::size_t> decryptAEGIS256(const AEGIS256Key& rxKey,ByteSpan buffer,ConstByteSpan ad,const AEGIS256Nonce& nonce) noexcept;

} // namespace Burrow::Crypto
