#include <burrow/crypto/crypto.hpp>
#include <burrow/crypto/error.hpp>

namespace Burrow::Crypto {

    Result<void> init() noexcept {
        if (sodium_init() != 0)
            return fail(Error::InitFailed);
        return {};
    }

    Result<Bytes> decodeHex(std::string_view hex, size_t length) noexcept {
        if (hex.size() != length * 2)
            return fail(Error::InvalidHexLength);

        Bytes buffer(length);
        size_t decodedSize = 0;

        if (sodium_hex2bin(buffer.data(), buffer.size(), hex.data(), hex.size(),nullptr, &decodedSize, nullptr) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::HexDecodeFailed);
        }
        if (decodedSize != length) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::InvalidDecodedSize);
        }
        return buffer;
    }

    Result<EKeyPair> generateEphermalKeyPair() noexcept {
        EKeyPair e{};
        if (crypto_kx_keypair(e.e_pk.data(), e.e_sk.data()) != 0)
            return fail(Error::KeypairFailed);
        return e;
    }

    void addRandomBytes(void* const buf, const size_t size) noexcept {
        randombytes_buf(buf, size);
    }

    void clearBuffer(void* const buf, const size_t size) noexcept {
        sodium_memzero(buf, size);
    }

    Result<void> cryptoBoxOpenEasy(std::span<const Byte> ciphertext, const Nonce& nonce,const PK& publicKey, const SK& secretKey,std::span<Byte> plaintext) noexcept {
        if (ciphertext.size() < MAC_LEN)
            return fail(Error::InvalidCiphertextLength);

        if (plaintext.size() < ciphertext.size() - MAC_LEN)
            return fail(Error::InvalidPlaintext);

        if (crypto_box_open_easy(plaintext.data(), ciphertext.data(), ciphertext.size(),nonce.data(), publicKey.data(), secretKey.data()) != 0) {
            clearBuffer(plaintext.data(), plaintext.size());
            return fail(Error::DecryptionFailed);
        }
        return {};
    }

    Result<void> cryptoBoxEasy(std::span<const Byte> plaintext, const Nonce& nonce, const PK& publicKey,const SK& secretKey, std::span<Byte> ciphertext) noexcept {
        if (ciphertext.size() < plaintext.size() + MAC_LEN)
            return fail(Error::InvalidCiphertextLength);

        if (crypto_box_easy(ciphertext.data(), plaintext.data(), plaintext.size(),nonce.data(), publicKey.data(), secretKey.data()) != 0) {
            clearBuffer(ciphertext.data(), ciphertext.size());
            return fail(Error::BoxEncryptFailed);
        }
        return {};
    }

    // https://doc.libsodium.org/public-key_cryptography/authenticated_encryption
    Result<Bytes> cryptoBoxEasy(std::span<const Byte> plaintext, const Nonce& nonce, const PK& publicKey, const SK& secretKey) noexcept {
        Bytes ciphertext(plaintext.size() + MAC_LEN);
        if (crypto_box_easy(ciphertext.data(), plaintext.data(), plaintext.size(),nonce.data(), publicKey.data(), secretKey.data()) != 0) {
            clearBuffer(ciphertext.data(), ciphertext.size());
            return fail(Error::BoxEncryptFailed);
        }
        return ciphertext;
    }

    Result<Bytes> cryptoBoxOpenEasy(std::span<const Byte> ciphertext, const Nonce& nonce, const PK& publicKey, const SK& secretKey) noexcept {
        if (ciphertext.size() < MAC_LEN) // must at least contain the MAC
            return fail(Error::InvalidCiphertextLength);

        Bytes plaintext(ciphertext.size() - MAC_LEN);
        if (crypto_box_open_easy(plaintext.data(), ciphertext.data(), ciphertext.size(),nonce.data(), publicKey.data(), secretKey.data()) != 0) {
            clearBuffer(plaintext.data(), plaintext.size());
            return fail(Error::DecryptionFailed);
        }
        return plaintext;
    }

    Result<SessionKeys> deriveClientSessionKeys(const EKeyPair& clientKeyPair, const EPK& serverPublicKey) noexcept {
        SessionKeys keys{};
        if (crypto_kx_client_session_keys(keys.rx.data(), keys.tx.data(), clientKeyPair.e_pk.data(), clientKeyPair.e_sk.data(), serverPublicKey.data()) != 0)
            return fail(Error::KeyDerivationFailed);
        return keys;
    }

    Result<SessionKeys> deriveServerSessionKeys(const EKeyPair& serverKeyPair, const EPK& clientPublicKey) noexcept {
        SessionKeys keys{};
        if (crypto_kx_server_session_keys(keys.rx.data(), keys.tx.data(), serverKeyPair.e_pk.data(), serverKeyPair.e_sk.data(), clientPublicKey.data()) != 0)
            return fail(Error::KeyDerivationFailed);
        return keys;
    }

    Result<size_t> sealPacket(const SessionKey& txKey, std::span<Byte> buffer, size_t plaintextLen, std::span<const Byte> ad, const Nonce& nonce) noexcept {
        if (buffer.size() < plaintextLen + crypto_aead_xchacha20poly1305_ietf_ABYTES)
            return fail(Error::InvalidPlaintext);

        unsigned long long ciphertextLen = 0;
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                buffer.data(), &ciphertextLen,
                buffer.data(), plaintextLen,
                ad.data(), ad.size(),
                nullptr, nonce.data(), txKey.data()
            ) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::EncryptionFailed);
        }
        return static_cast<size_t>(ciphertextLen);
    }

    Result<size_t> openPacket(const SessionKey& rxKey, std::span<Byte> buffer, std::span<const Byte> ad, const Nonce& nonce) noexcept {
        if (buffer.size() < crypto_aead_xchacha20poly1305_ietf_ABYTES)
            return fail(Error::InvalidCiphertextLength);

        unsigned long long plaintextLen = 0;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                buffer.data(), &plaintextLen,
                nullptr,
                buffer.data(), buffer.size(),
                ad.data(), ad.size(),
                nonce.data(), rxKey.data()
            ) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }
        return static_cast<size_t>(plaintextLen);
    }

} // namespace Burrow::Crypto