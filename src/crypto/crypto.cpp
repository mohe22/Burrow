
#include <burrow/crypto/crypto.hpp>

namespace Burrow::Crypto {
    namespace {
        enum class Role { Client, Server };

        template <AEADKey Key, typename Keys>
        Result<AnySessionKeys> deriveFor(Role role, const EKeyPair& own, const EPK& peerEpk) noexcept {
            auto derived = role == Role::Client ? deriveClientSessionKeys<Key>(own, peerEpk) : deriveServerSessionKeys<Key>(own, peerEpk);
            if (!derived)
                return fail(derived.error());

            Result<AnySessionKeys> result{std::in_place, std::in_place_type<Keys>, *derived};
            clearBuffer(derived->rx.data(), derived->rx.size());  
            clearBuffer(derived->tx.data(), derived->tx.size());
            return result;
        }

        Result<AnySessionKeys> deriveKeys(Role role, Protocol::CipherSuite cipher, const EKeyPair& own, const EPK& peerEpk) noexcept {
            switch (cipher) {
                case Protocol::CipherSuite::AEGIS256:  return deriveFor<AEGIS256Key,AEGIS256SessionKeys>(role, own, peerEpk);
                case Protocol::CipherSuite::XChaCha20Poly1305: return deriveFor<XChaCha20Key,XChaCha20SessionKeys>(role, own, peerEpk);
                case Protocol::CipherSuite::ChaCha20Poly1305:return deriveFor<ChaCha20Key,ChaCha20SessionKeys>(role, own, peerEpk);
                case Protocol::CipherSuite::AES256GCM: return deriveFor<AES256GCMKey,AES256GCMSessionKeys>(role, own, peerEpk);
            }
            return fail(Error::KeyDerivationFailed);
        }
    }


    Result<AnySessionKeys> deriveServerKeys(Protocol::CipherSuite c, const EKeyPair& own, const EPK& peer) noexcept {
        return deriveKeys(Role::Server, c, own, peer);
    }
    Result<AnySessionKeys> deriveClientKeys(Protocol::CipherSuite c, const EKeyPair& own, const EPK& peer) noexcept {
        return deriveKeys(Role::Client, c, own, peer);
    }

    Result<void> init() noexcept {
        if (sodium_init() < 0)
            return fail(Error::InitFailed);

        return {};
    }

    Result<Bytes> decodeHex(std::string_view hex, std::size_t length) noexcept {
        if (hex.size() != length * 2)
            return fail(Error::InvalidHexLength);

        Bytes buffer(length);
        std::size_t decodedSize = 0;

        if (sodium_hex2bin(buffer.data(), buffer.size(),hex.data(), hex.size(),nullptr, &decodedSize, nullptr) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::HexDecodeFailed);
        }

        if (decodedSize != length) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::InvalidDecodedSize);
        }

        return buffer;
    }

    Result<EKeyPair> generateEphemeralKeyPair() noexcept {
        EKeyPair e{};

        if (crypto_kx_keypair(e.e_pk.data(), e.e_sk.data()) != 0)
            return fail(Error::KeypairFailed);

        return e;
    }

    void addRandomBytes(void* buf, std::size_t size) noexcept {
        randombytes_buf(buf, size);
    }

    void clearBuffer(void* buf, std::size_t size) noexcept {
        sodium_memzero(buf, size);
    }
   

    // crypto_box

   Result<std::size_t> cryptoBoxEasyInPlace(ByteSpan buffer,std::size_t plaintextLen,const BoxNonce& nonce,const PK& pk,const SK& sk) noexcept {
        if (plaintextLen > buffer.size() ||buffer.size() - plaintextLen < BOX_MAC_LEN) {
            return fail(Error::InvalidCiphertextLength);
        }

        if (crypto_box_easy(buffer.data(),buffer.data(),plaintextLen,nonce.data(),pk.data(),sk.data()) != 0) {

            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::BoxEncryptFailed);
        }

        return plaintextLen + BOX_MAC_LEN;
    }


    Result<std::size_t> cryptoBoxOpenEasyInPlace(ByteSpan buffer,const BoxNonce& nonce,const PK& pk,const SK& sk) noexcept {
        if (buffer.size() < BOX_MAC_LEN)
            return fail(Error::InvalidCiphertextLength);

        const std::size_t ciphertextLen = buffer.size();

        if (crypto_box_open_easy(buffer.data(),buffer.data(),ciphertextLen,nonce.data(),pk.data(),sk.data()) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }

        return ciphertextLen - BOX_MAC_LEN;
    }

    Result<BoxSharedKey> boxPrecompute(const PK& pk, const SK& sk) noexcept {
        BoxSharedKey key{};
        if (crypto_box_beforenm(key.data(), pk.data(), sk.data()) != 0) {
            clearBuffer(key.data(), key.size());
            return fail(Error::KeyDerivationFailed);
        }
        return key;
    }
  

    Result<std::size_t> cryptoBoxEasyInPlaceAfterPrecomupted(ByteSpan buffer, std::size_t plaintextLen, const BoxNonce& nonce, const BoxSharedKey& key) noexcept {
        if (plaintextLen > buffer.size() || buffer.size() - plaintextLen < BOX_MAC_LEN)
            return fail(Error::InvalidCiphertextLength);

        if (crypto_box_easy_afternm(buffer.data(), buffer.data(), plaintextLen,nonce.data(), key.data()) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::BoxEncryptFailed);
        }
        return plaintextLen + BOX_MAC_LEN;
    }

    Result<std::size_t> cryptoBoxOpenEasyInPlaceAfterPrecomupted(ByteSpan buffer, const BoxNonce& nonce, const BoxSharedKey& key) noexcept {
        if (buffer.size() < BOX_MAC_LEN)
            return fail(Error::InvalidCiphertextLength);

        const std::size_t ciphertextLen = buffer.size();
        if (crypto_box_open_easy_afternm(buffer.data(), buffer.data(), ciphertextLen,nonce.data(), key.data()) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }
        return ciphertextLen - BOX_MAC_LEN;
    }


    Result<std::size_t> encryptXChaCha20(const XChaCha20Key& txKey,ByteSpan buffer,std::size_t plaintextLen,ConstByteSpan ad,const XChaCha20Nonce& nonce) noexcept {

        if (plaintextLen > buffer.size() ||  buffer.size() - plaintextLen < XCHACHA20_TAG_LEN) {
            return fail(Error::InvalidPlaintext);
        }

        unsigned long long ciphertextLen = 0;

        if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                buffer.data(),
                &ciphertextLen,
                buffer.data(),
                plaintextLen,
                ad.data(),
                ad.size(),
                nullptr,
                nonce.data(),
                txKey.data()) != 0) {

            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::EncryptionFailed);
        }

        return static_cast<std::size_t>(ciphertextLen);
    }

    Result<std::size_t> decryptXChaCha20(const XChaCha20Key& rxKey,ByteSpan buffer,ConstByteSpan ad,const XChaCha20Nonce& nonce) noexcept {
        if (buffer.size() < XCHACHA20_TAG_LEN)
            return fail(Error::InvalidCiphertextLength);
        unsigned long long plaintextLen = 0;
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                buffer.data(),
                &plaintextLen,
                nullptr,
                buffer.data(),
                buffer.size(),
                ad.data(),
                ad.size(),
                nonce.data(),
                rxKey.data()) != 0) {

            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }

        return static_cast<std::size_t>(plaintextLen);
    }

    Result<std::size_t> encryptChacha20IETF(const ChaCha20Key& txKey,ByteSpan buffer,std::size_t pLength, ConstByteSpan ad, const ChaCha20Nonce& nonce ) noexcept {
        if (pLength > buffer.size() ||buffer.size() - pLength < CHACHA20_TAG_LEN)
            return fail(Error::InvalidPlaintext);
        unsigned long long plaintextLen = 0;
        if(crypto_aead_chacha20poly1305_ietf_encrypt(
            buffer.data(), // output buffer
            &plaintextLen, // output result
            buffer.data(), // plainText
            pLength, // size plainText
            ad.data(),
            ad.size(),
            nullptr,
            nonce.data(),
            txKey.data()
        )!=0){
            clearBuffer(buffer.data(),buffer.size());
            return fail(Error::DecryptionFailed);
        }
        return static_cast<std::size_t>(plaintextLen);
    }
    Result<std::size_t> decryptChacha20IETF(const ChaCha20Key& rxKey,ByteSpan buffer, ConstByteSpan ad, const ChaCha20Nonce& nonce ) noexcept{
        if (buffer.size() < CHACHA20_TAG_LEN)
            return fail(Error::InvalidCiphertextLength);
        unsigned long long plaintextLen = 0;

        if (crypto_aead_chacha20poly1305_ietf_decrypt(
            buffer.data(), // plaintext output (in-place)
            &plaintextLen,
            nullptr,
            buffer.data(), // ciphertext input
            buffer.size(),
            ad.data(),
            ad.size(),
            nonce.data(),
            rxKey.data()
        ) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }
    
        return static_cast<std::size_t>(plaintextLen);

    }
  

    // AES-256-GCM

    Result<std::size_t> encryptAES256GCM(const AES256GCMKey& txKey,ByteSpan buffer,std::size_t plaintextLen,ConstByteSpan ad,const AES256GCMNonce& nonce) noexcept {
        if (plaintextLen > buffer.size() || buffer.size() - plaintextLen < AES256GCM_TAG_LEN) {
            return fail(Error::InvalidPlaintext);
        }

        unsigned long long ciphertextLen = 0;

        if (crypto_aead_aes256gcm_encrypt(
            buffer.data(),
            &ciphertextLen,
            buffer.data(),
            plaintextLen,
            ad.data(),
            ad.size(),
            nullptr,
            nonce.data(),
            txKey.data()
        ) != 0) {

            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::EncryptionFailed);
        }

        return static_cast<std::size_t>(ciphertextLen);
    }


    Result<std::size_t> decryptAES256GCM(const AES256GCMKey& rxKey,ByteSpan buffer,ConstByteSpan ad,const AES256GCMNonce& nonce) noexcept {
        if (buffer.size() < AES256GCM_TAG_LEN)
            return fail(Error::InvalidCiphertextLength);
        unsigned long long plaintextLen = 0;
        if (crypto_aead_aes256gcm_decrypt(
            buffer.data(),
            &plaintextLen,
            nullptr,
            buffer.data(),
            buffer.size(),
            ad.data(),
            ad.size(),
            nonce.data(),
            rxKey.data()
        ) != 0) {
            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }

        return static_cast<std::size_t>(plaintextLen);
    }


    bool isAES256Available() noexcept {
        return crypto_aead_aes256gcm_is_available() == 1;
    };

    Result<std::size_t> encryptAEGIS256(const AEGIS256Key& txKey,ByteSpan buffer,std::size_t plaintextLen,ConstByteSpan ad,const AEGIS256Nonce& nonce) noexcept {
        if (plaintextLen > buffer.size() ||
            buffer.size() - plaintextLen < AEGIS256_TAG_LEN) {
            return fail(Error::InvalidPlaintext);
        }

        unsigned long long ciphertextLen = 0;

        if (crypto_aead_aegis256_encrypt(
            buffer.data(),
            &ciphertextLen,
            buffer.data(),
            plaintextLen,
            ad.data(),
            ad.size(),
            nullptr,
            nonce.data(),
            txKey.data()
        ) != 0) {

            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::EncryptionFailed);
        }

        return static_cast<std::size_t>(ciphertextLen);
    }


    Result<std::size_t> decryptAEGIS256(const AEGIS256Key& rxKey,ByteSpan buffer,ConstByteSpan ad,const AEGIS256Nonce& nonce) noexcept {
        if (buffer.size() < AEGIS256_TAG_LEN)
            return fail(Error::InvalidCiphertextLength);

        unsigned long long plaintextLen = 0;

        if (crypto_aead_aegis256_decrypt(
            buffer.data(),
            &plaintextLen,
            nullptr,
            buffer.data(),
            buffer.size(),
            ad.data(),
            ad.size(),
            nonce.data(),
            rxKey.data()
        ) != 0) {

            clearBuffer(buffer.data(), buffer.size());
            return fail(Error::DecryptionFailed);
        }

        return static_cast<std::size_t>(plaintextLen);
    };



} // namespace Burrow::Crypto
