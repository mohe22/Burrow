#pragma once

#include <burrow/core/bytes.hpp>
#include <burrow/core/result.hpp>
#include <variant>
#include <sodium.h>

namespace Burrow::Crypto {
    // Key exchange sizes.
    constexpr std::size_t PK_LEN = crypto_box_PUBLICKEYBYTES; // Public key size, 32 bytes.
    constexpr std::size_t SK_LEN = crypto_box_SECRETKEYBYTES; // Secret key size, 32 bytes.
    constexpr std::size_t EPK_LEN = PK_LEN;
    
    
    // XChaCha20-Poly1305 (24-byte nonce, 16-byte authentication tag).
    constexpr std::size_t XCHACHA20_KEY_LEN  = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
    constexpr std::size_t XCHACHA20_NONCE_LEN = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t XCHACHA20_TAG_LEN = crypto_aead_xchacha20poly1305_ietf_ABYTES;

    // ChaCha20-Poly1305-IETF (12-byte nonce, 16-byte authentication tag).
    constexpr std::size_t CHACHA20_KEY_LEN = crypto_aead_chacha20poly1305_ietf_KEYBYTES;
    constexpr std::size_t CHACHA20_NONCE_LEN = crypto_aead_chacha20poly1305_ietf_NPUBBYTES;
    constexpr std::size_t CHACHA20_TAG_LEN = crypto_aead_chacha20poly1305_ietf_ABYTES;

    // AES-256-GCM (12 byte nonce, tag 16 byte)
    constexpr std::size_t AES256GCM_KEY_LEN = crypto_aead_aes256gcm_KEYBYTES;
    constexpr std::size_t AES256GCM_NONCE_LEN = crypto_aead_aes256gcm_NPUBBYTES;
    constexpr std::size_t AES256GCM_TAG_LEN = crypto_aead_aes256gcm_ABYTES;


    
    constexpr std::size_t AEGIS256_KEY_LEN = crypto_aead_aegis256_KEYBYTES;
    constexpr std::size_t AEGIS256_NONCE_LEN = crypto_aead_aegis256_NPUBBYTES;
    constexpr std::size_t AEGIS256_TAG_LEN = crypto_aead_aegis256_ABYTES;
    
    
    // box
    constexpr std::size_t BOX_NONCE_LEN = crypto_box_NONCEBYTES; 
    constexpr std::size_t BOX_MAC_LEN = crypto_box_MACBYTES;



    // Long-term and ephemeral key types.
    using PK = std::array<Byte, PK_LEN>; // Long-term public key.
    using SK = std::array<Byte, SK_LEN>; // Long-term secret key.

    using EPK = PK; // Ephemeral public key, sent to the peer.
    using ESK = SK; // Ephemeral secret key, used for key derivation and then wiped.

    struct EKeyPair {
        EPK e_pk{};
        ESK e_sk{};
    };

    // Algorithm-specific key and nonce types.
    using XChaCha20Key = std::array<Byte, XCHACHA20_KEY_LEN>;
    using ChaCha20Key  = std::array<Byte, CHACHA20_KEY_LEN>;
    using AES256GCMKey  = std::array<Byte, AES256GCM_KEY_LEN>;
    using AEGIS256Key = std::array<Byte, AEGIS256_KEY_LEN>;
    // Box key is used for encrypt/decrypt the Hellos.
    using BoxSharedKey = std::array<Byte, crypto_box_BEFORENMBYTES>; 


    using XChaCha20Nonce = std::array<Byte, XCHACHA20_NONCE_LEN>;
    using ChaCha20Nonce  = std::array<Byte, CHACHA20_NONCE_LEN>;
    using AES256GCMNonce = std::array<Byte, AES256GCM_NONCE_LEN>;  
    using AEGIS256Nonce = std::array<Byte, crypto_aead_aegis256_NPUBBYTES>;

    using BoxNonce = std::array<Byte, BOX_NONCE_LEN>;


    // Directional session keys for a selected AEAD algorithm.
    // Client tx == server rx; client rx == server tx.
    template<typename Key>
    struct SessionKeys {
        Key rx{}; // Key used to decrypt incoming traffic.
        Key tx{}; // Key used to encrypt outgoing traffic.
    };

   
    struct XChaCha20SessionKeys : SessionKeys<XChaCha20Key> {};
    struct ChaCha20SessionKeys  : SessionKeys<ChaCha20Key> {};
    struct AES256GCMSessionKeys : SessionKeys<AES256GCMKey> {};
    struct AEGIS256SessionKeys  : SessionKeys<AEGIS256Key> {};
    
    template<typename T>
    concept AEADKey =
        std::same_as<T, XChaCha20Key> ||
        std::same_as<T, ChaCha20Key>  ||
        std::same_as<T, AES256GCMKey> ||
        std::same_as<T, AEGIS256Key>;

    template<typename T>
    concept Nonce =
        std::same_as<T,XChaCha20Nonce> ||
        std::same_as<T,ChaCha20Nonce> ||
        std::same_as<T,AES256GCMNonce> ||
        std::same_as<T,AEGIS256Nonce>;

    using AnySessionKeys = std::variant<
        XChaCha20SessionKeys,
        ChaCha20SessionKeys,
        AES256GCMSessionKeys,
        AEGIS256SessionKeys
    >;

    

} // namespace Burrow::Crypto