#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/core/timer.hpp>
#include <burrow/protocol/packet-type.hpp>

namespace Burrow::Protocol {

    // First packet of the handshake, sent from client to server.
    // Wire layout: [Type][Client PK][Nonce] [EPK][Timestamp][Ciphers]
    //               <------ Header ------>  <------- Body -------->
    template<Crypto::Nonce NonceType>
    struct Hello {
        static constexpr std::size_t HEADER_SIZE =
            sizeof(PacketType) + Crypto::PK_LEN + sizeof(NonceType);

        static constexpr std::size_t BODY_SIZE =
            Crypto::EPK_LEN + sizeof(TimestampMs) + sizeof(CipherSuite);

        static constexpr std::size_t WIRE_SIZE = HEADER_SIZE + BODY_SIZE;

         // Sent in clear, so the server knows which key and nonce to decrypt with.
        struct Header {
            Crypto::PK clientPublicKey{};
            NonceType nonce{};
        };

        Header header{};

        // Encrypted body.
        Crypto::EPK ephemeralPublicKey{};
        TimestampMs timestamp{};
        CipherSuite supportedCiphers{};

        // Reads only the header, before decryption.
        // Accepts any buffer of at least HEADER_SIZE bytes.
        // Errors: BadSize, WrongType.
        [[nodiscard]] static Result<Header> peek(ConstByteSpan wire) noexcept;

        // Reads the body after you decrypt it. Needs exactly BODY_SIZE bytes.
        // `header` is left empty; fill it from peek().
        // Errors: BadSize.
        [[nodiscard]] static Result<Hello> deserialize(ConstByteSpan decryptedBody) noexcept;

        // Reads a whole packet whose body is not encrypted. Needs exactly WIRE_SIZE bytes.
        // Same as peek() + deserialize().
        // Errors: BadSize, WrongType.
        [[nodiscard]] static Result<Hello> parse(ConstByteSpan wire) noexcept;

        // Writes the packet to `out`, unencrypted. `out` needs at least WIRE_SIZE bytes.
        // Returns the number of bytes written (WIRE_SIZE).
        // Errors: BadSize.
        [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept;
    
        [[nodiscard]] constexpr CipherSuite preferredCipher() const noexcept {
            constexpr CipherSuite preference[] = {
                CipherSuite::AEGIS256,
                CipherSuite::XChaCha20Poly1305,
                CipherSuite::ChaCha20Poly1305,
                CipherSuite::AES256GCM
            };

            for (const auto cipher : preference) {
                if (isSupport(supportedCiphers, cipher))
                    return cipher;
            }

            return CipherSuite::XChaCha20Poly1305; // Default fallback.
        }
    };

    using HelloBox = Hello<Crypto::BoxNonce>;
}

#include <burrow/protocol/hello.tpp>