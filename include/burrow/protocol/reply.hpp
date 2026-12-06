#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/core/timer.hpp>
#include <burrow/protocol/packet-type.hpp>

namespace Burrow::Protocol {

    // Server's answer to Hello. It completes the handshake and assigns the session.
    // Wire layout: [Type][Nonce] [Server EPK][Session ID][IP][Prefix][Timestamp][Cipher]
    //              <-Header->    <------------------------ Body ------------------------>
    template<Crypto::Nonce NonceType>
    struct Reply {
        static constexpr std::size_t HEADER_SIZE = sizeof(PacketType) + sizeof(NonceType);

        static constexpr std::size_t BODY_SIZE =
            Crypto::EPK_LEN +
            sizeof(std::uint32_t) +   // session ID
            sizeof(std::uint32_t) +   // IP
            sizeof(std::uint8_t) +    // prefix
            sizeof(TimestampMs) +
            sizeof(CipherSuite);

        static constexpr std::size_t WIRE_SIZE = HEADER_SIZE + BODY_SIZE;

        // Sent in clear, so the client knows which nonce to decrypt with.
        struct Header {
            NonceType nonce{};
        };

        Header header{};

        // Encrypted body.
        Crypto::EPK serverEphemeralPublicKey{};
        std::uint32_t sessionId{};   // ID the client puts in every Data packet.
        std::uint32_t ip{};          // Tunnel IPv4 address assigned to the client.
        std::uint8_t prefix{};       // Subnet prefix length for `ip`, e.g. 24.
        TimestampMs timestamp{};
        CipherSuite chosenCipher{CipherSuite::XChaCha20Poly1305}; // One cipher, picked from Hello's list.

        // Reads only the header, before decryption.
        // Accepts any buffer of at least HEADER_SIZE bytes.
        // Errors: BadSize, WrongType.
        [[nodiscard]] static Result<Header> peek(ConstByteSpan wire) noexcept;

        // Reads the body after you decrypt it. Needs exactly BODY_SIZE bytes.
        // `header` is left empty; fill it from peek().
        // Errors: BadSize.
        [[nodiscard]] static Result<Reply> deserialize(ConstByteSpan decryptedBody) noexcept;

        // Reads a whole packet whose body is not encrypted. Needs exactly WIRE_SIZE bytes.
        // Same as peek() + deserialize().
        // Errors: BadSize, WrongType.
        [[nodiscard]] static Result<Reply> parse(ConstByteSpan wire) noexcept;

        // Writes the packet to `out`, unencrypted. `out` needs at least WIRE_SIZE bytes.
        // Returns the number of bytes written (WIRE_SIZE).
        // Errors: BadSize.
        [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept;
    };
    using ReplyBox = Reply<Crypto::BoxNonce>;
}

#include <burrow/protocol/reply.tpp>