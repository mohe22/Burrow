// #pragma once

// #include <burrow/crypto/types.hpp>
// #include <burrow/core/timer.hpp>
// #include <burrow/protocol/packet-type.hpp>

// namespace Burrow::Protocol {

//     struct Hello {
//         // Total size of the unencrypted packet header.
//         static constexpr std::size_t HEADER_SIZE =
//             sizeof(PacketType) + Crypto::PK_LEN + Crypto::NONCE_LEN;

//         // Size of the decrypted payload.
//         static constexpr std::size_t BODY_SIZE =
//             Crypto::PK_LEN + sizeof(TimestampMs);

//         // Total packet size (header + encrypted body).
//         static constexpr std::size_t WIRE_SIZE = HEADER_SIZE + BODY_SIZE;

//         // Client's long-term public key.
//         Crypto::PK clientPublicKey{};

//         // Nonce used to encrypt/decrypt the Hello body.
//         Crypto::Nonce nonce{};

//         // Client's ephemeral public key.
//         Crypto::EPK ephemeralPublicKey{};

//         // Timestamp used for freshness validation.
//         TimestampMs timestamp{};

//         struct Header {
//             Crypto::PK clientPublicKey;
//             Crypto::Nonce nonce;
//         };

//         // Extracts the unencrypted header without parsing the encrypted body.
//         [[nodiscard]] static Result<Header> peek(ConstByteSpan wire) noexcept;

//         // Parses the decrypted body into a Hello packet.
//         [[nodiscard]] static Result<Hello> deserialize(ConstByteSpan decryptedBody) noexcept;

//         // Parses the complete wire packet, including its unencrypted header and body.
//         [[nodiscard]] static Result<Hello> parse(ConstByteSpan wire) noexcept;

//         // Serializes the complete Hello packet into the provided output buffer.
//         // Returns the number of bytes written.
//         [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept;
//     };

//     // Ensures the Hello packet has the expected wire size.
//     static_assert(Hello::WIRE_SIZE == 97,
//                   "The Hello packet must be 97 bytes on both sides");

// }