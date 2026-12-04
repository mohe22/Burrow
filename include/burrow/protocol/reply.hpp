// #pragma once

// #include <burrow/crypto/types.hpp>
// #include <burrow/core/timer.hpp>
// #include <burrow/protocol/packet-type.hpp>

// namespace Burrow::Protocol {
//     struct Reply {
//         // Size of the unencrypted header: packet type + nonce.
//         static constexpr std::size_t HEADER_SIZE = sizeof(PacketType) + Crypto::NONCE_LEN;

//         // Size of the decrypted body: server EPK + session ID + IP + prefix + timestamp.
//         static constexpr std::size_t BODY_SIZE = Crypto::PK_LEN +
//             sizeof(std::uint32_t) +
//             sizeof(std::uint32_t) +
//             sizeof(std::uint8_t) +
//             sizeof(TimestampMs);

//         // Total wire packet size: header + body.
//         static constexpr std::size_t WIRE_SIZE = HEADER_SIZE + BODY_SIZE;

//         Crypto::Nonce nonce{};
//         Crypto::EPK serverEphemeralPublicKey{};
//         std::uint32_t sessionId{};
//         std::uint32_t ip{};
//         std::uint8_t prefix{};
//         TimestampMs timestamp{};

//         // Unencrypted header fields required to process the Reply packet.
//         struct Header {
//             Crypto::Nonce nonce;
//         };

//         // Extracts the unencrypted header without parsing the body.
//         [[nodiscard]] static Result<Header> peek(ConstByteSpan wire) noexcept;

//         // Deserializes the decrypted body into a Reply.
//         [[nodiscard]] static Result<Reply> deserialize(ConstByteSpan decryptedBody) noexcept;

//         // Parses the complete wire packet.
//         [[nodiscard]] static Result<Reply> parse(ConstByteSpan wire) noexcept;

//         // Serializes the Reply into the output buffer.
//         [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept;
//     };

//     // Ensures the Reply packet has the expected wire size.
//     static_assert(Reply::WIRE_SIZE == 74, "The Reply packet must be 74 bytes on both sides");
// }