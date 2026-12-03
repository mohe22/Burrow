// Data Packet
//
// Plaintext layout (before encryption):
//   [Type] [Session ID] [Counter]
//
// The entire packet is encrypted and authenticated.

#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/protocol/packet-type.hpp>

namespace Burrow::Protocol {

    struct Data {
        static constexpr std::size_t BODY_SIZE =
            sizeof(PacketType) +
            sizeof(std::uint32_t) +  // Session ID
            sizeof(std::uint64_t);   // Counter

        PacketType type{PacketType::Data};
        std::uint32_t sessionId{};
        std::uint64_t counter{};

        // Parses the complete decrypted packet.
        [[nodiscard]] static Result<Data> deserialize(ConstByteSpan plaintext) noexcept;

        // Serializes the packet into plaintext.
        [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept;
    };

    static_assert(Data::BODY_SIZE == 13, "The Data packet must be 13 bytes before encryption");

}