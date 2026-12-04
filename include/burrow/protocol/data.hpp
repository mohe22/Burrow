#pragma once

#include <burrow/crypto/types.hpp>
#include <burrow/protocol/packet-type.hpp>

namespace Burrow::Protocol {

    // Data packet exchanged between an authenticated client and server.
    // Wire layout: [Type][Session ID][Counter]
    //               <--------- Encrypted Body --------->

    struct Data {
        static constexpr std::size_t BODY_SIZE =
            sizeof(PacketType) +
            sizeof(std::uint32_t) +  // Session ID
            sizeof(std::uint64_t);   // Counter

        PacketType type{PacketType::Data};
        std::uint32_t sessionId{};
        std::uint64_t counter{};

        // Reads the decrypted packet. Needs exactly BODY_SIZE bytes.
        // Errors: BadSize, WrongType.
        [[nodiscard]] static Result<Data> deserialize(ConstByteSpan plaintext) noexcept;

        // Writes the packet to `out`, unencrypted.
        // `out` needs at least BODY_SIZE bytes.
        // Returns the number of bytes written (BODY_SIZE).
        // Errors: BadSize.
        [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept;
    };

    static_assert(Data::BODY_SIZE == 13, "The Data packet must be 13 bytes before encryption");

}