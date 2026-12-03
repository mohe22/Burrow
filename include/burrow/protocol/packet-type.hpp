#pragma once

#include <cstdint>
#include <optional>

namespace Burrow::Protocol {

    enum class PacketType : std::uint8_t {
        Hello = 0x01,
        Reply = 0x02,
        Data  = 0x03,
        Error = 0x04,
    };

    [[nodiscard]] constexpr std::optional<PacketType> packetTypeFrom(std::uint8_t byte) noexcept {
        switch (byte) {
        case 0x01: return PacketType::Hello;
        case 0x02: return PacketType::Reply;
        case 0x03: return PacketType::Data;
        case 0x04: return PacketType::Error;
        }
        return std::nullopt;
    }

} // namespace Burrow::Protocol