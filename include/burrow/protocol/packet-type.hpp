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
    enum class CipherSuite : std::uint8_t {
        XChaCha20Poly1305 = 1 << 0, // 00000001
        ChaCha20Poly1305  = 1 << 1, // 00000010
        AES256GCM = 1 << 2, // 00000100
        AEGIS256  = 1 << 3  // 00001000
    };
    [[nodiscard]] constexpr std::string_view toString(CipherSuite cipher) noexcept {
        switch (cipher) {
            case CipherSuite::XChaCha20Poly1305: return "XChaCha20-Poly1305";
            case CipherSuite::ChaCha20Poly1305:  return "ChaCha20-Poly1305";
            case CipherSuite::AES256GCM: return "AES-256-GCM";
            case CipherSuite::AEGIS256: return "AEGIS-256";
        }

        return "Unknown";
    }
    constexpr CipherSuite operator|(   CipherSuite lhs, CipherSuite rhs) noexcept {
       return static_cast<CipherSuite>( static_cast<std::uint8_t>(lhs) | static_cast<std::uint8_t>(rhs));
    }
    constexpr CipherSuite operator&(CipherSuite lhs,CipherSuite rhs) noexcept {
        return static_cast<CipherSuite>(static_cast<std::uint8_t>(lhs) &static_cast<std::uint8_t>(rhs));
    }
    constexpr bool isSupport(CipherSuite supported,CipherSuite cipher) noexcept {
        return (supported & cipher) == cipher;
    }
} // namespace Burrow::Protocol