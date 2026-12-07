#pragma once
#include <burrow/core/bytes.hpp>
#include <burrow/core/result.hpp>
namespace Burrow::Net{
    struct Header {
        uint8_t ttl;
        uint8_t protocol;
        uint16_t totalLength;
        uint16_t headerLength;
        uint32_t source;
        uint32_t destination;
    };
    /*
        IPv4 packet parsing and validation:

        1. Validates that the packet is at least 20 bytes (minimum IPv4 header size).
        2. Validates IPv4 version (must be 4).
        3. Validates IHL (must be >= 5).
        4. Validates header length (IHL * 4 must not exceed packet size).
        5. Validates total length (must be >= header length).
        6. Validates total length (must equal the actual packet size).
        7. Validates TTL (must be > 1).
        8. Validates IPv4 header checksum.
        9. Extracts source and destination IPv4 addresses.
        10. Extracts TTL, protocol, total length, and header length.

        Note: all of the following checks are up to the caller.
        - Does not validate source IP ownership or prevent IP spoofing.
        - Does not check VPN MTU.
        - Does not apply destination routing policies.
        - Does not validate TCP/UDP/ICMP headers.
        
    */
    [[nodiscard]] Result<Header> parse(ConstByteSpan packet) noexcept;

} // namespace Burrow::Net
