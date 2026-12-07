#include <burrow/net/ipv4.hpp>
#include <burrow/net/error.hpp>

#include <burrow/protocol/wire.hpp>

namespace Burrow::Net {

    Result<Header> parse(ConstByteSpan packet) noexcept {

        if (packet.size() < 20)
            return fail(Error::InvalidPacketSize);

        // Version and IHL
        const auto version = packet[0] >> 4;
        const auto ihl = packet[0] & 0x0F;

        if (version != 4)
            return fail(Error::InvalidIPVersion);

        if (ihl < 5)
            return fail(Error::InvalidIPHeaderLength);

        const auto headerLength = static_cast<std::uint16_t>(ihl * 4);

        if (headerLength > packet.size())
            return fail(Error::InvalidIPHeaderLength);

        // Total length
        std::size_t offset = 2;
        const auto totalLength = Protocol::getBE<std::uint16_t>(packet, offset);

        if (totalLength < headerLength || totalLength != packet.size())
            return fail(Error::InvalidIPTotalLength);

        // TTL and protocol
        const auto ttl = packet[8];
        const auto protocol = packet[9];

        if (ttl == 0)
            return fail(Error::InvalidIPTTL);

        // IPv4 header checksm
        std::uint32_t sum = 0;

        for (std::size_t i = 0; i < headerLength; i += 2) {
            sum += (static_cast<std::uint16_t>(packet[i]) << 8)
                 | packet[i + 1];
        }

        while (sum >> 16)
            sum = (sum & 0xFFFF) + (sum >> 16);

        if (static_cast<std::uint16_t>(sum) != 0xFFFF)
            return fail(Error::InvalidIPChecksum);

        // Soure and destination
        offset = 12;
        const auto source = Protocol::getBE<std::uint32_t>(packet, offset);
        const auto destination = Protocol::getBE<std::uint32_t>(packet, offset);

        return Header{
            .ttl = ttl,
            .protocol = protocol,
            .totalLength = totalLength,
            .headerLength = headerLength,
            .source = source,
            .destination = destination
        };
    }

}