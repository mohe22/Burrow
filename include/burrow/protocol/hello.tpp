#pragma once

#include <burrow/protocol/error.hpp>
#include <burrow/protocol/wire.hpp>

namespace Burrow::Protocol {

    template<Crypto::Nonce NonceType>
    Result<typename Hello<NonceType>::Header>
    Hello<NonceType>::peek(ConstByteSpan wire) noexcept {
        if (wire.size() < HEADER_SIZE)
            return fail(Error::BadSize);

        if (wire[0] != static_cast<Byte>(PacketType::Hello))
            return fail(Error::WrongType);

        Header h{};
        std::size_t offset{sizeof(PacketType)};

        getBytes(wire, offset, h.clientPublicKey);
        getBytes(wire, offset, h.nonce);

        return h;
    }

    template<Crypto::Nonce NonceType>
    Result<Hello<NonceType>>
    Hello<NonceType>::deserialize(ConstByteSpan decryptedBody) noexcept {
        if (decryptedBody.size() != BODY_SIZE)
            return fail(Error::BadSize);

        Hello h{};
        std::size_t offset{};

        getBytes(decryptedBody, offset, h.ephemeralPublicKey);
        h.timestamp = getBE<TimestampMs>(decryptedBody, offset);
        h.supportedCiphers = static_cast<CipherSuite>(getU8(decryptedBody, offset));

        return h;
    }

    template<Crypto::Nonce NonceType>
    Result<Hello<NonceType>>
    Hello<NonceType>::parse(ConstByteSpan wire) noexcept {
        if (wire.size() != WIRE_SIZE)
            return fail(Error::BadSize);

        auto header = peek(wire);
        if (!header)
            return fail(header.error());

        // The body starts right after the header.
        auto body = deserialize(wire.subspan(HEADER_SIZE));
        if (!body)
            return fail(body.error());

        body->header = *header;
        return body;
    }

    template<Crypto::Nonce NonceType>
    Result<std::size_t>
    Hello<NonceType>::serialize(ByteSpan out) const noexcept {
        if (out.size() < WIRE_SIZE)
            return fail(Error::BadSize);

        std::size_t offset{};

        putU8(out, offset, static_cast<std::uint8_t>(PacketType::Hello));
        putBytes(out, offset, header.clientPublicKey);
        putBytes(out, offset, header.nonce);
        putBytes(out, offset, ephemeralPublicKey);
        putBE<TimestampMs>(out, offset, timestamp);
        putU8(out, offset, static_cast<std::uint8_t>(supportedCiphers));

        return offset;
    }

}