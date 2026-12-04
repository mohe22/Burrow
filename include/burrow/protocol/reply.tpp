#pragma once

#include <burrow/protocol/error.hpp>
#include <burrow/protocol/wire.hpp>

namespace Burrow::Protocol {

    template<Crypto::Nonce NonceType>
    Result<typename Reply<NonceType>::Header>
    Reply<NonceType>::peek(ConstByteSpan wire) noexcept {
        if (wire.size() < HEADER_SIZE)
            return fail(Error::BadSize);

        if (wire[0] != static_cast<Byte>(PacketType::Reply))
            return fail(Error::WrongType);

        Header h{};
        std::size_t offset{sizeof(PacketType)};

        getBytes(wire, offset, h.nonce);

        return h;
    }

    template<Crypto::Nonce NonceType>
    Result<Reply<NonceType>>
    Reply<NonceType>::deserialize(ConstByteSpan decryptedBody) noexcept {
        if (decryptedBody.size() != BODY_SIZE)
            return fail(Error::BadSize);

        Reply r{};
        std::size_t offset{};

        getBytes(decryptedBody, offset, r.serverEphemeralPublicKey);
        r.sessionId = getBE<std::uint32_t>(decryptedBody, offset);
        r.ip = getBE<std::uint32_t>(decryptedBody, offset);
        r.prefix = getU8(decryptedBody, offset);
        r.timestamp = getBE<TimestampMs>(decryptedBody, offset);
        r.chosenCipher = static_cast<CipherSuite>(getU8(decryptedBody, offset));

        return r;
    }

    template<Crypto::Nonce NonceType>
    Result<Reply<NonceType>>
    Reply<NonceType>::parse(ConstByteSpan wire) noexcept {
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
    Reply<NonceType>::serialize(ByteSpan out) const noexcept {
        if (out.size() < WIRE_SIZE)
            return fail(Error::BadSize);

        std::size_t offset{};

        putU8(out, offset, static_cast<std::uint8_t>(PacketType::Reply));
        putBytes(out, offset, header.nonce);
        putBytes(out, offset, serverEphemeralPublicKey);
        putBE<std::uint32_t>(out, offset, sessionId);
        putBE<std::uint32_t>(out, offset, ip);
        putU8(out, offset, prefix);
        putBE<TimestampMs>(out, offset, timestamp);
        putU8(out, offset, static_cast<std::uint8_t>(chosenCipher));

        return offset;
    }

}