// #include <burrow/protocol/error.hpp>
// #include <burrow/protocol/reply.hpp>

// namespace Burrow::Protocol {

//     Result<Reply::Header> Reply::peek(ConstByteSpan wire) noexcept {
//         if (wire.size() != HEADER_SIZE)
//             return fail(Error::BadSize);

//         if (wire[0] != static_cast<Byte>(PacketType::Reply))
//             return fail(Error::WrongType);

//         Header h{};
//         std::size_t offset{sizeof(PacketType)};
//         getBytes(wire, offset, h.nonce);

//         return h;
//     }

//     Result<Reply> Reply::deserialize(ConstByteSpan decryptedBody) noexcept {
//         if (decryptedBody.size() != BODY_SIZE)
//             return fail(Error::BadSize);

//         Reply r{};
//         std::size_t offset{};

//         getBytes(decryptedBody, offset, r.serverEphemeralPublicKey);
//         r.sessionId = getBE<std::uint32_t>(decryptedBody, offset);
//         r.ip = getBE<std::uint32_t>(decryptedBody, offset);
//         r.prefix = getBE<std::uint8_t>(decryptedBody, offset);
//         r.timestamp = getBE<TimestampMs>(decryptedBody, offset);

//         return r;
//     }

//     Result<std::size_t> Reply::serialize(ByteSpan out) const noexcept {
//         if (out.size() < WIRE_SIZE)
//             return fail(Error::BadSize);
//         std::size_t offset{};
//         putU8(out, offset, static_cast<Byte>(PacketType::Reply));
//         putBytes(out, offset, nonce);
//         putBytes(out, offset, serverEphemeralPublicKey);
//         putBE<std::uint32_t>(out, offset, sessionId);
//         putBE<std::uint32_t>(out, offset, ip);
//         putBE<std::uint8_t>(out, offset, prefix);
//         putBE<TimestampMs>(out, offset, timestamp);

//         return offset;
//     }

//     Result<Reply> Reply::parse(ConstByteSpan wire) noexcept {
//         if (wire.size() != WIRE_SIZE)
//             return fail(Error::BadSize);

//         if (wire[0] != static_cast<Byte>(PacketType::Reply))
//             return fail(Error::WrongType);

//         Reply r{};
//         std::size_t offset{sizeof(PacketType)};

//         getBytes(wire, offset, r.nonce);
//         getBytes(wire, offset, r.serverEphemeralPublicKey);
//         r.sessionId = getBE<std::uint32_t>(wire, offset);
//         r.ip = getBE<std::uint32_t>(wire, offset);
//         r.prefix = getBE<std::uint8_t>(wire, offset);
//         r.timestamp = getBE<TimestampMs>(wire, offset);

//         return r;
//     }

// }