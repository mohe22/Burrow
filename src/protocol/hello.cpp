// #include <burrow/protocol/error.hpp>
// #include <burrow/protocol/hello.hpp>
// namespace Burrow::Protocol{
//     Result<Hello::Header> Hello::peek(ConstByteSpan wire) noexcept {
//         if (wire.size() != WIRE_SIZE)
//             return fail(Error::BadSize);
//         if (wire[0] != static_cast<Byte>(PacketType::Hello))
//             return fail(Error::WrongType);
//         Header h{};
//         std::size_t offset{sizeof(PacketType)};
//         getBytes(wire,offset,h.clientPublicKey);
//         getBytes(wire,offset,h.nonce);
//         return h;
//     }

//     Result<Hello> Hello::parse(ConstByteSpan wire) noexcept {
//         if(wire.size() != WIRE_SIZE)
//             return fail(Error::BadSize);
//         if (wire[0] != static_cast<Byte>(PacketType::Hello))
//             return fail(Error::WrongType);
//         Hello h;
//         std::size_t offset{sizeof(PacketType)};
//         getBytes(wire,offset,h.clientPublicKey);
//         getBytes(wire,offset,h.nonce);
//         getBytes(wire,offset,h.ephemeralPublicKey);
//         h.timestamp = getBE<TimestampMs>(wire, offset);
//         return h;
//     }

//     Result<std::size_t> Hello::serialize(ByteSpan out) const noexcept {
//         if (out.size() < WIRE_SIZE)
//             return fail(Error::BadSize);
//         std::size_t offset{};
//         putU8(out, offset, static_cast<Byte>(PacketType::Hello));
//         putBytes(out, offset, clientPublicKey);
//         putBytes(out, offset, nonce);
//         putBytes(out, offset, ephemeralPublicKey);
//         putBE<TimestampMs>(out, offset, timestamp);
//         return offset;
//     }

//     Result<Hello> Hello::deserialize(ConstByteSpan decryptedBody) noexcept {
//         if (decryptedBody.size() != BODY_SIZE)
//             return fail(Error::BadSize);
//         Hello h{};
//         std::size_t offset{};
//         getBytes(decryptedBody, offset, h.ephemeralPublicKey);
//         h.timestamp = getBE<TimestampMs>(decryptedBody, offset);

//         return h;
//     }
   
// }