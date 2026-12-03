#include <burrow/protocol/error.hpp>
#include <burrow/protocol/data.hpp>

namespace Burrow::Protocol {

    Result<Data> Data::deserialize(ConstByteSpan plaintext) noexcept {
        if (plaintext.size() != BODY_SIZE)
            return fail(Error::BadSize);

        if (plaintext[0] != static_cast<Byte>(PacketType::Data))
            return fail(Error::WrongType);

        Data d{};
        std::size_t offset{};

        d.type = static_cast<PacketType>(getU8(plaintext, offset));
        d.sessionId = getBE<std::uint32_t>(plaintext, offset);
        d.counter = getBE<std::uint64_t>(plaintext, offset);

        return d;
    }

    Result<std::size_t> Data::serialize(ByteSpan out) const noexcept {
        if (out.size() < BODY_SIZE)
            return fail(Error::BadSize);

        std::size_t offset{};

        putU8(out, offset, static_cast<Byte>(PacketType::Data));
        putBE<std::uint32_t>(out, offset, sessionId);
        putBE<std::uint64_t>(out, offset, counter);

        return offset;
    }

}