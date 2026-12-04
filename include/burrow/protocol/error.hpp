#pragma once

#include <burrow/core/result.hpp>
#include <burrow/core/bytes.hpp>
#include <burrow/protocol/wire.hpp>
#include <burrow/protocol/packet-type.hpp>

#include <cstdint>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Protocol {

    enum class Error : int {
        BadSize = 1,
        WrongType
    };
    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
        case Error::BadSize:  return "packet has the wrong size";
        case Error::WrongType: return "first byte is not the expected packet type";
        }
        return "unknown Protocol::Error value";
    }

    class ErrorCategory final : public std::error_category {
    public:
        const char* name() const noexcept override {
            return "Protocol";
        }

        std::string message(int c) const override {
            return std::string(toString(static_cast<Error>(c)));
        }
    };

    inline const std::error_category& category() noexcept {
        static const ErrorCategory c;
        return c;
    }

    inline std::error_code make_error_code(Error e) noexcept {
        return {static_cast<int>(e), category()};
    }


}

template <>
struct std::is_error_code_enum<Burrow::Protocol::Error> : std::true_type {};
namespace Burrow::Protocol {

    enum class ErrorCode : std::uint8_t {
        InvalidPacket = 1
    };

    // Error packet sent when a protocol operation fails.
    // Wire layout: [Type][Error Code][Counter]
    //               <------ Encrypted Body ------>

    struct ErrorMessage {
        static constexpr std::size_t BODY_SIZE =
            sizeof(PacketType) +
            sizeof(ErrorCode) +
            sizeof(std::uint64_t);

        ErrorCode code{};
        std::uint64_t counter{};

        // Reads the decrypted packet. Needs exactly BODY_SIZE bytes.
        // Errors: BadSize, WrongType.
        [[nodiscard]] static Result<ErrorMessage> deserialize(ConstByteSpan plaintext) noexcept {
            if (plaintext.size() != BODY_SIZE)
                return fail(Error::BadSize);

            if (plaintext[0] != static_cast<Byte>(PacketType::Error))
                return fail(Error::WrongType);

            ErrorMessage msg{};
            std::size_t offset{};

            getU8(plaintext, offset);
            msg.code = static_cast<ErrorCode>(getU8(plaintext, offset));
            msg.counter = getBE<std::uint64_t>(plaintext, offset);

            return msg;
        }

        // Writes the packet to `out`, unencrypted.
        // `out` needs at least BODY_SIZE bytes.
        // Returns the number of bytes written (BODY_SIZE).
        // Errors: BadSize.
        [[nodiscard]] Result<std::size_t> serialize(ByteSpan out) const noexcept {
            if (out.size() < BODY_SIZE)
                return fail(Error::BadSize);

            std::size_t offset{};
            putU8(out, offset, static_cast<Byte>(PacketType::Error));
            putU8(out, offset, static_cast<std::uint8_t>(code));
            putBE<std::uint64_t>(out, offset, counter);

            return offset;
        }
    };

    static_assert(ErrorMessage::BODY_SIZE == 10, "The ErrorMessage packet must be 10 bytes before encryption");

}