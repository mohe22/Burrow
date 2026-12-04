#pragma once

#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Server {


    enum class Error : int {
        DoublicatedPublickKey=1,
        DoublicatedTunnelIp,
        DoublicatedSessionId,
        Unknown,
        SessionLimitReached
    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
        case Error::DoublicatedPublickKey:
            return "DoublicatedPublickKey";
        case Error::DoublicatedTunnelIp:
            return "DoublicatedTunnelIp";
        case Error::DoublicatedSessionId:
            return "DoublicatedSessionId";
        case Error::Unknown:
            return "Unknown";
        case Error::SessionLimitReached:
            return "SessionLimitReached";
        }
        return "UnknownStatus: unrecognized Server::Error value";
    }

    class ErrorCategory final : public std::error_category {
    public:
        const char* name() const noexcept override { return "Server"; }
        std::string message(int c) const override {
            return std::string(toString(static_cast<Error>(c)));
        }
    };

    inline const std::error_category& category() noexcept {
        static const ErrorCategory c;      // one object for the whole program
        return c;
    }

    inline std::error_code make_error_code(Error e) noexcept {
        return {static_cast<int>(e), category()};
    }

} // namespace Burrow::Crypto

// this will allow an implicit coverstion from our Eum "Error" to error_code.
template <>
struct std::is_error_code_enum<Burrow::Server::Error> : std::true_type {};