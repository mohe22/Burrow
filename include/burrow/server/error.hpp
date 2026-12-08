#pragma once

#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Server {


    enum class Error : int {
        DuplicatePublicKey=1,
        DuplicateTunnelIp,
        SessionLimitReached,
        OutOfMemory,
    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
        case Error::DuplicatePublicKey:  
            return "two peers use the same public key";
        case Error::DuplicateTunnelIp:
            return "two peers use the same tunnel IP address";
        case Error::OutOfMemory:        
          return "out of memory while creating a session";
        case Error::SessionLimitReached: 
         return "maximum number of sessions reached";
    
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