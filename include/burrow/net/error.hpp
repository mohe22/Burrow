#pragma once


#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Net {
    enum class Error : int {
        // Address
        UnsupportedFamily=1, // not AF_INET.
        InvalidAddress, // bad IP string
        InvalidPort, // worng port
        NullPointer, // null 
        ConvertFailed, // inet_ntop failed (errno is kept)
        // context
        Exhausted,
        InvalidFreeListEntry
    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
            case Error::UnsupportedFamily:
                return "Unsupported address family";
            case Error::InvalidAddress:
                return "Invalid address";
            case Error::NullPointer:
                return "Null pointer";
            case Error::ConvertFailed:
                return "Address conversion failed";
           case Error::InvalidPort:
             return "Invalid port (valid range: 1-65535)";
            case Error::Exhausted:
                return "Context pool exhausted (no available contexts)";
            case Error::InvalidFreeListEntry:
                return "Invalid free list entry (context is already in use)";
        
        }

        return "Unknown Net::Error value";
    }

    class ErrorCategory final : public std::error_category {
    public:
        const char* name() const noexcept override { return "Net"; }
        std::string message(int c) const override {
            return std::string(toString(static_cast<Error>(c)));
        }
    };

    // one object for the whole program
    inline const std::error_category& category() noexcept {
        static const ErrorCategory c;      
        return c;
    }

    inline std::error_code make_error_code(Error e) noexcept {
        return {static_cast<int>(e), category()};
    }

} // namespace Burrow::Net

// this will allow an implicit coverstion from our Eum "Error" to error_code.
template <>
struct std::is_error_code_enum<Burrow::Net::Error> : std::true_type {};