#pragma once

#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Config {

enum class Error : int {          // 0 is reserved for "no error"
    TomlParse = 1,                // file missing, unreadable, or not valid TOML
    MissingKey,
    WrongType,
    OutOfRange,
    InvalidAddress,
    InvalidKey,                   // not valid hex, or wrong length
    KeyMismatch,                  // public_key is not the public half of private_key
    InvalidPeerEntry,
    InvalidPeerName,
    InvalidPeerAddress,
    PeerAddressOutOfSubnet,
    PeerAddressConflict,
    DuplicatePeerAddress,
    DuplicatePeerKey,
    InvalidPeerExpiration,
    ExpiredPeer,
    InvalidTiming
};

constexpr std::string_view toString(Error e) noexcept {
    switch (e) {
    case Error::TomlParse:      return "config file is missing or is not valid TOML";
    case Error::MissingKey:     return "required key is missing";
    case Error::WrongType:      return "key has the wrong type";
    case Error::OutOfRange:     return "value is out of range";
    case Error::InvalidAddress: return "invalid address";
    case Error::InvalidKey:     return "key is not valid hex of the right length";
    case Error::KeyMismatch:    return "public_key does not match private_key";
    case Error::InvalidPeerEntry:
            return "invalid peer entry";
    case Error::InvalidPeerName:
        return "invalid peer name";
    case Error::InvalidPeerAddress:
        return "invalid peer IPv4 address";
    case Error::PeerAddressOutOfSubnet:
        return "peer address is outside the server subnet";
    case Error::PeerAddressConflict:
        return "peer address conflicts with server address";
    case Error::DuplicatePeerAddress:
        return "duplicate peer IPv4 address";
    case Error::DuplicatePeerKey:
        return "duplicate peer public key";
    case Error::InvalidPeerExpiration:
        return "invalid peer expiration timestamp";
    case Error::ExpiredPeer:
        return "peer has expired";
    case Error::InvalidTiming:
        return "invalid time";
    }
    return "unknown config error";
}

class ErrorCategory final : public std::error_category {
public:
    const char* name() const noexcept override { return "config"; }
    std::string message(int c) const override { return std::string(toString(static_cast<Error>(c))); }
};

inline const std::error_category& category() noexcept {
    static const ErrorCategory c;
    return c;
}

inline std::error_code make_error_code(Error e) noexcept {
    return {static_cast<int>(e), category()};
}

} // namespace Burrow::Config

template <>
struct std::is_error_code_enum<Burrow::Config::Error> : std::true_type {};