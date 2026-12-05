#pragma once

#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Session {

    enum class Error : int {
        None = 1,
        // session ended
        ConfirmTimeout,   // Reply sent, first authenticated packet never arrived
        HelloGiveUp,// client: no Reply after retrying
        IdleTimeout,// Idle for closeAfter
        Expired, // peer's expireAt passed
        Revoked,// peer removed from peers.toml
        SessionTooOld, // age reached hardLimit
        FaildToGenerateEphemeralKeys,
        // seal / open
        NotEstablished, // session cannot send in its current state
        PacketTooShort, // no room for header and tag
        WrongSessionId, // header does not match this session
        Replayed, // counter already seen or too old
        AuthFailed, // tag did not verify
        BufferTooSmall, // no room to add header and tag
        CounterExhausted // send counter near the maximum

    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
        case Error::None: return "None";
        case Error::ConfirmTimeout:   return "first authenticated packet did not arrive in time";
        case Error::HelloGiveUp:      return "no reply to hello, giving up";
        case Error::IdleTimeout:      return "session idle for too long";
        case Error::Expired:          return "peer has expired";
        case Error::Revoked:          return "peer was removed";
        case Error::SessionTooOld:    return "session reached its maximum age";
        case Error::NotEstablished:   return "session cannot send in this state";
        case Error::PacketTooShort:   return "packet too short";
        case Error::WrongSessionId:   return "wrong session id";
        case Error::Replayed:         return "replayed or too old packet";
        case Error::AuthFailed:       return "authentication failed";
        case Error::BufferTooSmall:   return "buffer too small";
        case Error::CounterExhausted: return "send counter exhausted";
        case Error::FaildToGenerateEphemeralKeys: return "FaildToGenerateEphemeralKeys";
        }

        return "Unknown Session::Error value";
    }

    class ErrorCategory final : public std::error_category {
    public:
        const char* name() const noexcept override { return "Session"; }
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

} // namespace Burrow::Session

// this will allow an implicit conversion from our enum "Error" to error_code.
template <>
struct std::is_error_code_enum<Burrow::Session::Error> : std::true_type {};