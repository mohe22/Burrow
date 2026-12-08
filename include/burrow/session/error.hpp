#pragma once

#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Session {

    enum class Error : int {
        None = 1,

        // session ended
        ConfirmTimeout,     // Reply sent, first authenticated packet never arrived
        HelloGiveUp,        // client: no Reply after all attempts
        IdleTimeout,        // idle for closeAfter
        Expired,            // peer's expireAt passed
        SessionTooOld,      // age reached hardLimit

        // data path
        NotEstablished,     // session cannot send / receive in its current state
        WrongSessionId,     // no session with this id
        Replayed,           // counter already seen or too old
        CounterExhausted,   // send counter near the maximum

        // handshake
        UnknownPeer,        // server: public key is not in the peer list
        RateLimited,        // server: this peer's Hello budget is spent
        NoHandshake,        // client: a Reply arrived but no handshake is in flight
        ReplyMismatch,      // client: Reply does not echo the timestamp of our latest Hello
        ClockSkew,          // handshake timestamp too far from our clock
        HandshakeReplayed,  // handshake timestamp not newer than the last accepted one
        BadEphemeralKey,    // all-zero ephemeral public key
        UnsupportedCipher,  // no usable cipher (none in common, or not exactly one chosen)
        InvalidAssignment   // client: session id / tunnel IP / prefix out of range
        
    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
            case Error::None:  return "no error";
            case Error::ConfirmTimeout:     return "client never sent its first packet after the handshake";
            case Error::HelloGiveUp:        return "server did not answer the hello after all attempts";
            case Error::IdleTimeout:        return "no packets received for too long, session closed";
            case Error::Expired:     return "peer access has expired";
            case Error::SessionTooOld:      return "session reached its maximum age, new handshake needed";
            case Error::NotEstablished:     return "session is not established yet";
            case Error::WrongSessionId:     return "no session with this id";
            case Error::Replayed:           return "packet counter already seen or too old (replay)";
            case Error::CounterExhausted:   return "packet counter exhausted, new handshake needed";
            case Error::UnknownPeer:        return "public key is not in the peer list";
            case Error::RateLimited:        return "too many hello packets for this peer";
            case Error::NoHandshake:        return "reply received but no handshake is in progress";
            case Error::ReplyMismatch:      return "reply does not answer our latest hello";
            case Error::ClockSkew:          return "handshake timestamp is too far from our clock";
            case Error::HandshakeReplayed:  return "handshake timestamp is not newer than the last accepted one (replay)";
            case Error::BadEphemeralKey:    return "ephemeral public key is all zeros";
            case Error::UnsupportedCipher:  return "no usable cipher in common";
            case Error::InvalidAssignment:  return "reply contains an invalid session id, address or prefix";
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