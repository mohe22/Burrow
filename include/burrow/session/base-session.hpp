#pragma once

#include <burrow/core/result.hpp>
#include <burrow/core/timer.hpp>
#include <burrow/crypto/replay_window.hpp>
#include <burrow/crypto/types.hpp>
#include <burrow/net/address.hpp>
#include <burrow/protocol/packet-type.hpp>
#include <burrow/session/error.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string_view>

namespace Burrow::Session {

    using Id = std::uint32_t;

    enum class State : std::uint8_t {
        Pending  = 0x01, // no handshake yet (server: peer loaded from peers.toml)
        AwaitingData = 0x02, // handshake answered, waiting for the first authenticated packet
        Established  = 0x03,
        Idle = 0x04,
        Closed = 0x05,
        Error = 0x06
    };
    [[nodiscard]] constexpr std::string_view toString(State s) noexcept {
        switch (s) {
            case State::Pending: return "Pending";
            case State::AwaitingData: return "AwaitingData";
            case State::Established:  return "Established";
            case State::Idle: return "Idle";
            case State::Closed: return "Closed";
            case State::Error: return "Error";
        }
        return "Unknown";
    }

    // Result of the handshake checks.
    // Shared by both sides: the server checks a Hello, the client checks a Reply.
    enum class Verdict : std::uint8_t {
        Accept,
        Expired, // peer's expireAt has passed
    Cooldown, // too soon after the last accepted handshake 
        Skew, // timestamp too far from our clock
        Replay,    // timestamp not newer than the last accepted one
        BadEphemeralKey  // all-zero ephemeral public key
    };
    [[nodiscard]] constexpr std::string_view toString(Verdict v) noexcept {
        switch (v) {
            case Verdict::Accept:          return "accepted";
            case Verdict::Expired:         return "peer expired";
            case Verdict::Cooldown:        return "handshake cooldown";
            case Verdict::Skew:            return "timestamp outside allowed skew";
            case Verdict::Replay:          return "timestamp not newer than last handshake (replay)";
            case Verdict::BadEphemeralKey: return "all-zero ephemeral key";
        }
        return "unknown verdict";
    }
    [[nodiscard]] constexpr Error toError(Verdict v) noexcept {
        switch (v) {
            case Verdict::Accept: return Error::None;
            case Verdict::Expired: return Error::Expired;
            case Verdict::Skew: return Error::ClockSkew;
            case Verdict::Replay: return Error::HandshakeReplayed;
            case Verdict::BadEphemeralKey: return Error::BadEphemeralKey;
            case Verdict::Cooldown: return Error::RateLimited;
        }
        return Error::None;
    }

    class BaseSession {
    public:
        enum class Action : std::uint8_t { None, ResendHello, SendKeepAlive, NewHandshake };

        // Server: one session per peer in peers.toml.
        BaseSession(MonoTime now, std::uint32_t tunnelIp, Id id) noexcept;

        // Client: one session towards the server. Never expires on its own.
        BaseSession(MonoTime now, Id id, const Net::Address& peer) noexcept;
        
        virtual ~BaseSession() noexcept;

        // Sessions hold key material: they are never copied or moved.
        BaseSession(const BaseSession&) = delete;
        BaseSession& operator=(const BaseSession&) = delete;
        BaseSession(BaseSession&&) = delete;
        BaseSession& operator=(BaseSession&&) = delete;

        // Getters 
        [[nodiscard]] State state() const noexcept { return state_; }
        [[nodiscard]] Error error() const noexcept { return error_; }
        [[nodiscard]] Id id() const noexcept { return id_; }
        [[nodiscard]] const Net::Address& peerAddress() const noexcept { return peerAddress_; }
        [[nodiscard]] std::uint32_t tunnelIp() const noexcept { return tunnelIp_; }
        [[nodiscard]] Protocol::CipherSuite cipher() const noexcept { return chiperType_; }
        [[nodiscard]] std::uint64_t bytesSent() const noexcept { return bytesSent_; }
        [[nodiscard]] std::uint64_t bytesReceived() const noexcept { return bytesReceived_; }
        
        [[nodiscard]] bool isEstablished() const noexcept { return state_ == State::Established || state_ == State::Idle; }
        [[nodiscard]] bool isEnded() const noexcept { return state_ == State::Closed || state_ == State::Error; }
        [[nodiscard]] bool canReceive() const noexcept { return state_ == State::AwaitingData || isEstablished(); }

        [[nodiscard]] auto sinceCreated() const noexcept { return elapsed(createdAt_); }
        
        [[nodiscard]] auto age() const noexcept {return elapsed(establishedAt_);}
        [[nodiscard]] auto sinceLastActivity() const noexcept {return elapsed(lastActivityAt_);}
        [[nodiscard]] auto sinceEnded() const noexcept {return elapsed(endedAt_); }

        [[nodiscard]] Verdict checkAfterDecrypt(TimestampMs timestamp, std::chrono::milliseconds maxSkew,const Crypto::EPK& peerEphemeralKey) const noexcept;

            
        // called once per accepted handshake after all checks passed (nothing after it can fail):
        // server in handleHello, client in completeHandshake.
        // Resets the old state (keeps the last handshake timestamp for replay protection),
        // records the peer address and timestamp, installs the keys and cipher,
        // state = AwaitingData. `keys` is wiped before returning.
        void beginSession(const Net::Address& from, TimestampMs timestamp,Crypto::AnySessionKeys&& keys, Protocol::CipherSuite cipher,MonoTime now) noexcept;
       
        void markEstablished(MonoTime now) noexcept;

        // Data path 
        [[nodiscard]] Result<std::uint64_t> nextCounter() noexcept;

        // Encrypts buffer[0 .. plaintextLen) in place and appends the tag.
        // Returns the ciphertext length (plaintext + tag).
        [[nodiscard]] Result<std::size_t> sealPacket( std::uint64_t counter,ByteSpan buffer, std::size_t plaintextLen, ConstByteSpan ad) noexcept;

        //Before decrypt: state, size, and a read-only replay check (window untouched).
        // After decrypt:  commits the counter to the replay window, then marks activity.
        // A forged packet can never move the window or keep the session alive.
        // Returns the plaintext length.
        [[nodiscard]] Result<std::size_t> openPacket(ByteSpan packet, ConstByteSpan ad, std::uint64_t counter, MonoTime now) noexcept;

        // Setters 
        void setId(Id id) noexcept { id_ = id; }
        void setPeerAddress(const Net::Address& addr) noexcept { peerAddress_ = addr; }
       
        [[nodiscard]] virtual Action tick(MonoTime now, WallTime wall) noexcept = 0;

        void fail(Error e, MonoTime now) noexcept;
        void close(Error e, MonoTime now) noexcept;
        
        

    protected:
        void reset(MonoTime now) noexcept;
        void wipeKeys() noexcept;
        void onAuthenticated(MonoTime now) noexcept;

        Net::Address peerAddress_;
        std::uint32_t tunnelIp_{0};
        State state_{State::Pending};
        Error error_{Error::None};
        MonoTime createdAt_;   // when the session (or its latest handshake) started
        MonoTime establishedAt_;   // when the first authenticated packet arrived
        MonoTime lastActivityAt_;  // when the last authenticated packet arrived
        MonoTime endedAt_;  // when the session was closed or failed
        Protocol::CipherSuite chiperType_{Protocol::CipherSuite::XChaCha20Poly1305};

    private:
        void end(State s, Error e, MonoTime now) noexcept;

        Crypto::AnySessionKeys keys_{};
        Crypto::ReplayWindow replayWindow_{};
        std::uint64_t sendCounter_{0};
        std::uint64_t bytesSent_{0};
        std::uint64_t bytesReceived_{0};

        // Handshake history. NOT cleared by reset() replay protection must
        // outlive.
        TimestampMs lastHandshakeTimestamp_{0};


        Id id_{0};
    };

} // namespace Burrow::Session