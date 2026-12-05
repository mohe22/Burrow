#pragma once

#include <burrow/core/timer.hpp>
#include <burrow/crypto/types.hpp>
#include <burrow/crypto/replay_window.hpp>
#include <burrow/net/address.hpp>
#include <burrow/session/error.hpp>

#include <burrow/protocol/packet-type.hpp>




namespace Burrow::Session {

    using Id = std::uint32_t;

    enum class State : std::uint8_t {
        Pending,
        Established,
        Idle,
        Closed,
        Error
    };
    class BaseSession {
        public:
        enum class Action : std::uint8_t { None, ResendHello, SendKeepAlive, NewHandshake };

        explicit BaseSession(MonoTime now,std::uint32_t tunnelIp,WallTime expireAt,Id id) noexcept;
        
        virtual ~BaseSession() noexcept;


        BaseSession(const BaseSession&) = delete;
        BaseSession& operator=(const BaseSession&) = delete;
        BaseSession(BaseSession&&) noexcept = default;
        BaseSession& operator=(BaseSession&&) noexcept = default;
        
        [[nodiscard]] State state() const noexcept { return state_; }
        [[nodiscard]] Error error() const noexcept { return error_; }
        [[nodiscard]] Id id() const noexcept { return id_; }
        [[nodiscard]] const Net::Address& peerAddress() const noexcept { return peerAddress_; }
        [[nodiscard]] std::uint32_t tunnelIp() const noexcept { return tunnelIp_; }
        [[nodiscard]] const WallTime expireAt() const  noexcept { return expireAt_; }
        [[nodiscard]] std::uint64_t bytesSent() const noexcept { return bytesSent_; }
        [[nodiscard]] std::uint64_t bytesReceived() const noexcept { return bytesReceived_; }

        [[nodiscard]] bool isEstablished() const noexcept { return state_ == State::Established || state_ == State::Idle; }
        [[nodiscard]] bool isEnded() const noexcept { return state_ == State::Closed || state_ == State::Error; }

        [[nodiscard]] auto sinceCreated(MonoTime now) const noexcept { return now - createdAt_; }
        [[nodiscard]] auto age(MonoTime now) const noexcept { return now - establishedAt_; }
        [[nodiscard]] auto sinceLastActivity(MonoTime now) const noexcept { return now - lastActivityAt_; }
        [[nodiscard]] auto sinceEnded(MonoTime now) const noexcept { return now - endedAt_; }

        [[nodiscard]] Result<std::uint64_t> nextCounter() noexcept;

        [[nodiscard]] Result<std::size_t> sealPacket(std::uint64_t counter, ByteSpan buffer, std::size_t plaintextLen, ConstByteSpan ad) noexcept;
        [[nodiscard]] Result<std::size_t> openPacket(ByteSpan packet, ConstByteSpan ad, std::uint64_t counter, MonoTime now) noexcept;
        
        // setters:
        // Call only after a packet decrypts and passes the replay check.
        void setId(Id id) noexcept { id_ = id; }
        void setPeerAddress(const Net::Address& addr) noexcept { peerAddress_ = addr; }
        void setChiper(Protocol::CipherSuite chiper) noexcept {chiperType_ = chiper;}
        // Called once per second by the owner, with the same `now` and `wall` for every session.
        // Must check, in this order:
        //   0. state is Closed or Error  -> return Action::None
        //   1. wall >= expireAt_ -> close(Error::Expired)
        //   2. not Pending and age >= hardLimit -> close(Error::SessionTooOld)
        //   3. then, by state:
        //        Pending   sinceCreated >= confirmTimeout -> fail(Error::ConfirmTimeout)
        //        Established  sinceLastActivity >= idleAfter -> state_ = Idle
        //        Idle  sinceLastActivity >= closeAfter-> close(Error::IdleTimeout)
        //   Server: only changes state, always returns Action::None.
        //   Client: also returns what the caller must send (resend hello, keep-alive, new handshake).
        [[nodiscard]] virtual Action tick(MonoTime now, WallTime wall) noexcept = 0;
        void fail(Error e, MonoTime now) noexcept;
        void close(Error e, MonoTime now) noexcept;
    protected:
        void reset(MonoTime now) noexcept;
        void markEstablished(MonoTime now) noexcept;
        void wipeKeys() noexcept;
        void onAuthenticated(MonoTime now) noexcept;


        Net::Address peerAddress_;
        uint32_t tunnelIp_{0}; 
        State state_{State::Pending};
        Error error_{};
        // when the session was created.
        MonoTime createdAt_;
        // when the session was established (first authenticated packet).
        MonoTime establishedAt_;
        // when the last authenticated packet was received.
        MonoTime lastActivityAt_; 
        // when the session was ended (closed or error).
        MonoTime endedAt_;
        WallTime expireAt_; // from peers.toml, none = never
        
        Protocol::CipherSuite chiperType_{Protocol::CipherSuite::XChaCha20Poly1305};
    private:
        void end(State s, Error e, MonoTime now) noexcept;

        Crypto::ReplayWindow replayWindow_{};
        std::uint64_t sendCounter_{0};
        Id id_{0};
        Crypto::AnySessionKeys keys_{};
        std::uint64_t bytesSent_{0};
        std::uint64_t bytesReceived_{0};
        
    };

} // namespace Burrow::Session