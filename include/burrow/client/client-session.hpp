#pragma once

#include <burrow/config/config.hpp>
#include <burrow/session/base-session.hpp>

namespace Burrow::Client {

 
    class ClientSession final : public Session::BaseSession {
    public:
        struct Assignment {
            Session::Id sessionId{};
            std::uint32_t ip{};    
            std::uint8_t prefix{};
        };

        ClientSession(MonoTime now, const Net::Address& server, const Config::ClientTimers& timers) noexcept;
        ~ClientSession() noexcept override;

        [[nodiscard]] bool handshakeInFlight() const noexcept { return inFlight_; }
        [[nodiscard]] const Crypto::EKeyPair& ephemeral() const noexcept { return pending_; }
        [[nodiscard]] std::uint8_t prefix() const noexcept { return prefix_; }
        void beginHandshake(const Crypto::EKeyPair& eph, MonoTime now) noexcept;
        void completeHandshake(const Net::Address& from, TimestampMs serverTimestamp, const Assignment& assigned,Crypto::AnySessionKeys&& keys, Protocol::CipherSuite cipher, MonoTime now) noexcept;

        void noteHelloSent(MonoTime now,TimestampMs echoed) noexcept { helloSentAt_ = now; ++helloCount_;helloTimesampt=echoed; }
        // True only if `echoed` is the timestamp of the LATEST Hello we sent.
        [[nodiscard]] bool isEchoOfLastHello(TimestampMs echoed) const noexcept {
            return helloTimesampt != 0 && echoed == helloTimesampt;
        }
        [[nodiscard]] Action tick(MonoTime now, WallTime wall) noexcept override;

    private:
        void wipePending() noexcept;

        const Config::ClientTimers& timers_;
        uint8_t helloCount_{0};
        Crypto::EKeyPair pending_{};
        bool inFlight_{false};
        MonoTime helloSentAt_{};
        MonoTime lastKeepAliveAt_{};
        std::uint8_t prefix_{0};
        TimestampMs helloTimesampt{0}; 
    };

} // namespace Burrow::Client