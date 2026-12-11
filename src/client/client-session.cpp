#include <burrow/client/client-session.hpp>

namespace Burrow::Client {

    ClientSession::ClientSession(MonoTime now, const Net::Address& server, const Config::ClientTimers& timers) noexcept
        : BaseSession(now, 0, server), timers_{timers} {}

    ClientSession::~ClientSession() noexcept {
        wipePending();
    }

    void ClientSession::wipePending() noexcept {
        Crypto::clearBuffer(pending_.e_sk.data(), pending_.e_sk.size());
    }

    void ClientSession::beginHandshake(const Crypto::EKeyPair& eph, MonoTime now) noexcept {
        pending_ = eph;
        inFlight_ = true;
        helloCount_ = 0;
        helloSentAt_ = now;
    }

    void ClientSession::completeHandshake(const Net::Address& from, TimestampMs serverTimestamp, const Assignment& assigned,Crypto::AnySessionKeys&& keys, Protocol::CipherSuite cipher, MonoTime now) noexcept {
        beginSession(from, serverTimestamp, std::move(keys), cipher, now);

        setId(assigned.sessionId);
        tunnelIp_ = assigned.ip;
        prefix_ = assigned.prefix;

        // The client has already received the Reply, so it is established immediately.
        markEstablished(now);

        wipePending();
        inFlight_ = false;
        lastKeepAliveAt_ = MonoTime{};
    }

    ClientSession::Action ClientSession::tick(MonoTime now, WallTime) noexcept {
        // Session closed or failed.
        if (isEnded())
            return Action::None;

        // Waiting for the Reply. Resend Hello after helloRetry.
        if (inFlight_) {
            // Still waiting for the last Hello.
            if (!isExpired(helloSentAt_, timers_.helloRetry))
                return Action::None;

            // Exhausted all Hello attempts.
            if (helloCount_ >= timers_.helloAttempts) {
                wipePending();
                inFlight_ = false;
                fail(Session::Error::HelloGiveUp, now);
                return Action::None;
            }

            return Action::ResendHello;
        }

        if (!isEstablished())
            return Action::None;

        // Session too old initiate a new handshake.
        // Old keys remain valid until the Reply arrives.
        if (elapsed(establishedAt_) >= timers_.hardLimit)
            return Action::NewHandshake;

        // Server looks dead.
        const auto silent = elapsed(lastActivityAt_);

        if (silent >= timers_.keepAliveInterval * 2)
            return Action::NewHandshake;

        if (silent >= timers_.keepAliveInterval &&!isExpired(lastKeepAliveAt_, timers_.keepAliveInterval))
            return Action::SendKeepAlive;

        return Action::None;
    }

} // namespace Burrow::Client