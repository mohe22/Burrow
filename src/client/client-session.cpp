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
        acceptHandshake(from, serverTimestamp, now);   
        setId(assigned.sessionId);
        tunnelIp_ = assigned.ip;
        prefix_ = assigned.prefix;

        markAwaitingData(std::move(keys), cipher);
        markEstablished(now);                  

        wipePending();
        inFlight_ = false;
        lastKeepAliveAt_ = MonoTime{};
    }

    ClientSession::Action ClientSession::tick(MonoTime now, WallTime wall) noexcept {
        // if session closed or Error set None
        if (isEnded())
            return Action::None;                 
      

        // Waiting for the Reply Hellos go out every helloRetry, helloAttempts times.
        if (inFlight_) {
              // still waiting for the last Hello
            if (now - helloSentAt_ < timers_.helloRetry)
                return Action::None;      

            // waited after the last one too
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

        // Session too old: new handshake. The old keys keep working until the Reply arrives.
        if (age(now) >= timers_.hardLimit)
            return Action::NewHandshake;

        const auto silent = sinceLastActivity(now);
        // server looks dead
        if (silent >= timers_.keepAliveInterval * 2)
            return Action::NewHandshake;   

        if (silent >= timers_.keepAliveInterval && now - lastKeepAliveAt_ >= timers_.keepAliveInterval)
            return Action::SendKeepAlive;

        return Action::None;
    }

} // namespace Burrow::Client