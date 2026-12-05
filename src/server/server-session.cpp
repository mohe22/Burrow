#include <burrow/server/server-session.hpp>
#include <burrow/config/config.hpp>

namespace Burrow::Server {

    ServerSession::ServerSession(MonoTime now,uint32_t tunnelIp,WallTime expireAt,Session::Id id) noexcept 
    : BaseSession(now,tunnelIp,expireAt,id) {}

    ServerSession::~ServerSession() noexcept {
        close(Burrow::Session::Error::None,MonoTime::clock::now());
    }



    Session::BaseSession::Action ServerSession::tick(MonoTime now, WallTime wall) noexcept {
        if (state() == Session::State::Closed || state() == Session::State::Error)
            return Session::BaseSession::Action::None;

        if (wall >= expireAt_) {
            close(Session::Error::Expired, now);
            return Session::BaseSession::Action::None;
        }
        const auto& timers = Config::Server::instance().timers();
        if (state() != Session::State::Pending && age(now) >= timers.hardLimit) {
            close(Session::Error::SessionTooOld, now);
            return Session::BaseSession::Action::None;
        }
        
        switch (state()) {
            case Session::State::Pending:
                if (sinceCreated(now) >= timers.confirmTimeout) 
                    fail(Session::Error::ConfirmTimeout, now);
                
                break;
            case Session::State::Established:
                if (sinceLastActivity(now) >= timers.idleAfter) 
                    state_ = Session::State::Idle;
                
                break;
            case Session::State::Idle:
                if (sinceLastActivity(now) >= timers.closeAfter) 
                    close(Session::Error::IdleTimeout, now);
                break;
            default:
                break;
        }
        // Server does not send anything on its own.
        return Session::BaseSession::Action::None; 
    }
    HelloVerdict ServerSession::checkBeforeDecrypt(WallTime wall, std::chrono::milliseconds cooldown) const noexcept {
        if (wall >= expireAt_)    return HelloVerdict::Expired;
        if (inHelloCooldown(cooldown)) return HelloVerdict::Cooldown;
        return HelloVerdict::Accept;
    }

    HelloVerdict ServerSession::checkAfterDecrypt(TimestampMs timestamp, std::chrono::milliseconds maxSkew) const noexcept {
        if (!isTimestampFresh(timestamp, maxSkew)) return HelloVerdict::Skew;
        if (timestamp <= lastHelloMs_)  return HelloVerdict::Replay;
        return HelloVerdict::Accept;
    }

    void ServerSession::acceptHello(const Net::Address& from, TimestampMs timestamp, MonoTime now) noexcept {
        reset(now);                  
        setPeerAddress(from);
        lastHelloMs_ = timestamp;
        lastHelloAt_ = now;
    }

} // namespace Burrow::Server
