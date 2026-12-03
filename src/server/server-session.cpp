#include <burrow/server/server-session.hpp>
#include <burrow/config/config.hpp>

namespace Burrow::Server {

    ServerSession::ServerSession(MonoTime now,uint32_t tunnelIp,std::optional<WallTime> expireAt,const Net::Address& peerAddress) noexcept : 
    BaseSession(now,tunnelIp,expireAt,peerAddress) {
    }

    ServerSession::~ServerSession() noexcept {
        close(Burrow::Session::Error::None,MonoTime::clock::now());
    }



    Session::BaseSession::Action ServerSession::tick(MonoTime now, WallTime wall) noexcept {
        if (state() == Session::State::Closed || state() == Session::State::Error)
            return Session::BaseSession::Action::None;

        if (expireAt_ && wall >= *expireAt_) {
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
    
} // namespace Burrow::Server
