#include <burrow/server/server-session.hpp>
#include <burrow/config/config.hpp>

namespace Burrow::Server {

    ServerSession::ServerSession(MonoTime now, std::uint32_t tunnelIp, WallTime expireAt, Session::Id id) noexcept
        : BaseSession(now, tunnelIp, expireAt, id) {}

    ServerSession::ServerSession(MonoTime now, Session::Id id, const Net::Address& peer) noexcept
        : BaseSession(now, id, peer) {}

    ServerSession::~ServerSession() noexcept {
        close(Session::Error::None, monoNow());
    }

    ServerSession::Action ServerSession::tick(MonoTime now, WallTime wall) noexcept {
        if (isEnded())
            return Action::None;

        if (wall >= expireAt_) {
            close(Session::Error::Expired, now);
            return Action::None;
        }

        const auto& timers = Config::Server::instance().timers();

        if (isEstablished() && age(now) >= timers.hardLimit) {
            close(Session::Error::SessionTooOld, now);
            return Action::None;
        }

        switch (state()) {
            case Session::State::Pending:
                // Peer loaded, no handshake yet. Nothing can time out.
                break;

            case Session::State::AwaitingData:
                // Reply sent, but the client never confirmed with a Data packet.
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

        return Action::None;
    }

} // namespace Burrow::Server