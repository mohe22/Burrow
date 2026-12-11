#include <burrow/server/server-session.hpp>
#include <burrow/config/config.hpp>

namespace Burrow::Server {

    ServerSession::ServerSession(MonoTime now, std::uint32_t tunnelIp, WallTime expireAt,Session::Id id, const Crypto::BoxSharedKey& boxKey) noexcept
        : BaseSession(now, tunnelIp, id), expireAt_{expireAt}, boxKey_{boxKey} {}

    ServerSession::~ServerSession() noexcept {
        Crypto::clearBuffer(boxKey_.data(), boxKey_.size());
        close(Session::Error::None, monoNow());
    }
    bool ServerSession::allowHello(MonoTime now) noexcept {
        if (now - lastHelloAt_ < Config::Server::instance().timers().helloCooldown)
            return false;
        lastHelloAt_ = now;
            return true;
    }
    ServerSession::Action ServerSession::tick(MonoTime now, WallTime wall) noexcept {
        if (isEnded())
            return Action::None;

         if (expired(wall)) {
            close(Session::Error::Expired, now);
            return Action::None;
        }

        const auto& timers = Config::Server::instance().timers();

        if (isEstablished() && age() >= timers.hardLimit) {
            close(Session::Error::SessionTooOld, now);
            return Action::None;
        }

        switch (state()) {
            case Session::State::Pending:
                // Peer loaded, no handshake yet. Nothing can time out.
                break;

            case Session::State::AwaitingData:
                // Reply sent, but the client never confirmed with a Data packet.
                if (sinceCreated() >= timers.confirmTimeout)
                    fail(Session::Error::ConfirmTimeout, now);
                break;

            case Session::State::Established:
                if (sinceLastActivity() >= timers.idleAfter)
                    state_ = Session::State::Idle;
                break;

            case Session::State::Idle:
                if (sinceLastActivity() >= timers.closeAfter)
                    close(Session::Error::IdleTimeout, now);
                break;

            default:
                break;
        }

        return Action::None;
    }

} // namespace Burrow::Server