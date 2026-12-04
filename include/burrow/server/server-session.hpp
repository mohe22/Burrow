#pragma once
#include <burrow/session/base-session.hpp>
namespace Burrow::Server {

    class ServerSession : public Session::BaseSession {
        public:
            ~ServerSession() noexcept;
            ServerSession(const ServerSession&) = delete;
            ServerSession& operator=(const ServerSession&) = delete;
            ServerSession(ServerSession&&) noexcept = delete;
            ServerSession& operator=(ServerSession&&) noexcept = delete;
            explicit ServerSession(MonoTime now,uint32_t tunnelIp,WallTime expireAt,Session::Id id) noexcept;
            [[nodiscard]] Session::BaseSession::Action tick(MonoTime now, WallTime wall) noexcept override;
        private:
    };

}  // namespace Burrow::Server