#pragma once

#include <burrow/session/base-session.hpp>
#include <burrow/server/token-bucket.hpp>

namespace Burrow::Server {


    class ServerSession final : public Session::BaseSession {
    public:
        ServerSession(MonoTime now, std::uint32_t tunnelIp, WallTime expireAt, Session::Id id) noexcept;
        ServerSession(MonoTime now, Session::Id id, const Net::Address& peer) noexcept;
        ~ServerSession() noexcept override;
        [[nodiscard]] Action tick(MonoTime now, WallTime wall) noexcept override;
        [[nodiscard]] bool allowHello(MonoTime now) noexcept { return helloBudget_.take(now); }
        private:
            // A real client retries every few seconds, so this is generous.
            TokenBucket helloBudget_{0.1 /*one new token per 10 s*/, 3.0 /*burst*/};
    };

} // namespace Burrow::Server