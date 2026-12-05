#pragma once
#include <burrow/session/base-session.hpp>
namespace Burrow::Server {
    enum class HelloVerdict : std::uint8_t { Accept, Expired, Cooldown, Skew, Replay };

    constexpr std::string_view toString(HelloVerdict v) noexcept {
        switch (v) {
        case HelloVerdict::Accept:   return "accepted";
        case HelloVerdict::Expired:  return "peer expired";
        case HelloVerdict::Cooldown: return "hello too soon after the last one";
        case HelloVerdict::Skew:     return "timestamp outside the allowed clock skew";
        case HelloVerdict::Replay:   return "timestamp not newer than the last accepted hello";
        }
        return "unknown";
    }
    class ServerSession : public Session::BaseSession {
        public:
            ~ServerSession() noexcept;
            ServerSession(const ServerSession&) = delete;
            ServerSession& operator=(const ServerSession&) = delete;
            ServerSession(ServerSession&&) noexcept = delete;
            ServerSession& operator=(ServerSession&&) noexcept = delete;
            explicit ServerSession(MonoTime now,uint32_t tunnelIp,WallTime expireAt,Session::Id id) noexcept;
            [[nodiscard]] Session::BaseSession::Action tick(MonoTime now, WallTime wall) noexcept override;

             template<typename Duration>
            [[nodiscard]] bool inHelloCooldown(const Duration& cooldown) const noexcept {
                return lastHelloAt_ && !isExpired(*lastHelloAt_, cooldown);
            }
            
            void setLastHelloAt(MonoTime t) noexcept { lastHelloAt_ = t; }

            // Checks that need no crypto. Run them BEFORE decrypting.
            [[nodiscard]] HelloVerdict checkBeforeDecrypt(WallTime wall, std::chrono::milliseconds cooldown) const noexcept;

            // Checks on the decrypted timestamp. Run them AFTER decrypting.
            [[nodiscard]] HelloVerdict checkAfterDecrypt(TimestampMs timestamp, std::chrono::milliseconds maxSkew) const noexcept;

            // Everything that changes when a Hello is accepted. Call it only after every check passed.
            void acceptHello(const Net::Address& from, TimestampMs timestamp, MonoTime now) noexcept;

        private:
            TimestampMs lastHelloMs_{0};
            std::optional<MonoTime> lastHelloAt_;   // when the last ACCEPTED Hello arrived, on our clock

    };

}  // namespace Burrow::Server