#pragma once

#include <burrow/session/base-session.hpp>
#include <burrow/server/token-bucket.hpp>

namespace Burrow::Server {

    class ServerSession final : public Session::BaseSession {
    public:

        ServerSession(MonoTime now, std::uint32_t tunnelIp, WallTime expireAt,
                    Session::Id id, const Crypto::BoxSharedKey& boxKey) noexcept;

        ~ServerSession() noexcept override;

        [[nodiscard]] Action tick(MonoTime now, WallTime wall) noexcept override;

        [[nodiscard]] WallTime expireAt() const noexcept { return expireAt_; }
        [[nodiscard]] bool expired(WallTime wall) const noexcept { return wall >= expireAt_; }

        // Before decrypt: costs no crypto, changes nothing.
        // (The checks that need the decrypted body are in BaseSession::checkAfterDecrypt.)
        [[nodiscard]] Session::Verdict checkBeforeDecrypt(WallTime wall) const noexcept {
            return expired(wall) ? Session::Verdict::Expired : Session::Verdict::Accept;
        }

        // Per-peer Hello budget. Call right before decrypting.
        [[nodiscard]] bool allowHello(MonoTime now) noexcept { return helloBudget_.take(now); }
        const Crypto::BoxSharedKey& boxKey() const noexcept { return boxKey_; }
    private:
        WallTime expireAt_;   
        Crypto::BoxSharedKey boxKey_; // used to encrypt and decrypt the Hello packets.

        // 3 Hellos burst, then one new token per 10 s.
        TokenBucket helloBudget_{0.1, 3.0};
    };

} // namespace Burrow::Server