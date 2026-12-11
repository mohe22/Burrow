#pragma once

#include <burrow/server/server-session.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/config/config.hpp>
#include <burrow/core/timer.hpp>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <unordered_map>
#include <utility>

namespace Burrow::Server {

    // Owns every server session and indexes it three ways:
    // by session ID (Data packets), public key (Hello) and tunnel IP (packets from the TUN device).
    //
    // The manager is the only owner. Lookups return a plain ServerSession*:
    //   - use it inside the current function only, never store it;
    //   - for async work (io_uring, timers) keep the session ID and look it up again later.
    // A pointer stays valid until that session is removed.
    //
    // Not thread-safe: use it from the event loop thread only.
    class SessionManager {
    public:
        using SessionId = Session::Id;

        // Reserves room for `maxSessions` so the maps never rehash while serving.
        explicit SessionManager(std::size_t maxSessions);
        ~SessionManager() = default;

        SessionManager(const SessionManager&) = delete;
        SessionManager& operator=(const SessionManager&) = delete;
        SessionManager(SessionManager&&) = delete;
        SessionManager& operator=(SessionManager&&) = delete;

        // Loads the [[peers]] list and creates one session per valid peer.
        // Bad or duplicate peers are logged and skipped. Fails only if the file can not be read.
        Result<void> loadPeers(const std::string& path, const Config::ServerInterface& interface) noexcept;

      
        // Removes a session from all indexes. returns false if the ID is unknown.
        bool remove(SessionId id) noexcept;

        // Removes every session whose peer expired at or before now. Returns how many.
        std::size_t removeExpired(WallTime now) noexcept;

        // Removes every session for which "pred(const ServerSession&)"" returns true.returns how many.
        template<typename Pred>
        std::size_t removeIf(Pred&& pred);

        // Return nullptr if not found. Don't store the pointer (see class comment).
        [[nodiscard]] ServerSession* findById(SessionId id) const noexcept;
        [[nodiscard]] ServerSession* findByPublicKey(const Crypto::PK& publicKey) const noexcept;
        [[nodiscard]] ServerSession* findByTunnelIp(std::uint32_t tunnelIp) const noexcept;

        [[nodiscard]] bool contains(SessionId id) const noexcept { return sessions_.contains(id); }
        [[nodiscard]] bool hasPublicKey(const Crypto::PK& key) const noexcept { return publicKeys_.contains(key); }
        [[nodiscard]] bool hasTunnelIp(std::uint32_t ip) const noexcept { return tunnelIps_.contains(ip); }

        [[nodiscard]] std::size_t size() const noexcept { return sessions_.size(); }
        [[nodiscard]] bool empty() const noexcept { return sessions_.empty(); }
        [[nodiscard]] bool full() const noexcept { return sessions_.size() >= maxSessions_; }
        [[nodiscard]] std::size_t maxSessions() const noexcept { return maxSessions_; }

        template<typename Fn>
        void forEach(Fn&& fn);

    private:
        // Creates a session and registers it in all three indexes or in none.
        // Errors: SessionLimitReached, DuplicatePublicKey, DuplicateTunnelIp, Unknown.
        [[nodiscard]] Result<ServerSession*> createSession(const Crypto::PK& publicKey,const Crypto::BoxSharedKey& box,std::uint32_t tunnelIp,WallTime expiresAt) noexcept;

        // ServerSession knows its own tunnel IP and expiry, but not its public key,
        // so the key is kept here to remove it from publicKeys_ later.
        struct Entry {
            std::unique_ptr<ServerSession> session;
            Crypto::PK publicKey{};
        };

        using SessionMap = std::unordered_map<SessionId, Entry>;

        // Random, never 0 (0 is kept as "no session"), never already in use.
        [[nodiscard]] SessionId generateId() const noexcept;

        // Erases one session from all three maps; returns the next iterator.
        SessionMap::iterator erase(SessionMap::iterator it) noexcept;

        // X25519 publick key is alredy random so it's safe to use first 8 bytes as hash
        struct PublicKeyHash {
            std::size_t operator()(const Crypto::PK& key) const noexcept {
                std::size_t hash;
                std::memcpy(&hash, key.data(), sizeof(hash));
                return hash;
            }
        };

        std::size_t maxSessions_;

    
        SessionMap sessions_;

        // Both point straight at the session: one lookup on the hot path.
        // Safe because erase() removes a session from all three maps together.
        std::unordered_map<Crypto::PK, ServerSession*, PublicKeyHash> publicKeys_;
        std::unordered_map<std::uint32_t, ServerSession*> tunnelIps_;
    };

    template<typename Pred>
    std::size_t SessionManager::removeIf(Pred&& pred) {
        std::size_t removed{};
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            if (pred(std::as_const(*it->second.session))) {
                it = erase(it);
                ++removed;
            } else {
                ++it;
            }
        }
        return removed;
    }

    template<typename Fn>
    void SessionManager::forEach(Fn&& fn) {
        for (auto& [id, entry] : sessions_)
            fn(*entry.session);
    }

}