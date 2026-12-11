#include <burrow/server/session-manager.hpp>
#include <burrow/server/error.hpp>
#include <burrow/config/error.hpp>
#include <burrow/core/log.hpp>
#include <burrow/core/defer.hpp>

namespace Burrow::Server {

    SessionManager::SessionManager(std::size_t maxSessions)
        : maxSessions_{maxSessions} {
        sessions_.reserve(maxSessions);
        publicKeys_.reserve(maxSessions);
        tunnelIps_.reserve(maxSessions);
    }

    Result<void> SessionManager::loadPeers(const std::string& path,const Config::ServerInterface& interface) noexcept {
        auto file = Config::loadTomlFile(path);
        if (!file)
            return fail(file.error());

        const auto* peers = (*file)["peers"].as_array();
        if (!peers)
            return fail(Config::Error::InvalidPeerEntry);

        const std::uint32_t serverIp  = interface.ip;
        const std::uint32_t mask = interface.prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - interface.prefix));
        const std::uint32_t network = serverIp & mask;
        const std::uint32_t broadcast = network | ~mask;

        std::size_t loaded{};
        const auto& sk = Config::Server::instance().keys().privateKey;

        for (const auto& entry : *peers) {
            auto peer = Config::loadPeer(entry, serverIp, mask, network, broadcast);
            if (!peer) {
                Log::error("failed to load peer: {}", peer.error().message());
                continue;
            }
            auto box = Crypto::boxPrecompute(peer->publickKey, sk);
            if (!box) {
                Log::error("failed to load peer '{}': {}", peer->name, box.error().message());
                continue;
            }

            const Defer wipeBox{[&]() noexcept { Crypto::clearBuffer(box->data(), box->size()); }};
            
            auto session = createSession(peer->publickKey,*box, peer->ip, peer->expiresAt);
            if (!session) {
                Log::error("failed to load peer '{}': {}", peer->name, session.error().message());
                continue;
            }

            ++loaded;
            Log::info("peer loaded: {}", peer->name);
        }
        Log::info("{} of {} peers loaded", loaded, peers->size());
        return {};
    }

    Result<ServerSession*>
    SessionManager::createSession(const Crypto::PK& publicKey,const Crypto::BoxSharedKey& box,std::uint32_t tunnelIp,WallTime expiresAt) noexcept {
        if (full())
            return fail(Error::SessionLimitReached);
        if (publicKeys_.contains(publicKey))
            return fail(Error::DuplicatePublicKey);
        if (tunnelIps_.contains(tunnelIp))
            return fail(Error::DuplicateTunnelIp);

        const SessionId id = generateId();
        uint8_t step{};

        try {
            auto owned = std::make_unique<ServerSession>(monoNow(), tunnelIp, expiresAt, id,box);
            ServerSession* session = owned.get();
            sessions_.emplace(id, Entry{std::move(owned), publicKey});
            
            step = 1;
            publicKeys_.emplace(publicKey, session);
            step = 2;
            tunnelIps_.emplace(tunnelIp, session);

            return session;
        } catch (...) {
            if (step >= 2) publicKeys_.erase(publicKey);
            if (step >= 1) sessions_.erase(id);
            return fail(Error::OutOfMemory);
        }
    }

    bool SessionManager::remove(SessionId id) noexcept {
        const auto it = sessions_.find(id);
        if (it == sessions_.end())
            return false;
        erase(it);
        return true;
    }

    std::size_t SessionManager::removeExpired(WallTime now) noexcept {
        std::size_t removed{};
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            if (it->second.session->expireAt() <= now) {
                it = erase(it);
                ++removed;
            } else {
                ++it;
            }
        }
        return removed;
    }

    ServerSession* SessionManager::findById(SessionId id) const noexcept {
        const auto it = sessions_.find(id);
        return it != sessions_.end() ? it->second.session.get() : nullptr;
    }

    ServerSession* SessionManager::findByPublicKey(const Crypto::PK& publicKey) const noexcept {
        const auto it = publicKeys_.find(publicKey);
        return it != publicKeys_.end() ? it->second : nullptr;
    }

    ServerSession* SessionManager::findByTunnelIp(std::uint32_t tunnelIp) const noexcept {
        const auto it = tunnelIps_.find(tunnelIp);
        return it != tunnelIps_.end() ? it->second : nullptr;
    }

    SessionManager::SessionId SessionManager::generateId() const noexcept {
        SessionId id{};

        do {
            Crypto::addRandomBytes(&id, sizeof(id));
        } while (id == 0 || sessions_.contains(id));
        return id;
    }

    SessionManager::SessionMap::iterator SessionManager::erase(SessionMap::iterator it) noexcept {
        publicKeys_.erase(it->second.publicKey);
        tunnelIps_.erase(it->second.session->tunnelIp());
        return sessions_.erase(it);
    }

}