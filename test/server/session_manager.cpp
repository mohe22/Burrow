#include <burrow/config/config.hpp>
#include <burrow/core/log.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/server/error.hpp>
#include <burrow/server/session-manager.hpp>

#include "test_util.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <set>
#include <string>
#include <vector>

using namespace Burrow;
using Server::ServerSession;
using Server::SessionManager;

namespace {

    constexpr auto serverConfigPath =
        "/home/mohe/Documents/c++/Burrow/config/server.config.example.toml";

    constexpr auto peerConfigPath =
        "/home/mohe/Documents/c++/Burrow/config/peer.config.example.toml";

    constexpr std::uint32_t BASE_IP = 0x0A630001u;

    std::string ipToString(std::uint32_t ip) {
        in_addr addr{};
        addr.s_addr = htonl(ip);
        char text[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &addr, text, sizeof(text));
        return text;
    }

    std::string timeToString(WallTime t) {
        return std::format("{:%F %T} UTC", std::chrono::floor<std::chrono::seconds>(t));
    }

    Crypto::PK randomKey() {
        Crypto::PK key{};
        Crypto::addRandomBytes(key.data(), key.size());
        return key;
    }

    Crypto::PK keyFor(std::uint8_t n) {
        Crypto::PK key{};
        key.fill(n);
        return key;
    }

    std::uint32_t freeIp(const SessionManager& sessions, std::uint32_t skip, std::uint32_t from) {
        std::uint32_t ip = from;
        while (ip == skip || sessions.hasTunnelIp(ip))
            ++ip;
        return ip;
    }

    void logSession(const char* prefix, const ServerSession& s) {
        Log::info("{} id={:#010x} ip={} expires={}",
                  prefix, s.id(), ipToString(s.tunnelIp()), timeToString(s.expireAt()));
    }

    WallTime future() { return wallNow() + std::chrono::hours(24); }
    WallTime past() { return wallNow() - std::chrono::hours(1); }

    void standaloneTests() {
        SECTION("empty manager") {
            SessionManager m(4);

            CHECK(m.size() == 0);
            CHECK(m.empty());
            CHECK(!m.full());
            CHECK(m.maxSessions() == 4);
            CHECK(m.findById(0) == nullptr);
            CHECK(m.findById(1) == nullptr);
            CHECK(m.findByPublicKey(keyFor(1)) == nullptr);
            CHECK(m.findByTunnelIp(BASE_IP) == nullptr);
            CHECK(!m.contains(1));
            CHECK(!m.hasPublicKey(keyFor(1)));
            CHECK(!m.hasTunnelIp(BASE_IP));
            CHECK(!m.remove(0));
            CHECK(!m.remove(1));
            CHECK(m.removeExpired(wallNow()) == 0);
            CHECK(m.removeIf([](const ServerSession&) { return true; }) == 0);

            int visited = 0;
            m.forEach([&](ServerSession&) { ++visited; });
            CHECK(visited == 0);
        }

        SECTION("zero capacity rejects every session") {
            SessionManager m(0);

            CHECK(m.full());
            CHECK(m.empty());

            auto r = m.createSession(keyFor(1), BASE_IP, future());
            CHECK(!r.has_value());
            if (!r)
                CHECK(r.error() == Server::Error::SessionLimitReached);

            CHECK(m.size() == 0);
            CHECK(!m.hasPublicKey(keyFor(1)));
            CHECK(!m.hasTunnelIp(BASE_IP));
        }

        SECTION("create stores the given values") {
            SessionManager m(4);
            const auto key = keyFor(7);
            const auto expires = future();

            auto r = m.createSession(key, BASE_IP, expires);
            CHECK(r.has_value());
            if (!r)
                break;

            ServerSession* s = *r;
            CHECK(s != nullptr);
            CHECK(s->id() != 0);
            CHECK(s->tunnelIp() == BASE_IP);
            CHECK(s->expireAt() == expires);

            CHECK(m.size() == 1);
            CHECK(!m.empty());
            CHECK(m.contains(s->id()));
            CHECK(m.hasPublicKey(key));
            CHECK(m.hasTunnelIp(BASE_IP));
            CHECK(m.findById(s->id()) == s);
            CHECK(m.findByPublicKey(key) == s);
            CHECK(m.findByTunnelIp(BASE_IP) == s);
        }

        SECTION("lookups return the right session among many") {
            SessionManager m(16);
            std::vector<ServerSession*> created;

            for (std::uint8_t i = 0; i < 16; ++i) {
                auto r = m.createSession(keyFor(i), BASE_IP + i, future());
                CHECK(r.has_value());
                if (r)
                    created.push_back(*r);
            }

            CHECK(created.size() == 16);
            CHECK(m.full());

            for (std::uint8_t i = 0; i < created.size(); ++i) {
                CHECK(m.findById(created[i]->id()) == created[i]);
                CHECK(m.findByPublicKey(keyFor(i)) == created[i]);
                CHECK(m.findByTunnelIp(BASE_IP + i) == created[i]);
            }
        }

        SECTION("session IDs are unique and never zero") {
            constexpr std::size_t count = 1000;
            SessionManager m(count);
            std::set<SessionManager::SessionId> ids;

            for (std::size_t i = 0; i < count; ++i) {
                auto r = m.createSession(randomKey(), BASE_IP + static_cast<std::uint32_t>(i), future());
                CHECK(r.has_value());
                if (!r)
                    break;
                CHECK((*r)->id() != 0);
                ids.insert((*r)->id());
            }

            CHECK(ids.size() == count);
            CHECK(m.size() == count);
        }

        SECTION("pointers stay valid while other sessions are added and removed") {
            SessionManager m(64);

            auto first = m.createSession(keyFor(200), BASE_IP, future());
            CHECK(first.has_value());
            if (!first)
                break;

            ServerSession* s = *first;
            const auto id = s->id();

            std::vector<SessionManager::SessionId> others;
            for (std::uint32_t i = 1; i < 64; ++i) {
                auto r = m.createSession(randomKey(), BASE_IP + i, future());
                CHECK(r.has_value());
                if (r)
                    others.push_back((*r)->id());
            }

            for (std::size_t i = 0; i < others.size(); i += 2)
                CHECK(m.remove(others[i]));

            CHECK(m.findById(id) == s);
            CHECK(m.findByPublicKey(keyFor(200)) == s);
            CHECK(m.findByTunnelIp(BASE_IP) == s);
            CHECK(s->id() == id);
            CHECK(s->tunnelIp() == BASE_IP);
        }

        SECTION("duplicate public key is rejected and leaves no trace") {
            SessionManager m(4);

            auto first = m.createSession(keyFor(1), BASE_IP, future());
            CHECK(first.has_value());

            auto dup = m.createSession(keyFor(1), BASE_IP + 1, future());
            CHECK(!dup.has_value());
            if (!dup)
                CHECK(dup.error() == Server::Error::DoublicatedPublickKey);

            CHECK(m.size() == 1);
            CHECK(!m.hasTunnelIp(BASE_IP + 1));
            if (first)
                CHECK(m.findByPublicKey(keyFor(1)) == *first);
        }

        SECTION("duplicate tunnel IP is rejected and leaves no trace") {
            SessionManager m(4);

            auto first = m.createSession(keyFor(1), BASE_IP, future());
            CHECK(first.has_value());

            auto dup = m.createSession(keyFor(2), BASE_IP, future());
            CHECK(!dup.has_value());
            if (!dup)
                CHECK(dup.error() == Server::Error::DoublicatedTunnelIp);

            CHECK(m.size() == 1);
            CHECK(!m.hasPublicKey(keyFor(2)));
            if (first)
                CHECK(m.findByTunnelIp(BASE_IP) == *first);
        }

        SECTION("duplicate key and IP together reports the key first") {
            SessionManager m(4);

            CHECK(m.createSession(keyFor(1), BASE_IP, future()).has_value());

            auto dup = m.createSession(keyFor(1), BASE_IP, future());
            CHECK(!dup.has_value());
            if (!dup)
                CHECK(dup.error() == Server::Error::DoublicatedPublickKey);
            CHECK(m.size() == 1);
        }

        SECTION("limit is checked before duplicates") {
            SessionManager m(1);

            CHECK(m.createSession(keyFor(1), BASE_IP, future()).has_value());
            CHECK(m.full());

            auto dup = m.createSession(keyFor(1), BASE_IP, future());
            CHECK(!dup.has_value());
            if (!dup)
                CHECK(dup.error() == Server::Error::SessionLimitReached);
        }

        SECTION("limit is enforced exactly and freed by remove") {
            SessionManager m(3);
            std::vector<SessionManager::SessionId> ids;

            for (std::uint8_t i = 0; i < 3; ++i) {
                auto r = m.createSession(keyFor(i), BASE_IP + i, future());
                CHECK(r.has_value());
                if (r)
                    ids.push_back((*r)->id());
            }

            CHECK(m.full());
            CHECK(m.size() == 3);

            auto over = m.createSession(keyFor(9), BASE_IP + 9, future());
            CHECK(!over.has_value());
            if (!over)
                CHECK(over.error() == Server::Error::SessionLimitReached);
            CHECK(!m.hasPublicKey(keyFor(9)));
            CHECK(!m.hasTunnelIp(BASE_IP + 9));

            CHECK(ids.size() == 3);
            if (ids.size() == 3)
                CHECK(m.remove(ids[1]));
            CHECK(!m.full());

            auto again = m.createSession(keyFor(9), BASE_IP + 9, future());
            CHECK(again.has_value());
            CHECK(m.full());
        }

        SECTION("remove clears all three indexes") {
            SessionManager m(4);
            const auto key = keyFor(3);

            auto r = m.createSession(key, BASE_IP, future());
            CHECK(r.has_value());
            if (!r)
                break;

            const auto id = (*r)->id();
            CHECK(m.remove(id));

            CHECK(m.empty());
            CHECK(!m.contains(id));
            CHECK(!m.hasPublicKey(key));
            CHECK(!m.hasTunnelIp(BASE_IP));
            CHECK(m.findById(id) == nullptr);
            CHECK(m.findByPublicKey(key) == nullptr);
            CHECK(m.findByTunnelIp(BASE_IP) == nullptr);
            CHECK(!m.remove(id));
        }

        SECTION("remove leaves other sessions untouched") {
            SessionManager m(4);

            auto a = m.createSession(keyFor(1), BASE_IP, future());
            auto b = m.createSession(keyFor(2), BASE_IP + 1, future());
            CHECK(a.has_value());
            CHECK(b.has_value());
            if (!a || !b)
                break;

            CHECK(m.remove((*a)->id()));

            CHECK(m.size() == 1);
            CHECK(m.findById((*b)->id()) == *b);
            CHECK(m.findByPublicKey(keyFor(2)) == *b);
            CHECK(m.findByTunnelIp(BASE_IP + 1) == *b);
        }

        SECTION("key and IP can be reused after remove") {
            SessionManager m(4);
            const auto key = keyFor(5);

            auto first = m.createSession(key, BASE_IP, future());
            CHECK(first.has_value());
            if (!first)
                break;
            const auto oldId = (*first)->id();
            CHECK(m.remove(oldId));

            auto second = m.createSession(key, BASE_IP, future());
            CHECK(second.has_value());
            if (!second)
                break;

            CHECK(m.size() == 1);
            CHECK(m.findByPublicKey(key) == *second);
            CHECK(m.findByTunnelIp(BASE_IP) == *second);
            CHECK(m.findById((*second)->id()) == *second);
        }

        SECTION("removeExpired boundaries") {
            SessionManager m(8);
            const auto now = wallNow();

            auto expired = m.createSession(keyFor(1), BASE_IP, now - std::chrono::hours(1));
            auto exactlyNow = m.createSession(keyFor(2), BASE_IP + 1, now);
            auto justAfter = m.createSession(keyFor(3), BASE_IP + 2, now + std::chrono::nanoseconds(1));
            auto later = m.createSession(keyFor(4), BASE_IP + 3, now + std::chrono::hours(1));

            CHECK(expired.has_value());
            CHECK(exactlyNow.has_value());
            CHECK(justAfter.has_value());
            CHECK(later.has_value());

            CHECK(m.removeExpired(now) == 2);
            CHECK(m.size() == 2);

            CHECK(!m.hasPublicKey(keyFor(1)));
            CHECK(!m.hasTunnelIp(BASE_IP));
            CHECK(!m.hasPublicKey(keyFor(2)));
            CHECK(!m.hasTunnelIp(BASE_IP + 1));
            CHECK(m.hasPublicKey(keyFor(3)));
            CHECK(m.hasTunnelIp(BASE_IP + 2));
            CHECK(m.hasPublicKey(keyFor(4)));
            CHECK(m.hasTunnelIp(BASE_IP + 3));

            CHECK(m.removeExpired(now) == 0);
            CHECK(m.removeExpired(now + std::chrono::hours(2)) == 2);
            CHECK(m.empty());
        }

        SECTION("removeIf with no match, some matches and all matches") {
            SessionManager m(8);

            for (std::uint8_t i = 0; i < 6; ++i)
                CHECK(m.createSession(keyFor(i), BASE_IP + i, future()).has_value());

            CHECK(m.removeIf([](const ServerSession&) { return false; }) == 0);
            CHECK(m.size() == 6);

            const auto even = m.removeIf([](const ServerSession& s) {
                return (s.tunnelIp() - BASE_IP) % 2 == 0;
            });
            CHECK(even == 3);
            CHECK(m.size() == 3);

            for (std::uint8_t i = 0; i < 6; ++i) {
                const bool kept = i % 2 == 1;
                CHECK(m.hasTunnelIp(BASE_IP + i) == kept);
                CHECK(m.hasPublicKey(keyFor(i)) == kept);
            }

            CHECK(m.removeIf([](const ServerSession&) { return true; }) == 3);
            CHECK(m.empty());
        }

        SECTION("forEach visits every session exactly once") {
            SessionManager m(8);
            std::set<std::uint32_t> expected;

            for (std::uint8_t i = 0; i < 5; ++i) {
                CHECK(m.createSession(keyFor(i), BASE_IP + i, future()).has_value());
                expected.insert(BASE_IP + i);
            }

            std::multiset<std::uint32_t> seen;
            m.forEach([&](ServerSession& s) { seen.insert(s.tunnelIp()); });

            CHECK(seen.size() == expected.size());
            CHECK(std::equal(seen.begin(), seen.end(), expected.begin(), expected.end()));
        }

        SECTION("loadPeers with a missing file fails") {
            SessionManager m(4);
            Config::ServerInterface iface{};
            iface.address = "10.99.0.1";
            iface.ip = BASE_IP;
            iface.prefix = 24;

            auto r = m.loadPeers("/nonexistent/burrow-peers.toml", iface);
            CHECK(!r.has_value());
            if (!r)
                Log::info("missing peers file rejected: {}", r.error().message());
            CHECK(m.empty());
        }
    }

    void configTests() {
        auto config = Config::Server::load(serverConfigPath);
        CHECK(config.has_value());
        if (!config) {
            Log::error("failed to load server configuration: {} ({})",
                       config.error().message(), Config::lastErrorDetail());
            return;
        }

        const auto& serverConfig = Config::Server::instance();
        const auto& iface = serverConfig.interface();
        const std::size_t maxClients = serverConfig.limits().maxClients;

        Log::info("server interface {}/{}, max clients {}", iface.address, iface.prefix, maxClients);

        SessionManager sessions(maxClients);

        auto loaded = sessions.loadPeers(peerConfigPath, iface);
        CHECK(loaded.has_value());
        if (!loaded) {
            Log::error("failed to load peers: {}", loaded.error().message());
            return;
        }

        const std::size_t peerCount = sessions.size();

        SECTION("config: peers loaded") {
            Log::info("{} peer session(s) loaded", peerCount);

            CHECK(peerCount > 0);
            CHECK(peerCount <= sessions.maxSessions());
            CHECK(sessions.maxSessions() == maxClients);
        }

        SECTION("config: every peer is valid and findable") {
            std::size_t visited{};

            sessions.forEach([&](ServerSession& s) {
                ++visited;
                logSession("  session", s);

                CHECK(s.id() != 0);
                CHECK(s.expireAt() > wallNow());
                CHECK(s.tunnelIp() != iface.ip);
                CHECK(sessions.contains(s.id()));
                CHECK(sessions.hasTunnelIp(s.tunnelIp()));
                CHECK(sessions.findById(s.id()) == &s);
                CHECK(sessions.findByTunnelIp(s.tunnelIp()) == &s);
            });

            CHECK(visited == peerCount);
        }

        SECTION("config: loading the same peers again adds nothing") {
            auto again = sessions.loadPeers(peerConfigPath, iface);
            CHECK(again.has_value());
            CHECK(sessions.size() == peerCount);
        }

        SECTION("config: peers respect a smaller limit") {
            SessionManager small(1);

            auto r = small.loadPeers(peerConfigPath, iface);
            CHECK(r.has_value());
            CHECK(small.size() == std::min<std::size_t>(1, peerCount));
            CHECK(small.full() == (peerCount >= 1));
        }

        SECTION("config: peers are not removed by removeExpired") {
            CHECK(sessions.removeExpired(wallNow()) == 0);
            CHECK(sessions.size() == peerCount);
        }

        SECTION("config: new sessions live alongside peers") {
            const auto key = randomKey();
            const auto ip = freeIp(sessions, iface.ip, iface.ip + 1);

            if (sessions.full()) {
                auto r = sessions.createSession(key, ip, future());
                CHECK(!r.has_value());
                break;
            }

            auto r = sessions.createSession(key, ip, future());
            CHECK(r.has_value());
            if (!r)
                break;
            logSession("created", **r);

            CHECK(sessions.size() == peerCount + 1);
            CHECK(sessions.findByPublicKey(key) == *r);

            auto expired = sessions.full()
                ? Result<ServerSession*>{nullptr}
                : sessions.createSession(randomKey(), freeIp(sessions, iface.ip, ip + 1), past());
            CHECK(expired.has_value());

            const std::size_t removedExpired = sessions.removeExpired(wallNow());
            CHECK(removedExpired == (*expired ? 1u : 0u));

            CHECK(sessions.remove((*r)->id()));
            CHECK(sessions.size() == peerCount);
        }

        SECTION("config: fill to the configured limit") {
            std::vector<SessionManager::SessionId> ids;
            std::uint32_t next = iface.ip + 1;

            while (!sessions.full()) {
                next = freeIp(sessions, iface.ip, next);
                auto r = sessions.createSession(randomKey(), next, future());
                CHECK(r.has_value());
                if (!r)
                    break;
                ids.push_back((*r)->id());
                ++next;
            }

            Log::info("filled up to {} sessions", sessions.size());
            CHECK(sessions.size() == sessions.maxSessions());

            auto over = sessions.createSession(randomKey(), freeIp(sessions, iface.ip, next), future());
            CHECK(!over.has_value());
            if (!over) {
                Log::info("over the limit rejected: {}", over.error().message());
                CHECK(over.error() == Server::Error::SessionLimitReached);
            }

            for (auto id : ids)
                CHECK(sessions.remove(id));
            CHECK(sessions.size() == peerCount);
        }
    }

}

int main() {
    if(auto r = Crypto::init();!r){
        return 0;
    };
    standaloneTests();
    configTests();
    return finish("session_manager_test");
}