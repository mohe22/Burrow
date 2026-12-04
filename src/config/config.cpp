#include <burrow/config/config.hpp>
#include <burrow/config/error.hpp>
#include <burrow/core/constants.hpp>

#include <arpa/inet.h>

#include <charconv>
#include <cstring>
#include <format>
#include <span>

namespace Burrow::Config {
    namespace {

        std::string gDetail;    // the key (or file line) of the last error

        std::unexpected<std::error_code> bad(Error e, std::string_view key) {
            gDetail = key;
            return fail(e);
        }
        std::unexpected<std::error_code> bad(std::error_code ec, std::string_view key) {
            gDetail = key;
            return fail(ec);
        }
        // Required value at a dotted path such as "keys.private_key".
        template <typename T>
        Result<T> read(const toml::table& t, std::string_view path) {
            const auto node = t.at_path(path);
            if (!node)
                return bad(Error::MissingKey, path);
            const auto v = node.value<T>();
            if (!v)
                return bad(Error::WrongType, path);
            return *v;
        }

        // Optional value: missing gives the fallback, a wrong type is still an error.
        template <typename T>
        Result<T> readOr(const toml::table& t, std::string_view path, T fallback) {
            const auto node = t.at_path(path);
            if (!node)
                return fallback;
            const auto v = node.value<T>();
            if (!v)
                return bad(Error::WrongType, path);
            return *v;
        }

        Result<Ms> readMs(const toml::table& t, std::string_view path, Ms fallback, bool allowZero = false) {
            auto v = readOr<int64_t>(t, path, fallback.count());
            if (!v)
                return fail(v.error());
            if (*v < 0 || (*v == 0 && !allowZero))
                return bad(Error::OutOfRange, path);
            return Ms{*v};
        }

        struct TimerItem { const char* key; Ms* target; };

        Result<void> readTimers(const toml::table& t, std::initializer_list<TimerItem> items) {
            for (const TimerItem& i : items) {
                auto v = readMs(t, i.key, *i.target);
                if (!v)
                    return fail(v.error());
                *i.target = *v;
            }
            return {};
        }

        // Hex string in the file -> raw bytes in `out`. The hex text is wiped after use.
        Result<void> readHex(const toml::table& t, std::string_view path, std::span<Byte> out) {
            auto hex = read<std::string>(t, path);
            if (!hex)
                return fail(hex.error());

            auto bytes = Crypto::decodeHex(*hex, out.size());
            Crypto::clearBuffer(hex->data(), hex->size());
            if (!bytes)
                return bad(bytes.error(), path);

            std::memcpy(out.data(), bytes->data(), out.size());
            Crypto::clearBuffer(bytes->data(), bytes->size());
            return {};
        }

        // private_key + public_key, checked against each other
        Result<void> parseKeys(const toml::table& t, Keys& out) {
            if (auto r = readHex(t, "keys.private_key", out.privateKey); !r)
                return r;
            if (auto r = readHex(t, "keys.public_key", out.publicKey); !r)
                return r;

            // A wrong public_key would only show up later as a handshake that never works.
            Crypto::PK derived{};
            crypto_scalarmult_base(derived.data(), out.privateKey.data());
            if (sodium_memcmp(derived.data(), out.publicKey.data(), derived.size()) != 0)
                return bad(Error::KeyMismatch, "keys.public_key");
            return {};
        }

        Result<void> parseLogging(const toml::table& t, Logging& out) {
            auto path = readOr<std::string>(t, "log.file", out.path);
            if (!path) return fail(path.error());
            auto console = readOr<bool>(t, "log.console", out.console);
            if (!console) return fail(console.error());
            auto level = readOr<int>(t, "log.level", out.level);
            if (!level) return fail(level.error());
            if (*level < 0 || *level > 6)
                return bad(Error::OutOfRange, "log.level");

            out.path = *path;
            out.console = *console;
            out.level = *level;
            return {};
        }

        Result<void> parseTimers(const toml::table& t, Timers& out) {
            return readTimers(t, {
                {"timing.max_skew_ms",   &out.maxSkew},
                {"timing.hard_limit_ms", &out.hardLimit}});
        }

        // name + mtu
        Result<void> parseInterface(const toml::table& t, Interface& out) {
            auto name = readOr<std::string>(t, "interface.name", out.name);
            if (!name) return fail(name.error());
            if (name->empty() || name->size() >= 16)               
                return bad(Error::OutOfRange, "interface.name");

            auto mtu = readOr<int>(t, "interface.mtu", out.mtu);
            if (!mtu) return fail(mtu.error());
            if (*mtu < 576 || *mtu > static_cast<int>(kMaxMtu))
                return bad(Error::OutOfRange, "interface.mtu");

            out.name = *name;
            out.mtu = *mtu;
            return {};
        }


        // "10.0.0.1/24" -> address text, host-order ip, prefix
        Result<void> parseCidr(std::string_view text, ServerInterface& out) {
            constexpr std::string_view key = "interface.address";

            const auto slash = text.find('/');
            if (slash == std::string_view::npos)
                return bad(Error::InvalidAddress, key);

            const std::string ip(text.substr(0, slash));
            const auto prefixText = text.substr(slash + 1);

            unsigned prefix = 0;
            const char* first = prefixText.data();
            const char* last  = first + prefixText.size();

            const auto [end, ec] = std::from_chars(first, last, prefix);
            if (ec != std::errc{} || end != last || prefix < 1 || prefix > 32)
                return bad(Error::InvalidAddress, key);

            in_addr a{};
            if (inet_pton(AF_INET, ip.c_str(), &a) != 1)
                return bad(Error::InvalidAddress, key);

            out.address = ip;
            out.ip = ntohl(a.s_addr);
            out.prefix = static_cast<uint8_t>(prefix);
            return {};
        }

        Result<void> parseServerInterface(const toml::table& t, ServerInterface& out) {
            if (auto r = parseInterface(t, out); !r)
                return r;
            auto address = read<std::string>(t, "interface.address");
            if (!address) return fail(address.error());
            return parseCidr(*address, out);
        }

        Result<void> parseServerTimers(const toml::table& t, ServerTimers& out) {
            if (auto r = parseTimers(t, out); !r)
                return r;
            if (auto r = readTimers(t, {
                    {"timing.hello_cooldown_ms", &out.helloCooldown},
                    {"timing.confirm_timeout_ms", &out.confirmTimeout},
                    {"timing.idle_after_ms",      &out.idleAfter},
                    {"timing.close_after_ms",     &out.closeAfter}}); !r)
                return r;

            if (out.closeAfter <= out.idleAfter)
                return bad(Error::OutOfRange, "timing.close_after_ms (must be greater than idle_after_ms)");
            if (out.confirmTimeout >= out.hardLimit)
                return bad(Error::OutOfRange, "timing.confirm_timeout_ms (must be less than hard_limit_ms)");
            return {};
        }

        Result<void> parseLimits(const toml::table& t, Limits& out) {
            auto v = readOr<int>(t, "limits.max_clients", out.maxClients);
            if (!v) return fail(v.error());
            if (*v < 1)
                return bad(Error::OutOfRange, "limits.max_clients");
            out.maxClients = *v;
            return {};
        }

\
        Result<void> parseClientKeys(const toml::table& t, ClientKeys& out) {
             // private_key + public_key
            if (auto r = parseKeys(t, out); !r)                    
                return r;
            if (auto r = readHex(t, "keys.server_public_key", out.serverPublicKey); !r)
                return r;
            if (sodium_is_zero(out.serverPublicKey.data(), out.serverPublicKey.size()))
                return bad(Error::InvalidKey, "keys.server_public_key");
            return {};
        }

        Result<void> parseClientTimers(const toml::table& t, ClientTimers& out) {
            if (auto r = parseTimers(t, out); !r)
                return r;
            if (auto r = readTimers(t, {
                    {"timing.hello_retry_ms",        &out.helloRetry},
                    {"timing.hello_give_up_ms",      &out.helloGiveUp},
                    {"timing.keepalive_interval_ms", &out.keepAliveInterval},
                    {"timing.server_dead_after_ms",  &out.serverDeadAfter},
                    {"timing.rekey_after_ms",        &out.rekeyAfter},
                    {"timing.reconnect_interval_ms", &out.reconnectInterval}}); !r)
                return r;

            auto persistent = readMs(t, "timing.persistent_keepalive_ms", out.persistentKeepAlive, true);
            if (!persistent)
                return fail(persistent.error());
            out.persistentKeepAlive = *persistent;

            if (out.helloRetry >= out.helloGiveUp)
                return bad(Error::OutOfRange, "timing.hello_retry_ms (must be less than hello_give_up_ms)");
            if (out.keepAliveInterval >= out.serverDeadAfter)
                return bad(Error::OutOfRange, "timing.keepalive_interval_ms (must be less than server_dead_after_ms)");
            if (out.rekeyAfter >= out.hardLimit)
                return bad(Error::OutOfRange, "timing.rekey_after_ms (must be less than hard_limit_ms)");
            return {};
        }

    } // namespace

 
    std::string_view lastErrorDetail() noexcept { return gDetail; }

    Result<toml::table> loadTomlFile(std::string_view path) noexcept {
        try {
            return toml::parse_file(path);
        }
        catch (const toml::parse_error& e) {
            gDetail = std::format("{} (line {}, column {})", e.description(),
                                e.source().begin.line, e.source().begin.column);
            return fail(Error::TomlParse);
        }
        catch (...) {
            gDetail = std::string(path);
            return fail(Error::TomlParse);
        }
    }
    std::optional<Server> gServer;   
    Result<Server> Server::make(std::string_view path) noexcept {
        gDetail.clear();

        auto file = loadTomlFile(path);
        if (!file)
            return fail(file.error());
        const toml::table& t = *file;

        Server s;

        auto listen = read<std::string>(t, "server.address");
        if (!listen)
            return fail(listen.error());
        auto addr = Net::Address::make(*listen);
        if (!addr)
            return bad(addr.error(), "server.address");
        s.listen_ = std::move(*addr);

        if (auto r = parseServerInterface(t, s.interface_); !r)    return fail(r.error());
        if (auto r = parseKeys(t, s.keys_); !r)  return fail(r.error());
        if (auto r = parseServerTimers(t, s.timers_); !r) return fail(r.error());
        if (auto r = parseLimits(t, s.limits_); !r)  return fail(r.error());
        if (auto r = parseLogging(t, s.logs_); !r) return fail(r.error());

        auto peers = read<std::string>(t, "peers.file");
        if (!peers)
            return fail(peers.error());
        s.peersFile_ = std::move(*peers);
        return s;
    }
    Result<void> Server::load(std::string_view path) noexcept {
        auto made = make(path);
        if (!made)
            return fail(made.error());
        gServer.emplace(std::move(*made));
        return {};
    }
    const Server& Server::instance() noexcept {
        assert(gServer && "Config::Server::load() must succeed before instance()");
        return *gServer;
    }
    Result<Client> Client::make(std::string_view path) noexcept {
        gDetail.clear();

        auto file = loadTomlFile(path);
        if (!file)
            return fail(file.error());
        const toml::table& t = *file;

        Client c;

        auto server = read<std::string>(t, "server.address");
        if (!server)
            return fail(server.error());
        auto addr = Net::Address::make(*server);
        if (!addr)
            return bad(addr.error(), "server.address");
        c.server_ = std::move(*addr);

        if (auto r = parseInterface(t, c.interface_); !r) return fail(r.error());
        if (auto r = parseClientKeys(t, c.keys_); !r) return fail(r.error());
        if (auto r = parseClientTimers(t, c.timers_); !r) return fail(r.error());
        if (auto r = parseLogging(t, c.logs_); !r) return fail(r.error());

        return c;
    }
    Result<Peer> loadPeer(const toml::node& entry, const uint32_t serverIP,const uint32_t mask,const uint32_t network,const uint32_t broadcast) noexcept {
        const auto* table = entry.as_table();
        if (!table)
            return std::unexpected(Error::InvalidPeerEntry);

        const auto name = table->get_as<std::string>("name");
        const auto publicKey = table->get_as<std::string>("public_key");
        const auto ip = table->get_as<std::string>("allowed_ip");
        const auto expiresAt = table->get_as<toml::date_time>("expires_at");
        if (!name || !publicKey || !ip || !expiresAt)
            return std::unexpected(Error::InvalidPeerEntry);
    
       if (name->get().empty() || name->get().size() >= sizeof(Peer::name))
            return std::unexpected(Error::InvalidPeerName);

        auto pk = Crypto::decodeHex(publicKey->get(), Crypto::PK_LEN);
        if (!pk)
            return std::unexpected(Error::InvalidKey);
        in_addr peerAddr{};
        const std::string peerIPString = ip->get();
        if (inet_pton(AF_INET, peerIPString.c_str(), &peerAddr) != 1)
            return std::unexpected(Error::InvalidPeerAddress);
        
        const uint32_t peerIP = ntohl(peerAddr.s_addr);
        if ((peerIP & mask) != network)
            return std::unexpected(Error::PeerAddressOutOfSubnet);

        // not the network or broadcast address
        if (peerIP == network || peerIP == broadcast)
            return std::unexpected(Error::PeerAddressOutOfSubnet);

        // not the server address
        if (peerIP == serverIP)
                return std::unexpected(Error::PeerAddressConflict);
        
        const auto& dt = expiresAt->get();
        if (dt.is_local() || !dt.offset)
            return std::unexpected(Error::InvalidPeerExpiration);
                
        const auto& d  = dt.date;
        const auto& tm = dt.time;

        const auto utc =
            std::chrono::sys_days{
                std::chrono::year{d.year} /
                std::chrono::month{d.month} /
                std::chrono::day{d.day}
            }.time_since_epoch()
            + std::chrono::hours{tm.hour}
            + std::chrono::minutes{tm.minute}
            + std::chrono::seconds{tm.second}
            + std::chrono::nanoseconds{tm.nanosecond}
            - std::chrono::minutes{dt.offset->minutes};

        const WallTime expiration{
            std::chrono::duration_cast<WallClock::duration>(utc)
        };

        if (expiration <= wallNow())
            return std::unexpected(Error::ExpiredPeer);

        Peer peer{};
       std::memcpy(peer.name,  name->get().data(),  name->get().size());
        std::memcpy(peer.publickKey.data(), pk->data(), Crypto::PK_LEN);
        peer.ip = peerIP;
        peer.expiresAt = expiration;
        return peer;
    
   }

} // namespace Burrow::Config