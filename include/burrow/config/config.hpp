#pragma once

#include <burrow/core/result.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/net/address.hpp>

#include <toml++/toml.hpp>

#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace Burrow::Config {

    using Ms = std::chrono::milliseconds;

    struct Interface {
        std::string name{"tun0"};
        int mtu{1400};
    };

    struct ServerInterface : Interface {
        std::string address{"10.0.0.1"};   // dotted quad, applied to the TUN
        uint32_t ip{0};                    // the same address, host byte order
        uint8_t prefix{24};
    };

    struct Keys {
        Crypto::SK privateKey{};
        Crypto::PK publicKey{};

        Keys() = default;
        Keys(const Keys&) = default;
        Keys& operator=(const Keys&) = default;
        ~Keys() { Crypto::clearBuffer(privateKey.data(), privateKey.size()); }
    };

    // The client also needs the server's public key. The server does not.
    struct ClientKeys : Keys {
        Crypto::PK serverPublicKey{};
    };

    struct Logging {
        std::string path{};
        bool console{false};
        int level{2};                      // 0 trace, 1 debug, 2 info, 3 warn, 4 error, 5 critical, 6 off
    };

    // Used by both sides.
    struct Timers {
        Ms maxSkew{60'000};                // allowed clock difference in a HELLO
        Ms pendingHandshakeTimeout{15'000};
        Ms idleAfter{10'000};              // no authenticated packet for this long: Idle, start keep-alives
        Ms keepaliveInterval{1'000};
        Ms idleTimeout{30'000};            // time spent Idle before the session is dropped
    };

    struct ServerTimers : Timers {
        Ms helloCooldown{1'000};
    };

    struct ClientTimers : Timers {
        Ms reconnectInterval{3'000};
    };

    struct Limits {
        int maxClients{100};
    };

    [[nodiscard]] Result<toml::table> loadTomlFile(std::string_view path) noexcept;

    // Which key (or file line) caused the last config error. Empty if unknown.
    [[nodiscard]] std::string_view lastErrorDetail() noexcept;

    class Server {
    public:
        Server(const Server&) = delete;
        Server& operator=(const Server&) = delete;
        Server(Server&&) noexcept = default;
        Server& operator=(Server&&) noexcept = default;

        // Call Crypto::init() first: key parsing and the key check use libsodium.
        [[nodiscard]] static Result<Server> make(std::string_view path) noexcept;

        const Net::Address& listen()  const noexcept { return listen_; }
        const ServerInterface& interface() const noexcept { return interface_; }
        const Keys& keys() const noexcept { return keys_; }
        const ServerTimers& timers()const noexcept { return timers_; }
        const Limits& limits() const noexcept { return limits_; }
        const Logging& logs() const noexcept { return logs_; }
        const std::string& peersFile() const noexcept { return peersFile_; }

    private:
        Server() = default;

        Net::Address    listen_;
        ServerInterface interface_;
        Keys keys_;
        ServerTimers timers_;
        Limits  limits_;
        Logging  logs_;
        std::string peersFile_;
    };

    class Client {
        public:
            Client(const Client&) = delete;
            Client& operator=(const Client&) = delete;
            Client(Client&&) noexcept = default;
            Client& operator=(Client&&) noexcept = default;

            // Call Crypto::init() first: key parsing and the key check use libsodium.
            [[nodiscard]] static Result<Client> make(std::string_view path) noexcept;

            const Net::Address& server() const noexcept { return server_; }      // where to connect
            const Interface&  interface() const noexcept { return interface_; }   // the IP comes from the server's REPLY
            const ClientKeys& keys()  const noexcept { return keys_; }
            const ClientTimers& timers() const noexcept { return timers_; }
            const Logging& logs()  const noexcept { return logs_; }

        private:
            Client() = default;

            Net::Address server_;
            Interface interface_;
            ClientKeys  keys_;
            ClientTimers timers_;
            Logging logs_;
    };

} // namespace Burrow::Config