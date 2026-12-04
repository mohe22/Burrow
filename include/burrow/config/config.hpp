#pragma once

#include <burrow/core/result.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/net/address.hpp>
#include <burrow/core/timer.hpp>

#include <toml++/toml.hpp>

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
        int level{2};   // 0 trace, 1 debug, 2 info, 3 warn, 4 error, 5 critical, 6 off
    };

    struct Timers {
        Ms maxSkew{60'000};      // allowed clock difference in a HELLO
        Ms hardLimit{240'000};  // a session older than this is unusable
    };

    struct ServerTimers : Timers {
        Ms helloCooldown{1'000}; // minimum gap between HELLOs (per source and per peer)
        Ms confirmTimeout{30'000};// Reply sent -> first authenticated packet, else Error
        Ms idleAfter{60'000}; // Established -> Idle after this much silence
        Ms closeAfter{600'000};// Idle -> Closed after this much silence (peers.toml may override)
    };

    struct ClientTimers : Timers {
        Ms helloRetry{5'000};  // resend the HELLO if there is no Reply
        Ms helloGiveUp{30'000};// stop retrying and report an error
        Ms keepAliveInterval{25'000};// sent data, nothing back: ask the server for proof
        Ms serverDeadAfter{60'000}; // sent data, nothing back: send a new HELLO
        Ms rekeyAfter{180'000};// start a new handshake
        Ms reconnectInterval{3'000};// wait after helloGiveUp before trying again
        Ms persistentKeepAlive{0}; // 0 = off; otherwise a KeepAlive this often, even when idle
    };

    struct Limits {
        int maxClients{100};
    };
    struct Peer {
      char name[120]; 
      Crypto::PK publickKey;  
      uint32_t ip;
      WallTime expiresAt;    
    };
    Result<Peer> loadPeer(const toml::node& entry, const uint32_t serverIp,const uint32_t mask,const uint32_t network,const uint32_t brodcast) noexcept;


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
        Result<void> static load(std::string_view path) noexcept;

        const Net::Address& listen()  const noexcept { return listen_; }
        const ServerInterface& interface() const noexcept { return interface_; }
        const Keys& keys() const noexcept { return keys_; }
        const ServerTimers& timers()const noexcept { return timers_; }
        const Limits& limits() const noexcept { return limits_; }
        const Logging& logs() const noexcept { return logs_; }
        const std::string& peersFile() const noexcept { return peersFile_; }
        [[nodiscard]] static const Server& instance() noexcept;
    private:
        Server() = default;
        [[nodiscard]] static Result<Server> make(std::string_view path) noexcept;

        Net::Address  listen_;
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