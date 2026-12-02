#include <burrow/config/config.hpp>
#include <burrow/config/error.hpp>
#include <burrow/crypto/crypto.hpp>

#include "../test_util.hpp"

#include <cstdio>
#include <fstream>
#include <string>
#include <string_view>

namespace {

class TempFile {
public:
    TempFile(std::string_view content, std::string_view name = "test_config.toml") {
        path_ = std::string("/tmp/") + std::string(name);
        std::ofstream f(path_);
        f << content;
    }
    ~TempFile() { std::remove(path_.c_str()); }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    std::string_view path() const { return path_; }
private:
    std::string path_;
};

std::string dummyPrivKey() {
    return "0101010101010101010101010101010101010101010101010101010101010101";
}

std::string derivedPublicKey() {
    Burrow::Crypto::SK sk{};
    Burrow::Crypto::PK pk{};
    for (auto& b : sk) b = 0x01;
    crypto_scalarmult_base(pk.data(), sk.data());

    static const char* hex_chars = "0123456789abcdef";
    std::string hex;
    hex.reserve(pk.size() * 2);
    for (auto b : pk) {
        hex.push_back(hex_chars[b >> 4]);
        hex.push_back(hex_chars[b & 0xF]);
    }
    return hex;
}

std::string serverConfig(std::string_view priv, std::string_view pub,
                         std::string_view extraKeys = {}) {
    std::string s = R"(
[server]
address = "0.0.0.0:8080"

[interface]
name = "tun0"
mtu = 1400
address = "10.0.0.1/24"

[keys]
private_key = ")";
    s += priv;
    s += R"("
public_key = ")";
    s += pub;
    s += R"("
)";
    s += extraKeys;
    s += R"(
[log]
file = "/var/log/burrow.log"
console = true
level = 3

[timing]
max_skew_ms = 5000
hard_limit_ms = 120000
hello_cooldown_ms = 2000
confirm_timeout_ms = 10000
idle_after_ms = 20000
close_after_ms = 90000

[limits]
max_clients = 50

[peers]
file = "/etc/burrow/peers.toml"
)";
    return s;
}

std::string serverMinimal(std::string_view priv, std::string_view pub,
                          std::string_view timing = {}) {
    std::string s = R"(
[server]
address = "127.0.0.1:9090"
[interface]
address = "10.0.0.1/24"
[keys]
private_key = ")";
    s += priv;
    s += R"("
public_key = ")";
    s += pub;
    s += R"("
[peers]
file = "peers.toml"
[timing]
)";
    s += timing;
    return s;
}

std::string clientMinimal(std::string_view priv, std::string_view pub,
                          std::string_view timing = {}) {
    std::string s = R"(
[server]
address = "1.2.3.4:51820"
[keys]
private_key = ")";
    s += priv;
    s += R"("
public_key = ")";
    s += pub;
    s += R"("
server_public_key = ")";
    s += pub;
    s += R"("
[timing]
)";
    s += timing;
    return s;
}

bool serverFailsAt(std::string_view priv, std::string_view pub,
                   std::string_view timing, std::string_view key) {
    TempFile f(serverMinimal(priv, pub, timing));
    auto res = Burrow::Config::Server::load(f.path());
    return !res.has_value() && Burrow::Config::lastErrorDetail().starts_with(key);
}

bool clientFailsAt(std::string_view priv, std::string_view pub,
                   std::string_view timing, std::string_view key) {
    TempFile f(clientMinimal(priv, pub, timing));
    auto res = Burrow::Config::Client::make(f.path());
    return !res.has_value() && Burrow::Config::lastErrorDetail().starts_with(key);
}

} // namespace

int main() {

    if (auto r = Burrow::Crypto::init(); !r) {
        std::cerr << "Crypto::init failed\n";
        return 1;
    }
    const std::string priv = dummyPrivKey();
    const std::string pub  = derivedPublicKey();


    SECTION("Server - Valid Config") {
        TempFile f(serverConfig(priv, pub));
        auto res = Burrow::Config::Server::load(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& s = Burrow::Config::Server::instance();
            CHECK(s.listen().port() == 8080);
            CHECK(s.interface().name == "tun0");
            CHECK(s.interface().mtu == 1400);
            CHECK(s.interface().address == "10.0.0.1");
            CHECK(s.interface().prefix == 24);
            CHECK(s.timers().maxSkew.count() == 5000);
            CHECK(s.timers().hardLimit.count() == 120000);
            CHECK(s.timers().helloCooldown.count() == 2000);
            CHECK(s.timers().confirmTimeout.count() == 10000);
            CHECK(s.timers().idleAfter.count() == 20000);
            CHECK(s.timers().closeAfter.count() == 90000);
            CHECK(s.limits().maxClients == 50);
            CHECK(s.logs().path == "/var/log/burrow.log");
            CHECK(s.logs().console == true);
            CHECK(s.logs().level == 3);
            CHECK(s.peersFile() == "/etc/burrow/peers.toml");
        }
    }

    SECTION("Server - Defaults") {
        TempFile f(serverMinimal(priv, pub));
        auto res = Burrow::Config::Server::load(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& sv = Burrow::Config::Server::instance();
            CHECK(sv.interface().name == "tun0");
            CHECK(sv.interface().mtu == 1400);
            CHECK(sv.timers().maxSkew.count() == 60000);
            CHECK(sv.timers().hardLimit.count() == 240000);
            CHECK(sv.timers().helloCooldown.count() == 1000);
            CHECK(sv.timers().confirmTimeout.count() == 30000);
            CHECK(sv.timers().idleAfter.count() == 60000);
            CHECK(sv.timers().closeAfter.count() == 600000);
            CHECK(sv.limits().maxClients == 100);
            CHECK(sv.logs().level == 2);
        }
    }

    SECTION("Server - Missing Required Key") {
        TempFile f(R"(
[server]
address = "127.0.0.1:9090"

[interface]
address = "10.0.0.1/24"

[peers]
file = "peers.toml"
)");

        auto res = Burrow::Config::Server::load(f.path());

        CHECK(!res.has_value());

        if (!res) {
            std::cerr << "Actual error detail: "
                      << Burrow::Config::lastErrorDetail() << '\n';
        }

        CHECK(Burrow::Config::lastErrorDetail() == "keys.private_key");
    }

    SECTION("Server - Invalid Key Match") {
        std::string s = R"(
[server]
address = "127.0.0.1:9090"
[interface]
address = "10.0.0.1/24"
[keys]
private_key = ")";
        s += priv;
        s += R"("
public_key = "0000000000000000000000000000000000000000000000000000000000000000"
[peers]
file = "peers.toml"
)";
        TempFile f(s);
        auto res = Burrow::Config::Server::load(f.path());
        CHECK(!res.has_value());
        CHECK(Burrow::Config::lastErrorDetail() == "keys.public_key");
    }

    SECTION("Server - Invalid CIDR") {
        std::string s = R"(
[server]
address = "127.0.0.1:9090"
[interface]
address = "10.0.0.1/33"
[keys]
private_key = ")";
        s += priv;
        s += R"("
public_key = ")";
        s += pub;
        s += R"("
[peers]
file = "peers.toml"
)";
        TempFile f(s);
        auto res = Burrow::Config::Server::load(f.path());
        CHECK(!res.has_value());
        CHECK(Burrow::Config::lastErrorDetail() == "interface.address");
    }

    SECTION("Server - Timers: Close Must Exceed Idle") {
        CHECK(serverFailsAt(priv, pub,
            "idle_after_ms = 60000\nclose_after_ms = 60000\n", "timing.close_after_ms"));
        CHECK(serverFailsAt(priv, pub,
            "idle_after_ms = 60000\nclose_after_ms = 30000\n", "timing.close_after_ms"));
        CHECK(serverFailsAt(priv, pub,
            "idle_after_ms = 700000\n", "timing.close_after_ms"));
    }

    SECTION("Server - Timers: Close Just Above Idle Is Accepted") {
        TempFile f(serverMinimal(priv, pub,
            "idle_after_ms = 60000\nclose_after_ms = 60001\n"));
        auto res = Burrow::Config::Server::load(f.path());
        CHECK(res.has_value());
    }

    SECTION("Server - Timers: Confirm Must Be Below Hard Limit") {
        CHECK(serverFailsAt(priv, pub,
            "confirm_timeout_ms = 240000\n", "timing.confirm_timeout_ms"));
        CHECK(serverFailsAt(priv, pub,
            "hard_limit_ms = 20000\nconfirm_timeout_ms = 30000\n", "timing.confirm_timeout_ms"));
    }

    SECTION("Server - Timers: Zero And Negative Are Rejected") {
        CHECK(serverFailsAt(priv, pub, "idle_after_ms = 0\n", "timing.idle_after_ms"));
        CHECK(serverFailsAt(priv, pub, "hello_cooldown_ms = 0\n", "timing.hello_cooldown_ms"));
        CHECK(serverFailsAt(priv, pub, "confirm_timeout_ms = -1\n", "timing.confirm_timeout_ms"));
        CHECK(serverFailsAt(priv, pub, "hard_limit_ms = 0\n", "timing.hard_limit_ms"));
        CHECK(serverFailsAt(priv, pub, "max_skew_ms = -5\n", "timing.max_skew_ms"));
    }

    SECTION("Server - Timers: Wrong Type") {
        CHECK(serverFailsAt(priv, pub, "idle_after_ms = \"soon\"\n", "timing.idle_after_ms"));
        CHECK(serverFailsAt(priv, pub, "close_after_ms = 1.5\n", "timing.close_after_ms"));
    }


    SECTION("Client - Valid Config") {
        std::string s = R"(
[server]
address = "1.2.3.4:51820"
[interface]
name = "wg0"
mtu = 1300
[keys]
private_key = ")";
        s += priv;
        s += R"("
public_key = ")";
        s += pub;
        s += R"("
server_public_key = ")";
        s += pub;
        s += R"("
[log]
level = 1
[timing]
max_skew_ms = 5000
hard_limit_ms = 120000
hello_retry_ms = 2000
hello_give_up_ms = 10000
keepalive_interval_ms = 20000
server_dead_after_ms = 50000
rekey_after_ms = 100000
reconnect_interval_ms = 5000
persistent_keepalive_ms = 15000
)";
        TempFile f(s);
        auto res = Burrow::Config::Client::make(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& c = *res;
            CHECK(c.server().port() == 51820);
            CHECK(c.interface().name == "wg0");
            CHECK(c.interface().mtu == 1300);
            CHECK(c.timers().maxSkew.count() == 5000);
            CHECK(c.timers().hardLimit.count() == 120000);
            CHECK(c.timers().helloRetry.count() == 2000);
            CHECK(c.timers().helloGiveUp.count() == 10000);
            CHECK(c.timers().keepAliveInterval.count() == 20000);
            CHECK(c.timers().serverDeadAfter.count() == 50000);
            CHECK(c.timers().rekeyAfter.count() == 100000);
            CHECK(c.timers().reconnectInterval.count() == 5000);
            CHECK(c.timers().persistentKeepAlive.count() == 15000);
            CHECK(c.logs().level == 1);
        }
    }

    SECTION("Client - Defaults") {
        TempFile f(clientMinimal(priv, pub));
        auto res = Burrow::Config::Client::make(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& t = res->timers();
            CHECK(t.maxSkew.count() == 60000);
            CHECK(t.hardLimit.count() == 240000);
            CHECK(t.helloRetry.count() == 5000);
            CHECK(t.helloGiveUp.count() == 30000);
            CHECK(t.keepAliveInterval.count() == 25000);
            CHECK(t.serverDeadAfter.count() == 60000);
            CHECK(t.rekeyAfter.count() == 180000);
            CHECK(t.reconnectInterval.count() == 3000);
            CHECK(t.persistentKeepAlive.count() == 0);
        }
    }

    SECTION("Client - Persistent Keepalive Zero Means Off") {
        TempFile f(clientMinimal(priv, pub, "persistent_keepalive_ms = 0\n"));
        auto res = Burrow::Config::Client::make(f.path());
        CHECK(res.has_value());
        if (res)
            CHECK(res->timers().persistentKeepAlive.count() == 0);
    }

    SECTION("Client - Persistent Keepalive Negative Is Rejected") {
        CHECK(clientFailsAt(priv, pub,
            "persistent_keepalive_ms = -1\n", "timing.persistent_keepalive_ms"));
    }

    SECTION("Client - Timers: Retry Must Be Below Give Up") {
        CHECK(clientFailsAt(priv, pub,
            "hello_retry_ms = 30000\n", "timing.hello_retry_ms"));
        CHECK(clientFailsAt(priv, pub,
            "hello_retry_ms = 10000\nhello_give_up_ms = 5000\n", "timing.hello_retry_ms"));
    }

    SECTION("Client - Timers: Keepalive Must Be Below Dead After") {
        CHECK(clientFailsAt(priv, pub,
            "keepalive_interval_ms = 60000\n", "timing.keepalive_interval_ms"));
        CHECK(clientFailsAt(priv, pub,
            "keepalive_interval_ms = 40000\nserver_dead_after_ms = 30000\n", "timing.keepalive_interval_ms"));
    }

    SECTION("Client - Timers: Rekey Must Be Below Hard Limit") {
        CHECK(clientFailsAt(priv, pub,
            "rekey_after_ms = 240000\n", "timing.rekey_after_ms"));
        CHECK(clientFailsAt(priv, pub,
            "hard_limit_ms = 100000\nrekey_after_ms = 180000\n", "timing.rekey_after_ms"));
    }

    SECTION("Client - Timers: Zero Is Rejected") {
        CHECK(clientFailsAt(priv, pub, "hello_retry_ms = 0\n", "timing.hello_retry_ms"));
        CHECK(clientFailsAt(priv, pub, "hello_give_up_ms = 0\n", "timing.hello_give_up_ms"));
        CHECK(clientFailsAt(priv, pub, "server_dead_after_ms = 0\n", "timing.server_dead_after_ms"));
        CHECK(clientFailsAt(priv, pub, "reconnect_interval_ms = 0\n", "timing.reconnect_interval_ms"));
    }

    SECTION("Client - Missing Server Public Key") {
        std::string s = R"(
[server]
address = "1.2.3.4:51820"
[keys]
private_key = ")";
        s += priv;
        s += R"("
public_key = ")";
        s += pub;
        s += R"("
)";
        TempFile f(s);
        auto res = Burrow::Config::Client::make(f.path());
        CHECK(!res.has_value());
        CHECK(Burrow::Config::lastErrorDetail() == "keys.server_public_key");
    }

    SECTION("Client - Invalid Server Public Key (Zero)") {
        std::string s = R"(
[server]
address = "1.2.3.4:51820"
[keys]
private_key = ")";
        s += priv;
        s += R"("
public_key = ")";
        s += pub;
        s += R"("
server_public_key = "0000000000000000000000000000000000000000000000000000000000000000"
)";
        TempFile f(s);
        auto res = Burrow::Config::Client::make(f.path());
        CHECK(!res.has_value());
        CHECK(Burrow::Config::lastErrorDetail() == "keys.server_public_key");
    }

    return finish("config_test");
}