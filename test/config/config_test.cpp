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

// Build a config string by substituting {priv} and {pub}.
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
pending_handshake_timeout_ms = 10000
idle_after_ms = 20000
keepalive_interval_ms = 1000
idle_timeout_ms = 30000
hello_cooldown_ms = 2000

[limits]
max_clients = 50

[peers]
file = "/etc/burrow/peers.toml"
)";
    return s;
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
        auto res = Burrow::Config::Server::make(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& s = *res;
            CHECK(s.listen().port() == 8080);
            CHECK(s.interface().name == "tun0");
            CHECK(s.interface().mtu == 1400);
            CHECK(s.interface().address == "10.0.0.1");
            CHECK(s.interface().prefix == 24);
            CHECK(s.timers().maxSkew.count() == 5000);
            CHECK(s.timers().helloCooldown.count() == 2000);
            CHECK(s.limits().maxClients == 50);
            CHECK(s.logs().path == "/var/log/burrow.log");
            CHECK(s.logs().console == true);
            CHECK(s.logs().level == 3);
            CHECK(s.peersFile() == "/etc/burrow/peers.toml");
        }
    }

    SECTION("Server - Defaults") {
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
)";
        TempFile f(s);
        auto res = Burrow::Config::Server::make(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& sv = *res;
            CHECK(sv.interface().name == "tun0");
            CHECK(sv.interface().mtu == 1400);
            CHECK(sv.timers().maxSkew.count() == 60000);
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

    auto res = Burrow::Config::Server::make(f.path());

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
        auto res = Burrow::Config::Server::make(f.path());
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
        auto res = Burrow::Config::Server::make(f.path());
        CHECK(!res.has_value());
        CHECK(Burrow::Config::lastErrorDetail() == "interface.address");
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
reconnect_interval_ms = 5000
)";
        TempFile f(s);
        auto res = Burrow::Config::Client::make(f.path());
        CHECK(res.has_value());
        if (res) {
            const auto& c = *res;
            CHECK(c.server().port() == 51820);
            CHECK(c.interface().name == "wg0");
            CHECK(c.interface().mtu == 1300);
            CHECK(c.timers().reconnectInterval.count() == 5000);
            CHECK(c.logs().level == 1);
        }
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