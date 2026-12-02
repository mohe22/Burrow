#include "test_util.hpp"

#include <burrow/net/Interface.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>

using namespace Burrow;
using Net::Interface;


namespace {

constexpr const char* kName = "brwtest0";

bool canCreateTun() {
    if (geteuid() != 0)
        return false;
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return false;
    close(fd);
    return true;
}

std::uint32_t toAddr(const char* text) {
    in_addr a{};
    inet_pton(AF_INET, text, &a);
    return a.s_addr;
}

bool hasRoute(std::string_view dev, const char* dst, const char* mask) {
    std::ifstream file("/proc/net/route");
    std::string line;
    std::getline(file, line);
    while (std::getline(file, line)) {
        std::istringstream in(line);
        std::string iface, d, gw, flags, refcnt, use, metric, m;
        in >> iface >> d >> gw >> flags >> refcnt >> use >> metric >> m;
        if (iface != dev)
            continue;
        auto dv = static_cast<std::uint32_t>(std::stoul(d, nullptr, 16));
        auto mv = static_cast<std::uint32_t>(std::stoul(m, nullptr, 16));
        if (dv == toAddr(dst) && mv == toAddr(mask))
            return true;
    }
    return false;
}

std::string addressOf(std::string_view dev) {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return {};
    ifreq req{};
    std::memcpy(req.ifr_name, dev.data(), dev.size());
    std::string out;
    if (ioctl(s, SIOCGIFADDR, &req) == 0) {
        char buf[INET_ADDRSTRLEN]{};
        auto* sin = reinterpret_cast<sockaddr_in*>(&req.ifr_addr);
        inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        out = buf;
    }
    close(s);
    return out;
}

Interface::RouteConfig route(const char* dst, std::uint8_t prefix) {
    Interface::RouteConfig r;
    r.destination = dst;
    r.prefix = prefix;
    return r;
}

Interface makeUp() {
    auto r = Interface::create(kName);
    CHECK_MSG(r.has_value(), "create failed: " << (r ? "" : r.error().message()));
    if (!r)
        return {};
    CHECK(!r->setUp(true));
    return std::move(*r);
}

}

int main() {
    if (!canCreateTun()) {
        std::cout << "interface: SKIPPED (needs root and /dev/net/tun)\n";
        return 77;
    }

    SECTION("create") {
        auto r = Interface::create(kName);
        CHECK_MSG(r.has_value(), (r ? "" : r.error().message()));
        if (!r) break;
        CHECK(r->fd() >= 0);
        CHECK(r->name() == kName);
        CHECK(r->index() > 0);
        CHECK(if_nametoindex(kName) == static_cast<unsigned>(r->index()));
    }

    SECTION("destructor removes interface") {
        {
            auto r = Interface::create(kName);
            CHECK(r.has_value());
        }
        CHECK(if_nametoindex(kName) == 0);
    }

    SECTION("kernel picks name") {
        auto r = Interface::create("brwtest%d");
        CHECK(r.has_value());
        if (!r) break;
        CHECK(r->name().starts_with("brwtest"));
        CHECK(r->name() != "brwtest%d");
    }

    SECTION("invalid names") {
        CHECK(Interface::create("").error() == Net::Error::InvalidInterfaceName);
        CHECK(Interface::create("abcdefghijklmnop").error() == Net::Error::InvalidInterfaceName);
    }

    SECTION("closed interface") {
        Interface closed;
        CHECK(closed.setMtu(1400) == Net::Error::InterfaceNotOpen);
        CHECK(closed.mtu().error() == Net::Error::InterfaceNotOpen);
        CHECK(closed.setUp(true) == Net::Error::InterfaceNotOpen);
        CHECK(closed.isUp().error() == Net::Error::InterfaceNotOpen);
        CHECK(closed.addAddress({.address = "10.250.0.1", .prefix = 24}) == Net::Error::InterfaceNotOpen);
        CHECK(closed.addRoute(route("10.250.0.0", 16)) == Net::Error::InterfaceNotOpen);
        CHECK(closed.removeRoute(route("10.250.0.0", 16)) == Net::Error::InterfaceNotOpen);
    }

    SECTION("moved from") {
        auto r = Interface::create(kName);
        CHECK(r.has_value());
        if (!r) break;
        Interface moved = std::move(*r);
        CHECK(moved.fd() >= 0);
        CHECK(r->fd() < 0);
        CHECK(r->setUp(true) == Net::Error::InterfaceNotOpen);
        CHECK(!moved.setUp(true));
    }

    SECTION("mtu") {
        auto r = Interface::create(kName);
        CHECK(r.has_value());
        if (!r) break;
        CHECK(!r->setMtu(1380));
        auto m = r->mtu();
        CHECK(m.has_value() && *m == 1380);
        CHECK(r->setMtu(0) == Net::Error::InvalidMtu);
    }

    SECTION("up and down") {
        auto r = Interface::create(kName);
        CHECK(r.has_value());
        if (!r) break;
        CHECK(r->isUp().value_or(true) == false);
        CHECK(!r->setUp(true));
        CHECK(r->isUp().value_or(false) == true);
        CHECK(!r->setUp(false));
        CHECK(r->isUp().value_or(true) == false);
    }

    SECTION("address") {
        auto r = Interface::create(kName);
        CHECK(r.has_value());
        if (!r) break;
        CHECK(!r->addAddress({.address = "10.250.0.1", .prefix = 24}));
        CHECK(addressOf(kName) == "10.250.0.1");
        CHECK(r->addAddress({.address = "nope", .prefix = 24}) == Net::Error::InvalidAddress);
        CHECK(r->addAddress({.address = "", .prefix = 24}) == Net::Error::InvalidAddress);
        CHECK(r->addAddress({.address = "10.250.0.1", .prefix = 33}) == Net::Error::InvalidPrefix);
    }

    SECTION("configure") {
        auto r = Interface::create(kName);
        CHECK(r.has_value());
        if (!r) break;
        CHECK(!r->configure(1400, "10.250.0.1", 24, true));
        CHECK(r->mtu().value_or(0) == 1400);
        CHECK(r->isUp().value_or(false));
        CHECK(addressOf(kName) == "10.250.0.1");
    }

    SECTION("add and remove route") {
        Interface tun = makeUp();
        if (tun.fd() < 0) break;
        auto net = route("10.251.0.0", 16);
        CHECK(!hasRoute(kName, "10.251.0.0", "255.255.0.0"));
        CHECK(!tun.addRoute(net));
        CHECK(hasRoute(kName, "10.251.0.0", "255.255.0.0"));
        CHECK(!tun.removeRoute(net));
        CHECK(!hasRoute(kName, "10.251.0.0", "255.255.0.0"));
    }

    SECTION("route host bits are masked") {
        Interface tun = makeUp();
        if (tun.fd() < 0) break;
        CHECK(!tun.addRoute(route("10.251.7.9", 16)));
        CHECK(hasRoute(kName, "10.251.0.0", "255.255.0.0"));
        CHECK(!tun.removeRoute(route("10.251.3.3", 16)));
        CHECK(!hasRoute(kName, "10.251.0.0", "255.255.0.0"));
    }

    SECTION("host route") {
        Interface tun = makeUp();
        if (tun.fd() < 0) break;
        CHECK(!tun.addRoute(route("10.252.1.2", 32)));
        CHECK(hasRoute(kName, "10.252.1.2", "255.255.255.255"));
    }

    SECTION("duplicate add fails") {
        Interface tun = makeUp();
        if (tun.fd() < 0) break;
        auto net = route("10.251.0.0", 16);
        CHECK(!tun.addRoute(net));
        CHECK(tun.addRoute(net) == Net::Error::IoctlFailed);
    }

    SECTION("remove missing fails") {
        Interface tun = makeUp();
        if (tun.fd() < 0) break;
        CHECK(tun.removeRoute(route("10.253.0.0", 16)) == Net::Error::IoctlFailed);
    }

    SECTION("route on down interface fails") {
        auto r = Interface::create(kName);
        CHECK(r.has_value());
        if (!r) break;
        CHECK(r->addRoute(route("10.251.0.0", 16)) == Net::Error::IoctlFailed);
    }

    SECTION("bad route input") {
        Interface tun = makeUp();
        if (tun.fd() < 0) break;
        CHECK(tun.addRoute(route("10.251.0.0", 33)) == Net::Error::InvalidPrefix);
        CHECK(tun.addRoute(route("not-an-ip", 16)) == Net::Error::InvalidAddress);
        CHECK(tun.addRoute(route("", 16)) == Net::Error::InvalidAddress);
    }

    SECTION("routes vanish with interface") {
        {
            Interface tun = makeUp();
            if (tun.fd() < 0) break;
            CHECK(!tun.addRoute(route("10.251.0.0", 16)));
        }
        CHECK(!hasRoute(kName, "10.251.0.0", "255.255.0.0"));
    }

    return finish("interface");
}