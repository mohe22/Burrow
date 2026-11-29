
#include <burrow/net/address.hpp>
#include "../test_util.hpp"

#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>

using Burrow::Net::Address;

void testValidIP() {
    CHECK(Address::validIP("127.0.0.1"));
    CHECK(Address::validIP("192.168.1.1"));
    CHECK(Address::validIP("0.0.0.0"));
    CHECK(Address::validIP("255.255.255.255"));

    CHECK(!Address::validIP(""));
    CHECK(!Address::validIP("256.1.1.1"));
    CHECK(!Address::validIP("192.168.1"));
    CHECK(!Address::validIP("192.168.1.1.1"));
    CHECK(!Address::validIP("abc.def.ghi.jkl"));
    CHECK(!Address::validIP("127.0.0.999"));
    CHECK(!Address::validIP("127.0.0.1abc"));
}


void testValidPort() {
    CHECK(!Address::validPort(0));

    CHECK(Address::validPort(1));
    CHECK(Address::validPort(80));
    CHECK(Address::validPort(443));
    CHECK(Address::validPort(8080));
    CHECK(Address::validPort(65535));
}


void testParseAddress() {
    auto result = Address::parseAddress("127.0.0.1:8080");

    CHECK(result.has_value());

    if (result) {
        const auto& addr = result.value();

        CHECK(addr.sin_family == AF_INET);
        CHECK(ntohs(addr.sin_port) == 8080);

        in_addr expected{};
        inet_pton(AF_INET, "127.0.0.1", &expected);

        CHECK(addr.sin_addr.s_addr == expected.s_addr);
    }

    CHECK(!Address::parseAddress("").has_value());
    CHECK(!Address::parseAddress("127.0.0.1").has_value());
    CHECK(!Address::parseAddress(":8080").has_value());
    CHECK(!Address::parseAddress("127.0.0.1:").has_value());
    CHECK(!Address::parseAddress("invalid:8080").has_value());
    CHECK(!Address::parseAddress("127.0.0.1:0").has_value());
    CHECK(!Address::parseAddress("127.0.0.1:65536").has_value());
    CHECK(!Address::parseAddress("127.0.0.1:abc").has_value());
    CHECK(!Address::parseAddress("127.0.0.1:8080abc").has_value());
}


void testMake() {
    auto result = Address::make("192.168.1.10:8080");

    CHECK(result.has_value());

    if (result) {
        const auto& addr = result.value();

        CHECK(addr.family() == AF_INET);
        CHECK(addr.port() == 8080);
        CHECK(addr.ip() == 0xC0A8010A);
        CHECK(addr.toString() == "192.168.1.10:8080");
    }

    CHECK(!Address::make("").has_value());
    CHECK(!Address::make("invalid:8080").has_value());
    CHECK(!Address::make("127.0.0.1:0").has_value());
    CHECK(!Address::make("127.0.0.1:65536").has_value());
}


void testFrom() {
    sockaddr_in raw{};

    raw.sin_family = AF_INET;
    raw.sin_port = htons(443);
    inet_pton(AF_INET, "10.0.0.1", &raw.sin_addr);

    auto result = Address::from(raw);

    CHECK(result.has_value());

    if (result) {
        CHECK(result.value().family() == AF_INET);
        CHECK(result.value().port() == 443);
        CHECK(result.value().toString() == "10.0.0.1:443");
    }

    sockaddr_in invalid{};
    invalid.sin_family = AF_UNSPEC;

    CHECK(!Address::from(invalid).has_value());
}


void testSetIP() {
    auto result = Address::make("127.0.0.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    auto& address = result.value();

    CHECK(address.setIP("192.168.1.100"));
    CHECK(address.toString() == "192.168.1.100:8080");

    // Invalid IP must not modify the existing address.
    CHECK(!address.setIP("999.999.999.999"));
    CHECK(address.toString() == "192.168.1.100:8080");

    CHECK(!address.setIP(""));
    CHECK(address.toString() == "192.168.1.100:8080");
}


void testSetPort() {
    auto result = Address::make("127.0.0.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    auto& address = result.value();

    CHECK(address.setPort(443));
    CHECK(address.port() == 443);

    CHECK(address.setPort(65535));
    CHECK(address.port() == 65535);

    CHECK(!address.setPort(0));
    CHECK(address.port() == 65535);
}

void testGetters() {
    auto result = Address::make("192.168.1.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    const auto& address = result.value();

    CHECK(address.family() == AF_INET);
    CHECK(address.ip() == 0xC0A80101);
    CHECK(address.port() == 8080);

    CHECK(address.toString() == "192.168.1.1:8080");
}


void testData() {
    auto result = Address::make("127.0.0.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    auto& address = result.value();

    sockaddr* ptr = address.data();

    CHECK(ptr != nullptr);
    CHECK(ptr->sa_family == AF_INET);

    const Address& constAddress = address;

    const sockaddr* constPtr = constAddress.data();

    CHECK(constPtr != nullptr);
    CHECK(constPtr->sa_family == AF_INET);

    auto* raw = reinterpret_cast<sockaddr_in*>(ptr);

    CHECK(ntohs(raw->sin_port) == 8080);
}


void testLength() {
    auto result = Address::make("127.0.0.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    auto& address = result.value();

    CHECK(address.length() != nullptr);
    CHECK(*address.length() == sizeof(sockaddr_in));

    const Address& constAddress = address;

    CHECK(constAddress.length() != nullptr);
    CHECK(*constAddress.length() == sizeof(sockaddr_in));

    // Simulate a socket API modifying the length.
    *address.length() = 0;

    CHECK(*address.length() == 0);

    address.reset();

    CHECK(*address.length() == sizeof(sockaddr_in));
}


void testReset() {
    auto result = Address::make("192.168.1.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    auto& address = result.value();

    address.reset();

    CHECK(address.family() == AF_INET);
    CHECK(address.ip() == 0);
    CHECK(address.port() == 0);
    CHECK(address.toString() == "0.0.0.0:0");
    CHECK(*address.length() == sizeof(sockaddr_in));
}

void testEquality() {
    auto a = Address::make("192.168.1.1:8080");
    auto b = Address::make("192.168.1.1:8080");
    auto c = Address::make("192.168.1.1:443");
    auto d = Address::make("192.168.1.2:8080");

    CHECK(a.has_value());
    CHECK(b.has_value());
    CHECK(c.has_value());
    CHECK(d.has_value());

    if (!a || !b || !c || !d)
        return;

    CHECK(a.value() == b.value());

    CHECK(!(a.value() == c.value()));
    CHECK(!(a.value() == d.value()));

    Address empty1{};
    Address empty2{};

    CHECK(empty1 == empty2);
}


void testMove() {
    auto result = Address::make("127.0.0.1:8080");
    CHECK(result.has_value());

    if (!result)
        return;

    Address moved{std::move(result.value())};

    CHECK(moved.toString() == "127.0.0.1:8080");

    Address assigned{};

    assigned = std::move(moved);

    CHECK(assigned.toString() == "127.0.0.1:8080");
}


int main() {
    testValidIP();
    testValidPort();
    testParseAddress();
    testMake();
    testFrom();
    testSetIP();
    testSetPort();
    testGetters();
    testData();
    testLength();
    testReset();
    testEquality();
    testMove();

    return finish("Address");
}
