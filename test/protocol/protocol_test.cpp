#include <burrow/protocol/data.hpp>
#include <burrow/protocol/error.hpp>
#include <burrow/protocol/hello.hpp>
#include <burrow/protocol/reply.hpp>
#include <burrow/protocol/wire.hpp>

#include "../test_util.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <limits>
#include <set>
#include <string>
#include <system_error>
#include <type_traits>

using namespace Burrow;
using namespace Burrow::Protocol;
using Burrow::Protocol::Error;

namespace {

constexpr Byte SENTINEL = 0xAA;

template<typename Array>
Array pattern(Byte start) {
    Array value{};

    for (std::size_t i = 0; i < value.size(); ++i)
        value[i] = static_cast<Byte>(start + i);

    return value;
}

template<typename Array>
Array filled(Byte b) {
    Array value{};
    value.fill(b);
    return value;
}

template<typename Array>
bool same(ConstByteSpan span, const Array& value) {
    return span.size() == value.size() &&
           std::equal(span.begin(), span.end(), value.begin());
}

bool allSentinel(ConstByteSpan span) {
    return std::all_of(span.begin(), span.end(), [](Byte b) { return b == SENTINEL; });
}

std::uint64_t bigEndian(ConstByteSpan span) {
    std::uint64_t value{};

    for (Byte byte : span)
        value = (value << 8) | byte;

    return value;
}

constexpr std::array<TimestampMs, 5> TIMESTAMPS{
    0,
    1,
    0x0102030405060708ULL,
    0x8000000000000000ULL,
    std::numeric_limits<TimestampMs>::max()
};


template<typename N>
Hello<N> sampleHello() {
    Hello<N> hello{};
    hello.header.clientPublicKey = pattern<Crypto::PK>(0x10);
    hello.header.nonce = pattern<N>(0x40);
    hello.ephemeralPublicKey = pattern<Crypto::EPK>(0x70);
    hello.timestamp = 0x0102030405060708ULL;
    hello.supportedCiphers =
        CipherSuite::XChaCha20Poly1305 |
        CipherSuite::ChaCha20Poly1305 |
        CipherSuite::AEGIS256;

    return hello;
}

template<typename H>
bool sameHelloBody(const H& a, const H& b) {
    return a.ephemeralPublicKey == b.ephemeralPublicKey &&
           a.timestamp == b.timestamp &&
           a.supportedCiphers == b.supportedCiphers;
}

template<typename H>
bool sameHello(const H& a, const H& b) {
    return a.header.clientPublicKey == b.header.clientPublicKey &&
           a.header.nonce == b.header.nonce &&
           sameHelloBody(a, b);
}

// Works for any packet type that has WIRE_SIZE and serialize().
// The return type is `auto` on purpose: WIRE_SIZE stays out of the signature,
// so overload resolution can never silently reject the call.
template<typename Packet>
auto wireOf(const Packet& packet) {
    std::array<Byte, Packet::WIRE_SIZE> wire{};
    auto result = packet.serialize(wire);
    CHECK(result.has_value());
    return wire;
}

template<typename N>
Reply<N> sampleReply() {
    Reply<N> reply{};
    reply.header.nonce = pattern<N>(0x40);
    reply.serverEphemeralPublicKey = pattern<Crypto::EPK>(0x70);
    reply.sessionId = 0x0A0B0C0D;
    reply.ip = 0x0A000002;
    reply.prefix = 24;
    reply.timestamp = 0x1112131415161718ULL;
    reply.chosenCipher = CipherSuite::AEGIS256;

    return reply;
}

template<typename R>
bool sameReplyBody(const R& a, const R& b) {
    return a.serverEphemeralPublicKey == b.serverEphemeralPublicKey &&
           a.sessionId == b.sessionId &&
           a.ip == b.ip &&
           a.prefix == b.prefix &&
           a.timestamp == b.timestamp &&
           a.chosenCipher == b.chosenCipher;
}

template<typename R>
bool sameReply(const R& a, const R& b) {
    return a.header.nonce == b.header.nonce && sameReplyBody(a, b);
}



template<typename N>
void helloTests(const char* nonceName) {
    using H = Hello<N>;
    const std::string p = std::string("Hello<") + nonceName + "> - ";

    SECTION(p + "sizes") {
        CHECK(H::HEADER_SIZE == sizeof(PacketType) + Crypto::PK_LEN + sizeof(N));
        CHECK(H::BODY_SIZE == Crypto::EPK_LEN + sizeof(TimestampMs) + sizeof(CipherSuite));
        CHECK(H::WIRE_SIZE == H::HEADER_SIZE + H::BODY_SIZE);
        CHECK(H::HEADER_SIZE == 33 + sizeof(N));
        CHECK(H::BODY_SIZE == 41);
    }

    SECTION(p + "default values") {
        const H h{};
        CHECK(h.header.clientPublicKey == Crypto::PK{});
        CHECK(h.header.nonce == N{});
        CHECK(h.ephemeralPublicKey == Crypto::EPK{});
        CHECK(h.timestamp == TimestampMs{});
        CHECK(h.supportedCiphers == CipherSuite{});
    }

    SECTION(p + "serialize layout") {
        const H h = sampleHello<N>();

        std::array<Byte, H::WIRE_SIZE> wire{};
        auto result = h.serialize(wire);

        CHECK(result.has_value());
        if (!result)
            break;

        CHECK(*result == H::WIRE_SIZE);

        ConstByteSpan b(wire);
        std::size_t off{};

        CHECK(b[off] == static_cast<Byte>(PacketType::Hello));
        off += sizeof(PacketType);

        CHECK(same(b.subspan(off, Crypto::PK_LEN), h.header.clientPublicKey));
        off += Crypto::PK_LEN;

        CHECK(same(b.subspan(off, sizeof(N)), h.header.nonce));
        off += sizeof(N);

        CHECK(off == H::HEADER_SIZE);

        CHECK(same(b.subspan(off, Crypto::EPK_LEN), h.ephemeralPublicKey));
        off += Crypto::EPK_LEN;

        CHECK(bigEndian(b.subspan(off, sizeof(TimestampMs))) == h.timestamp);
        off += sizeof(TimestampMs);

        CHECK(b[off] == static_cast<Byte>(h.supportedCiphers));
        off += sizeof(CipherSuite);

        CHECK(off == H::WIRE_SIZE);
    }

    SECTION(p + "serialize rejects every short buffer without writing") {
        const H h = sampleHello<N>();
        std::array<Byte, H::WIRE_SIZE> buf{};

        for (std::size_t len = 0; len < H::WIRE_SIZE; ++len) {
            buf.fill(SENTINEL);

            auto result = h.serialize(ByteSpan(buf).first(len));

            CHECK_MSG(!result.has_value(), "serialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);

            CHECK_MSG(allSentinel(buf), "serialize wrote into short buffer of length " << len);
        }
    }

    SECTION(p + "serialize into exact, dirty and larger buffers") {
        const H h = sampleHello<N>();

        std::array<Byte, H::WIRE_SIZE> exact{};
        auto exactResult = h.serialize(exact);
        CHECK(exactResult.has_value());
        if (exactResult)
            CHECK(*exactResult == H::WIRE_SIZE);

        // Every byte must be overwritten, regardless of what was there before.
        std::array<Byte, H::WIRE_SIZE> dirty{};
        dirty.fill(SENTINEL);
        CHECK(h.serialize(dirty).has_value());
        CHECK(dirty == exact);

        // Serialization is deterministic.
        std::array<Byte, H::WIRE_SIZE> again{};
        CHECK(h.serialize(again).has_value());
        CHECK(again == exact);

        // Larger buffer: same prefix, tail untouched.
        std::array<Byte, H::WIRE_SIZE + 32> large{};
        large.fill(SENTINEL);
        auto largeResult = h.serialize(large);
        CHECK(largeResult.has_value());
        if (largeResult)
            CHECK(*largeResult == H::WIRE_SIZE);

        CHECK(std::equal(exact.begin(), exact.end(), large.begin()));
        CHECK(allSentinel(ConstByteSpan(large).subspan(H::WIRE_SIZE)));
    }

    SECTION(p + "peek accepts header, full packet and larger input") {
        const H h = sampleHello<N>();
        const auto wire = wireOf(h);

        auto check = [&](ConstByteSpan input) {
            auto header = H::peek(input);
            CHECK(header.has_value());
            if (header) {
                CHECK(header->clientPublicKey == h.header.clientPublicKey);
                CHECK(header->nonce == h.header.nonce);
            }
        };

        check(wire);
        check(ConstByteSpan(wire).first(H::HEADER_SIZE));

        std::array<Byte, H::WIRE_SIZE + 20> larger{};
        std::copy(wire.begin(), wire.end(), larger.begin());
        check(larger);
    }

    SECTION(p + "peek ignores the body") {
        const H h = sampleHello<N>();
        auto wire = wireOf(h);

        std::fill(wire.begin() + H::HEADER_SIZE, wire.end(), SENTINEL);

        auto header = H::peek(wire);
        CHECK(header.has_value());
        if (header) {
            CHECK(header->clientPublicKey == h.header.clientPublicKey);
            CHECK(header->nonce == h.header.nonce);
        }
    }

    SECTION(p + "peek rejects every shorter header length") {
        const auto wire = wireOf(sampleHello<N>());

        for (std::size_t len = 0; len < H::HEADER_SIZE; ++len) {
            auto result = H::peek(ConstByteSpan(wire).first(len));

            CHECK_MSG(!result.has_value(), "peek accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION(p + "peek rejects every wrong packet type") {
        auto wire = wireOf(sampleHello<N>());

        for (int value = 0; value < 256; ++value) {
            if (value == static_cast<int>(PacketType::Hello))
                continue;

            wire[0] = static_cast<Byte>(value);

            auto full = H::peek(wire);
            CHECK_MSG(!full.has_value(), "peek accepted type " << value);
            if (!full)
                CHECK(full.error() == Error::WrongType);

            auto headerOnly = H::peek(ConstByteSpan(wire).first(H::HEADER_SIZE));
            CHECK_MSG(!headerOnly.has_value(), "peek (header only) accepted type " << value);
            if (!headerOnly)
                CHECK(headerOnly.error() == Error::WrongType);
        }
    }

    SECTION(p + "peek checks size before type") {
        auto wire = wireOf(sampleHello<N>());
        wire[0] = 0xFF;

        auto result = H::peek(ConstByteSpan(wire).first(H::HEADER_SIZE - 1));
        CHECK(!result.has_value());
        if (!result)
            CHECK(result.error() == Error::BadSize);
    }

    SECTION(p + "deserialize body") {
        const H h = sampleHello<N>();
        const auto wire = wireOf(h);

        auto result = H::deserialize(ConstByteSpan(wire).subspan(H::HEADER_SIZE, H::BODY_SIZE));

        CHECK(result.has_value());
        if (result) {
            CHECK(sameHelloBody(*result, h));
            // Header fields are not part of the body.
            CHECK(result->header.clientPublicKey == Crypto::PK{});
            CHECK(result->header.nonce == N{});
        }
    }

    SECTION(p + "deserialize rejects every incorrect body size") {
        const auto wire = wireOf(sampleHello<N>());

        std::array<Byte, H::BODY_SIZE + 16> big{};
        std::copy(wire.begin() + H::HEADER_SIZE, wire.end(), big.begin());

        for (std::size_t len = 0; len <= big.size(); ++len) {
            if (len == H::BODY_SIZE)
                continue;

            auto result = H::deserialize(ConstByteSpan(big).first(len));

            CHECK_MSG(!result.has_value(), "deserialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION(p + "parse complete packet") {
        const H h = sampleHello<N>();
        const auto wire = wireOf(h);

        auto result = H::parse(wire);

        CHECK(result.has_value());
        if (result)
            CHECK(sameHello(*result, h));
    }

    SECTION(p + "parse equals peek + deserialize") {
        const H h = sampleHello<N>();
        const auto wire = wireOf(h);

        auto parsed = H::parse(wire);
        auto header = H::peek(wire);
        auto body = H::deserialize(ConstByteSpan(wire).subspan(H::HEADER_SIZE));

        CHECK(parsed.has_value());
        CHECK(header.has_value());
        CHECK(body.has_value());

        if (parsed && header && body) {
            CHECK(parsed->header.clientPublicKey == header->clientPublicKey);
            CHECK(parsed->header.nonce == header->nonce);
            CHECK(sameHelloBody(*parsed, *body));
        }
    }

    SECTION(p + "parse rejects every incorrect packet size") {
        const auto wire = wireOf(sampleHello<N>());

        std::array<Byte, H::WIRE_SIZE + 16> big{};
        std::copy(wire.begin(), wire.end(), big.begin());

        for (std::size_t len = 0; len <= big.size(); ++len) {
            if (len == H::WIRE_SIZE)
                continue;

            auto result = H::parse(ConstByteSpan(big).first(len));

            CHECK_MSG(!result.has_value(), "parse accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION(p + "parse rejects every wrong packet type") {
        auto wire = wireOf(sampleHello<N>());

        for (int value = 0; value < 256; ++value) {
            if (value == static_cast<int>(PacketType::Hello))
                continue;

            wire[0] = static_cast<Byte>(value);

            auto result = H::parse(wire);

            CHECK_MSG(!result.has_value(), "parse accepted type " << value);
            if (!result)
                CHECK(result.error() == Error::WrongType);
        }
    }

    SECTION(p + "parse checks size before type") {
        auto wire = wireOf(sampleHello<N>());
        wire[0] = 0xFF;

        auto result = H::parse(ConstByteSpan(wire).first(H::WIRE_SIZE - 1));
        CHECK(!result.has_value());
        if (!result)
            CHECK(result.error() == Error::BadSize);
    }

    SECTION(p + "every cipher mask round trips") {
        for (unsigned mask = 0; mask < 256; ++mask) {
            H h = sampleHello<N>();
            h.supportedCiphers = static_cast<CipherSuite>(mask);

            const auto wire = wireOf(h);
            CHECK_MSG(wire[H::WIRE_SIZE - 1] == mask, "cipher byte wrong for mask " << mask);

            auto parsed = H::parse(wire);
            CHECK_MSG(parsed && sameHello(*parsed, h), "parse lost cipher mask " << mask);

            auto body = H::deserialize(ConstByteSpan(wire).subspan(H::HEADER_SIZE));
            CHECK_MSG(body && sameHelloBody(*body, h), "deserialize lost cipher mask " << mask);
        }
    }

    SECTION(p + "timestamp edge values round trip") {
        for (TimestampMs ts : TIMESTAMPS) {
            H h = sampleHello<N>();
            h.timestamp = ts;

            const auto wire = wireOf(h);
            CHECK_MSG(
                bigEndian(ConstByteSpan(wire).subspan(H::HEADER_SIZE + Crypto::EPK_LEN, 8)) == ts,
                "timestamp not big-endian: " << ts
            );

            auto parsed = H::parse(wire);
            CHECK_MSG(parsed && parsed->timestamp == ts, "timestamp lost: " << ts);
        }
    }

    SECTION(p + "all-zero and all-0xFF fields round trip") {
        for (Byte b : {Byte{0x00}, Byte{0xFF}}) {
            H h{};
            h.header.clientPublicKey = filled<Crypto::PK>(b);
            h.header.nonce = filled<N>(b);
            h.ephemeralPublicKey = filled<Crypto::EPK>(b);
            h.timestamp = b ? std::numeric_limits<TimestampMs>::max() : 0;
            h.supportedCiphers = static_cast<CipherSuite>(b);

            const auto wire = wireOf(h);
            auto parsed = H::parse(wire);
            CHECK_MSG(parsed && sameHello(*parsed, h), "round trip failed for fill " << int(b));
        }
    }
}


template<typename N>
void replyTests(const char* nonceName) {
    using R = Reply<N>;
    const std::string p = std::string("Reply<") + nonceName + "> - ";

    SECTION(p + "sizes") {
        CHECK(R::HEADER_SIZE == sizeof(PacketType) + sizeof(N));
        CHECK(R::BODY_SIZE ==
              Crypto::EPK_LEN + sizeof(std::uint32_t) + sizeof(std::uint32_t) +
              sizeof(std::uint8_t) + sizeof(TimestampMs) + sizeof(CipherSuite));
        CHECK(R::WIRE_SIZE == R::HEADER_SIZE + R::BODY_SIZE);
        CHECK(R::HEADER_SIZE == 1 + sizeof(N));
        CHECK(R::BODY_SIZE == 50);
    }

    SECTION(p + "default values") {
        const R r{};
        CHECK(r.header.nonce == N{});
        CHECK(r.serverEphemeralPublicKey == Crypto::EPK{});
        CHECK(r.sessionId == 0);
        CHECK(r.ip == 0);
        CHECK(r.prefix == 0);
        CHECK(r.timestamp == TimestampMs{});
        CHECK(r.chosenCipher == CipherSuite::XChaCha20Poly1305);
    }

    SECTION(p + "serialize layout") {
        const R r = sampleReply<N>();

        std::array<Byte, R::WIRE_SIZE> wire{};
        auto result = r.serialize(wire);

        CHECK(result.has_value());
        if (!result)
            break;

        CHECK(*result == R::WIRE_SIZE);

        ConstByteSpan b(wire);
        std::size_t off{};

        CHECK(b[off] == static_cast<Byte>(PacketType::Reply));
        off += sizeof(PacketType);

        CHECK(same(b.subspan(off, sizeof(N)), r.header.nonce));
        off += sizeof(N);

        CHECK(off == R::HEADER_SIZE);

        CHECK(same(b.subspan(off, Crypto::EPK_LEN), r.serverEphemeralPublicKey));
        off += Crypto::EPK_LEN;

        CHECK(bigEndian(b.subspan(off, 4)) == r.sessionId);
        off += 4;

        CHECK(bigEndian(b.subspan(off, 4)) == r.ip);
        off += 4;

        CHECK(b[off] == r.prefix);
        off += 1;

        CHECK(bigEndian(b.subspan(off, sizeof(TimestampMs))) == r.timestamp);
        off += sizeof(TimestampMs);

        CHECK(b[off] == static_cast<Byte>(r.chosenCipher));
        off += sizeof(CipherSuite);

        CHECK(off == R::WIRE_SIZE);
    }

    SECTION(p + "serialize rejects every short buffer without writing") {
        const R r = sampleReply<N>();
        std::array<Byte, R::WIRE_SIZE> buf{};

        for (std::size_t len = 0; len < R::WIRE_SIZE; ++len) {
            buf.fill(SENTINEL);

            auto result = r.serialize(ByteSpan(buf).first(len));

            CHECK_MSG(!result.has_value(), "serialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);

            CHECK_MSG(allSentinel(buf), "serialize wrote into short buffer of length " << len);
        }
    }

    SECTION(p + "serialize into exact, dirty and larger buffers") {
        const R r = sampleReply<N>();

        std::array<Byte, R::WIRE_SIZE> exact{};
        auto exactResult = r.serialize(exact);
        CHECK(exactResult.has_value());
        if (exactResult)
            CHECK(*exactResult == R::WIRE_SIZE);

        std::array<Byte, R::WIRE_SIZE> dirty{};
        dirty.fill(SENTINEL);
        CHECK(r.serialize(dirty).has_value());
        CHECK(dirty == exact);

        std::array<Byte, R::WIRE_SIZE> again{};
        CHECK(r.serialize(again).has_value());
        CHECK(again == exact);

        std::array<Byte, R::WIRE_SIZE + 32> large{};
        large.fill(SENTINEL);
        auto largeResult = r.serialize(large);
        CHECK(largeResult.has_value());
        if (largeResult)
            CHECK(*largeResult == R::WIRE_SIZE);

        CHECK(std::equal(exact.begin(), exact.end(), large.begin()));
        CHECK(allSentinel(ConstByteSpan(large).subspan(R::WIRE_SIZE)));
    }

    SECTION(p + "peek accepts header, full packet and larger input") {
        const R r = sampleReply<N>();
        const auto wire = wireOf(r);

        auto check = [&](ConstByteSpan input) {
            auto header = R::peek(input);
            CHECK(header.has_value());
            if (header)
                CHECK(header->nonce == r.header.nonce);
        };

        check(wire);
        check(ConstByteSpan(wire).first(R::HEADER_SIZE));

        std::array<Byte, R::WIRE_SIZE + 20> larger{};
        std::copy(wire.begin(), wire.end(), larger.begin());
        check(larger);
    }

    SECTION(p + "peek ignores the body") {
        const R r = sampleReply<N>();
        auto wire = wireOf(r);

        std::fill(wire.begin() + R::HEADER_SIZE, wire.end(), SENTINEL);

        auto header = R::peek(wire);
        CHECK(header.has_value());
        if (header)
            CHECK(header->nonce == r.header.nonce);
    }

    SECTION(p + "peek rejects every shorter header length") {
        const auto wire = wireOf(sampleReply<N>());

        for (std::size_t len = 0; len < R::HEADER_SIZE; ++len) {
            auto result = R::peek(ConstByteSpan(wire).first(len));

            CHECK_MSG(!result.has_value(), "peek accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION(p + "peek rejects every wrong packet type") {
        auto wire = wireOf(sampleReply<N>());

        for (int value = 0; value < 256; ++value) {
            if (value == static_cast<int>(PacketType::Reply))
                continue;

            wire[0] = static_cast<Byte>(value);

            auto full = R::peek(wire);
            CHECK_MSG(!full.has_value(), "peek accepted type " << value);
            if (!full)
                CHECK(full.error() == Error::WrongType);

            auto headerOnly = R::peek(ConstByteSpan(wire).first(R::HEADER_SIZE));
            CHECK_MSG(!headerOnly.has_value(), "peek (header only) accepted type " << value);
            if (!headerOnly)
                CHECK(headerOnly.error() == Error::WrongType);
        }
    }

    SECTION(p + "peek checks size before type") {
        auto wire = wireOf(sampleReply<N>());
        wire[0] = 0xFF;

        auto result = R::peek(ConstByteSpan(wire).first(R::HEADER_SIZE - 1));
        CHECK(!result.has_value());
        if (!result)
            CHECK(result.error() == Error::BadSize);
    }

    SECTION(p + "deserialize body") {
        const R r = sampleReply<N>();
        const auto wire = wireOf(r);

        auto result = R::deserialize(ConstByteSpan(wire).subspan(R::HEADER_SIZE, R::BODY_SIZE));

        CHECK(result.has_value());
        if (result) {
            CHECK(sameReplyBody(*result, r));
            CHECK(result->header.nonce == N{});
        }
    }

    SECTION(p + "deserialize rejects every incorrect body size") {
        const auto wire = wireOf(sampleReply<N>());

        std::array<Byte, R::BODY_SIZE + 16> big{};
        std::copy(wire.begin() + R::HEADER_SIZE, wire.end(), big.begin());

        for (std::size_t len = 0; len <= big.size(); ++len) {
            if (len == R::BODY_SIZE)
                continue;

            auto result = R::deserialize(ConstByteSpan(big).first(len));

            CHECK_MSG(!result.has_value(), "deserialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION(p + "parse complete packet") {
        const R r = sampleReply<N>();
        const auto wire = wireOf(r);

        auto result = R::parse(wire);

        CHECK(result.has_value());
        if (result)
            CHECK(sameReply(*result, r));
    }

    SECTION(p + "parse equals peek + deserialize") {
        const R r = sampleReply<N>();
        const auto wire = wireOf(r);

        auto parsed = R::parse(wire);
        auto header = R::peek(wire);
        auto body = R::deserialize(ConstByteSpan(wire).subspan(R::HEADER_SIZE));

        CHECK(parsed.has_value());
        CHECK(header.has_value());
        CHECK(body.has_value());

        if (parsed && header && body) {
            CHECK(parsed->header.nonce == header->nonce);
            CHECK(sameReplyBody(*parsed, *body));
        }
    }

    SECTION(p + "parse rejects every incorrect packet size") {
        const auto wire = wireOf(sampleReply<N>());

        std::array<Byte, R::WIRE_SIZE + 16> big{};
        std::copy(wire.begin(), wire.end(), big.begin());

        for (std::size_t len = 0; len <= big.size(); ++len) {
            if (len == R::WIRE_SIZE)
                continue;

            auto result = R::parse(ConstByteSpan(big).first(len));

            CHECK_MSG(!result.has_value(), "parse accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION(p + "parse rejects every wrong packet type") {
        auto wire = wireOf(sampleReply<N>());

        for (int value = 0; value < 256; ++value) {
            if (value == static_cast<int>(PacketType::Reply))
                continue;

            wire[0] = static_cast<Byte>(value);

            auto result = R::parse(wire);

            CHECK_MSG(!result.has_value(), "parse accepted type " << value);
            if (!result)
                CHECK(result.error() == Error::WrongType);
        }
    }

    SECTION(p + "parse checks size before type") {
        auto wire = wireOf(sampleReply<N>());
        wire[0] = 0xFF;

        auto result = R::parse(ConstByteSpan(wire).first(R::WIRE_SIZE - 1));
        CHECK(!result.has_value());
        if (!result)
            CHECK(result.error() == Error::BadSize);
    }

    SECTION(p + "session id, ip and prefix edge values round trip") {
        constexpr std::array<std::uint32_t, 4> sessionIds{0, 1, 0x01020304u, 0xFFFFFFFFu};
        constexpr std::array<std::uint32_t, 4> ips{0, 0x7F000001u, 0xC0A80101u, 0xFFFFFFFFu};
        constexpr std::array<std::uint8_t, 5> prefixes{0, 1, 24, 32, 255};

        for (auto sid : sessionIds) {
            for (auto ip : ips) {
                for (auto prefix : prefixes) {
                    R r = sampleReply<N>();
                    r.sessionId = sid;
                    r.ip = ip;
                    r.prefix = prefix;

                    const auto wire = wireOf(r);
                    auto parsed = R::parse(wire);

                    CHECK_MSG(
                        parsed && sameReply(*parsed, r),
                        "round trip failed: sid=" << sid << " ip=" << ip
                            << " prefix=" << unsigned(prefix)
                    );
                }
            }
        }
    }

    SECTION(p + "every cipher byte round trips") {
        for (unsigned value = 0; value < 256; ++value) {
            R r = sampleReply<N>();
            r.chosenCipher = static_cast<CipherSuite>(value);

            const auto wire = wireOf(r);
            CHECK_MSG(wire[R::WIRE_SIZE - 1] == value, "cipher byte wrong for " << value);

            auto parsed = R::parse(wire);
            CHECK_MSG(parsed && sameReply(*parsed, r), "parse lost cipher " << value);

            auto body = R::deserialize(ConstByteSpan(wire).subspan(R::HEADER_SIZE));
            CHECK_MSG(body && sameReplyBody(*body, r), "deserialize lost cipher " << value);
        }
    }

    SECTION(p + "timestamp edge values round trip") {
        for (TimestampMs ts : TIMESTAMPS) {
            R r = sampleReply<N>();
            r.timestamp = ts;

            const auto wire = wireOf(r);
            CHECK_MSG(
                bigEndian(ConstByteSpan(wire).subspan(R::HEADER_SIZE + Crypto::EPK_LEN + 9, 8)) == ts,
                "timestamp not big-endian: " << ts
            );

            auto parsed = R::parse(wire);
            CHECK_MSG(parsed && parsed->timestamp == ts, "timestamp lost: " << ts);
        }
    }

    SECTION(p + "all-zero and all-0xFF fields round trip") {
        for (Byte b : {Byte{0x00}, Byte{0xFF}}) {
            R r{};
            r.header.nonce = filled<N>(b);
            r.serverEphemeralPublicKey = filled<Crypto::EPK>(b);
            r.sessionId = b ? 0xFFFFFFFFu : 0u;
            r.ip = b ? 0xFFFFFFFFu : 0u;
            r.prefix = b;
            r.timestamp = b ? std::numeric_limits<TimestampMs>::max() : 0;
            r.chosenCipher = static_cast<CipherSuite>(b);

            const auto wire = wireOf(r);
            auto parsed = R::parse(wire);
            CHECK_MSG(parsed && sameReply(*parsed, r), "round trip failed for fill " << int(b));
        }
    }
}


template<typename N>
void crossTests(const char* nonceName) {
    using H = Hello<N>;
    using R = Reply<N>;
    const std::string p = std::string("Hello/Reply<") + nonceName + "> - ";

    SECTION(p + "reject each other's packets") {
        const auto hello = wireOf(sampleHello<N>());
        const auto reply = wireOf(sampleReply<N>());

        auto peekHelloAsReply = R::peek(hello);
        CHECK(!peekHelloAsReply.has_value());
        if (!peekHelloAsReply)
            CHECK(peekHelloAsReply.error() == Error::WrongType);

        auto peekReplyAsHello = H::peek(reply);
        CHECK(!peekReplyAsHello.has_value());
        if (!peekReplyAsHello)
            CHECK(peekReplyAsHello.error() == Error::WrongType);

        // Wire sizes differ, so parse fails on size first.
        auto parseHelloAsReply = R::parse(hello);
        CHECK(!parseHelloAsReply.has_value());
        if (!parseHelloAsReply)
            CHECK(parseHelloAsReply.error() == Error::BadSize);

        auto parseReplyAsHello = H::parse(reply);
        CHECK(!parseReplyAsHello.has_value());
        if (!parseReplyAsHello)
            CHECK(parseReplyAsHello.error() == Error::BadSize);
    }

    SECTION(p + "reply-typed buffer of hello size is rejected by type") {
        auto wire = wireOf(sampleHello<N>());
        wire[0] = static_cast<Byte>(PacketType::Reply);

        auto result = H::parse(wire);
        CHECK(!result.has_value());
        if (!result)
            CHECK(result.error() == Error::WrongType);
    }
}

template<typename N>
void allTemplatedTests(const char* nonceName) {
    helloTests<N>(nonceName);
    replyTests<N>(nonceName);
    crossTests<N>(nonceName);
}

} // namespace

int main() {


    SECTION("Crypto - key and nonce sizes") {
        CHECK(Crypto::PK_LEN == 32);
        CHECK(Crypto::EPK_LEN == Crypto::PK_LEN);
        CHECK(sizeof(Crypto::PK) == Crypto::PK_LEN);
        CHECK(sizeof(Crypto::EPK) == Crypto::EPK_LEN);

        CHECK(sizeof(Crypto::XChaCha20Nonce) == Crypto::XCHACHA20_NONCE_LEN);
        CHECK(sizeof(Crypto::ChaCha20Nonce) == Crypto::CHACHA20_NONCE_LEN);
        CHECK(sizeof(Crypto::AES256GCMNonce) == Crypto::AES256GCM_NONCE_LEN);
        CHECK(sizeof(Crypto::AEGIS256Nonce) == Crypto::AEGIS256_NONCE_LEN);

        CHECK(sizeof(Crypto::XChaCha20Nonce) == 24);
        CHECK(sizeof(Crypto::ChaCha20Nonce) == 12);
        CHECK(sizeof(Crypto::AES256GCMNonce) == 12);
        CHECK(sizeof(Crypto::AEGIS256Nonce) == 32);

        CHECK(sizeof(TimestampMs) == 8);
    }

 
    SECTION("PacketType - values are distinct and stable") {
        std::set<Byte> types{
            static_cast<Byte>(PacketType::Hello),
            static_cast<Byte>(PacketType::Reply),
            static_cast<Byte>(PacketType::Data),
            static_cast<Byte>(PacketType::Error)
        };

        CHECK(types.size() == 4);
        CHECK(sizeof(PacketType) == 1);

        CHECK(static_cast<int>(PacketType::Hello) == 0x01);
        CHECK(static_cast<int>(PacketType::Reply) == 0x02);
        CHECK(static_cast<int>(PacketType::Data) == 0x03);
        CHECK(static_cast<int>(PacketType::Error) == 0x04);
    }

    SECTION("PacketType - packetTypeFrom covers every byte") {
        for (int value = 0; value < 256; ++value) {
            auto type = packetTypeFrom(static_cast<std::uint8_t>(value));
            const bool valid = value >= 0x01 && value <= 0x04;

            CHECK_MSG(type.has_value() == valid, "packetTypeFrom wrong for " << value);

            if (type)
                CHECK_MSG(static_cast<int>(*type) == value, "packetTypeFrom mismatched " << value);
        }
    }


    SECTION("CipherSuite - bit values") {
        CHECK(sizeof(CipherSuite) == 1);
        CHECK(static_cast<int>(CipherSuite::XChaCha20Poly1305) == 0x01);
        CHECK(static_cast<int>(CipherSuite::ChaCha20Poly1305) == 0x02);
        CHECK(static_cast<int>(CipherSuite::AES256GCM) == 0x04);
        CHECK(static_cast<int>(CipherSuite::AEGIS256) == 0x08);
    }

    SECTION("CipherSuite - named combinations") {
        constexpr CipherSuite supported =
            CipherSuite::XChaCha20Poly1305 |
            CipherSuite::ChaCha20Poly1305 |
            CipherSuite::AEGIS256;

        CHECK(isSupport(supported, CipherSuite::XChaCha20Poly1305));
        CHECK(isSupport(supported, CipherSuite::ChaCha20Poly1305));
        CHECK(isSupport(supported, CipherSuite::AEGIS256));
        CHECK(!isSupport(supported, CipherSuite::AES256GCM));

        CHECK(isSupport(supported, CipherSuite::XChaCha20Poly1305 | CipherSuite::AEGIS256));
        CHECK(!isSupport(supported, CipherSuite::XChaCha20Poly1305 | CipherSuite::AES256GCM));
        CHECK(isSupport(supported, supported));
    }

    SECTION("CipherSuite - operators and isSupport for every pair of bytes") {
        for (unsigned a = 0; a < 256; ++a) {
            for (unsigned b = 0; b < 256; ++b) {
                const auto A = static_cast<CipherSuite>(a);
                const auto B = static_cast<CipherSuite>(b);

                CHECK_MSG((A | B) == static_cast<CipherSuite>(a | b), "operator| wrong for " << a << "," << b);
                CHECK_MSG((A & B) == static_cast<CipherSuite>(a & b), "operator& wrong for " << a << "," << b);
                CHECK_MSG(isSupport(A, B) == ((a & b) == b), "isSupport wrong for " << a << "," << b);
            }
        }
    }

 
    SECTION("Wire - WireInteger concept") {
        CHECK(WireInteger<std::uint8_t>);
        CHECK(WireInteger<std::uint16_t>);
        CHECK(WireInteger<std::uint32_t>);
        CHECK(WireInteger<std::uint64_t>);
        CHECK(!WireInteger<std::int32_t>);
        CHECK(!WireInteger<std::int64_t>);
        CHECK(!WireInteger<bool>);
    }

    SECTION("Wire - hostToNetwork / networkToHost") {
        CHECK(hostToNetwork<std::uint8_t>(0xAB) == 0xAB);

        if constexpr (std::endian::native == std::endian::little) {
            CHECK(hostToNetwork<std::uint16_t>(0x0102) == 0x0201);
            CHECK(hostToNetwork<std::uint32_t>(0x01020304u) == 0x04030201u);
            CHECK(hostToNetwork<std::uint64_t>(0x0102030405060708ULL) == 0x0807060504030201ULL);
        } else {
            CHECK(hostToNetwork<std::uint16_t>(0x0102) == 0x0102);
            CHECK(hostToNetwork<std::uint32_t>(0x01020304u) == 0x01020304u);
            CHECK(hostToNetwork<std::uint64_t>(0x0102030405060708ULL) == 0x0102030405060708ULL);
        }

        for (std::uint64_t v : {0ULL, 1ULL, 0x0102030405060708ULL, 0xFFFFFFFFFFFFFFFFULL}) {
            CHECK(networkToHost(hostToNetwork(v)) == v);
            CHECK(networkToHost(hostToNetwork(static_cast<std::uint32_t>(v))) == static_cast<std::uint32_t>(v));
            CHECK(networkToHost(hostToNetwork(static_cast<std::uint16_t>(v))) == static_cast<std::uint16_t>(v));
        }
    }

    SECTION("Wire - putU8 / getU8") {
        std::array<Byte, 3> buf{};
        std::size_t off{};

        putU8(buf, off, 0x00);
        putU8(buf, off, 0x7F);
        putU8(buf, off, 0xFF);

        CHECK(off == 3);
        CHECK(buf[0] == 0x00);
        CHECK(buf[1] == 0x7F);
        CHECK(buf[2] == 0xFF);

        off = 0;
        CHECK(getU8(buf, off) == 0x00);
        CHECK(getU8(buf, off) == 0x7F);
        CHECK(getU8(buf, off) == 0xFF);
        CHECK(off == 3);
    }

    SECTION("Wire - putBE layout and getBE round trip") {
        std::array<Byte, 15> buf{};
        std::size_t off{};

        putBE<std::uint16_t>(buf, off, 0x0102);
        putBE<std::uint32_t>(buf, off, 0x03040506u);
        putBE<std::uint64_t>(buf, off, 0x0708090A0B0C0D0EULL);
        putBE<std::uint8_t>(buf, off, 0x0F);

        CHECK(off == 15);

        for (std::size_t i = 0; i < buf.size(); ++i)
            CHECK_MSG(buf[i] == i + 1, "putBE byte " << i << " is " << int(buf[i]));

        off = 0;
        CHECK(getBE<std::uint16_t>(buf, off) == 0x0102);
        CHECK(getBE<std::uint32_t>(buf, off) == 0x03040506u);
        CHECK(getBE<std::uint64_t>(buf, off) == 0x0708090A0B0C0D0EULL);
        CHECK(getBE<std::uint8_t>(buf, off) == 0x0F);
        CHECK(off == 15);
    }

    SECTION("Wire - putBE / getBE edge values") {
        for (std::uint64_t v : {0ULL, 1ULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL}) {
            std::array<Byte, 14> buf{};
            std::size_t off{};

            putBE<std::uint64_t>(buf, off, v);
            putBE<std::uint32_t>(buf, off, static_cast<std::uint32_t>(v));
            putBE<std::uint16_t>(buf, off, static_cast<std::uint16_t>(v));
            CHECK(off == 14);

            CHECK(bigEndian(ConstByteSpan(buf).subspan(0, 8)) == v);
            CHECK(bigEndian(ConstByteSpan(buf).subspan(8, 4)) == static_cast<std::uint32_t>(v));
            CHECK(bigEndian(ConstByteSpan(buf).subspan(12, 2)) == static_cast<std::uint16_t>(v));

            off = 0;
            CHECK(getBE<std::uint64_t>(buf, off) == v);
            CHECK(getBE<std::uint32_t>(buf, off) == static_cast<std::uint32_t>(v));
            CHECK(getBE<std::uint16_t>(buf, off) == static_cast<std::uint16_t>(v));
            CHECK(off == 14);
        }
    }

    SECTION("Wire - putBytes / getBytes") {
        const auto a = pattern<std::array<Byte, 5>>(0x10);
        const auto b = pattern<std::array<Byte, 3>>(0x20);

        std::array<Byte, 10> buf{};
        buf.fill(SENTINEL);
        std::size_t off{1};

        putBytes(buf, off, a);
        putBytes(buf, off, b);

        CHECK(off == 9);
        CHECK(buf[0] == SENTINEL);
        CHECK(same(ConstByteSpan(buf).subspan(1, 5), a));
        CHECK(same(ConstByteSpan(buf).subspan(6, 3), b));
        CHECK(buf[9] == SENTINEL);

        std::array<Byte, 5> outA{};
        std::array<Byte, 3> outB{};
        off = 1;

        getBytes(buf, off, outA);
        getBytes(buf, off, outB);

        CHECK(off == 9);
        CHECK(outA == a);
        CHECK(outB == b);
    }


    allTemplatedTests<Crypto::XChaCha20Nonce>("XChaCha20Nonce");
    allTemplatedTests<Crypto::ChaCha20Nonce>("ChaCha20Nonce");
    allTemplatedTests<Crypto::AES256GCMNonce>("AES256GCMNonce");
    allTemplatedTests<Crypto::AEGIS256Nonce>("AEGIS256Nonce");

    SECTION("Hello / Reply - XChaCha20 sizes match the spec") {
        using H = Hello<Crypto::XChaCha20Nonce>;
        using R = Reply<Crypto::XChaCha20Nonce>;

        CHECK(H::HEADER_SIZE == 57);
        CHECK(H::BODY_SIZE == 41);
        CHECK(H::WIRE_SIZE == 98);

        CHECK(R::HEADER_SIZE == 25);
        CHECK(R::BODY_SIZE == 50);
        CHECK(R::WIRE_SIZE == 75);
    }


    SECTION("Data - size and defaults") {
        CHECK(Data::BODY_SIZE == 13);

        const Data data{};
        CHECK(data.type == PacketType::Data);
        CHECK(data.sessionId == 0);
        CHECK(data.counter == 0);
    }

    SECTION("Data - serialize layout") {
        Data data{};
        data.sessionId = 0x0A0B0C0D;
        data.counter = 0x1112131415161718ULL;

        std::array<Byte, Data::BODY_SIZE> wire{};
        auto result = data.serialize(wire);

        CHECK(result.has_value());
        if (!result)
            break;

        CHECK(*result == Data::BODY_SIZE);

        ConstByteSpan bytes(wire);
        CHECK(bytes[0] == static_cast<Byte>(PacketType::Data));
        CHECK(bigEndian(bytes.subspan(1, 4)) == data.sessionId);
        CHECK(bigEndian(bytes.subspan(5, 8)) == data.counter);
    }

    SECTION("Data - round trip") {
        constexpr std::array<std::uint32_t, 5> ids{0, 1, 0x80000000u, 0xFFFFFFFFu, 0x01020304u};
        constexpr std::array<std::uint64_t, 5> counters{
            0, 1, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x0102030405060708ULL
        };

        for (auto id : ids) {
            for (auto counter : counters) {
                Data data{};
                data.sessionId = id;
                data.counter = counter;

                std::array<Byte, Data::BODY_SIZE> wire{};
                CHECK(data.serialize(wire).has_value());

                auto result = Data::deserialize(wire);

                CHECK_MSG(result.has_value(), "round trip failed: id=" << id << " counter=" << counter);
                if (result) {
                    CHECK(result->type == PacketType::Data);
                    CHECK(result->sessionId == id);
                    CHECK(result->counter == counter);
                }
            }
        }
    }

    SECTION("Data - serialize rejects every short buffer") {
        const Data data{};
        std::array<Byte, Data::BODY_SIZE> buf{};

        for (std::size_t len = 0; len < Data::BODY_SIZE; ++len) {
            auto result = data.serialize(ByteSpan(buf).first(len));

            CHECK_MSG(!result.has_value(), "serialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION("Data - serialize into larger buffer leaves the tail untouched") {
        Data data{};
        data.sessionId = 0x01020304u;
        data.counter = 42;

        std::array<Byte, Data::BODY_SIZE> exact{};
        CHECK(data.serialize(exact).has_value());

        std::array<Byte, Data::BODY_SIZE + 16> large{};
        large.fill(SENTINEL);
        auto result = data.serialize(large);

        CHECK(result.has_value());
        if (result)
            CHECK(*result == Data::BODY_SIZE);

        CHECK(std::equal(exact.begin(), exact.end(), large.begin()));
        CHECK(allSentinel(ConstByteSpan(large).subspan(Data::BODY_SIZE)));
    }

    SECTION("Data - deserialize rejects every incorrect size") {
        const Data data{};

        std::array<Byte, Data::BODY_SIZE + 16> big{};
        CHECK(data.serialize(big).has_value());

        for (std::size_t len = 0; len <= big.size(); ++len) {
            if (len == Data::BODY_SIZE)
                continue;

            auto result = Data::deserialize(ConstByteSpan(big).first(len));

            CHECK_MSG(!result.has_value(), "deserialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION("Data - deserialize rejects every wrong packet type") {
        const Data data{};

        std::array<Byte, Data::BODY_SIZE> wire{};
        CHECK(data.serialize(wire).has_value());

        for (int value = 0; value < 256; ++value) {
            if (value == static_cast<int>(PacketType::Data))
                continue;

            wire[0] = static_cast<Byte>(value);

            auto result = Data::deserialize(wire);

            CHECK_MSG(!result.has_value(), "deserialize accepted type " << value);
            if (!result)
                CHECK(result.error() == Error::WrongType);
        }
    }


    SECTION("ErrorMessage - size and defaults") {
        CHECK(ErrorMessage::BODY_SIZE == 10);
        CHECK(sizeof(ErrorCode) == 1);
        CHECK(static_cast<int>(ErrorCode::InvalidPacket) == 1);

        const ErrorMessage message{};
        CHECK(message.code == ErrorCode{});
        CHECK(message.counter == 0);
    }

    SECTION("ErrorMessage - serialize layout") {
        ErrorMessage message{};
        message.code = ErrorCode::InvalidPacket;
        message.counter = 0x2122232425262728ULL;

        std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
        auto result = message.serialize(wire);

        CHECK(result.has_value());
        if (!result)
            break;

        CHECK(*result == ErrorMessage::BODY_SIZE);
        CHECK(wire[0] == static_cast<Byte>(PacketType::Error));
        CHECK(wire[1] == static_cast<Byte>(ErrorCode::InvalidPacket));
        CHECK(bigEndian(ConstByteSpan(wire).subspan(2, 8)) == message.counter);
    }

    SECTION("ErrorMessage - round trip counters") {
        constexpr std::array<std::uint64_t, 5> counters{
            0, 1, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL, 0x0102030405060708ULL
        };

        for (auto counter : counters) {
            ErrorMessage message{};
            message.code = ErrorCode::InvalidPacket;
            message.counter = counter;

            std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
            CHECK(message.serialize(wire).has_value());

            auto result = ErrorMessage::deserialize(wire);

            CHECK_MSG(result.has_value(), "round trip failed: counter=" << counter);
            if (result) {
                CHECK(result->code == message.code);
                CHECK(result->counter == counter);
            }
        }
    }

    SECTION("ErrorMessage - every code byte round trips") {
        for (unsigned value = 0; value < 256; ++value) {
            ErrorMessage message{};
            message.code = static_cast<ErrorCode>(value);
            message.counter = 7;

            std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
            CHECK(message.serialize(wire).has_value());
            CHECK_MSG(wire[1] == value, "code byte wrong for " << value);

            auto result = ErrorMessage::deserialize(wire);
            CHECK_MSG(result && result->code == message.code, "code lost: " << value);
        }
    }

    SECTION("ErrorMessage - serialize rejects every short buffer without writing") {
        const ErrorMessage message{};
        std::array<Byte, ErrorMessage::BODY_SIZE> buf{};

        for (std::size_t len = 0; len < ErrorMessage::BODY_SIZE; ++len) {
            buf.fill(SENTINEL);

            auto result = message.serialize(ByteSpan(buf).first(len));

            CHECK_MSG(!result.has_value(), "serialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);

            CHECK_MSG(allSentinel(buf), "serialize wrote into short buffer of length " << len);
        }
    }

    SECTION("ErrorMessage - serialize into larger buffer leaves the tail untouched") {
        ErrorMessage message{};
        message.code = ErrorCode::InvalidPacket;
        message.counter = 99;

        std::array<Byte, ErrorMessage::BODY_SIZE> exact{};
        CHECK(message.serialize(exact).has_value());

        std::array<Byte, ErrorMessage::BODY_SIZE + 16> large{};
        large.fill(SENTINEL);
        auto result = message.serialize(large);

        CHECK(result.has_value());
        if (result)
            CHECK(*result == ErrorMessage::BODY_SIZE);

        CHECK(std::equal(exact.begin(), exact.end(), large.begin()));
        CHECK(allSentinel(ConstByteSpan(large).subspan(ErrorMessage::BODY_SIZE)));
    }

    SECTION("ErrorMessage - deserialize rejects every incorrect size") {
        const ErrorMessage message{};

        std::array<Byte, ErrorMessage::BODY_SIZE + 16> big{};
        CHECK(message.serialize(big).has_value());

        for (std::size_t len = 0; len <= big.size(); ++len) {
            if (len == ErrorMessage::BODY_SIZE)
                continue;

            auto result = ErrorMessage::deserialize(ConstByteSpan(big).first(len));

            CHECK_MSG(!result.has_value(), "deserialize accepted length " << len);
            if (!result)
                CHECK(result.error() == Error::BadSize);
        }
    }

    SECTION("ErrorMessage - deserialize rejects every wrong packet type") {
        const ErrorMessage message{};

        std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
        CHECK(message.serialize(wire).has_value());

        for (int value = 0; value < 256; ++value) {
            if (value == static_cast<int>(PacketType::Error))
                continue;

            wire[0] = static_cast<Byte>(value);

            auto result = ErrorMessage::deserialize(wire);

            CHECK_MSG(!result.has_value(), "deserialize accepted type " << value);
            if (!result)
                CHECK(result.error() == Error::WrongType);
        }
    }

    SECTION("ErrorMessage - deserialize checks size before type") {
        const ErrorMessage message{};

        std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
        CHECK(message.serialize(wire).has_value());
        wire[0] = 0xFF;

        auto result = ErrorMessage::deserialize(ConstByteSpan(wire).first(ErrorMessage::BODY_SIZE - 1));
        CHECK(!result.has_value());
        if (!result)
            CHECK(result.error() == Error::BadSize);
    }

    // -----------------------------------------------------------------------
    // Protocol error codes
    // -----------------------------------------------------------------------

    SECTION("Protocol error codes") {
        CHECK(std::is_error_code_enum_v<Error>);
        CHECK(static_cast<int>(Error::BadSize) == 1);
        CHECK(static_cast<int>(Error::WrongType) == 2);

        std::error_code badSize = Error::BadSize;
        std::error_code wrongType = Error::WrongType;

        CHECK(badSize);
        CHECK(wrongType);
        CHECK(badSize != wrongType);
        CHECK(!std::error_code{});

        CHECK(badSize == Error::BadSize);
        CHECK(wrongType == Error::WrongType);
        CHECK(badSize == Protocol::make_error_code(Error::BadSize));
        CHECK(wrongType == Protocol::make_error_code(Error::WrongType));

        CHECK(badSize.value() == 1);
        CHECK(wrongType.value() == 2);

        CHECK(std::string(badSize.category().name()) == "Protocol");
        CHECK(&badSize.category() == &wrongType.category());
        CHECK(&badSize.category() == &Protocol::category());

        // Same numeric value in a different category is a different error.
        CHECK(badSize != std::error_code(1, std::generic_category()));

        CHECK(!badSize.message().empty());
        CHECK(!wrongType.message().empty());
        CHECK(badSize.message() != wrongType.message());
        CHECK(badSize.message() == Protocol::toString(Error::BadSize));
        CHECK(wrongType.message() == Protocol::toString(Error::WrongType));
    }

    SECTION("Protocol error codes - unknown values") {
        const std::string unknown{"unknown Protocol::Error value"};

        CHECK(Protocol::category().message(0) == unknown);
        CHECK(Protocol::category().message(3) == unknown);
        CHECK(Protocol::category().message(-1) == unknown);
        CHECK(Protocol::toString(static_cast<Error>(99)) == unknown);
    }

    return finish("protocol_test");
}