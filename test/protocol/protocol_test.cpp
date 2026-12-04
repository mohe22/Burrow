// #include <burrow/protocol/data.hpp>
// #include <burrow/protocol/error.hpp>
// #include <burrow/protocol/hello.hpp>
// #include <burrow/protocol/reply.hpp>

// #include "../test_util.hpp"

// #include <algorithm>
// #include <array>
// #include <cstdint>
// #include <set>
// #include <system_error>
// #include <vector>

// using namespace Burrow;
// using namespace Burrow::Protocol;

// namespace {

// template <typename Array>
// Array pattern(Byte start) {
//     Array a{};
//     for (std::size_t i = 0; i < a.size(); ++i)
//         a[i] = static_cast<Byte>(start + i);
//     return a;
// }

// template <typename Array>
// bool same(ConstByteSpan span, const Array& a) {
//     return span.size() == a.size() && std::equal(span.begin(), span.end(), a.begin());
// }

// std::uint64_t bigEndian(ConstByteSpan span) {
//     std::uint64_t v = 0;
//     for (Byte b : span)
//         v = (v << 8) | b;
//     return v;
// }

// Hello sampleHello() {
//     Hello h;
//     h.clientPublicKey = pattern<Crypto::PK>(0x10);
//     h.nonce = pattern<Crypto::Nonce>(0x40);
//     h.ephemeralPublicKey = pattern<Crypto::EPK>(0x70);
//     h.timestamp = 0x0102030405060708ULL;
//     return h;
// }

// Reply sampleReply() {
//     Reply r;
//     r.nonce = pattern<Crypto::Nonce>(0x40);
//     r.serverEphemeralPublicKey = pattern<Crypto::EPK>(0x70);
//     r.sessionId = 0x0A0B0C0D;
//     r.ip = 0x0A000002;
//     r.prefix = 24;
//     r.timestamp = 0x1112131415161718ULL;
//     return r;
// }

// } // namespace

// int main() {

//     SECTION("Packet types are distinct") {
//         std::set<Byte> seen{
//             static_cast<Byte>(PacketType::Hello),
//             static_cast<Byte>(PacketType::Reply),
//             static_cast<Byte>(PacketType::Data),
//             static_cast<Byte>(PacketType::Error)};
//         CHECK(seen.size() == 4);
//     }

//     SECTION("Sizes") {
//         CHECK(Hello::HEADER_SIZE == 57);
//         CHECK(Hello::BODY_SIZE == 40);
//         CHECK(Hello::WIRE_SIZE == Hello::HEADER_SIZE + Hello::BODY_SIZE);
//         CHECK(Reply::HEADER_SIZE == 25);
//         CHECK(Reply::BODY_SIZE == 49);
//         CHECK(Reply::WIRE_SIZE == Reply::HEADER_SIZE + Reply::BODY_SIZE);
//         CHECK(Data::BODY_SIZE == 13);
//         CHECK(ErrorMessage::BODY_SIZE == 10);
//     }

//     SECTION("Hello - serialize layout") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE> wire{};
//         auto n = h.serialize(wire);
//         CHECK(n.has_value());
//         if (!n) break;
//         CHECK(*n == Hello::WIRE_SIZE);

//         ConstByteSpan w(wire);
//         CHECK(w[0] == static_cast<Byte>(PacketType::Hello));
//         CHECK(same(w.subspan(1, Crypto::PK_LEN), h.clientPublicKey));
//         CHECK(same(w.subspan(33, Crypto::NONCE_LEN), h.nonce));
//         CHECK(same(w.subspan(Hello::HEADER_SIZE, Crypto::PK_LEN), h.ephemeralPublicKey));
//         CHECK(bigEndian(w.subspan(Hello::HEADER_SIZE + Crypto::PK_LEN, 8)) == h.timestamp);
//         CHECK(w[Hello::HEADER_SIZE + Crypto::PK_LEN] == 0x01);
//         CHECK(w[Hello::WIRE_SIZE - 1] == 0x08);
//     }

//     SECTION("Hello - serialize buffer size") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE - 1> small{};
//         auto r = h.serialize(small);
//         CHECK(!r.has_value());
//         if (!r) CHECK(r.error() == Error::BadSize);

//         std::array<Byte, Hello::WIRE_SIZE + 20> large{};
//         auto ok = h.serialize(large);
//         CHECK(ok.has_value());
//         if (ok) CHECK(*ok == Hello::WIRE_SIZE);
//     }

//     SECTION("Hello - peek") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE> wire{};
//         CHECK(h.serialize(wire).has_value());

//         auto header = Hello::peek(wire);
//         CHECK(header.has_value());
//         if (header) {
//             CHECK(header->clientPublicKey == h.clientPublicKey);
//             CHECK(header->nonce == h.nonce);
//         }

//         auto tooShort = Hello::peek(ConstByteSpan(wire).first(Hello::WIRE_SIZE - 1));
//         CHECK(!tooShort.has_value());
//         if (!tooShort) CHECK(tooShort.error() == Error::BadSize);

//         std::array<Byte, Hello::WIRE_SIZE + 1> tooLong{};
//         std::copy(wire.begin(), wire.end(), tooLong.begin());
//         auto longer = Hello::peek(tooLong);
//         CHECK(!longer.has_value());
//         if (!longer) CHECK(longer.error() == Error::BadSize);

//         wire[0] = static_cast<Byte>(PacketType::Reply);
//         auto wrong = Hello::peek(wire);
//         CHECK(!wrong.has_value());
//         if (!wrong) CHECK(wrong.error() == Error::WrongType);
//     }

//     SECTION("Hello - body deserialize") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE> wire{};
//         CHECK(h.serialize(wire).has_value());

//         ConstByteSpan body = ConstByteSpan(wire).subspan(Hello::HEADER_SIZE, Hello::BODY_SIZE);
//         auto parsed = Hello::deserialize(body);
//         CHECK(parsed.has_value());
//         if (parsed) {
//             CHECK(parsed->ephemeralPublicKey == h.ephemeralPublicKey);
//             CHECK(parsed->timestamp == h.timestamp);
//         }

//         auto small = Hello::deserialize(body.first(Hello::BODY_SIZE - 1));
//         CHECK(!small.has_value());
//         if (!small) CHECK(small.error() == Error::BadSize);

//         auto large = Hello::deserialize(ConstByteSpan(wire).subspan(Hello::HEADER_SIZE - 1));
//         CHECK(!large.has_value());
//         if (!large) CHECK(large.error() == Error::BadSize);
//     }

//     SECTION("Hello - header and body together give every field") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE> wire{};
//         CHECK(h.serialize(wire).has_value());

//         auto header = Hello::peek(wire);
//         auto body = Hello::deserialize(ConstByteSpan(wire).subspan(Hello::HEADER_SIZE, Hello::BODY_SIZE));
//         CHECK(header.has_value());
//         CHECK(body.has_value());
//         if (header && body) {
//             CHECK(header->clientPublicKey == h.clientPublicKey);
//             CHECK(header->nonce == h.nonce);
//             CHECK(body->ephemeralPublicKey == h.ephemeralPublicKey);
//             CHECK(body->timestamp == h.timestamp);
//         }
//     }

//     SECTION("Hello - every shorter length is rejected") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE> wire{};
//         CHECK(h.serialize(wire).has_value());
//         for (std::size_t len = 0; len < Hello::WIRE_SIZE; ++len) {
//             ConstByteSpan cut = ConstByteSpan(wire).first(len);
//             CHECK_MSG(!Hello::peek(cut).has_value(), "peek accepted length " << len);
//         }
//     }

//     SECTION("Hello - every wrong first byte is rejected") {
//         const Hello h = sampleHello();
//         std::array<Byte, Hello::WIRE_SIZE> wire{};
//         CHECK(h.serialize(wire).has_value());
//         for (int b = 0; b < 256; ++b) {
//             if (b == static_cast<int>(PacketType::Hello)) continue;
//             wire[0] = static_cast<Byte>(b);
//             CHECK_MSG(!Hello::peek(wire).has_value(), "peek accepted type " << b);
//         }
//     }

//     SECTION("Reply - serialize layout") {
//         const Reply r = sampleReply();
//         std::array<Byte, Reply::WIRE_SIZE> wire{};
//         auto n = r.serialize(wire);
//         CHECK(n.has_value());
//         if (!n) break;
//         CHECK(*n == Reply::WIRE_SIZE);

//         ConstByteSpan w(wire);
//         CHECK(w[0] == static_cast<Byte>(PacketType::Reply));
//         CHECK(same(w.subspan(1, Crypto::NONCE_LEN), r.nonce));
//         CHECK(same(w.subspan(Reply::HEADER_SIZE, Crypto::PK_LEN), r.serverEphemeralPublicKey));
//         CHECK(bigEndian(w.subspan(57, 4)) == r.sessionId);
//         CHECK(bigEndian(w.subspan(61, 4)) == r.ip);
//         CHECK(w[65] == 24);
//         CHECK(bigEndian(w.subspan(66, 8)) == r.timestamp);
//     }

//     SECTION("Reply - serialize buffer size") {
//         const Reply r = sampleReply();
//         std::array<Byte, Reply::WIRE_SIZE - 1> small{};
//         auto res = r.serialize(small);
//         CHECK(!res.has_value());
//         if (!res) CHECK(res.error() == Error::BadSize);
//     }

//     SECTION("Reply - peek") {
//         const Reply r = sampleReply();
//         std::array<Byte, Reply::WIRE_SIZE> wire{};
//         CHECK(r.serialize(wire).has_value());

//         auto header = Reply::peek(wire);
//         CHECK(header.has_value());
//         if (header) CHECK(header->nonce == r.nonce);

//         auto tooShort = Reply::peek(ConstByteSpan(wire).first(Reply::WIRE_SIZE - 1));
//         CHECK(!tooShort.has_value());
//         if (!tooShort) CHECK(tooShort.error() == Error::BadSize);

//         wire[0] = static_cast<Byte>(PacketType::Hello);
//         auto wrong = Reply::peek(wire);
//         CHECK(!wrong.has_value());
//         if (!wrong) CHECK(wrong.error() == Error::WrongType);
//     }

//     SECTION("Reply - body deserialize") {
//         const Reply r = sampleReply();
//         std::array<Byte, Reply::WIRE_SIZE> wire{};
//         CHECK(r.serialize(wire).has_value());

//         ConstByteSpan body = ConstByteSpan(wire).subspan(Reply::HEADER_SIZE, Reply::BODY_SIZE);
//         auto parsed = Reply::deserialize(body);
//         CHECK(parsed.has_value());
//         if (parsed) {
//             CHECK(parsed->serverEphemeralPublicKey == r.serverEphemeralPublicKey);
//             CHECK(parsed->sessionId == r.sessionId);
//             CHECK(parsed->ip == r.ip);
//             CHECK(parsed->prefix == r.prefix);
//             CHECK(parsed->timestamp == r.timestamp);
//         }

//         auto small = Reply::deserialize(body.first(Reply::BODY_SIZE - 1));
//         CHECK(!small.has_value());
//         if (!small) CHECK(small.error() == Error::BadSize);
//     }

//     SECTION("Reply - header and body together give every field") {
//         const Reply r = sampleReply();
//         std::array<Byte, Reply::WIRE_SIZE> wire{};
//         CHECK(r.serialize(wire).has_value());

//         auto header = Reply::peek(wire);
//         auto body = Reply::deserialize(ConstByteSpan(wire).subspan(Reply::HEADER_SIZE, Reply::BODY_SIZE));
//         CHECK(header.has_value());
//         CHECK(body.has_value());
//         if (header && body) {
//             CHECK(header->nonce == r.nonce);
//             CHECK(body->serverEphemeralPublicKey == r.serverEphemeralPublicKey);
//             CHECK(body->sessionId == r.sessionId);
//             CHECK(body->ip == r.ip);
//             CHECK(body->prefix == r.prefix);
//             CHECK(body->timestamp == r.timestamp);
//         }
//     }

//     SECTION("Reply - every shorter length and wrong first byte is rejected") {
//         const Reply r = sampleReply();
//         std::array<Byte, Reply::WIRE_SIZE> wire{};
//         CHECK(r.serialize(wire).has_value());
//         for (std::size_t len = 0; len < Reply::WIRE_SIZE; ++len) {
//             ConstByteSpan cut = ConstByteSpan(wire).first(len);
//             CHECK_MSG(!Reply::peek(cut).has_value(), "peek accepted length " << len);
//         }
//         for (int b = 0; b < 256; ++b) {
//             if (b == static_cast<int>(PacketType::Reply)) continue;
//             wire[0] = static_cast<Byte>(b);
//             CHECK_MSG(!Reply::peek(wire).has_value(), "peek accepted type " << b);
//         }
//     }

//     SECTION("Hello and Reply are not mixed up") {
//         std::array<Byte, Hello::WIRE_SIZE> hello{};
//         std::array<Byte, Reply::WIRE_SIZE> reply{};
//         CHECK(sampleHello().serialize(hello).has_value());
//         CHECK(sampleReply().serialize(reply).has_value());
//         CHECK(!Reply::peek(hello).has_value());
//         CHECK(!Hello::peek(reply).has_value());
//     }

//     SECTION("Data - serialize layout") {
//         Data d;
//         d.sessionId = 0x0A0B0C0D;
//         d.counter = 0x1112131415161718ULL;
//         std::array<Byte, Data::BODY_SIZE> wire{};
//         auto n = d.serialize(wire);
//         CHECK(n.has_value());
//         if (!n) break;
//         CHECK(*n == Data::BODY_SIZE);

//         ConstByteSpan w(wire);
//         CHECK(w[0] == static_cast<Byte>(PacketType::Data));
//         CHECK(bigEndian(w.subspan(1, 4)) == 0x0A0B0C0D);
//         CHECK(bigEndian(w.subspan(5, 8)) == 0x1112131415161718ULL);
//         CHECK(w[1] == 0x0A);
//         CHECK(w[12] == 0x18);
//     }

//     SECTION("Data - round trip") {
//         const std::uint32_t ids[] = {0, 1, 0xFFFFFFFFu, 0x01020304u};
//         const std::uint64_t counters[] = {0, 1, 0xFFFFFFFFFFFFFFFFull, 0x0102030405060708ull};
//         for (auto id : ids) {
//             for (auto counter : counters) {
//                 Data d;
//                 d.sessionId = id;
//                 d.counter = counter;
//                 std::array<Byte, Data::BODY_SIZE> wire{};
//                 CHECK(d.serialize(wire).has_value());
//                 auto parsed = Data::deserialize(wire);
//                 CHECK(parsed.has_value());
//                 if (parsed) {
//                     CHECK(parsed->type == PacketType::Data);
//                     CHECK(parsed->sessionId == id);
//                     CHECK(parsed->counter == counter);
//                 }
//             }
//         }
//     }

//     SECTION("Data - bad input") {
//         Data d;
//         std::array<Byte, Data::BODY_SIZE - 1> small{};
//         auto res = d.serialize(small);
//         CHECK(!res.has_value());
//         if (!res) CHECK(res.error() == Error::BadSize);

//         std::array<Byte, Data::BODY_SIZE> wire{};
//         CHECK(d.serialize(wire).has_value());

//         auto tooShort = Data::deserialize(ConstByteSpan(wire).first(Data::BODY_SIZE - 1));
//         CHECK(!tooShort.has_value());
//         if (!tooShort) CHECK(tooShort.error() == Error::BadSize);

//         for (int b = 0; b < 256; ++b) {
//             if (b == static_cast<int>(PacketType::Data)) continue;
//             wire[0] = static_cast<Byte>(b);
//             auto wrong = Data::deserialize(wire);
//             CHECK_MSG(!wrong.has_value(), "accepted type " << b);
//             if (!wrong) CHECK(wrong.error() == Error::WrongType);
//         }
//     }

//     SECTION("ErrorMessage - layout and round trip") {
//         ErrorMessage m;
//         m.code = ErrorCode::InvalidPacket;
//         m.counter = 0x2122232425262728ULL;
//         std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
//         auto n = m.serialize(wire);
//         CHECK(n.has_value());
//         if (!n) break;
//         CHECK(*n == ErrorMessage::BODY_SIZE);

//         CHECK(wire[0] == static_cast<Byte>(PacketType::Error));
//         CHECK(wire[1] == static_cast<Byte>(ErrorCode::InvalidPacket));
//         CHECK(bigEndian(ConstByteSpan(wire).subspan(2, 8)) == m.counter);

//         auto parsed = ErrorMessage::deserialize(wire);
//         CHECK(parsed.has_value());
//         if (parsed) {
//             CHECK(parsed->code == ErrorCode::InvalidPacket);
//             CHECK(parsed->counter == m.counter);
//         }
//     }

//     SECTION("ErrorMessage - bad input") {
//         ErrorMessage m;
//         std::array<Byte, ErrorMessage::BODY_SIZE - 1> small{};
//         auto res = m.serialize(small);
//         CHECK(!res.has_value());
//         if (!res) CHECK(res.error() == Error::BadSize);

//         std::array<Byte, ErrorMessage::BODY_SIZE> wire{};
//         CHECK(m.serialize(wire).has_value());

//         auto tooShort = ErrorMessage::deserialize(ConstByteSpan(wire).first(ErrorMessage::BODY_SIZE - 1));
//         CHECK(!tooShort.has_value());
//         if (!tooShort) CHECK(tooShort.error() == Error::BadSize);

//         wire[0] = static_cast<Byte>(PacketType::Data);
//         auto wrong = ErrorMessage::deserialize(wire);
//         CHECK(!wrong.has_value());
//         if (!wrong) CHECK(wrong.error() == Error::WrongType);
//     }

//     SECTION("Protocol::Error as error_code") {
//         std::error_code a = Error::BadSize;
//         std::error_code b = Error::WrongType;
//         CHECK(a);
//         CHECK(b);
//         CHECK(a != b);
//         CHECK(a == Error::BadSize);
//         CHECK(std::string(a.category().name()) == "Protocol");
//         CHECK(!a.message().empty());
//         CHECK(a.message() != b.message());
//         CHECK(&a.category() == &b.category());
//     }

//     return finish("protocol_test");
// }