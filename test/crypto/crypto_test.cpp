#include "../test_util.hpp"

#include <burrow/crypto/crypto.hpp>
#include <burrow/crypto/error.hpp>

#include <algorithm>
#include <array>

using namespace Burrow;
using namespace Burrow::Crypto;

namespace {

Nonce randomNonce() {
    Nonce n{};
    addRandomBytes(n.data(), n.size());
    return n;
}

bool allZero(ConstByteSpan s) {
    return std::all_of(s.begin(), s.end(), [](Byte b) { return b == 0; });
}


void testDecodeHex() {
    const Bytes expected{0x00, 0xff, 0x10};

    auto lower = decodeHex("00ff10", 3);
    CHECK(lower.has_value() && *lower == expected);

    auto upper = decodeHex("00FF10", 3);
    CHECK(upper.has_value() && *upper == expected);

    auto wrongLength = decodeHex("00ff", 3);
    CHECK(!wrongLength && wrongLength.error() == Crypto::Error::InvalidHexLength);

    auto notHex = decodeHex("zz", 1);
    CHECK(!notHex && notHex.error() == Error::HexDecodeFailed);

    auto trailing = decodeHex("00ff10 ", 3);          // 7 chars for 3 bytes
    CHECK(!trailing && trailing.error() == Error::InvalidHexLength);

    auto spaceInside = decodeHex("00 f10", 3);        // right length, bad char
    CHECK(!spaceInside && spaceInside.error() == Error::HexDecodeFailed);

    // a real-size key
    auto key = decodeHex("88521c9d9f8e8d6b84fe19793d6249a590c8fc6146694f0d11774f43e7562d28", PK_LEN);
    CHECK(key.has_value() && key->size() == PK_LEN && (*key)[0] == 0x88 && (*key)[31] == 0x28);
}

//  nonce

void testMakeNonce() {
    const auto n = makeNonce(0x0102030405060708ULL);
    uint64_t back = 0;
    std::memcpy(&back, n.data(), sizeof(back));
    CHECK(back == 0x0102030405060708ULL);
    CHECK(allZero(ConstByteSpan(n.data() + 8, n.size() - 8)));   // rest is zero
    CHECK(makeNonce(1) != makeNonce(2));
}

//  crypto_box (handshake)

void testBoxRoundTrip() {
    PK alicePk, bobPk, evePk;
    SK aliceSk, bobSk, eveSk;
    crypto_box_keypair(alicePk.data(), aliceSk.data());
    crypto_box_keypair(bobPk.data(), bobSk.data());
    crypto_box_keypair(evePk.data(),eveSk.data());

    const Nonce nonce = randomNonce();
    const Bytes msg{'h', 'e', 'l', 'l', 'o'};

    // alice -> bob: recipient's public key + sender's secret key
    auto box = cryptoBoxEasy(msg, nonce, bobPk, aliceSk);
    CHECK(box.has_value());
    if (!box) return;
    CHECK(box->size() == msg.size() + MAC_LEN);

    // bob opens: sender's public key + his own secret key
    auto plain = cryptoBoxOpenEasy(*box, nonce, alicePk, bobSk);
    CHECK(plain.has_value() && *plain == msg);

    // wrong recipient key
    auto wrongKey = cryptoBoxOpenEasy(*box, nonce, alicePk, eveSk);
    CHECK(!wrongKey && wrongKey.error() == Error::DecryptionFailed);

    // wrong sender key
    auto wrongSender = cryptoBoxOpenEasy(*box, nonce, evePk, bobSk);
    CHECK(!wrongSender && wrongSender.error() == Error::DecryptionFailed);

    // wrong nonce
    auto wrongNonce = cryptoBoxOpenEasy(*box, randomNonce(), alicePk, bobSk);
    CHECK(!wrongNonce && wrongNonce.error() == Error::DecryptionFailed);

    // flipped bit in the tag, then in the ciphertext
    for (size_t pos : {size_t{0}, box->size() - 1}) {
        Bytes tampered = *box;
        tampered[pos] ^= 0x01;
        auto r = cryptoBoxOpenEasy(tampered, nonce, alicePk, bobSk);
        CHECK(!r && r.error() == Error::DecryptionFailed);
    }

    // too short to hold a tag
    const Bytes tiny(MAC_LEN - 1);
    auto shortBox = cryptoBoxOpenEasy(tiny, nonce, alicePk, bobSk);
    CHECK(!shortBox && shortBox.error() == Error::InvalidCiphertextLength);
}

void testBoxSpanVersions() {
    PK alicePk, bobPk;
    SK aliceSk, bobSk;
    crypto_box_keypair(alicePk.data(), aliceSk.data());
    crypto_box_keypair(bobPk.data(),   bobSk.data());
    const Nonce nonce = randomNonce();
    const Bytes msg(53, 0x42);

    Bytes out(msg.size() + MAC_LEN);
    CHECK(cryptoBoxEasy(msg, nonce, bobPk, aliceSk, out).has_value());

    Bytes back(msg.size());
    CHECK(cryptoBoxOpenEasy(out, nonce, alicePk, bobSk, back).has_value());
    CHECK(back == msg);

    // output buffers that are too small
    Bytes smallOut(msg.size() + MAC_LEN - 1);
    auto e1 = cryptoBoxEasy(msg, nonce, bobPk, aliceSk, smallOut);
    CHECK(!e1 && e1.error() == Error::InvalidCiphertextLength);

    Bytes smallPlain(msg.size() - 1);
    auto e2 = cryptoBoxOpenEasy(out, nonce, alicePk, bobSk, smallPlain);
    CHECK(!e2 && e2.error() == Error::InvalidPlaintext);

    // In place, exactly how Server::handleHello decrypts the HELLO box:
    // the plaintext ends up at the start of the same buffer.
    Bytes inPlace = out;
    CHECK(cryptoBoxOpenEasy(inPlace, nonce, alicePk, bobSk, inPlace).has_value());
    CHECK(std::equal(msg.begin(), msg.end(), inPlace.begin()));

    // A failed open wipes the output buffer.
    Bytes bad = out;
    bad[3] ^= 0xFF;
    Bytes wiped(msg.size(), 0x7);
    CHECK(!cryptoBoxOpenEasy(bad, nonce, alicePk, bobSk, wiped).has_value());
    CHECK(allZero(wiped));
}

//  crypto_kx (session keys)

void testSessionKeys() {
    auto client = generateEphermalKeyPair();
    auto server = generateEphermalKeyPair();
    CHECK(client.has_value() && server.has_value());
    if (!client || !server) return;

    auto ck = deriveClientSessionKeys(*client, server->e_pk);
    auto sk = deriveServerSessionKeys(*server, client->e_pk);
    CHECK(ck.has_value() && sk.has_value());
    if (!ck || !sk) return;

    CHECK(ck->tx == sk->rx);          // client -> server
    CHECK(ck->rx == sk->tx);          // server -> client
    CHECK(ck->tx != ck->rx);          // one key per direction
    CHECK(!allZero(ck->tx) && !allZero(ck->rx));

    // a different client gets different keys
    auto other = generateEphermalKeyPair();
    auto ok = deriveServerSessionKeys(*server, other->e_pk);
    CHECK(ok.has_value() && ok->rx != sk->rx);

    // an all-zero public key is a weak point and must be refused
    EPK zero{};
    auto weak = deriveClientSessionKeys(*client, zero);
    CHECK(!weak && weak.error() == Error::KeyDerivationFailed);
}

//  data packets

struct Pair {
    SessionKeys client;
    SessionKeys server;
};

Pair makePair() {
    auto c = generateEphermalKeyPair();
    auto s = generateEphermalKeyPair();
    return {*deriveClientSessionKeys(*c, s->e_pk), *deriveServerSessionKeys(*s, c->e_pk)};
}

void testSealOpen() {
    const auto keys = makePair();
    const std::array<Byte, 13> header{3, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 9};   // like DataPacket
    const uint64_t counter = 7;

    Bytes payload(100);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<Byte>(i);

    std::array<Byte, 100 + 16> buf{};
    std::copy(payload.begin(), payload.end(), buf.begin());

    // client seals with its tx key
    auto sealed = sealPacket(keys.client.tx, buf, payload.size(), header, makeNonce(counter));
    CHECK(sealed.has_value() && *sealed == payload.size() + 16);
    if (!sealed) return;
    CHECK(!std::equal(payload.begin(), payload.end(), buf.begin()));   // really encrypted

    const auto sealedCopy = buf;

    // server opens with its rx key
    auto opened = openPacket(keys.server.rx, buf, header, makeNonce(counter));
    CHECK(opened.has_value() && *opened == payload.size());
    CHECK(std::equal(payload.begin(), payload.end(), buf.begin()));

    // wrong key (the server's tx is the wrong direction)
    {
        auto b = sealedCopy;
        auto r = openPacket(keys.server.tx, b, header, makeNonce(counter));
        CHECK(!r && r.error() == Error::DecryptionFailed);
    }
    // wrong counter / nonce
    {
        auto b = sealedCopy;
        auto r = openPacket(keys.server.rx, b, header, makeNonce(counter + 1));
        CHECK(!r && r.error() == Error::DecryptionFailed);
    }
    // header (associated data) changed
    {
        auto b = sealedCopy;
        auto h = header;
        h[2] ^= 0x01;
        auto r = openPacket(keys.server.rx, b, h, makeNonce(counter));
        CHECK(!r && r.error() == Error::DecryptionFailed);
    }
    // ciphertext changed, and tag changed
    for (size_t pos : {size_t{0}, sealedCopy.size() - 1}) {
        auto b = sealedCopy;
        b[pos] ^= 0x01;
        auto r = openPacket(keys.server.rx, b, header, makeNonce(counter));
        CHECK(!r && r.error() == Error::DecryptionFailed);
        CHECK(allZero(b));                                  // buffer is wiped on failure
    }
}

void testKeepAlive() {
    const auto keys = makePair();
    const std::array<Byte, 13> header{3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};

    std::array<Byte, 16> buf{};                              // no payload, tag only
    auto sealed = sealPacket(keys.server.tx, buf, 0, header, makeNonce(1));
    CHECK(sealed.has_value() && *sealed == 16);

    auto opened = openPacket(keys.client.rx, buf, header, makeNonce(1));
    CHECK(opened.has_value() && *opened == 0);               // empty plaintext = keep-alive
}

void testSealOpenErrors() {
    const auto keys = makePair();
    const std::array<Byte, 13> header{};

    // no room for the tag
    std::array<Byte, 100 + 15> small{};
    auto s = sealPacket(keys.client.tx, small, 100, header, makeNonce(0));
    CHECK(!s && s.error() == Error::InvalidPlaintext);

    // too short to be a packet
    std::array<Byte, 15> tiny{};
    auto o = openPacket(keys.client.rx, tiny, header, makeNonce(0));
    CHECK(!o && o.error() == Error::InvalidCiphertextLength);

    // the same (key, nonce) twice gives the same ciphertext: this is why the counter must never repeat
    std::array<Byte, 4 + 16> a{}, b{};
    CHECK(sealPacket(keys.client.tx, a, 4, header, makeNonce(5)).has_value());
    CHECK(sealPacket(keys.client.tx, b, 4, header, makeNonce(5)).has_value());
    CHECK(a == b);
    std::array<Byte, 4 + 16> c{};
    CHECK(sealPacket(keys.client.tx, c, 4, header, makeNonce(6)).has_value());
    CHECK(a != c);
}



void testRandomAndClear() {
    std::array<Byte, 32> a{}, b{};
    addRandomBytes(a.data(), a.size());
    addRandomBytes(b.data(), b.size());
    CHECK(a != b);
    clearBuffer(a.data(), a.size());
    CHECK(allZero(a));
}

void testErrorCodes() {
    std::error_code ec = Error::DecryptionFailed;            // converts implicitly
    CHECK(ec == Error::DecryptionFailed);
    CHECK(ec != Error::InvalidKey);
    CHECK(ec.category() == category());
    CHECK(std::string(ec.category().name()) == "crypto");
    CHECK(ec.message().find("DecryptionFailed") != std::string::npos);
    CHECK(!std::error_code{});                               // empty code = success
}

} // namespace

int main() {
    // sodium_init() returns 1 when it was already initialised, and this project
    // treats that as an error, so call init() exactly once.
    auto ready = init();
    CHECK(ready.has_value());
    if (!ready) return finish("crypto_test");

    testDecodeHex();
    testMakeNonce();
    testBoxRoundTrip();
    testBoxSpanVersions();
    testSessionKeys();
    testSealOpen();
    testKeepAlive();
    testSealOpenErrors();
    testRandomAndClear();
    testErrorCodes();
    return finish("crypto_test");
}