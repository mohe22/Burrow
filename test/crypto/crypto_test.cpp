#include "../test_util.hpp"

#include <burrow/crypto/crypto.hpp>
#include <burrow/crypto/error.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <system_error>

using namespace Burrow;
using namespace Burrow::Crypto;

namespace {

template<typename Nonce>
Nonce randomNonce() {
    Nonce nonce{};
    addRandomBytes(nonce.data(), nonce.size());
    return nonce;
}

bool allZero(ConstByteSpan bytes) {
    return std::all_of(bytes.begin(), bytes.end(), [](Byte b) {
        return b == 0;
    });
}

void testDecodeHex() {
    const Bytes expected{0x00, 0xff, 0x10};

    auto lower = decodeHex("00ff10", 3);
    CHECK(lower.has_value() && *lower == expected);

    auto upper = decodeHex("00FF10", 3);
    CHECK(upper.has_value() && *upper == expected);

    auto wrongLength = decodeHex("00ff", 3);
    CHECK(!wrongLength &&
          wrongLength.error() == Error::InvalidHexLength);

    auto notHex = decodeHex("zz", 1);
    CHECK(!notHex &&
          notHex.error() == Error::HexDecodeFailed);

    auto trailing = decodeHex("00ff10 ", 3);
    CHECK(!trailing &&
          trailing.error() == Error::InvalidHexLength);

    auto spaceInside = decodeHex("00 f10", 3);
    CHECK(!spaceInside &&
          spaceInside.error() == Error::HexDecodeFailed);

    auto key = decodeHex(
        "88521c9d9f8e8d6b84fe19793d6249a590c8fc6146694f0d11774f43e7562d28",
        PK_LEN
    );

    CHECK(key.has_value());

    if (key) {
        CHECK(key->size() == PK_LEN);
        CHECK((*key)[0] == 0x88);
        CHECK((*key)[31] == 0x28);
    }
}

void testMakeNonce() {
    const auto nonce = makeNonce<BoxNonce>(
        0x0102030405060708ULL
    );

    const std::array<Byte, 8> expected{
        0x01, 0x02, 0x03, 0x04,
        0x05, 0x06, 0x07, 0x08
    };

    CHECK(std::equal(
        expected.begin(),
        expected.end(),
        nonce.begin()
    ));

    CHECK(allZero(
        ConstByteSpan(nonce.data() + 8, nonce.size() - 8)
    ));

    CHECK(makeNonce<BoxNonce>(1) != makeNonce<BoxNonce>(2));
}

void testBoxInPlace() {
    PK alicePk{}, bobPk{}, evePk{};
    SK aliceSk{}, bobSk{}, eveSk{};

    CHECK(crypto_box_keypair(alicePk.data(), aliceSk.data()) == 0);
    CHECK(crypto_box_keypair(bobPk.data(), bobSk.data()) == 0);
    CHECK(crypto_box_keypair(evePk.data(), eveSk.data()) == 0);

    const auto nonce = randomNonce<BoxNonce>();

    const Bytes plaintext{
        'B', 'u', 'r', 'r', 'o', 'w'
    };

    Bytes buffer(plaintext.size() + BOX_MAC_LEN);

    std::copy(plaintext.begin(), plaintext.end(), buffer.begin());

    auto encrypted = cryptoBoxEasyInPlace(
        buffer,
        plaintext.size(),
        nonce,
        bobPk,
        aliceSk
    );

    CHECK(encrypted.has_value());

    if (!encrypted)
        return;

    CHECK(*encrypted == plaintext.size() + BOX_MAC_LEN);

    const Bytes ciphertext = buffer;

    auto decrypted = cryptoBoxOpenEasyInPlace(
        buffer,
        nonce,
        alicePk,
        bobSk
    );

    CHECK(decrypted.has_value());

    if (decrypted) {
        CHECK(*decrypted == plaintext.size());

        CHECK(std::equal(
            plaintext.begin(),
            plaintext.end(),
            buffer.begin()
        ));
    }

    {
        auto b = ciphertext;

        auto result = cryptoBoxOpenEasyInPlace(
            b, nonce, alicePk, eveSk
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    {
        auto b = ciphertext;

        auto result = cryptoBoxOpenEasyInPlace(
            b, nonce, evePk, bobSk
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    {
        auto b = ciphertext;
        const auto wrongNonce = randomNonce<BoxNonce>();

        auto result = cryptoBoxOpenEasyInPlace(
            b, wrongNonce, alicePk, bobSk
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    for (std::size_t pos : {
        std::size_t{0},
        ciphertext.size() - 1
    }) {
        auto b = ciphertext;
        b[pos] ^= 0x01;

        auto result = cryptoBoxOpenEasyInPlace(
            b, nonce, alicePk, bobSk
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    {
        Bytes small(plaintext.size() + BOX_MAC_LEN - 1);

        auto result = cryptoBoxEasyInPlace(
            small,
            plaintext.size(),
            nonce,
            bobPk,
            aliceSk
        );

        CHECK(!result &&
              result.error() == Error::InvalidCiphertextLength);
    }

    {
        Bytes tiny(BOX_MAC_LEN - 1);

        auto result = cryptoBoxOpenEasyInPlace(
            tiny, nonce, alicePk, bobSk
        );

        CHECK(!result &&
              result.error() == Error::InvalidCiphertextLength);
    }

    clearBuffer(aliceSk.data(), aliceSk.size());
    clearBuffer(bobSk.data(), bobSk.size());
    clearBuffer(eveSk.data(), eveSk.size());
}

void testSessionKeys() {
    auto client = generateEphemeralKeyPair();
    auto server = generateEphemeralKeyPair();

    CHECK(client.has_value() && server.has_value());

    if (!client || !server)
        return;

    auto clientKeys =
        deriveClientSessionKeys<XChaCha20Key>(
            *client,
            server->e_pk
        );

    auto serverKeys =
        deriveServerSessionKeys<XChaCha20Key>(
            *server,
            client->e_pk
        );

    CHECK(clientKeys.has_value() && serverKeys.has_value());

    if (!clientKeys || !serverKeys)
        return;

    CHECK(clientKeys->tx == serverKeys->rx);
    CHECK(clientKeys->rx == serverKeys->tx);
    CHECK(clientKeys->tx != clientKeys->rx);

    CHECK(!allZero(clientKeys->tx));
    CHECK(!allZero(clientKeys->rx));

    auto otherClient = generateEphemeralKeyPair();

    CHECK(otherClient.has_value());

    if (otherClient) {
        auto otherKeys =
            deriveServerSessionKeys<XChaCha20Key>(
                *server,
                otherClient->e_pk
            );

        CHECK(otherKeys.has_value());

        if (otherKeys)
            CHECK(otherKeys->rx != serverKeys->rx);
    }

    {
        EPK zero{};

        auto result =
            deriveClientSessionKeys<XChaCha20Key>(
                *client,
                zero
            );

        CHECK(!result &&
              result.error() == Error::KeyDerivationFailed);
    }

    clearBuffer(client->e_sk.data(), client->e_sk.size());
    clearBuffer(server->e_sk.data(), server->e_sk.size());

    if (otherClient)
        clearBuffer(
            otherClient->e_sk.data(),
            otherClient->e_sk.size()
        );
}

template<typename Key, typename Nonce, typename Encrypt, typename Decrypt>
void testAEAD(
    Encrypt encrypt,
    Decrypt decrypt,
    std::size_t tagLength
) {
    Key key{}, wrongKey{};

    addRandomBytes(key.data(), key.size());
    addRandomBytes(wrongKey.data(), wrongKey.size());

    const auto nonce = randomNonce<Nonce>();
    const auto wrongNonce = randomNonce<Nonce>();

    const std::array<Byte, 13> ad{
        3, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 9
    };

    const Bytes plaintext{
        'B', 'u', 'r', 'r', 'o', 'w',
        ' ', 'C', 'r', 'y', 'p', 't', 'o'
    };

    Bytes buffer(plaintext.size() + tagLength);

    std::copy(plaintext.begin(), plaintext.end(), buffer.begin());

    auto encrypted = encrypt(
        key,
        buffer,
        plaintext.size(),
        ad,
        nonce
    );

    CHECK(encrypted.has_value());

    if (!encrypted)
        return;

    CHECK(*encrypted == plaintext.size() + tagLength);

    const Bytes ciphertext = buffer;

    auto decrypted = decrypt(key, buffer, ad, nonce);

    CHECK(decrypted.has_value());

    if (decrypted) {
        CHECK(*decrypted == plaintext.size());

        CHECK(std::equal(
            plaintext.begin(),
            plaintext.end(),
            buffer.begin()
        ));
    }

    {
        auto b = ciphertext;

        auto result = decrypt(
            wrongKey, b, ad, nonce
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    {
        auto b = ciphertext;

        auto result = decrypt(
            key, b, ad, wrongNonce
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    {
        auto b = ciphertext;
        auto modifiedAD = ad;

        modifiedAD[0] ^= 0x01;

        auto result = decrypt(
            key, b, modifiedAD, nonce
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    for (std::size_t pos : {
        std::size_t{0},
        ciphertext.size() - 1
    }) {
        auto b = ciphertext;
        b[pos] ^= 0x01;

        auto result = decrypt(
            key, b, ad, nonce
        );

        CHECK(!result &&
              result.error() == Error::DecryptionFailed);

        CHECK(allZero(b));
    }

    {
        Bytes small(plaintext.size() + tagLength - 1);

        auto result = encrypt(
            key,
            small,
            plaintext.size(),
            ad,
            nonce
        );

        CHECK(!result &&
              result.error() == Error::InvalidPlaintext);
    }

    {
        Bytes tiny(tagLength - 1);

        auto result = decrypt(
            key, tiny, ad, nonce
        );

        CHECK(!result &&
              result.error() == Error::InvalidCiphertextLength);
    }

    {
        const auto emptyNonce = randomNonce<Nonce>();

        Bytes empty(tagLength);

        auto e = encrypt(
            key,
            empty,
            0,
            ad,
            emptyNonce
        );

        CHECK(e.has_value());

        if (e) {
            CHECK(*e == tagLength);

            auto d = decrypt(
                key,
                empty,
                ad,
                emptyNonce
            );

            CHECK(d.has_value());

            if (d)
                CHECK(*d == 0);
        }
    }

    clearBuffer(key.data(), key.size());
    clearBuffer(wrongKey.data(), wrongKey.size());
}

void testXChaCha20() {
    testAEAD<XChaCha20Key, XChaCha20Nonce>(
        encryptXChaCha20,
        decryptXChaCha20,
        XCHACHA20_TAG_LEN
    );
}

void testChaCha20IETF() {
    testAEAD<ChaCha20Key, ChaCha20Nonce>(
        encryptChacha20IETF,
        decryptChacha20IETF,
        CHACHA20_TAG_LEN
    );
}

void testAES256GCM() {
    if (!isAES256Available())
        return;

    testAEAD<AES256GCMKey, AES256GCMNonce>(
        encryptAES256GCM,
        decryptAES256GCM,
        AES256GCM_TAG_LEN
    );
}

void testAEGIS256() {
    testAEAD<AEGIS256Key, AEGIS256Nonce>(
        encryptAEGIS256,
        decryptAEGIS256,
        AEGIS256_TAG_LEN
    );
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
    std::error_code ec = Error::DecryptionFailed;

    CHECK(ec == Error::DecryptionFailed);
    CHECK(ec.category() == category());
    CHECK(std::string(ec.category().name()) == "crypto");
    CHECK(ec.message().find("DecryptionFailed") != std::string::npos);
    CHECK(!std::error_code{});
}

}

int main() {
    auto ready = init();

    CHECK(ready.has_value());

    if (!ready)
        return finish("crypto_test");

    testDecodeHex();
    testMakeNonce();

    testBoxInPlace();
    testSessionKeys();

    testXChaCha20();
    testChaCha20IETF();
    testAES256GCM();
    testAEGIS256();

    testRandomAndClear();
    testErrorCodes();

    return finish("crypto_test");
}