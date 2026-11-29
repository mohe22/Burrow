#pragma once

#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Crypto {


    enum class Error : int {
        InitFailed = 1,
        FileOpenFailed,
        FileReadFailed,
        InvalidHexLength,
        HexDecodeFailed,
        InvalidDecodedSize,
        KeypairFailed,
        BoxEncryptFailed,        // crypto_box_easy failed
        InvalidNonceLength,
        InvalidPublicKeyLength,
        InvalidSecretKeyLength,
        DecryptionFailed,        // crypto_box_open_easy failed
        InvalidCiphertextLength,
        KeyDerivationFailed,
        InvalidKey,
        InvalidPlaintext,
        EncryptionFailed,
    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
            case Error::InitFailed:
                return "InitFaild: libsodium initialization failed";
            case Error::FileOpenFailed:
                return "FileOpenFailed: could not open the requested file";
            case Error::FileReadFailed:
                return "FileReadFailed: the file could not be read completely";
            case Error::InvalidHexLength:
                return "InvalidHexLength: hexadecimal input has an invalid length";
            case Error::HexDecodeFailed:
                return "HexDecodeFailed: hexadecimal input contains invalid characters";
            case Error::InvalidDecodedSize:
                return "InvalidDecodedSize: decoded data has an unexpected size";
            case Error::KeypairFailed:
                return "KeypairFailed: ephemeral key-pair generation failed";
            case Error::BoxEncryptFailed:
                return "BoxEncryptFailed: crypto_box encryption failed";
            case Error::InvalidNonceLength:
                return "InvalidNonceLength: nonce has an invalid length";
            case Error::InvalidPublicKeyLength:
                return "InvalidPublicKeyLength: public key has an invalid length";
            case Error::InvalidSecretKeyLength:
                return "InvalidSecretKeyLength: secret key has an invalid length";
            case Error::DecryptionFailed:
                return "DecryptionFailed: authentication failed or ciphertext could not be decrypted";
            case Error::InvalidCiphertextLength:
                return "InvalidCiphertextLength: ciphertext is too short to contain an authentication tag";
            case Error::KeyDerivationFailed:
                return "KeyDerivationFailed: session-key derivation failed";
            case Error::InvalidKey:
                return "InvalidKey: the supplied key is invalid";
            case Error::InvalidPlaintext:
                return "InvalidPlaintext: plaintext data is invalid";
            case Error::EncryptionFailed:
                return "EncryptionFailed: packet encryption failed";
        }
        return "UnknownStatus: unrecognized Crypto::Error value";
    }

    class ErrorCategory final : public std::error_category {
    public:
        const char* name() const noexcept override { return "crypto"; }
        std::string message(int c) const override {
            return std::string(toString(static_cast<Error>(c)));
        }
    };

    inline const std::error_category& category() noexcept {
        static const ErrorCategory c;      // one object for the whole program
        return c;
    }

    inline std::error_code make_error_code(Error e) noexcept {
        return {static_cast<int>(e), category()};
    }

} // namespace Burrow::Crypto

// this will allow an implicit coverstion from our Eum "Error" to error_code.
template <>
struct std::is_error_code_enum<Burrow::Crypto::Error> : std::true_type {};