#include <burrow/session/base-session.hpp>
#include <burrow/crypto/crypto.hpp>


namespace Burrow::Session {

    namespace {
         Result<std::size_t> sealWith(const Crypto::XChaCha20SessionKeys& k, std::uint64_t counter, ByteSpan buf, std::size_t len, ConstByteSpan ad) noexcept {
            return Crypto::encryptXChaCha20(k.tx, buf, len, ad, Crypto::makeNonce<Crypto::XChaCha20Nonce>(counter));
        }
        Result<std::size_t> sealWith(const Crypto::ChaCha20SessionKeys& k, std::uint64_t counter, ByteSpan buf, std::size_t len, ConstByteSpan ad) noexcept {
            return Crypto::encryptChacha20IETF(k.tx, buf, len, ad, Crypto::makeNonce<Crypto::ChaCha20Nonce>(counter));
        }
        Result<std::size_t> sealWith(const Crypto::AES256GCMSessionKeys& k, std::uint64_t counter, ByteSpan buf, std::size_t len, ConstByteSpan ad) noexcept {
            return Crypto::encryptAES256GCM(k.tx, buf, len, ad, Crypto::makeNonce<Crypto::AES256GCMNonce>(counter));
        }
        Result<std::size_t> sealWith(const Crypto::AEGIS256SessionKeys& k, std::uint64_t counter, ByteSpan buf, std::size_t len, ConstByteSpan ad) noexcept {
            return Crypto::encryptAEGIS256(k.tx, buf, len, ad, Crypto::makeNonce<Crypto::AEGIS256Nonce>(counter));
        }
        
        Result<std::size_t> openWith(const Crypto::XChaCha20SessionKeys& k, std::uint64_t counter, ByteSpan buf, ConstByteSpan ad) noexcept {
            return Crypto::decryptXChaCha20(k.rx, buf, ad, Crypto::makeNonce<Crypto::XChaCha20Nonce>(counter));
        }
        Result<std::size_t> openWith(const Crypto::ChaCha20SessionKeys& k, std::uint64_t counter, ByteSpan buf, ConstByteSpan ad) noexcept {
            return Crypto::decryptChacha20IETF(k.rx, buf, ad, Crypto::makeNonce<Crypto::ChaCha20Nonce>(counter));
        }
        Result<std::size_t> openWith(const Crypto::AES256GCMSessionKeys& k, std::uint64_t counter, ByteSpan buf, ConstByteSpan ad) noexcept {
            return Crypto::decryptAES256GCM(k.rx, buf, ad, Crypto::makeNonce<Crypto::AES256GCMNonce>(counter));
        }
        Result<std::size_t> openWith(const Crypto::AEGIS256SessionKeys& k, std::uint64_t counter, ByteSpan buf, ConstByteSpan ad) noexcept {
            return Crypto::decryptAEGIS256(k.rx, buf, ad, Crypto::makeNonce<Crypto::AEGIS256Nonce>(counter));
        }
    }

    BaseSession::BaseSession(MonoTime now, std::uint32_t tunnelIp, Id id) noexcept
        : tunnelIp_{tunnelIp}, createdAt_{now}, establishedAt_{now}, lastActivityAt_{now}, endedAt_{now}, id_{id} {}
    BaseSession::BaseSession(MonoTime now, Id id, const Net::Address& peer) noexcept
        : peerAddress_{peer}, createdAt_{now}, establishedAt_{now}, lastActivityAt_{now}, id_{id} {}

    BaseSession::~BaseSession() noexcept {
        wipeKeys();
    }

    void BaseSession::reset(MonoTime now) noexcept {
        state_ = State::Pending;
        error_ = Error::None;
        createdAt_ = now;
        establishedAt_ = now;
        lastActivityAt_ = now;
        endedAt_ = now;
        replayWindow_.reset();
        sendCounter_ = 0;
        bytesSent_ = 0;
        bytesReceived_ = 0;
        wipeKeys();
    }

    void BaseSession::wipeKeys() noexcept {
    
        Crypto::clearKeys(keys_);
    }
    void BaseSession::end(State s, Error e, MonoTime now) noexcept {
        if (isEnded())
            return;
        state_ = s;
        error_ = e;
        endedAt_ = now;
        wipeKeys();
    }

    void BaseSession::fail(Error e, MonoTime now) noexcept  { end(State::Error, e, now); }
    void BaseSession::close(Error e, MonoTime now) noexcept { end(State::Closed, e, now); }


 

    Verdict BaseSession::checkAfterDecrypt(TimestampMs timestamp, std::chrono::milliseconds maxSkew,const Crypto::EPK& peerEphemeralKey) const noexcept {
        if (!isTimestampFresh(timestamp, maxSkew))
            return Verdict::Skew;

        if (timestamp <= lastHandshakeTimestamp_)
            return Verdict::Replay;

        // Cheap early reject. Other low-order points are caught by crypto_kx,
        // which fails the key derivation.
        if (sodium_is_zero(peerEphemeralKey.data(), peerEphemeralKey.size()))
            return Verdict::BadEphemeralKey;

        return Verdict::Accept;
    }

    void BaseSession::acceptHandshake(const Net::Address& from, TimestampMs timestamp, MonoTime now) noexcept {
        reset(now);
        peerAddress_ = from;
        lastHandshakeTimestamp_ = timestamp;
    }

    void BaseSession::markAwaitingData(Crypto::AnySessionKeys&& keys, Protocol::CipherSuite cipher) noexcept {
        wipeKeys(); // erase the old session's keys first
        keys_ = std::move(keys);

        // wipe the caller copy so no key bytes are left behind
        Crypto::clearKeys(keys);

        chiperType_ = cipher;
        state_ = State::AwaitingData;
    }

    void BaseSession::markEstablished(MonoTime now) noexcept {
        state_ = State::Established;
        establishedAt_ = now;
    }

    void BaseSession::onAuthenticated(MonoTime now) noexcept {
        lastActivityAt_ = now;
        if (state_ == State::AwaitingData)
            markEstablished(now);       // first packet confirms the handshake
        else if (state_ == State::Idle)
            state_ = State::Established;
    }


    Result<std::uint64_t> BaseSession::nextCounter() noexcept {
        if (!isEstablished())
            return Burrow::fail(Error::NotEstablished);
        if (sendCounter_ == std::numeric_limits<std::uint64_t>::max())
            return Burrow::fail(Error::CounterExhausted);
        return sendCounter_++;
    }

    Result<std::size_t> BaseSession::sealPacket(std::uint64_t counter,ByteSpan buffer, std::size_t plaintextLen, ConstByteSpan ad) noexcept {
        if (!isEstablished())
            return Burrow::fail(Error::NotEstablished);


        return std::visit([&](const auto& keys) noexcept -> Result<std::size_t> {
            auto sealed = sealWith(keys, counter, buffer, plaintextLen, ad);
            if (sealed)
                bytesSent_ += plaintextLen;
            return sealed;
        }, keys_);
    }

    Result<std::size_t> BaseSession::openPacket(ByteSpan packet, ConstByteSpan ad, std::uint64_t counter, MonoTime now) noexcept {
        //  before decypt no crypto spent nothing changed 
        if (!canReceive())
            return Burrow::fail(Error::NotEstablished);

        // Read-only peek obvious replays are dropped without paying for a decrypt.
        if (!replayWindow_.mayAccept(counter))
            return Burrow::fail(Error::Replayed);

        return std::visit([&](const auto& keys) noexcept -> Result<std::size_t> {

            //  Decrypt (the buffer is wiped on failure) 
            auto opened = openWith(keys, counter, packet, ad);
            if (!opened)
                return Burrow::fail(Error::AuthFailed);

            //  After decrypt only an authentic packet may change state  
            if (!replayWindow_.check(counter))
                return Burrow::fail(Error::Replayed);

            onAuthenticated(now);
            bytesReceived_ += *opened;
            return opened;
        }, keys_);
    }

} // namespace Burrow::Session