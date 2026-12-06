#include <burrow/session/base-session.hpp>
#include <burrow/crypto/crypto.hpp>


namespace Burrow::Session {

    namespace {

        [[nodiscard]] TimestampMs toMs(WallTime t) noexcept {
            return static_cast<TimestampMs>(
                std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count());
        }


    } // namespace


    BaseSession::BaseSession(MonoTime now, std::uint32_t tunnelIp, WallTime expireAt, Id id) noexcept
        : tunnelIp_{tunnelIp},createdAt_{now}, establishedAt_{now}, lastActivityAt_{now}, endedAt_{now},expireAt_{expireAt},id_{id} {}

    BaseSession::BaseSession(MonoTime now, Id id, const Net::Address& peer) noexcept
        : peerAddress_{peer}, createdAt_{now}, establishedAt_{now}, lastActivityAt_{now}, endedAt_{now}, id_{id} {}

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


    Verdict BaseSession::checkBeforeDecrypt(WallTime wall) const noexcept {
        if (wall >= expireAt_)
            return Verdict::Expired;
        return Verdict::Accept;
    }

    Verdict BaseSession::checkAfterDecrypt(TimestampMs timestamp, WallTime wall, std::chrono::milliseconds maxSkew,const Crypto::EPK& peerEphemeralKey) const noexcept {
        const TimestampMs nowMs = toMs(wall);
        const TimestampMs diff  = timestamp > nowMs ? timestamp - nowMs : nowMs - timestamp;
        if (diff > static_cast<TimestampMs>(maxSkew.count()))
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
        keys_ = keys;// copy the new keys in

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


    // Result<std::uint64_t> BaseSession::nextCounter() noexcept {
    //     if (!isEstablished())
    //         return Burrow::fail(Error::NotEstablished);
    //     if (sendCounter_ == std::numeric_limits<std::uint64_t>::max())
    //         return Burrow::fail(Error::CounterExhausted);
    //     return sendCounter_++;
    // }

    // Result<std::size_t> BaseSession::sealPacket(std::uint64_t counter, ByteSpan buffer, std::size_t plaintextLen, ConstByteSpan ad) noexcept {
    //     if (!isEstablished())
    //         return Burrow::fail(Error::NotEstablished);

    //     return std::visit([&](const auto& keys) noexcept -> Result<std::size_t> {
    //         constexpr std::size_t tag = kTagLen<std::decay_t<decltype(keys)>>;
    //         static_assert(tag != 0, "missing tag length for this cipher");

    //         if (plaintextLen > buffer.size() || buffer.size() - plaintextLen < tag)
    //             return Burrow::fail(Error::BufferTooSmall);

    //         auto sealed = sealWith(keys, counter, buffer, plaintextLen, ad);
    //         if (sealed)
    //             bytesSent_ += plaintextLen;
    //         return sealed;
    //     }, keys_);
    // }

    // Result<std::size_t> BaseSession::openPacket(ByteSpan packet, ConstByteSpan ad, std::uint64_t counter, MonoTime now) noexcept {
    //     //  Before decrypt: no crypto spent, nothing changed 
    //     if (!canReceive())
    //         return Burrow::fail(Error::NotEstablished);

    //     // Read-only peek. Obvious replays are dropped without paying for a decrypt.
    //     if (!replayWindow_.mayAccept(counter))
    //         return Burrow::fail(Error::Replayed);

    //     return std::visit([&](const auto& keys) noexcept -> Result<std::size_t> {
    //         constexpr std::size_t tag = kTagLen<std::decay_t<decltype(keys)>>;
    //         static_assert(tag != 0, "missing tag length for this cipher");

    //         if (packet.size() < tag)
    //             return Burrow::fail(Error::PacketTooShort);

    //         //  Decrypt (the buffer is wiped on failure) 
    //         auto opened = openWith(keys, counter, packet, ad);
    //         if (!opened)
    //             return Burrow::fail(Error::AuthFailed);

    //         //  After decrypt: only an authentic packet may change state  
    //         if (!replayWindow_.check(counter))
    //             return Burrow::fail(Error::Replayed);

    //         onAuthenticated(now);
    //         bytesReceived_ += *opened;
    //         return opened;
    //     }, keys_);
    // }

} // namespace Burrow::Session