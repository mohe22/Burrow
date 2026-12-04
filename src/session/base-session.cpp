#include <burrow/session/base-session.hpp>

namespace Burrow::Session {

    BaseSession::BaseSession(MonoTime now,uint32_t tunnelIp,std::optional<WallTime> expireAt,const Net::Address& peerAddress) noexcept {
        reset(now);
        tunnelIp_ = tunnelIp;
        expireAt_ = expireAt;
        peerAddress_ = peerAddress;
    }
    BaseSession::~BaseSession() noexcept{
        wipeKeys();
    }
    void BaseSession::reset(MonoTime now) noexcept {
        state_ = State::Pending;
        error_ = {};
        peerAddress_.reset();

        createdAt_ = now;
        establishedAt_ = now;
        lastActivityAt_ = now;
        endedAt_ = now;
        expireAt_.reset();
        tunnelIp_ = 0;
        replayWindow_.reset();
        sendCounter_ = 0;
        bytesSent_ = 0;
        bytesReceived_ = 0;
        id_ = 0;
        wipeKeys();
    }

    void BaseSession::markEstablished(MonoTime now) noexcept {
        state_ = State::Established;
        establishedAt_ = now;
    }

    void BaseSession::end(State s, Error e, MonoTime now) noexcept {
        if (state_ == State::Closed || state_ == State::Error)
            return;
        state_ = s;
        error_ = e;
        endedAt_ = now;
        wipeKeys();
    }

    void BaseSession::fail(Error e, MonoTime now) noexcept {
        end(State::Error, e, now);
    }

    void BaseSession::close(Error e, MonoTime now) noexcept {
        end(State::Closed, e, now);
    }

    void BaseSession::wipeKeys() noexcept {
        // Crypto::clearBuffer(keys_.rx.data(), keys_.rx.size());
        // Crypto::clearBuffer(keys_.tx.data(), keys_.tx.size());
    }
    Result<std::uint64_t> BaseSession::nextCounter() noexcept {
        if (state_ != State::Established && state_ != State::Idle)
            return Burrow::fail(Error::NotEstablished);
        // the counter is the nonce: it must never repeat, so stop before it wraps
        if (sendCounter_ == std::numeric_limits<std::uint64_t>::max())
            return Burrow::fail(Error::CounterExhausted);
        return sendCounter_++;
    }
    void BaseSession::onAuthenticated(MonoTime now) noexcept {
        lastActivityAt_ = now;
        if (state_ == State::Pending) markEstablished(now);
        else if (state_ == State::Idle) state_ = State::Established;
    }

    // Result<std::size_t> BaseSession::sealPacket(std::uint64_t counter, ByteSpan buffer, std::size_t plaintextLen, ConstByteSpan ad) noexcept {
    //     if (state_ != State::Established && state_ != State::Idle)
    //         return Burrow::fail(Error::NotEstablished);
    //     if (buffer.size() < plaintextLen || buffer.size() - plaintextLen < Crypto::MAC_LEN)
    //         return Burrow::fail(Error::BufferTooSmall);

    //     auto sealed = Crypto::sealPacket(keys_.tx, buffer, plaintextLen, ad, Crypto::makeNonce(counter));
    //     if (!sealed)
    //         return Burrow::fail(sealed.error());
    //     bytesSent_ += *sealed;
    //     return *sealed;
    // }

    // Result<std::size_t> BaseSession::openPacket(ByteSpan packet, ConstByteSpan ad, std::uint64_t counter, MonoTime now) noexcept {
    //     if (state_ != State::Pending && state_ != State::Established && state_ != State::Idle)
    //         return Burrow::fail(Error::NotEstablished);
    //     if (packet.size() < Crypto::MAC_LEN)
    //         return Burrow::fail(Error::PacketTooShort);

    //     // 1. authenticate first, so a forged packet can't touch the replay window
    //     auto plain = Crypto::openPacket(keys_.rx, packet, ad, Crypto::makeNonce(counter));
    //     if (!plain)
    //         return Burrow::fail(Error::AuthFailed);

    //     // 2. only now check the counter 
    //     if (!replayWindow_.check(counter))
    //         return Burrow::fail(Error::Replayed);

    //     bytesReceived_ += packet.size();
    //     onAuthenticated(now);
    //     return *plain;
    // }

} // namespace Burrow::Session