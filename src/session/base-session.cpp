#include <burrow/session/base-session.hpp>
#include <burrow/crypto/crypto.hpp>

#include <limits>
#include <type_traits>
#include <variant>

namespace Burrow::Session {

     BaseSession::BaseSession(MonoTime now, std::uint32_t tunnelIp, WallTime expireAt, Id id) noexcept
        : tunnelIp_{tunnelIp},createdAt_{now},establishedAt_{now},lastActivityAt_{now},expireAt_{expireAt},id_{id} {}
    BaseSession::~BaseSession() noexcept {
        wipeKeys();
    }

    void BaseSession::reset(MonoTime now) noexcept {
        state_ = State::Pending;
        error_ = {};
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
        std::visit([](auto& keys) noexcept {
            using T = std::decay_t<decltype(keys)>;
            if constexpr (!std::same_as<T, std::monostate>) {
                Crypto::clearBuffer(keys.rx.data(), keys.rx.size());
                Crypto::clearBuffer(keys.tx.data(), keys.tx.size());
            }
        }, keys_);
    }

    Result<std::uint64_t> BaseSession::nextCounter() noexcept {
        if (state_ != State::Established && state_ != State::Idle)
            return Burrow::fail(Error::NotEstablished);

        if (sendCounter_ == std::numeric_limits<std::uint64_t>::max())
            return Burrow::fail(Error::CounterExhausted);

        return sendCounter_++;
    }

    void BaseSession::onAuthenticated(MonoTime now) noexcept {
        lastActivityAt_ = now;

        if (state_ == State::Pending)
            markEstablished(now);
        else if (state_ == State::Idle)
            state_ = State::Established;
    }

}