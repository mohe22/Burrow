#include <burrow/server/engine.hpp>
#include <burrow/core/constants.hpp>
#include <burrow/core/log.hpp>
#include <burrow/core/defer.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/protocol/hello.hpp>
#include <burrow/protocol/reply.hpp>

#include <array>
#include <optional>
#include <utility>

namespace Burrow::Server {

    namespace {

    
        constexpr std::size_t kHelloSealedSize = Protocol::HelloBox::WIRE_SIZE + Crypto::BOX_MAC_LEN;
        constexpr std::size_t kReplySealedBody = Protocol::ReplyBox::BODY_SIZE + Crypto::BOX_MAC_LEN;
        constexpr std::size_t kReplySealedSize = Protocol::ReplyBox::HEADER_SIZE + kReplySealedBody;

        static_assert(kHelloSealedSize <= kBufferSize, "Hello must fit in one context buffer");
        static_assert(kReplySealedSize <= kBufferSize, "Reply must fit in one context buffer");

      

        [[nodiscard]] std::optional<Protocol::CipherSuite> pickCipher(Protocol::CipherSuite offered) noexcept {
            constexpr std::array preference{
                Protocol::CipherSuite::AEGIS256,
                Protocol::CipherSuite::XChaCha20Poly1305,
                Protocol::CipherSuite::ChaCha20Poly1305,
                Protocol::CipherSuite::AES256GCM,
            };

            for (const auto cipher : preference) {
                if (!Protocol::isSupport(offered, cipher))
                    continue;
                if (cipher == Protocol::CipherSuite::AES256GCM && !Crypto::isAES256Available())
                    continue;
                return cipher;
            }
            return std::nullopt;
        }

        // True if the error is temporary or affects only one packet, so the loop can keep going.
        [[nodiscard]] bool isRecoverable(std::error_code ec) noexcept {
            if (ec.category() != std::system_category() && ec.category() != std::generic_category())
                return false;
            switch (ec.value()) {
                case EAGAIN:        // buffer full or no data yet
                case EINTR:         // interrupted by a signal
                case ENOBUFS:       // kernel out of buffer space for now
                case ENOMEM:        // temporary memory pressure
                case ECONNREFUSED:  // peer not listening
                case EHOSTUNREACH:  // peer's host unreachable right now
                case ENETUNREACH:   // route to peer is down right now
                case EMSGSIZE:      // one packet too big, drop it
                case ECANCELED:     // request cancelled, e.g. during shutdown
                    return true;
                default:            // fd or device is broken, retrying won't help
                    return false;
            }
        }

    } // namespace


    Result<std::unique_ptr<Engine>> Engine::create(const Config::Server& config) noexcept {
        const auto& iface = config.interface();

        auto udp = Net::UdpSocket::bind(config.listen());
        if (!udp)
            return fail(udp.error());

        auto tun = Net::Interface::create(iface.name);
        if (!tun)
            return fail(tun.error());

        if (auto ec = tun->configure(iface.mtu, iface.address, iface.prefix); ec)
            return fail(ec);

        std::unique_ptr<Engine> engine;
        try {
            engine.reset(new Engine(config, std::move(*tun), std::move(*udp)));
        } catch (...) {
            return fail(std::make_error_code(std::errc::not_enough_memory));
        }

        if (auto r = engine->initEventLoop(); !r)
            return fail(r.error());

        if (auto loaded = engine->sessions_.loadPeers(config.peersFile(), iface); !loaded)
            return fail(loaded.error());

        Log::info("engine ready: {} on {}, {} peer(s)", engine->tun_.name(), iface.address, engine->sessions_.size());
        return engine;
    }

    Engine::Engine(const Config::Server& config, Net::Interface tun, Net::UdpSocket udp)
        : config_{config}, tun_{std::move(tun)}, udp_{std::move(udp)},
          sessions_{static_cast<std::size_t>(config.limits().maxClients)} {}


    Result<Engine::Action> Engine::onUdpPacket(Net::Context* ctx, std::size_t) noexcept {
        const ConstByteSpan packet = ctx->payload();
        if (packet.empty())
            return Action::Drop;

        const auto type = Protocol::packetTypeFrom(packet.front());
        if (!type) {
            Log::trace("dropped packet with unknown type 0x{:02x} from {}", packet.front(), ctx->address().toString());
            return Action::Drop;
        }

        switch (*type) {
            case Protocol::PacketType::Hello:
                return handleHello(ctx);

            case Protocol::PacketType::Data:
                // Next step: find the session by id, then session->openPacket(...).
                return Action::Drop;

            case Protocol::PacketType::Reply:   // only the server sends these
            case Protocol::PacketType::Error:
                return Action::Drop;
        }
        return Action::Drop;
    }


    Result<Engine::Action> Engine::handleHello(Net::Context* ctx) noexcept {
        const ByteSpan packet = ctx->payload();
        const Net::Address& from = ctx->address();
        const auto& timers = config_.timers();
        const MonoTime now = monoNow();
        const WallTime wall = wallNow();

     
        if (packet.size() != kHelloSealedSize) {
            Log::debug("hello from {}: wrong size {} (want {})", from.toString(), packet.size(), kHelloSealedSize);
            return Action::Drop;
        }

        const auto header = Protocol::HelloBox::peek(packet);
        if (!header)
            return Action::Drop;

        ServerSession* session = sessions_.findByPublicKey(header->clientPublicKey);
        if (!session) {
            Log::warn("hello from {}: unknown public key", from.toString());
            return Action::Drop;
        }
      
        if (const auto verdict = session->checkBeforeDecrypt(wall);
            verdict != Session::Verdict::Accept) {
            Log::warn("hello for session {} from {}: {}", session->id(), from.toString(), toString(verdict));
            return Action::Drop;
        }
        if (!session->allowHello(now)) {
            Log::warn("hello for session {}: peer budget spent", session->id());
            return Action::Drop;
        }
     


        const ByteSpan sealedBody = packet.subspan(Protocol::HelloBox::HEADER_SIZE);

        const auto opened = Crypto::cryptoBoxOpenEasyInPlace(sealedBody, header->nonce, header->clientPublicKey, config_.keys().privateKey);

        if (!opened) {
            Log::warn("hello for session {} from {}: authentication failed", session->id(), from.toString());
            return Action::Drop;
        }

  

        if (*opened != Protocol::HelloBox::BODY_SIZE) {
            Log::warn("hello for session {}: body is {} bytes (want {})", session->id(), *opened, Protocol::HelloBox::BODY_SIZE);
            return Action::Drop;
        }

        const auto hello = Protocol::HelloBox::deserialize(sealedBody.first(*opened));
        if (!hello) {
            Log::warn("hello for session {}: bad body: {}", session->id(), hello.error().message());
            return Action::Drop;
        }


        if (const auto verdict = session->checkAfterDecrypt(hello->timestamp, wall, timers.maxSkew, hello->ephemeralPublicKey);
            verdict != Session::Verdict::Accept) {
            Log::warn("hello for session {} from {}: {}", session->id(), from.toString(), toString(verdict));
            return Action::Drop;
        }

        const auto cipher = pickCipher(hello->supportedCiphers);
        if (!cipher) {
            Log::warn("hello for session {}: no cipher in common (offered 0x{:02x})",session->id(), static_cast<unsigned>(hello->supportedCiphers));
            return Action::Drop;
        }


        auto ephemeral = Crypto::generateEphemeralKeyPair();
        if (!ephemeral) {
            Log::warn("hello for session {}: ephemeral key generation failed: {}", session->id(), ephemeral.error().message());
            return Action::Drop;
        }
        const Defer ephemeralGuard{[&]() noexcept {
            Crypto::clearBuffer(ephemeral->e_sk.data(), ephemeral->e_sk.size());
        }};

        auto keys = Crypto::deriveServerKeys(*cipher, *ephemeral, hello->ephemeralPublicKey);
        if (!keys) {
            Log::warn("hello for session {}: key derivation failed", session->id());
            return Action::Drop;
        }
        const Defer keysGuard{[&]() noexcept { Crypto::clearKeys(*keys); }};


        Protocol::ReplyBox reply{};
        Crypto::addRandomBytes(reply.header.nonce.data(), reply.header.nonce.size());
        reply.serverEphemeralPublicKey = ephemeral->e_pk;
        reply.sessionId = session->id();
        reply.ip = session->tunnelIp();
        reply.prefix = 32;
        reply.timestamp = wallNowMs();
        reply.chosenCipher = *cipher;

        const ByteSpan out = ctx->buffer();

        const auto written = reply.serialize(out);
        if (!written || *written != Protocol::ReplyBox::WIRE_SIZE) {
            Log::warn("reply for session {}: serialization failed", session->id());
            return Action::Drop;
        }

        const auto sealed = Crypto::cryptoBoxEasyInPlace(
            out.subspan(Protocol::ReplyBox::HEADER_SIZE, kReplySealedBody),
            Protocol::ReplyBox::BODY_SIZE,
            reply.header.nonce,
            header->clientPublicKey,
            config_.keys().privateKey);

        if (!sealed || *sealed != kReplySealedBody) {
            Log::error("reply for session {}: encryption failed", session->id());
            return Action::Drop;
        }


        session->acceptHandshake(from, hello->timestamp, now);
        session->markAwaitingData(std::move(*keys), *cipher);

        ctx->setPacketSize(kReplySealedSize);

        Log::info("hello accepted: session {} from {}, cipher {}",session->id(), from.toString(), Protocol::toString(*cipher));
        return Action::SendUdp;
    }

   
    Result<Engine::Action> Engine::onTunPacket(Net::Context*, std::size_t) noexcept {
        return Action::Drop;
    }

    Engine::ErrorAction Engine::onUdpError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (isRecoverable(ec)) {
            Log::debug("udp {} error: {}", Net::Context::toString(kind), ec.message());
            return ErrorAction::Continue;
        }
        Log::error("udp {} failed: {}, stopping engine", Net::Context::toString(kind), ec.message());
        return ErrorAction::Stop;
    }

    Engine::ErrorAction Engine::onTunError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (isRecoverable(ec)) {
            Log::debug("tun {} error: {}", Net::Context::toString(kind), ec.message());
            return ErrorAction::Continue;
        }
        Log::error("tun {} failed: {}, stopping engine", Net::Context::toString(kind), ec.message());
        return ErrorAction::Stop;
    }

    void Engine::onTick() noexcept {
        const auto now = monoNow();
        const auto wall = wallNow();

        sessions_.forEach([&](ServerSession& s) {
            (void)s.tick(now, wall);

            Log::debug("session [{}] | peer {} | state {} | reason: {} | sent {} B | received {} B",
                    s.id(),
                    s.peerAddress().toString(),
                    Session::toString(s.state()),
                    Session::toString(s.error()),
                    s.bytesSent(),
                    s.bytesReceived());
        });
        if (const auto removed = sessions_.removeExpired(wall); removed > 0)
            Log::info("removed {} expired session(s)", removed);
    }

} // namespace Burrow::Server