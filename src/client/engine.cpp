#include <burrow/client/engine.hpp>
#include <burrow/core/defer.hpp>
#include <burrow/core/log.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/protocol/hello.hpp>
#include <burrow/protocol/reply.hpp>
#include <burrow/protocol/data.hpp>
#include <burrow/net/ipv4.hpp>

#include <arpa/inet.h>

#include <bit>
#include <cerrno>

namespace Burrow::Client {

    namespace {

        // Ciphers this client is willing to use. The server picks one of them.
        constexpr Protocol::CipherSuite kOfferedCiphers =
            Protocol::CipherSuite::AEGIS256;

        constexpr std::size_t kHelloSealedBody = Protocol::HelloBox::BODY_SIZE + Crypto::BOX_MAC_LEN;
        constexpr std::size_t kHelloPacketSize = Protocol::HelloBox::HEADER_SIZE + kHelloSealedBody;

        constexpr std::size_t kReplySealedBody = Protocol::ReplyBox::BODY_SIZE + Crypto::BOX_MAC_LEN;
        constexpr std::size_t kReplySealedSize = Protocol::ReplyBox::HEADER_SIZE + kReplySealedBody;

        // The server must answer with exactly ONE cipher, and one we offered.
        [[nodiscard]] bool isValidChoice(Protocol::CipherSuite chosen) noexcept {
            const auto bits = static_cast<std::uint8_t>(chosen);
            return std::has_single_bit(bits) && Protocol::isSupport(kOfferedCiphers, chosen);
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
                case ECONNREFUSED:  // server not listening yet, keep retrying the Hello
                case EHOSTUNREACH:  // server's host unreachable right now
                case ENETUNREACH:   // route to the server is down right now
                case EMSGSIZE:      // one packet too big, drop it
                case ECANCELED:     // request cancelled, e.g. during shutdown
                    return true;
                default:
                    return false;
            }
        }

    } // namespace


    Result<std::unique_ptr<Engine>> Engine::create(const Config::Client& config) noexcept {
        const auto& iface = config.interface();

        auto udp = Net::UdpSocket::connect(config.server());
        if (!udp)
            return fail(udp.error());

        auto tun = Net::Interface::create(iface.name);
        if (!tun)
            return fail(tun.error());

        std::unique_ptr<Engine> engine;
        try {
            engine.reset(new Engine(config, std::move(*tun), std::move(*udp)));
        } catch (...) {
            return fail(std::make_error_code(std::errc::not_enough_memory));
        }

        if (auto r = engine->initEventLoop(); !r)
            return fail(r.error());

        return engine;
    }

    Engine::Engine(const Config::Client& config, Net::Interface tun, Net::UdpSocket udp)
        : config_{config}, tun_{std::move(tun)}, udp_{std::move(udp)},
          session_{monoNow(), config.server(), config.timers()} {}

    Result<void> Engine::run() noexcept {
        Log::info("starting client");
        sendHello();

        auto result = EventLoop::run();
        if (!result)
            Log::error("event loop failed: {}", result.error().message());
        return result;
    }

    Result<Engine::Action> Engine::onTunPacket(Net::Context* ctx,std::size_t size) noexcept {

        ByteSpan buffer = ctx->buffer();
                
        // reserved space at the srart of the buffer for the protocol header.
        // The IPv4 packet starts right after the reserved space.
        ConstByteSpan ipBuffer = buffer.subspan(Protocol::Data::BODY_SIZE, size);
        auto ipv4 = Net::parse(ipBuffer);
        if (!ipv4)
            return fail(ipv4.error());

        if (ipv4->source != session_.tunnelIp())
            return fail(Net::Error::SpoofedIpAddress);

        auto counter = session_.nextCounter();
        if (!counter)
            return fail(counter.error());

        Protocol::Data data {
            .sessionId = session_.id(),
            .counter = *counter,
        };

        auto header = data.serialize(buffer);
        if (!header)
            return fail(header.error());

        // payload starts right after the protocol header.
        ByteSpan payload = buffer.subspan(*header);

        auto sealed = session_.sealPacket(*counter,payload,size,buffer.first(*header));

        if (!sealed)
            return fail(sealed.error());

        ctx->setPacketSize(*header + *sealed);
        ctx->setAddress(config_.server());

        return Action::SendUdp;
    }


    Result<Engine::Action> Engine::onUdpPacket(Net::Context* ctx, std::size_t) noexcept {
        const ConstByteSpan packet = ctx->payload();
        if (packet.empty())
            return Action::Drop;

        const auto type = Protocol::packetTypeFrom(packet.front());
        if (!type) {
            Log::trace("dropped packet with unknown type 0x{:02x}", packet.front());
            return Action::Drop;
        }

        switch (*type) {
            case Protocol::PacketType::Reply:
                return handleReply(ctx);

            case Protocol::PacketType::Data:{

            }

            case Protocol::PacketType::Hello:  
            case Protocol::PacketType::Error:
                return Action::Drop;
        }
        return Action::Drop;
    }
    void Engine::onUdpSendComplete(const Net::Context& , size_t sent) noexcept {
        Log::info("send done with no error send {} bytes",sent);
    }

    Engine::Action Engine::handleReply(Net::Context* ctx) noexcept {
        const ByteSpan packet = ctx->payload();
        const MonoTime now = monoNow();
        const WallTime wall = wallNow();


        if (!session_.handshakeInFlight()) {
            Log::debug("reply dropped: no handshake in flight");
            return Action::Drop;
        }

        if (packet.size() != kReplySealedSize) {
            Log::debug("reply dropped: wrong size {} (want {})", packet.size(), kReplySealedSize);
            return Action::Drop;
        }

        const auto header = Protocol::ReplyBox::peek(packet);
        if (!header)
            return Action::Drop;

        const ByteSpan sealedBody = packet.subspan(Protocol::ReplyBox::HEADER_SIZE);

        const auto opened = Crypto::cryptoBoxOpenEasyInPlace(sealedBody, header->nonce, config_.keys().serverPublicKey, config_.keys().privateKey);

        if (!opened) {
            Log::debug("reply dropped: authentication failed");
            return Action::Drop;
        }


        if (*opened != Protocol::ReplyBox::BODY_SIZE) {
            Log::warn("reply dropped: body is {} bytes (want {})", *opened, Protocol::ReplyBox::BODY_SIZE);
            return Action::Drop;
        }

        const auto reply = Protocol::ReplyBox::deserialize(sealedBody.first(*opened));
        if (!reply) {
            Log::warn("reply dropped: bad body: {}", reply.error().message());
            return Action::Drop;
        }

        if (const auto verdict = session_.checkAfterDecrypt(reply->timestamp, config_.timers().maxSkew, reply->serverEphemeralPublicKey);
            verdict != Session::Verdict::Accept) {
            Log::warn("reply dropped: {}", toString(verdict));
            return Action::Drop;
        }

        if (!isValidChoice(reply->chosenCipher)) {
            Log::warn("reply dropped: server chose a cipher we did not offer (0x{:02x})", static_cast<unsigned>(reply->chosenCipher));
            return Action::Drop;
        }

        // Simple checks improve them later.
        if (reply->sessionId == 0 || reply->ip == 0 || reply->prefix == 0 || reply->prefix > 32) {
            Log::warn("reply dropped: invalid assignment (id {}, prefix {})", reply->sessionId, reply->prefix);
            return Action::Drop;
        }


        auto keys = Crypto::deriveClientKeys(reply->chosenCipher, session_.ephemeral(), reply->serverEphemeralPublicKey);
        if (!keys) {
            Log::warn("reply dropped: key derivation failed: {}", keys.error().message());
            return Action::Drop;
        }
        const Defer keysGuard{[&]() noexcept { Crypto::clearKeys(*keys); }};



        session_.completeHandshake(
            config_.server(),
            reply->timestamp,
            {reply->sessionId, reply->ip, reply->prefix},
            std::move(*keys),
            reply->chosenCipher,
            now
        );

        Log::info("handshake complete: session {}, cipher {}, tunnel prefix /{}",
                  session_.id(), Protocol::toString(reply->chosenCipher), session_.prefix());

        applyTunnelAddress();
        return Action::Drop;   // nothing to send back
    }

    void Engine::applyTunnelAddress() noexcept {
        const std::uint32_t ip = session_.tunnelIp();
        if (ip == configuredIp_)
            return;

        in_addr addr{};
        addr.s_addr = htonl(ip);

        char text[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &addr, text, sizeof(text))) {
            Log::error("cannot format assigned tunnel address");
            return;
        }

        if (auto ec = tun_.configure(config_.interface().mtu, text, session_.prefix()); ec) {
            Log::error("cannot configure {} with {}/{}: {}", tun_.name(), text, session_.prefix(), ec.message());
            return;
        }

        configuredIp_ = ip;
        Log::info("{} is up with {}/{}", tun_.name(), text, session_.prefix());
    }

  
    void Engine::sendHello() noexcept {
        if (!session_.handshakeInFlight()) {
            auto eph = Crypto::generateEphemeralKeyPair();
            if (!eph) {
                Log::error("ephemeral key generation failed: {}", eph.error().message());
                return;
            }
            const Defer wipe{[&]() noexcept { Crypto::clearBuffer(eph->e_sk.data(), eph->e_sk.size()); }};
            session_.beginHandshake(*eph, monoNow());
        }

        auto ctx = acquire();
        if (!ctx) {
            Log::warn("no context available for Hello: {}", ctx.error().message());
            return;
        }

        Protocol::HelloBox hello{};
        hello.header.clientPublicKey = config_.keys().publicKey;
        Crypto::addRandomBytes(hello.header.nonce.data(), hello.header.nonce.size());
        hello.timestamp = wallNowMs();    
        hello.supportedCiphers = kOfferedCiphers;
        hello.ephemeralPublicKey = session_.ephemeral().e_pk;

        const ByteSpan out = (*ctx)->buffer();

        const auto written = hello.serialize(out);
        if (!written || *written != Protocol::HelloBox::WIRE_SIZE) {
            release(*ctx);
            Log::error("Hello serialization failed");
            return;
        }

        const auto sealed = Crypto::cryptoBoxEasyInPlace(
            out.subspan(Protocol::HelloBox::HEADER_SIZE, kHelloSealedBody),
            Protocol::HelloBox::BODY_SIZE,
            hello.header.nonce,
            config_.keys().serverPublicKey,
            config_.keys().privateKey
        );

        if (!sealed || *sealed != kHelloSealedBody) {
            release(*ctx);
            Log::error("Hello encryption failed");
            return;
        }

        (*ctx)->setPacketSize(kHelloPacketSize);
        (*ctx)->setAddress(config_.server());

        // The context is consumed by sendUdp, even on failure.
        if (auto ec = sendUdp(*ctx)) {
            Log::warn("Hello send failed: {}", ec.message());
            return;
        }

        session_.noteHelloSent(monoNow());
        Log::info("Hello sent ({} bytes)", kHelloPacketSize);
    }

    Engine::ErrorAction Engine::onUdpError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (isRecoverable(ec)) {
            Log::debug("udp {} error: {}", Net::Context::toString(kind), ec.message());
            return ErrorAction::Continue;
        }
        Log::error("udp {} failed: {}, stopping client", Net::Context::toString(kind), ec.message());
        return ErrorAction::Stop;
    }

    Engine::ErrorAction Engine::onTunError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (isRecoverable(ec)) {
            Log::debug("tun {} error: {}", Net::Context::toString(kind), ec.message());
            return ErrorAction::Continue;
        }
        Log::error("tun {} failed: {}, stopping client", Net::Context::toString(kind), ec.message());
        return ErrorAction::Stop;
    }

    void Engine::onTick() noexcept {
        const auto now = monoNow();
        const auto action = session_.tick(now, wallNow());

        if (session_.isEnded()) {
            Log::error("session ended: {}", Session::toString(session_.error()));
            stop();
            return;
        }

        switch (action) {
            case ClientSession::Action::ResendHello:
            case ClientSession::Action::NewHandshake:
                sendHello();
                break;
            case ClientSession::Action::SendKeepAlive:
                Log::debug("keep-alive due (not implemented yet)");
                break;
            case ClientSession::Action::None:
                break;
        }
    }
} // namespace Burrow::Client