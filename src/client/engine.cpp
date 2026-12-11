#include <burrow/client/engine.hpp>
#include <burrow/core/constants.hpp>
#include <burrow/core/defer.hpp>
#include <burrow/core/error-policy.hpp>     // new: isRecoverable, isNotable
#include <burrow/core/log.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/net/ipv4.hpp>
#include <burrow/protocol/data.hpp>
#include <burrow/protocol/hello.hpp>
#include <burrow/protocol/reply.hpp>

#include <arpa/inet.h>

#include <bit>

namespace Burrow::Client {

    namespace {

        // Ciphers this client is willing to use. The server picks one of them.
        constexpr Protocol::CipherSuite kOfferedCiphers = Protocol::CipherSuite::AEGIS256;

        constexpr std::size_t kHelloSealedBody = Protocol::HelloBox::BODY_SIZE + Crypto::BOX_MAC_LEN;
        constexpr std::size_t kHelloPacketSize = Protocol::HelloBox::HEADER_SIZE + kHelloSealedBody;

        constexpr std::size_t kReplySealedBody = Protocol::ReplyBox::BODY_SIZE + Crypto::BOX_MAC_LEN;
        constexpr std::size_t kReplySealedSize = Protocol::ReplyBox::HEADER_SIZE + kReplySealedBody;

        static_assert(kHelloPacketSize <= kBufferSize, "Hello must fit in one context buffer");
        static_assert(kReplySealedSize <= kBufferSize, "Reply must fit in one context buffer");

        // The server must answer with exactly ONE cipher, and one we offered.
        [[nodiscard]] bool isValidChoice(Protocol::CipherSuite chosen) noexcept {
            return std::has_single_bit(static_cast<std::uint8_t>(chosen)) && Protocol::isSupport(kOfferedCiphers, chosen);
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

        if (auto r = sendHello(); !r)
            Log::warn("Hello not sent: {}", r.error().message());

        auto result = EventLoop::run();
        if (!result)
            Log::error("event loop failed: {}", result.error().message());
        return result;
    }

    //  TUN -> UDP: encrypt in place
    //
    //  The loop reads the IP packet at buffer[ ..), so the header
    //  and the tag fit around it with no copy:
    //
    //    before  [ free 13 ][ IP packet (size) ][ free for tag ]
    //    after   [ header  ][ ciphertext       ][ tag          ]

    Result<Engine::Action> Engine::onTunPacket(Net::Context* ctx, std::size_t size) noexcept {
        if (!session_.isEstablished())
            return fail(Session::Error::NotEstablished);

        if (size == 0)
            return fail(Net::Error::InvalidPacketSize);
        if (size > kMaxMtu)
            return fail(Net::Error::PacketTooLarge);

        const ByteSpan buffer = ctx->buffer();

        // only well formed IPv4 packets that really come from OUR tunnel address.
        const auto ipv4 = Net::parse(buffer.subspan(kDataHeaderSize, size));
        if (!ipv4)
            return fail(ipv4.error());

        if (ipv4->source != session_.tunnelIp())
            return fail(Net::Error::SpoofedIpAddress);

        const auto counter = session_.nextCounter();
        if (!counter)
            return fail(counter.error());

        const Protocol::Data data{
            .sessionId = session_.id(),
            .counter = *counter,
        };

        const auto header = data.serialize(buffer);
        if (!header)
            return fail(header.error());

        // The header is authenticated (associated data), not encrypted.
        const auto sealed = session_.sealPacket(*counter, buffer.subspan(*header), size, buffer.first(*header));
        if (!sealed)
            return fail(sealed.error());

        ctx->setPacketSize(*header + *sealed);
        ctx->setAddress(config_.server());
        return Action::SendUdp;
    }


    Result<Engine::Action> Engine::onUdpPacket(Net::Context* ctx, std::size_t) noexcept {
        const ConstByteSpan packet = ctx->payload();
        if (packet.empty())
            return fail(Protocol::Error::BadSize);

        const auto type = Protocol::packetTypeFrom(packet.front());
        if (!type)
            return fail(Protocol::Error::WrongType);

        switch (*type) {
            case Protocol::PacketType::Reply:
                return handleReply(ctx);

            case Protocol::PacketType::Data:
                return handleData(ctx);

            case Protocol::PacketType::Error:
                return Action::Drop;    // TODO: act on error packets from the server

            case Protocol::PacketType::Hello:   // only clients send these
                return fail(Protocol::Error::WrongType);
        }
        return Action::Drop;
    }

    void Engine::onUdpSendComplete(const Net::Context&, std::size_t sent) noexcept {
        Log::trace("udp sent {} bytes", sent);
    }

    //  UDP -> TUN: validate, decrypt in place, hand to the tunnel
    //
    //  Before decrypt   size, state, header, session id (no crypto spent)
    //  Decrypt          tag + replay window (BaseSession::openPacket)
    //  After decrypt    valid IPv4, addressed to us

    Result<Engine::Action> Engine::handleData(Net::Context* ctx) noexcept {
        const ByteSpan packet = ctx->payload();

        // Before decrypt: no crypto spent, nothing changes.
        if (packet.size() < kMinDataPacketSize)          
            return fail(Protocol::Error::BadSize);

        if (!session_.isEstablished())
            return fail(Session::Error::NotEstablished);

        const ByteSpan header = packet.first(kDataHeaderSize);
        const auto data = Protocol::Data::deserialize(header);   
        if (!data)
            return fail(data.error());

        if (data->sessionId != session_.id())
            return fail(Session::Error::WrongSessionId);

        const auto plain = session_.openPacket(packet.subspan(kDataHeaderSize), header, data->counter, monoNow());
        if (!plain)
            return fail(plain.error());

        if (*plain == 0)
            return Action::Drop;

        if (*plain > kMaxMtu)
            return fail(Net::Error::PacketTooLarge);

        const auto ipv4 = Net::parse(packet.subspan(kDataHeaderSize, *plain));
        if (!ipv4)
            return fail(ipv4.error());

        if (ipv4->destination != session_.tunnelIp())
            return fail(Net::Error::WrongDestinationAddress);

        // The event loop writes from buffer[kDataHeaderSize], so nothing is moved.
        ctx->setPacketSize(*plain);
        return Action::WriteTun;
    }

    //  Reply
    //
    //  Before decrypt   a handshake is running, right size and type
    //  Decrypt          proves the sender holds the SERVER's secret key
    //  After decrypt    echoes our latest Hello, skew, replay, cipher, assignment
    //  Key exchange     derive our session keys
    //  Commit           the only step that changes the session

    Result<Engine::Action> Engine::handleReply(Net::Context* ctx) noexcept {
        const ByteSpan packet = ctx->payload();
        if (!session_.handshakeInFlight())
            return fail(Session::Error::NoHandshake);

        if (packet.size() != kReplySealedSize)
            return fail(Protocol::Error::BadSize);

        const auto header = Protocol::ReplyBox::peek(packet);
        if (!header)
            return fail(header.error());

        const ByteSpan sealedBody = packet.subspan(Protocol::ReplyBox::HEADER_SIZE);

        const auto opened = Crypto::cryptoBoxOpenEasyInPlace(
            sealedBody, header->nonce, config_.keys().serverPublicKey, config_.keys().privateKey);
        if (!opened)
            return fail(opened.error());


        if (*opened != Protocol::ReplyBox::BODY_SIZE)
            return fail(Protocol::Error::BadSize);

        const auto reply = Protocol::ReplyBox::deserialize(sealedBody.first(*opened));
        if (!reply)
            return fail(reply.error());

        // The server echoes the timestamp of the Hello it answers.
        if (!session_.isEchoOfLastHello(reply->timestamp))
            return fail(Session::Error::ReplyMismatch);

        if (const auto verdict = session_.checkAfterDecrypt(reply->timestamp, config_.timers().maxSkew, reply->serverEphemeralPublicKey);
         verdict != Session::Verdict::Accept)
            return fail(Session::toError(verdict));

        if (!isValidChoice(reply->chosenCipher))
            return fail(Session::Error::UnsupportedCipher);

        if (reply->sessionId == 0 || reply->ip == 0 || reply->prefix == 0 || reply->prefix > 32)
            return fail(Session::Error::InvalidAssignment);

        auto keys = Crypto::deriveClientKeys(reply->chosenCipher, session_.ephemeral(), reply->serverEphemeralPublicKey);
        if (!keys)
            return fail(keys.error());

        const Defer keysGuard{[&]() noexcept { Crypto::clearKeys(*keys); }};

        session_.completeHandshake(
            config_.server(),
            reply->timestamp,
            {reply->sessionId, reply->ip, reply->prefix},
            std::move(*keys),
            reply->chosenCipher,
            monoNow());

        Log::info("handshake complete: session {}, cipher {}, tunnel prefix /{}",
                  session_.id(), Protocol::toString(reply->chosenCipher), session_.prefix());

        // The tunnel is useless without its address, so this failure is fatal.
        if (const auto ec = applyTunnelAddress())
            return fail(ec);

        return Action::Drop;   // nothing to send back
    }

    std::error_code Engine::applyTunnelAddress() noexcept {
        const std::uint32_t ip = session_.tunnelIp();
        if (ip == configuredIp_)
            return {};

        in_addr addr{};
        addr.s_addr = htonl(ip);

        char text[INET_ADDRSTRLEN]{};
        if (!inet_ntop(AF_INET, &addr, text, sizeof(text)))
            return Net::Error::ConvertFailed;

        const auto mtu = static_cast<std::uint32_t>(config_.interface().mtu);  
        if (const auto ec = tun_.configure(mtu, text, session_.prefix()))
            return ec;

        configuredIp_ = ip;
        Log::info("{} is up with {}/{} (mtu {})", tun_.name(), text, session_.prefix(), mtu);
        return {};
    }

  
    Result<TimestampMs> Engine::buildHello(Net::Context& ctx) noexcept {
        
        Protocol::HelloBox hello{};
        hello.header.clientPublicKey = config_.keys().publicKey;
        Crypto::addRandomBytes(hello.header.nonce.data(), hello.header.nonce.size());
        hello.timestamp = wallNowMs();  
        hello.supportedCiphers = kOfferedCiphers;
        hello.ephemeralPublicKey = session_.ephemeral().e_pk;

        const ByteSpan out = ctx.buffer();

        const auto written = hello.serialize(out);
        if (!written)
            return fail(written.error());
        if (*written != Protocol::HelloBox::WIRE_SIZE)
            return fail(Protocol::Error::BadSize);

        const auto sealed = Crypto::cryptoBoxEasyInPlace(
            out.subspan(Protocol::HelloBox::HEADER_SIZE, kHelloSealedBody),
            Protocol::HelloBox::BODY_SIZE,
            hello.header.nonce,
            config_.keys().serverPublicKey,
            config_.keys().privateKey
        );
        if (!sealed)
            return fail(sealed.error());
        if (*sealed != kHelloSealedBody)
            return fail(Protocol::Error::BadSize);

        ctx.setPacketSize(kHelloPacketSize);
        ctx.setAddress(config_.server());
        return hello.timestamp;
    }

    Result<void> Engine::sendHello() noexcept {
        // A retry reuses the same ephemeral key pair; a new attempt gets a new one.
        if (!session_.handshakeInFlight()) {
            auto eph = Crypto::generateEphemeralKeyPair();
            if (!eph)
                return fail(eph.error());
            const Defer wipe{[&]() noexcept { Crypto::clearBuffer(eph->e_sk.data(), eph->e_sk.size()); }};
            session_.beginHandshake(*eph, monoNow());
        }

        auto ctx = acquire();
        if (!ctx)
            return fail(ctx.error());

        const auto timestamp = buildHello(**ctx);
        if (!timestamp) {
            release(*ctx);
            return fail(timestamp.error());
        }

        // if Send UDP success then the EventLoop will realse
        // if faild we should relase it.
        if (const auto ec = sendUdp(*ctx)){
            release(*ctx);
            return fail(ec);
        }
    
        session_.noteHelloSent(monoNow(), *timestamp);
        Log::info("Hello sent ({} bytes)", kHelloPacketSize);
        return {};
    }

    Engine::ErrorAction Engine::onUdpError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (!isRecoverable(ec)) {
            Log::error("{} failed: [{}] {}, stopping client", Net::Context::toString(kind), ec.category().name(), ec.message());
            return ErrorAction::Stop;
        }
        if (isNotable(ec))
            Log::warn("{} dropped: [{}] {}", Net::Context::toString(kind), ec.category().name(), ec.message());
        else
            Log::debug("{} dropped: [{}] {}", Net::Context::toString(kind), ec.category().name(), ec.message());
        return ErrorAction::Continue;
    }

    Engine::ErrorAction Engine::onTunError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (!isRecoverable(ec)) {
            Log::error("{} failed: [{}] {}, stopping client", Net::Context::toString(kind), ec.category().name(), ec.message());
            return ErrorAction::Stop;
        }
        Log::debug("{} dropped: [{}] {}", Net::Context::toString(kind), ec.category().name(), ec.message());
        return ErrorAction::Continue;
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
                if (auto r = sendHello(); !r)
                    Log::warn("Hello not sent: {}", r.error().message());
                break;
            case ClientSession::Action::SendKeepAlive:
                Log::debug("keep-alive due (not implemented yet)");
                break;
            case ClientSession::Action::None:
                break;
        }
    }

} // namespace Burrow::Client