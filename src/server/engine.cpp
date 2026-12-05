#include <burrow/server/engine.hpp>
#include <burrow/core/log.hpp>

#include <burrow/protocol/hello.hpp>


namespace Burrow::Server {

    namespace {
        std::error_code lastError() noexcept {
            return {errno, std::system_category()};
        }
        // True if the error is temporary or affects only one packet, so the loop can keep going.
        inline bool isRecoverable(std::error_code ec) noexcept {
            if (ec.category() != std::system_category() && ec.category() != std::generic_category())
                return false;
            switch (ec.value()) {
                case EAGAIN: // buffer full or no data yet, try again later
                case EINTR: // interrupted by a signal, nothing broken
                case ENOBUFS: // kernel out of buffer space for now
                case ENOMEM: // temporary memory pressure
                case ECONNREFUSED:  // peer not listening
                case EHOSTUNREACH:  // peer's host can't be reached right now
                case ENETUNREACH:   // route to peer is down right now
                case EMSGSIZE:      // one packet too big, drop it
                case ECANCELED:     // request was cancelled, e.g. during shutdown
                    return true;
                default:            // fd or device is broken, retrying won't help
                    return false;
            }
        }
    }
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

        auto r = engine->initEventLoop();
        if (!r)
            return fail(r.error());

        if (auto loaded = engine->sessions_.loadPeers(config.peersFile(), iface); !loaded)
            return fail(loaded.error());

        Log::info("engine ready: {} on {}, {} peer(s)", engine->tun_.name(), iface.address, engine->sessions_.size());
        return engine;
    }

   

    Engine::Engine(const Config::Server& config, Net::Interface tun, Net::UdpSocket udp)
        : config_{config},tun_{std::move(tun)},udp_{std::move(udp)},
          sessions_{static_cast<std::size_t>(config.limits().maxClients)} {}


    Result<Engine::Action> Engine::onUdpPacket(Net::Context* context, std::size_t length) noexcept {
        const auto& addr = context->address();
        const auto buffer = context->payload();
        const auto type = static_cast<Protocol::PacketType>(buffer.data()[0]);
        switch (type){
            case Protocol::PacketType::Data:
                Log::info("data");
                break;
            case Protocol::PacketType::Hello:
                return handleHello(context);
                
            case Protocol::PacketType::Reply:
                Log::info("reply i should not get it");
                break;
            case Protocol::PacketType::Error:   
                Log::info("got error from client");
                break;
            default:
                break;
        }
        return Action::Drop;
    }
    

    Result<Engine::Action> Engine::handleHello(Net::Context* ctx) noexcept {
        using Hello = Protocol::HelloBox;
        constexpr auto SEALED_SIZE = Hello::BODY_SIZE + Crypto::BOX_MAC_LEN;

        const auto& timers = config_.timers();
        const auto now = monoNow();
        const auto buffer = ctx->payload();


        auto header = Hello::peek(buffer);  
        if (!header)
            return Action::Drop;

        auto* session = sessions_.findByPublicKey(header->clientPublicKey);  
        if (!session)
            return Action::Drop;

        if (auto v = session->checkBeforeDecrypt(wallNow(), timers.helloCooldown); v != HelloVerdict::Accept) {
            Log::debug("hello dropped: session {}: {}", session->id(), toString(v));
            return Action::Drop;
        }

        auto ciphertext = buffer.subspan(Hello::HEADER_SIZE, SEALED_SIZE);
        auto decrypted = Crypto::cryptoBoxOpenEasyInPlace(ciphertext, header->nonce, header->clientPublicKey, config_.keys().privateKey);
        if (!decrypted || *decrypted != Hello::BODY_SIZE)
            return Action::Drop;

        auto hello = Hello::deserialize(ConstByteSpan{ciphertext.data(), *decrypted});
        if (!hello) {
            Log::warn("hello dropped: bad body from session {}: {}", session->id(), hello.error().message());
            return Action::Drop;
        }

        if (auto v = session->checkAfterDecrypt(hello->timestamp, timers.maxSkew); v != HelloVerdict::Accept) {
            Log::warn("hello dropped: session {}: {}", session->id(), toString(v));
            return Action::Drop;
        }

        const auto& epk = hello->ephemeralPublicKey;
        if (std::all_of(epk.begin(), epk.end(), [](auto b) { return b == 0; })) {
            Log::warn("hello dropped: session {} sent an all-zero ephemeral key", session->id());
            return Action::Drop;
        }
        Log::info("hello accepted: session {}", session->id());
        // Select the client's preferred cipher.
        const auto cipher = hello->preferredCipher();
        // Verify that the client actually offered a supported cipher.
        if (!Protocol::isSupport(hello->supportedCiphers, cipher)) {
            Log::warn("hello dropped: session {} offered no supported cipher", session->id());
            session->fail(Session::Error::AuthFailed,monoNow());
            return Action::Drop;
        }

        auto eph = Crypto::generateEphemeralKeyPair();
        if (!eph){
            Log::warn("Faild to generate ephemeralKeys");
            session->fail(Session::Error::FaildToGenerateEphemeralKeys,monoNow());
            return Action::Drop;
        }
        
        // TODO: derive the session keys, write the Reply into ctx->buffer(),
        //       ctx->setPacketSize(...), then return Action::SendUdp.
        return Action::Drop;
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

        sessions_.forEach([&](ServerSession& s) { (void)s.tick(now, wall); });
            if (const auto removed = sessions_.removeExpired(wall); removed > 0)
                Log::info("removed {} expired session(s)", removed);
    }

}