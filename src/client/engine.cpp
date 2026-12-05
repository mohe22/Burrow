#include <burrow/client/engine.hpp>
#include <burrow/core/log.hpp>

#include <burrow/protocol/packet-type.hpp>
#include <burrow/protocol/hello.hpp>
#include <burrow/crypto/crypto.hpp>


namespace Burrow::Client {

    namespace {
        std::error_code lastError() noexcept {
            return {errno, std::system_category()};
        }
       bool isRecoverable(std::error_code ec) noexcept {
            switch (ec.value()) {
                case EAGAIN:        // buffer full or no data yet, try again later
                case EINTR:         // interrupted by a signal, nothing broken
                case ENOBUFS:       // kernel out of buffer space for now
                case ENOMEM:        // temporary memory pressure
                case ECONNREFUSED:  // server not listening yet, keep retrying the Hello
                case EHOSTUNREACH:  // server's host can't be reached right now
                case ENETUNREACH:   // route to the server is down right now
                case EMSGSIZE:      // one packet too big, drop it
                case ECANCELED:     // request was cancelled, e.g. during shutdown
                    return true;
                default:            // fd or device is broken, retrying won't help
                    return false;
            }
        }
    }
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

      

        auto r = engine->initEventLoop();
        if (!r)
            return fail(r.error());
        return engine;
    }

    Result<void> Engine::run() noexcept {
        Log::info("Starting client");

        Log::info("Sending Hello");
        sendHello();

        Log::info("Starting event loop");
        auto result = EventLoop::run();

        if (!result) 
            Log::error("event loop failed: {}", result.error().message());

        return {};
    }
    

    Engine::Engine(const Config::Client& config, Net::Interface tun, Net::UdpSocket udp)
        : config_{config},tun_{std::move(tun)},udp_{std::move(udp)} {}


    Result<Engine::Action> Engine::onUdpPacket(Net::Context* context, std::size_t length) noexcept {
        const auto& addr = context->address();
        const auto buffer = context->payload();
        const auto type = static_cast<Protocol::PacketType>(buffer.data()[0]);
        switch (type){
            case Protocol::PacketType::Data:
                Log::info("data");
                break;
            case Protocol::PacketType::Hello:
                Log::info("should not get this as client");
                break;
            case Protocol::PacketType::Reply:
                Log::info("got reply");
                break;
            case Protocol::PacketType::Error:   
                Log::info("got error from server");
                break;
            default:
                break;
        }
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
        const auto wall = wallNow();

        
    }

    void Engine::sendHello() noexcept {
        using Hello = Protocol::Hello<Crypto::BoxNonce>;

        // Once acquired, the context must be released on every failure path.
        auto ctx = acquire();
        if (!ctx) {
            Log::warn("no context available for Hello: {}", ctx.error().message());
            return;
        }

        auto keys = Crypto::generateEphemeralKeyPair();
        if (!keys) {
            release(*ctx);
            Log::error("ephemeral keypair generation failed: {}", keys.error().message());
            return;
        }

        Hello hello{};

        hello.header.clientPublicKey = config_.keys().publicKey;
        Crypto::addRandomBytes(
            hello.header.nonce.data(),
            hello.header.nonce.size()
        );

        hello.timestamp = wallNowMs();
        hello.supportedCiphers =
            Protocol::CipherSuite::XChaCha20Poly1305 |
            Protocol::CipherSuite::AEGIS256;

        hello.ephemeralPublicKey = keys->e_pk;

        // Serialize the plaintext Hello.
        auto written = hello.serialize((*ctx)->buffer());
        if (!written) {
            release(*ctx);
            Log::error("Hello serialization failed: {}", written.error().message());
            return;
        }

        constexpr auto HEADER_SIZE = Hello::HEADER_SIZE;
        constexpr auto BODY_SIZE = Hello::BODY_SIZE;
        constexpr auto EXPECTED_ENCRYPTED_SIZE = BODY_SIZE + Crypto::BOX_MAC_LEN;
        constexpr auto EXPECTED_PACKET_SIZE = HEADER_SIZE + EXPECTED_ENCRYPTED_SIZE;

        if (*written != HEADER_SIZE + BODY_SIZE) {
            release(*ctx);
            Log::error(
                "unexpected serialized Hello size: expected {}, got {}",
                HEADER_SIZE + BODY_SIZE,
                *written
            );
            return;
        }

        // Encrypt only the body. The header remains plaintext.
        auto body = (*ctx)->buffer().subspan(
            HEADER_SIZE,
            EXPECTED_ENCRYPTED_SIZE
        );

        auto encrypted = Crypto::cryptoBoxEasyInPlace(
            body,
            BODY_SIZE,
            hello.header.nonce,
            config_.keys().serverPublicKey,
            config_.keys().privateKey
        );

        if (!encrypted) {
            release(*ctx);
            Log::error("Hello encryption failed: {}", encrypted.error().message());
            return;
        }

        if (*encrypted != EXPECTED_ENCRYPTED_SIZE) {
            release(*ctx);
            Log::error(
                "unexpected encrypted Hello size: expected {}, got {}",
                EXPECTED_ENCRYPTED_SIZE,
                *encrypted
            );
            return;
        }

        (*ctx)->setPacketSize(HEADER_SIZE + *encrypted);
        (*ctx)->setAddress(config_.server());

        if (auto ec = sendUdp(*ctx)) {
            Log::warn("Hello send failed: {}", ec.message());
            return;
        }

        Log::info("Hello sent ({} bytes)", EXPECTED_PACKET_SIZE);

        // Keep keys->e_sk for the subsequent handshake.
    }



}

