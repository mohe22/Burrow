#include <burrow/server/engine.hpp>

#include <burrow/core/constants.hpp>
#include <burrow/core/log.hpp>
#include <burrow/core/defer.hpp>
#include <burrow/crypto/crypto.hpp>
#include <burrow/protocol/hello.hpp>
#include <burrow/protocol/reply.hpp>
#include <burrow/protocol/data.hpp>
#include <burrow/net/ipv4.hpp>
#include <burrow/core/error-policy.hpp> 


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
            return fail(Protocol::Error::BadSize);

        const auto type = Protocol::packetTypeFrom(packet.front());
        if (!type) 
            return fail(Protocol::Error::WrongType);
        
        switch (*type) {
            case Protocol::PacketType::Hello:return handleHello(ctx);
            case Protocol::PacketType::Data: return handleData(ctx);
            case Protocol::PacketType::Error:return Action::Drop;   // TODO
            case Protocol::PacketType::Reply:return fail(Protocol::Error::WrongType);   // only the server sends these
        }
        return Action::Drop;
    }
    Result<Engine::Action> Engine::onTunPacket(Net::Context* ctx, std::size_t size) noexcept {
        // The read left kDataHeaderSize bytes free in front and tag room behind.
        // Check before the subspan below: an out-of-range subspan is undefined behavior.
        if (size == 0)
            return fail(Net::Error::InvalidPacketSize);
        if (size > kMaxMtu)
            return fail(Net::Error::PacketTooLarge);

        const ByteSpan storage = ctx->buffer();
        
        const auto ipv4 = Net::parse(storage.subspan(kDataHeaderSize, size)); 
        if (!ipv4)
            return fail(ipv4.error());

        // The destination address decides which client gets this packet.
        // Multicast, broadcast and unknown hosts all end here.
        ServerSession* session = sessions_.findByTunnelIp(ipv4->destination);
        if (!session)
            return fail(Net::Error::UnknownDestination);

        
        const auto counter = session->nextCounter();
        if (!counter)
            return fail(counter.error());

        const Protocol::Data data{
            .sessionId = session->id(),
            .counter = *counter,
        };

        const auto header = data.serialize(storage);
        if (!header)
            return fail(header.error());

       
        const auto sealed = session->sealPacket(*counter, storage.subspan(*header), size, storage.first(*header));
        if (!sealed)
            return fail(sealed.error());

        ctx->setPacketSize(*header + *sealed);
        ctx->setAddress(session->peerAddress());
        return Action::SendUdp;
    }
            
        
        Result<Engine::Action> Engine::handleData(Net::Context* ctx) noexcept {
            const ByteSpan packet = ctx->payload();

            //  Before decrypt: no crypto spent nothing changes 
            if (packet.size() < kMinDataPacketSize)         
                return fail(Protocol::Error::BadSize);

            const ByteSpan header = packet.first(kDataHeaderSize);
            const auto data = Protocol::Data::deserialize(header);  
            if (!data)
                return fail(data.error());

            ServerSession* session = sessions_.findById(data->sessionId);
            if (!session)
                return fail(Session::Error::WrongSessionId);

            const auto plain = session->openPacket(packet.subspan(kDataHeaderSize), header, data->counter, monoNow());
            if (!plain)
                return fail(plain.error());


            // follow the client if its address changed (NAT rebinding).
            // it safe here because the tag was verified.
            if (ctx->address() != session->peerAddress())
                session->setPeerAddress(ctx->address());
            // am not sure if 0 mean keepalive will do it later.
            if (*plain == 0)
                return Action::Drop;

            if (*plain > kMaxMtu)
                return fail(Net::Error::PacketTooLarge);

            const auto ipv4 = Net::parse(packet.subspan(kDataHeaderSize, *plain));
            if (!ipv4)
                return fail(ipv4.error());

            // A client may only send from its own tunnel address.
            if (ipv4->source != session->tunnelIp())
                return fail(Net::Error::SpoofedIpAddress);

            // reject multicast destinations.
            if ((ipv4->destination & 0xF0000000u) == 0xE0000000u)
                return fail(Net::Error::InvalidAddress);

            ctx->setPacketSize(*plain);
            return Action::WriteTun;
    }



    Result<Engine::Action> Engine::handleHello(Net::Context* ctx) noexcept {
        const ByteSpan packet = ctx->payload();
        const Net::Address& from = ctx->address();
        const auto& timers = config_.timers();
        const MonoTime now = monoNow();
        const WallTime wall = wallNow();

     
        if (packet.size() != kHelloSealedSize) 
            return fail(Protocol::Error::BadSize);
            
            

        const auto header = Protocol::HelloBox::peek(packet);
        if (!header)
            return fail(header.error());

        ServerSession* session = sessions_.findByPublicKey(header->clientPublicKey);
        if (!session) 
            return fail(Session::Error::UnknownPeer);
        
  
        if (const auto verdict = session->checkBeforeDecrypt(wall); verdict != Session::Verdict::Accept) 
            return fail(Session::toError(verdict));
      

        const ByteSpan sealedBody = packet.subspan(Protocol::HelloBox::HEADER_SIZE);
        const auto opened = Crypto::cryptoBoxOpenEasyInPlaceAfterPrecomupted(sealedBody, header->nonce, session->boxKey());
        if (!opened) return fail(opened.error());

        

        if (*opened != Protocol::HelloBox::BODY_SIZE) return fail(Protocol::Error::BadSize);

        const auto hello = Protocol::HelloBox::deserialize(sealedBody.first(*opened));
        if (!hello) return fail(hello.error());

        if (const auto verdict = session->checkAfterDecrypt(hello->timestamp, timers.maxSkew, hello->ephemeralPublicKey);
            verdict != Session::Verdict::Accept) return fail(Session::toError(verdict));

        // Now the rate-limit moved here, so that replats and forgers can not drain the client budget.
        // later replace it with timer like now - LastHello >= cooldowntimer then rate limit.
        if (!session->allowHello(now)) 
            return fail(Session::Error::RateLimited);
            
        const auto cipher = pickCipher(hello->supportedCiphers);
        if (!cipher) return fail(Session::Error::UnsupportedCipher);


        auto ephemeral = Crypto::generateEphemeralKeyPair();
        if (!ephemeral) return fail(ephemeral.error());
        const Defer ephemeralGuard{[&]() noexcept {
            Crypto::clearBuffer(ephemeral->e_sk.data(), ephemeral->e_sk.size());
        }};

        auto keys = Crypto::deriveServerKeys(*cipher, *ephemeral, hello->ephemeralPublicKey);
        if (!keys) return fail(keys.error());

   
        const Defer keysGuard{[&]() noexcept { Crypto::clearKeys(*keys); }};


        Protocol::ReplyBox reply{};
        Crypto::addRandomBytes(reply.header.nonce.data(), reply.header.nonce.size());
        reply.serverEphemeralPublicKey = ephemeral->e_pk;
        reply.sessionId = session->id();
        reply.ip = session->tunnelIp();
        reply.prefix = 32;
        reply.timestamp = hello->timestamp;
        reply.chosenCipher = *cipher;

        const ByteSpan out = ctx->buffer();

        const auto written = reply.serialize(out);
       	if (!written) return fail(written.error());
         if (*written != Protocol::ReplyBox::WIRE_SIZE) return fail(Protocol::Error::BadSize);

        const auto sealed = Crypto::cryptoBoxEasyInPlaceAfterPrecomupted(
            out.subspan(Protocol::ReplyBox::HEADER_SIZE, kReplySealedBody),
            Protocol::ReplyBox::BODY_SIZE,reply.header.nonce,
            session->boxKey()
        );
        if (!sealed) return fail(sealed.error()); 
        if (*sealed != kReplySealedBody) return fail(Protocol::Error::BadSize);


        session->beginSession(from, hello->timestamp, std::move(*keys), *cipher, now);


        ctx->setPacketSize(kReplySealedSize);

        Log::info("hello accepted: session {} from {}, cipher {}",session->id(), from.toString(), Protocol::toString(*cipher));
        return Action::SendUdp;
    }

   
 

    Engine::ErrorAction Engine::onUdpError(const Net::Context& ctx, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (!isRecoverable(ec)) {
            Log::error("{} failed: [{}] {}, stopping engine", Net::Context::toString(kind), ec.category().name(), ec.message());
            return ErrorAction::Stop;
        }
        // For a receive, the context holds the sender's address.
        if (isNotable(ec))
            Log::warn("{} peer {}: [{}] {}", Net::Context::toString(kind), ctx.address().toString(), ec.category().name(), ec.message());
        else if (Log::enabledDebug())
            Log::debug("{} peer {} dropped: [{}] {}", Net::Context::toString(kind), ctx.address().toString(), ec.category().name(), ec.message());
        return ErrorAction::Continue;
    }
    
    Engine::ErrorAction Engine::onTunError(const Net::Context&, Net::Context::Kind kind, std::error_code ec) noexcept {
        if (!isRecoverable(ec)) {
            Log::error("{} failed: [{}] {}, stopping engine", Net::Context::toString(kind), ec.category().name(), ec.message());
            return ErrorAction::Stop;
        }
        Log::debug("{} dropped: [{}] {}", Net::Context::toString(kind), ec.category().name(), ec.message());
        return ErrorAction::Continue;
    }

    void Engine::onTick() noexcept {
        const auto now = monoNow();
        const auto wall = wallNow();

        sessions_.forEach([&](ServerSession& s) {
            (void)s.tick(now, wall);

            Log::trace("session [{}] | peer {} | state {} | reason: {} | sent {} B | received {} B | chiper {}",
                    s.id(),
                    s.peerAddress().toString(),
                    Session::toString(s.state()),
                    Session::toString(s.error()),
                    s.bytesSent(),
                    s.bytesReceived(),
                    Protocol::toString(s.cipher())
                );
        });
        // not sure if should be deleted.
        if (const auto removed = sessions_.removeExpired(wall); removed > 0)
            Log::trace("removed {} expired session(s)", removed);
    }

} // namespace Burrow::Server