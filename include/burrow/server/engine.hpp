#pragma once

#include <burrow/config/config.hpp>
#include <burrow/core/result.hpp>
#include <burrow/net/event-loop.hpp>
#include <burrow/net/udp-socket.hpp>
#include <burrow/net/Interface.hpp>
#include <burrow/server/session-manager.hpp>

namespace Burrow::Server {

    class Engine : private Net::EventLoop {
    public:
        // Creates the TUN device and UDP socket, then loads peers. Never throws.
        [[nodiscard]] static Result<std::unique_ptr<Engine>> create(const Config::Server& config) noexcept;

        ~Engine() override = default; 

        Engine(const Engine&) = delete;
        Engine& operator=(const Engine&) = delete;
        Engine(Engine&&) = delete;
        Engine& operator=(Engine&&) = delete;
        
        using Net::EventLoop::run;
        using Net::EventLoop::stop;


    private:
        Engine(const Config::Server& config, Net::Interface tun, Net::UdpSocket udp);

        Result<Action> onUdpPacket(Net::Context* ctx, std::size_t size) noexcept override;
        Result<Action> onTunPacket(Net::Context* ctx, std::size_t size) noexcept override;
        ErrorAction onUdpError(const Net::Context& ctx, Net::Context::Kind kind, std::error_code ec) noexcept override;
        ErrorAction onTunError(const Net::Context& ctx, Net::Context::Kind kind, std::error_code ec) noexcept override;
        
        void onTick() noexcept override;

        int udpFd() noexcept override { return udp_.fd(); }
        int tunFd() noexcept override { return tun_.fd(); }

        Result<Engine::Action> handleHello(Net::Context* ctx) noexcept;
        Result<Action> handleData(Net::Context* ctx) noexcept;
        const Config::Server& config_;
        Net::Interface tun_;
        Net::UdpSocket udp_;
        SessionManager sessions_;
     
    };

}