#pragma once

#include <burrow/client/client-session.hpp>
#include <burrow/config/config.hpp>
#include <burrow/core/result.hpp>
#include <burrow/net/event-loop.hpp>
#include <burrow/net/Interface.hpp>
#include <burrow/net/udp-socket.hpp>

#include <memory>

namespace Burrow::Client {

    class Engine : private Net::EventLoop {
    public:
        [[nodiscard]] static Result<std::unique_ptr<Engine>> create(const Config::Client& config) noexcept;

        ~Engine() = default;

        Engine(const Engine&) = delete;
        Engine& operator=(const Engine&) = delete;
        Engine(Engine&&) = delete;
        Engine& operator=(Engine&&) = delete;

        Result<void> run() noexcept;

        using Net::EventLoop::stop;

    private:
        Engine(const Config::Client& config, Net::Interface tun, Net::UdpSocket udp);

        // Event loop callbacks. Packet problems are returned as errors,
        // onUdpError / onTunError log them and decide: keep going or stop.
        Result<Action> onUdpPacket(Net::Context* ctx, std::size_t size) noexcept override;
        Result<Action> onTunPacket(Net::Context* ctx, std::size_t size) noexcept override;
        ErrorAction onUdpError(const Net::Context& ctx, Net::Context::Kind kind, std::error_code ec) noexcept override;
        ErrorAction onTunError(const Net::Context& ctx, Net::Context::Kind kind, std::error_code ec) noexcept override;
        void onUdpSendComplete(const Net::Context&, std::size_t) noexcept override;

        void onTick() noexcept override;

        int udpFd() noexcept override { return udp_.fd(); }
        int tunFd() noexcept override { return tun_.fd(); }

        // Handshake
        [[nodiscard]] Result<void> sendHello() noexcept;
        [[nodiscard]] Result<TimestampMs> buildHello(Net::Context& ctx) noexcept;
        [[nodiscard]] Result<Action> handleReply(Net::Context* ctx) noexcept;
        [[nodiscard]] std::error_code applyTunnelAddress() noexcept;

        // Data path (UDP -> TUN)
        [[nodiscard]] Result<Action> handleData(Net::Context* ctx) noexcept;

        const Config::Client& config_;
        Net::Interface tun_;
        Net::UdpSocket udp_;
        ClientSession session_;
        std::uint32_t configuredIp_{0};
    };

} // namespace Burrow::Client