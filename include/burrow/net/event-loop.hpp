#pragma once

#include <linux/time_types.h>

#include <atomic>
#include <system_error>

#include <burrow/net/context.hpp>
#include <burrow/net/io-uring.hpp>

namespace Burrow::Net {
    class EventLoop {
    public:
        enum class Action : std::uint8_t { Drop, SendUdp, WriteTun };
        // What to do after an error keep the loop running, or stop it.
        enum class ErrorAction : std::uint8_t { Continue, Stop };

        virtual ~EventLoop() = default;
        Result<void> run() noexcept;
        void stop() noexcept;

    protected:
        // Must be called before run().
        // Initializes the event loop so the client can queue initial packets
        // so Hello before run() starts submitting operations and waiting
        // for responses.
        Result<void> initEventLoop() noexcept;

        // ctx->payload() holds the packet. To answer, write the output into
        // ctx->buffer(), call setPacketSize(), and setAddress() for UDP,
        // then return SendUdp or WriteTun Never release ctx here
        // Returning an error calls onUdpError / onTunError.
        virtual Result<Action> onUdpPacket(Context*, size_t size) noexcept = 0;
        virtual Result<Action> onTunPacket(Context*, size_t size) noexcept = 0;

        // Called after the kernel accepted the packet. The loop releases ctx afterwards.
        virtual void onUdpSendComplete(const Context&, size_t ) noexcept {}
        virtual void onTunSendComplete(const Context&, size_t ) noexcept {}

        // Called when a UDP (Recv / Send) or TUN (Read / Write) operation fails,
        // or when onUdpPacket / onTunPacket returns an error.
        // `kind` says which operation failed. The return value decides:
        //   Continue -> the loop keeps going (inputs are re-armed, outputs released)
        //   Stop     -> the loop stops
        // Default: log and continue.
        virtual ErrorAction onUdpError(const Context&, Context::Kind kind, std::error_code ec) noexcept;
        virtual ErrorAction onTunError(const Context&, Context::Kind kind, std::error_code ec) noexcept;

        virtual void onTick()noexcept  = 0;

        virtual int udpFd() noexcept = 0;
        virtual int tunFd() noexcept = 0;

        Result<Context*> acquire() noexcept;
        std::error_code release(Context*) noexcept;
        
        // Sends ctx over UDP. ctx must come from acquire(), with the packet written
        // into ctx->buffer(), setPacketSize() and setAddress() called.
        // ctx is always consumed: the loop releases it after the send, or right away on error.
        std::error_code sendUdp(Context* ctx) noexcept;

        // Writes ctx to the TUN device. Same rules as sendUdp, without setAddress().
        std::error_code writeTun(Context* ctx) noexcept;
    private:
        PoolContext pool_;
        IoUring ring_;
        std::atomic_bool stopped_{false};
        __kernel_timespec tick_{.tv_sec = 1, .tv_nsec = 0};
        static constexpr unsigned kRecvDepth = 8;    // UDP receives that are always armed
        static constexpr unsigned kTunReadDepth = 8;    // TUN reads that are always armed
        static_assert(kRecvDepth + kTunReadDepth + 1 < kRingEntries);

        std::error_code armInitial() noexcept;
        bool rearmAndSubmit(Context* currentCtx, Context::Kind input, Context::Kind target) noexcept;
        std::error_code armKind(Context*, Context::Kind, __kernel_timespec* timeout = nullptr) noexcept;

        // Sends the error to onUdpError or onTunError based on `kind`.
        // Returns true to continue; on Stop it calls stop() and returns false.
        bool reportError(const Context&, Context::Kind kind, std::error_code ec) noexcept;
    };
} // namespace Burrow::Net