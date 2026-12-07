#include <burrow/net/event-loop.hpp>
#include <burrow/core/log.hpp>
#include <burrow/protocol/data.hpp>

namespace Burrow::Net {
    Result<void> EventLoop::initEventLoop() noexcept{
        if (ring_.valid())
            return fail(std::make_error_code(std::errc::operation_in_progress));
        auto io = IoUring::create(kRingEntries, 0);
        if (!io)
            return fail(io.error());
        ring_ = std::move(*io);
        return {};
    }

    Result<void> EventLoop::run() noexcept {
        if (!ring_.valid())
            return fail(std::make_error_code(std::errc::operation_in_progress));
        

        if (auto ec = armInitial())
            return fail(ec);

        while (!stopped_.load(std::memory_order_relaxed)) {
            auto result = ring_.wait([this](void* data, int res) noexcept {
                if (stopped_.load(std::memory_order_relaxed))
                    return;
                auto* ctx = static_cast<Context*>(data);
                if (!ctx)
                    return;

                const auto kind = ctx->kind();

                switch (kind) {
                    case Context::Kind::Recv:
                    case Context::Kind::Read: {
                        if (res < 0) {
                            if (reportError(*ctx, kind, fromRes(res)))
                                rearmAndSubmit(ctx, kind, kind);
                            else
                                release(ctx);
                            return;
                        }
                        const auto size = static_cast<size_t>(res);
                        ctx->setPacketSize(size);

                        auto action = (kind == Context::Kind::Recv) ? onUdpPacket(ctx, size) : onTunPacket(ctx, size);
                        if (!action) {
                            if (reportError(*ctx, kind, action.error()))
                                rearmAndSubmit(ctx, kind, kind);
                            else
                                release(ctx);
                            return;
                        }

                        switch (*action) {
                            case Action::Drop:rearmAndSubmit(ctx, kind, kind);   break;
                            case Action::SendUdp:rearmAndSubmit(ctx, kind, Context::Kind::Send);  break;
                            case Action::WriteTun:rearmAndSubmit(ctx, kind, Context::Kind::Write); break;
                        }
                        return;
                    }

                    case Context::Kind::Send:
                    case Context::Kind::Write: {
                        if (res < 0) {
                            reportError(*ctx, kind, fromRes(res));
                        } else {
                            const auto size = static_cast<size_t>(res);
                            if (kind == Context::Kind::Send)
                                onUdpSendComplete(*ctx, size);
                            else
                                onTunSendComplete(*ctx, size);
                        }
                        release(ctx);
                        return;
                    }

                    case Context::Kind::Timer:
                        if (res < 0 && res != -ETIME)
                            Log::error("timer failed: {}", fromRes(res).message());
                        else
                            onTick();
                        rearmAndSubmit(ctx, Context::Kind::Timer, Context::Kind::Timer);
                        return;
                }
            });
            if (!result)
                return fail(result.error());
        }
        return {};
    }

    void EventLoop::stop() noexcept {
        stopped_.store(true, std::memory_order_relaxed);
    }

    Result<Context*> EventLoop::acquire() noexcept {
        if (!ring_.valid())
            return fail(std::make_error_code(std::errc::bad_file_descriptor));
        return pool_.acquire();
    }

    std::error_code EventLoop::release(Context* ctx) noexcept {
        if (!ctx)
            return std::make_error_code(std::errc::invalid_argument);
        return pool_.release(ctx);
    }
     std::error_code EventLoop::sendUdp(Context* ctx) noexcept {
        return ring_.queueSendMsg(udpFd(), ctx->makeSendMsg(), ctx);
    }

    std::error_code EventLoop::writeTun(Context* ctx) noexcept {
        const auto packet = ctx->makeTunWrite();
        return ring_.queueWrite(tunFd(), packet.data(), packet.size(), ctx);
    }
    EventLoop::ErrorAction EventLoop::onUdpError(const Context&, Context::Kind kind, std::error_code ec) noexcept {
        Log::debug("{} error: {}", Context::toString(kind), ec.message());
        return ErrorAction::Continue;
    }

    EventLoop::ErrorAction EventLoop::onTunError(const Context&, Context::Kind kind, std::error_code ec) noexcept {
        Log::debug("{} error: {}", Context::toString(kind), ec.message());
        return ErrorAction::Continue;
    }

    bool EventLoop::reportError(const Context& ctx, Context::Kind kind, std::error_code ec) noexcept {
        const bool udp = (kind == Context::Kind::Recv || kind == Context::Kind::Send);
        const auto decision = udp ? onUdpError(ctx, kind, ec) : onTunError(ctx, kind, ec);
        if (decision == ErrorAction::Stop) {
            Log::error("{} error: {}; stopping", Context::toString(kind), ec.message());
            stop();
            return false;
        }
        return true;
    }

    std::error_code EventLoop::armKind(Context* ctx, Context::Kind kind, __kernel_timespec* timeout) noexcept {
        if (!ctx)
            return std::make_error_code(std::errc::invalid_argument);
        if (!ring_.valid())
            return std::make_error_code(std::errc::bad_file_descriptor);

        switch (kind) {
            case Context::Kind::Read: {
                // Bytes are placed after `Protocol::Data::BODY_SIZE` this allow
                // the onTunPacket function to write the header to the same buffer
                // and send it right away without additional buffer or move.
                const auto buffer = ctx->makeTunRead(Protocol::Data::BODY_SIZE);
                return ring_.queueRead(tunFd(), buffer.data(), buffer.size(), ctx);
            }
            case Context::Kind::Send:
                return ring_.queueSendMsg(udpFd(), ctx->makeSendMsg(), ctx);
            case Context::Kind::Write: {
                const auto packet = ctx->makeTunWrite();
                return ring_.queueWrite(tunFd(), packet.data(), packet.size(), ctx);
            }
            case Context::Kind::Recv:
                return ring_.queueRecvMsg(udpFd(), ctx->makeRecvMsg(), ctx);
            case Context::Kind::Timer:
                if (!timeout)
                    return std::make_error_code(std::errc::invalid_argument);
                ctx->makeTimeout();
                return ring_.queueTimeout(timeout, ctx);
        }
        return std::make_error_code(std::errc::invalid_argument);
    }

    bool EventLoop::rearmAndSubmit(Context* currentCtx, Context::Kind input, Context::Kind target) noexcept {
        if (!currentCtx)
            return false;

        if (target == input) {
            if (auto ec = armKind(currentCtx, input, &tick_)) {
                Log::critical("cannot rearm {}: {}; stopping", Context::toString(input), ec.message());
                release(currentCtx);
                stop();
                return false;
            }
            return true;
        }

        bool rearmed = false;
        if (auto next = acquire()) {
            // note arm return std::error_code so in error return true, success return false.
            if (auto ec = armKind(*next, input, &tick_); !ec)
                rearmed = true;
            else {
                Log::error("failed to arm {} on new context: {}", Context::toString(input), ec.message());
                release(*next);
            }
        } else {
            Log::debug("pool exhausted, dropping {} packet", Context::toString(input));
        }
        // fallback: if faild to acquire a new context or arm faild then use current context to rearm input.
        if (!rearmed) {
            if (auto ec = armKind(currentCtx, input, &tick_)) {
                Log::critical("cannot rearm {}: {}; stopping", Context::toString(input), ec.message());
                stop();
                release(currentCtx);
            }
            return false;
        }

        if (auto ec = armKind(currentCtx, target, &tick_)) {
            Log::warn("failed to queue {}: {}", Context::toString(target), ec.message());
            release(currentCtx);
            return false;
        }
        return true;
    }


    std::error_code EventLoop::armInitial() noexcept {
        struct Plan { Context::Kind kind; unsigned count; };
        for (const auto [kind, count] : {
            Plan{Context::Kind::Recv, kRecvDepth},
            Plan{Context::Kind::Read, kTunReadDepth},
            Plan{Context::Kind::Timer, 1}
        }) {
            for (unsigned i = 0; i < count; ++i) {
                auto ctx = acquire();
                if (!ctx) {
                    Log::critical("no context to arm {}: {}", Context::toString(kind), ctx.error().message());
                    return ctx.error();
                }
                if (auto ec = armKind(*ctx, kind, &tick_)) {
                    Log::critical("failed to arm {}: {}", Context::toString(kind), ec.message());
                    release(*ctx);
                    return ec;
                }
            }
        }
        return {};
    }

} // namespace Burrow::Net