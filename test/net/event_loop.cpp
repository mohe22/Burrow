// EventLoop tests. No root needed: the "TUN" device is one end of an
// AF_UNIX datagram socketpair (keeps packet boundaries, like TUN), and the
// UDP side is a real UDP socket on 127.0.0.1.
//
// Each section runs the loop in its own thread, talks to it through the
// other ends of those sockets, then stops it.

#include "../test_util.hpp"

#include <burrow/core/log.hpp>
#include <burrow/net/event-loop.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

using namespace Burrow;
using namespace Burrow::Net;
using namespace std::chrono_literals;

namespace {

    template <typename Pred>
    bool waitFor(Pred pred, std::chrono::milliseconds timeout) {
        const auto end = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < end) {
            if (pred())
                return true;
            std::this_thread::sleep_for(5ms);
        }
        return pred();
    }

    int udpSocket() {
        const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        CHECK_MSG(fd >= 0, "socket() failed: " << std::strerror(errno));
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        CHECK_MSG(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0,
                "bind() failed: " << std::strerror(errno));
        return fd;
    }
    sockaddr_in localAddr(int fd) {
        sockaddr_in a{};
        socklen_t len = sizeof a;
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
        return a;
    }

    void sendTo(int fd, const sockaddr_in& to, std::string_view data) {
        ::sendto(fd, data.data(), data.size(), 0, reinterpret_cast<const sockaddr*>(&to), sizeof to);
    }

    // One datagram, or nullopt if nothing arrives within `timeout`.
    std::optional<std::string> recvFrom(int fd, std::chrono::milliseconds timeout = 1000ms) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        if (::poll(&p, 1, static_cast<int>(timeout.count())) <= 0)
            return std::nullopt;
        char buf[4096];
        const auto n = ::recv(fd, buf, sizeof buf, 0);
        if (n < 0)
            return std::nullopt;
        return std::string(buf, static_cast<std::size_t>(n));
    }

    class TestLoop final : public EventLoop {
    public:
        using Handler = std::function<Result<Action>(Context*, std::size_t)>;

        TestLoop(int udp, int tun) : udp_(udp), tun_(tun) {}

        // Set before start(): read from the loop thread.
        Handler udpHandler = [](Context*, std::size_t) -> Result<Action> { return Action::Drop; };
        Handler tunHandler = [](Context*, std::size_t) -> Result<Action> { return Action::Drop; };
        ErrorAction errorDecision = ErrorAction::Continue;

        // Written by the loop thread, read by the test.
        std::atomic<int> ticks{0};
        std::atomic<int> udpErrors{0};
        std::atomic<int> tunErrors{0};
        std::atomic<int> udpSent{0};
        std::atomic<int> tunWritten{0};
        std::atomic<std::size_t> lastSendSize{0};
        std::atomic<std::size_t> lastWriteSize{0};
        std::atomic<Context::Kind> lastErrorKind{Context::Kind::Timer};

    protected:
        Result<Action> onUdpPacket(Context* ctx, std::size_t size) noexcept override { return udpHandler(ctx, size); }
        Result<Action> onTunPacket(Context* ctx, std::size_t size) noexcept override { return tunHandler(ctx, size); }

        void onUdpSendComplete(const Context&, std::size_t size) noexcept override {
            lastSendSize = size;
            ++udpSent;
        }
        void onTunSendComplete(const Context&, std::size_t size) noexcept override {
            lastWriteSize = size;
            ++tunWritten;
        }

        ErrorAction onUdpError(const Context&, Context::Kind kind, std::error_code) noexcept override {
            lastErrorKind = kind;
            ++udpErrors;
            return errorDecision;
        }
        ErrorAction onTunError(const Context&, Context::Kind kind, std::error_code) noexcept override {
            lastErrorKind = kind;
            ++tunErrors;
            return errorDecision;
        }

        void onTick() noexcept override { ++ticks; }

        int udpFd() noexcept override { return udp_; }
        int tunFd() noexcept override { return tun_; }

    private:
        int udp_;
        int tun_;
    };

    // Owns the sockets and the loop thread for one section.
    struct Harness {
        int loopUdp = udpSocket();   // the loop's UDP socket
        int peerUdp = udpSocket();   // the test plays the remote peer
        int tun[2]{-1, -1};          // tun[0] = loop's "TUN", tun[1] = test side
        std::unique_ptr<TestLoop> loop;
        std::thread thread;
        std::optional<Result<void>> result;
        std::atomic<bool> finished{false};

        Harness() {
            CHECK_MSG(::socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, tun) == 0, "socketpair() failed: " << std::strerror(errno));
            loop = std::make_unique<TestLoop>(loopUdp, tun[0]);
        }

        ~Harness() {
            stopAndJoin();
            ::close(loopUdp);
            ::close(peerUdp);
            ::close(tun[0]);
            ::close(tun[1]);
        }

        // False if run() exited right away (e.g. io_uring unavailable).
        bool start() {
            thread = std::thread([this] {
                result = loop->run();
                finished = true;
            });
            std::this_thread::sleep_for(50ms);
            if (finished) {
                std::cerr << "  run() exited immediately: "
                          << (*result ? std::string("no error") : result->error().message()) << "\n";
                return false;
            }
            return true;
        }

        // stop() takes effect at the next completion: send one UDP byte to wake the loop.
        void stopAndJoin() {
            if (!thread.joinable())
                return;
            loop->stop();
            sendTo(peerUdp, loopAddr(), "x");
            thread.join();
        }

        sockaddr_in loopAddr() const { return localAddr(loopUdp); }
        sockaddr_in peerAddr() const { return localAddr(peerUdp); }

        void sendUdp(std::string_view data) { sendTo(peerUdp, loopAddr(), data); }
        std::optional<std::string> recvUdp(std::chrono::milliseconds t = 1000ms) { return recvFrom(peerUdp, t); }
       void writeTun(std::string_view data) {
            const auto n = ::write(tun[1], data.data(), data.size());
            CHECK_MSG(n == static_cast<ssize_t>(data.size()), "write to tun side failed");
        }
        std::optional<std::string> readTun(std::chrono::milliseconds t = 1000ms) { return recvFrom(tun[1], t); }
    };

    using Action = EventLoop::Action;

} // namespace

int main() {
    (void)Log::init({.path = "", .console = true, .level = 3});   // warnings and up

    SECTION("udp -> tun") {
        Harness h;
        h.loop->udpHandler = [](Context*, std::size_t) -> Result<Action> { return Action::WriteTun; };
        if (!h.start()) { ++g_failures; break; }

        h.sendUdp("hello");
        CHECK(h.readTun() == "hello");
        CHECK(waitFor([&] { return h.loop->tunWritten == 1; }, 500ms));
        CHECK(h.loop->lastWriteSize == 5);
    }

    SECTION("tun -> udp") {
        Harness h;
        const sockaddr_in peer = h.peerAddr();
        h.loop->tunHandler = [peer](Context* ctx, std::size_t) -> Result<Action> {
            auto addr = Address::from(peer);
            if (!addr)
                return fail(addr.error());
            ctx->setAddress(*addr);
            return Action::SendUdp;
        };
        if (!h.start()) { ++g_failures; break; }

        h.writeTun("from-tun");
        CHECK(h.recvUdp() == "from-tun");
        CHECK(waitFor([&] { return h.loop->udpSent == 1; }, 500ms));
        CHECK(h.loop->lastSendSize == 8);
    }

    // recvmsg stores the sender in ctx->address(), so SendUdp without setAddress() answers the sender.
    SECTION("udp echo to sender") {
        Harness h;
        h.loop->udpHandler = [](Context*, std::size_t) -> Result<Action> { return Action::SendUdp; };
        if (!h.start()) { ++g_failures; break; }

        h.sendUdp("ping");
        CHECK(h.recvUdp() == "ping");
    }

    // The handler builds a different, longer output in the same buffer.
    SECTION("handler transforms in place") {
        Harness h;
        h.loop->udpHandler = [](Context* ctx, std::size_t size) -> Result<Action> {
            constexpr std::string_view prefix = "reply:";
            auto buf = ctx->buffer();
            std::memmove(buf.data() + prefix.size(), buf.data(), size);
            std::memcpy(buf.data(), prefix.data(), prefix.size());
            ctx->setPacketSize(size + prefix.size());
            return Action::WriteTun;
        };
        if (!h.start()) { ++g_failures; break; }

        h.sendUdp("abc");
        CHECK(h.readTun() == "reply:abc");
    }

    // A dropped packet produces nothing, and receiving keeps working afterwards.
    SECTION("drop then continue") {
        Harness h;
        auto count = std::make_shared<std::atomic<int>>(0);
        h.loop->udpHandler = [count](Context*, std::size_t) -> Result<Action> {
            return (*count)++ == 0 ? Action::Drop : Action::WriteTun;
        };
        if (!h.start()) { ++g_failures; break; }

        h.sendUdp("first");
        CHECK_MSG(!h.readTun(200ms).has_value(), "dropped packet reached the TUN side");
        h.sendUdp("second");
        CHECK(h.readTun() == "second");
    }

    // A handler error goes to onUdpError with kind Recv; on Continue the loop keeps receiving.
    SECTION("handler error, continue") {
        Harness h;
        auto count = std::make_shared<std::atomic<int>>(0);
        h.loop->udpHandler = [count](Context*, std::size_t) -> Result<Action> {
            if ((*count)++ == 0)
                return fail(std::make_error_code(std::errc::bad_message));
            return Action::WriteTun;
        };
        if (!h.start()) { ++g_failures; break; }

        h.sendUdp("bad");
        CHECK(!h.readTun(200ms).has_value());
        CHECK(h.loop->udpErrors == 1);
        CHECK(h.loop->lastErrorKind == Context::Kind::Recv);

        h.sendUdp("good");
        CHECK(h.readTun() == "good");
    }

    // On Stop, run() returns on its own, without an error.
    SECTION("handler error, stop") {
        Harness h;
        h.loop->errorDecision = EventLoop::ErrorAction::Stop;
        h.loop->udpHandler = [](Context*, std::size_t) -> Result<Action> {
            return fail(std::make_error_code(std::errc::bad_message));
        };
        if (!h.start()) { ++g_failures; break; }

        h.sendUdp("bad");
        CHECK_MSG(waitFor([&] { return h.finished.load(); }, 2000ms), "run() did not return after Stop");
        if (h.finished) {
            CHECK(h.result.has_value() && h.result->has_value());
            h.thread.join();
        }
    }

    SECTION("timer ticks") {
        Harness h;
        if (!h.start()) { ++g_failures; break; }
        CHECK_MSG(waitFor([&] { return h.loop->ticks >= 1; }, 2500ms), "onTick() never called");
    }

    // More round trips than there are contexts: if any path leaked a context,
    // the pool would run dry and packets would start getting dropped.
    SECTION("no context leak") {
        Harness h;
        h.loop->udpHandler = [](Context*, std::size_t) -> Result<Action> { return Action::WriteTun; };
        if (!h.start()) { ++g_failures; break; }

        const std::size_t rounds = 2 * kRingEntries + 10;
        std::size_t ok = 0;
        for (std::size_t i = 0; i < rounds; ++i) {
            const auto msg = "pkt-" + std::to_string(i);
            h.sendUdp(msg);
            if (h.readTun() == msg)
                ++ok;
        }
        CHECK_MSG(ok == rounds, "only " << ok << " of " << rounds << " round trips succeeded");
    }

    // A burst may drop packets, but the loop must survive it and keep working.
    SECTION("burst then recover") {
        Harness h;
        h.loop->udpHandler = [](Context*, std::size_t) -> Result<Action> { return Action::WriteTun; };
        if (!h.start()) { ++g_failures; break; }

        for (int i = 0; i < 500; ++i)
            h.sendUdp("burst");
        int got = 0;
        while (h.readTun(200ms))
            ++got;
        CHECK(got > 0);

        h.sendUdp("after");
        CHECK(h.readTun() == "after");
    }

    SECTION("stop ends run") {
        Harness h;
        if (!h.start()) { ++g_failures; break; }
        h.stopAndJoin();
        CHECK(h.result.has_value() && h.result->has_value());
    }

    Log::shutdown();
    return finish("event_loop");
}