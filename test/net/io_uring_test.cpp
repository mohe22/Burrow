#include "../test_util.hpp"

#include <burrow/net/io-uring.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

using namespace Burrow;
using Net::IoUring;
using namespace std::chrono_literals;

namespace {

class Fd {
public:
    Fd() = default;
    explicit Fd(int fd) : fd_(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;

    ~Fd() {
        if (fd_ >= 0)
            ::close(fd_);
    }

    int get() const { return fd_; }

private:
    int fd_{-1};
};

struct Done {
    void* data;
    int res;
};

bool collect(IoUring& ring, size_t count, std::vector<Done>& out) {
    for (int rounds = 0; out.size() < count && rounds < 100; ++rounds) {
        auto n = ring.wait([&](void* data, int res) {
            out.push_back({data, res});
        });

        if (!n) {
            CHECK_MSG(false, "wait failed: " << n.error().message());
            return false;
        }
    }

    return out.size() >= count;
}

const Done* find(const std::vector<Done>& done, void* tag) {
    for (const auto& d : done) {
        if (d.data == tag)
            return &d;
    }

    return nullptr;
}

bool makeRing(IoUring& out, unsigned entries) {
    auto r = IoUring::create(entries, 0);

    if (!r) {
        CHECK_MSG(false, "create failed: " << r.error().message());
        return false;
    }

    out = std::move(*r);
    return true;
}

sockaddr_in loopback(uint16_t port = 0) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}

bool bindLoopback(int fd, int type, sockaddr_in& addr) {
    (void)type;

    addr = loopback();

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
        return false;

    socklen_t len = sizeof(addr);

    return ::getsockname(
        fd,
        reinterpret_cast<sockaddr*>(&addr),
        &len
    ) == 0;
}

void testCreateCloseMove() {
    IoUring ring;

    CHECK(!ring.valid());

    if (!makeRing(ring, 8))
        return;

    CHECK(ring.valid());

    IoUring moved = std::move(ring);

    CHECK(!ring.valid());
    CHECK(moved.valid());

    __kernel_timespec ts{0, 5'000'000};

    CHECK(!moved.queueTimeout(&ts));

    std::vector<Done> done;

    CHECK(collect(moved, 1, done));
    CHECK(done.size() == 1 && done[0].res == -ETIME);

    moved.close();

    CHECK(!moved.valid());
}

void testClosedRingReturnsErrors() {
    IoUring ring;

    __kernel_timespec ts{0, 1'000'000};

    auto q = ring.queueTimeout(&ts);
    CHECK(q == std::errc::bad_file_descriptor);

    auto s = ring.submit();
    CHECK(!s && s.error() == std::errc::bad_file_descriptor);

    auto w = ring.wait([](void*, int) {});
    CHECK(!w && w.error() == std::errc::bad_file_descriptor);
}

void testCreateWithBadArguments() {
    auto r = IoUring::create(0, 0);

    CHECK(!r && r.error() == std::errc::invalid_argument);
}

void testTimeout() {
    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    int tag = 0;
    __kernel_timespec ts{0, 20'000'000};

    const auto start = std::chrono::steady_clock::now();

    CHECK(!ring.queueTimeout(&ts, &tag));

    unsigned handled = 0;
    std::vector<Done> done;

    auto n = ring.wait([&](void* data, int res) {
        done.push_back({data, res});
        ++handled;
    });

    const auto took = std::chrono::steady_clock::now() - start;

    CHECK(n.has_value() && *n == 1);
    CHECK(handled == 1);
    CHECK(done.size() == 1 && done[0].data == &tag);
    CHECK(done.size() == 1 && done[0].res == -ETIME);
    CHECK(took >= 15ms);
}

void testPipeReadWrite() {
    int p[2];

    if (::pipe2(p, O_CLOEXEC) != 0) {
        CHECK_MSG(false, "pipe2 failed");
        return;
    }

    Fd rd(p[0]), wr(p[1]);

    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    std::array<char, 16> in{};
    const char msg[] = "hello";

    int readTag = 0;
    int writeTag = 0;

    CHECK(!ring.queueRead(rd.get(), in.data(), in.size(), &readTag));
    CHECK(!ring.queueWrite(wr.get(), msg, 5, &writeTag));

    std::vector<Done> done;

    CHECK(collect(ring, 2, done));

    const Done* r = find(done, &readTag);
    const Done* w = find(done, &writeTag);

    CHECK(r && r->res == 5);
    CHECK(w && w->res == 5);
    CHECK(std::string(in.data(), 5) == "hello");
}

void testSendRecv() {
    int sv[2];

    if (::socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
        CHECK_MSG(false, "socketpair failed");
        return;
    }

    Fd a(sv[0]), b(sv[1]);

    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    std::array<char, 64> in{};

    int recvTag = 0;
    int sendTag = 0;

    CHECK(!ring.queueRecv(a.get(), in.data(), in.size(), &recvTag));
    CHECK(!ring.queueSend(b.get(), "ping", 4, &sendTag));

    std::vector<Done> done;

    CHECK(collect(ring, 2, done));

    const Done* r = find(done, &recvTag);
    const Done* s = find(done, &sendTag);

    CHECK(r && r->res == 4);
    CHECK(s && s->res == 4);
    CHECK(std::string(in.data(), 4) == "ping");
}

void testUdpRecvMsgSendMsg() {
    Fd rx(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    Fd tx(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));

    sockaddr_in rxAddr{};

    if (rx.get() < 0 || tx.get() < 0 ||
        !bindLoopback(rx.get(), SOCK_DGRAM, rxAddr)) {
        CHECK_MSG(false, "udp socket setup failed");
        return;
    }

    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    std::array<char, 64> in{};
    sockaddr_in from{};

    iovec riov{in.data(), in.size()};

    msghdr rmsg{};
    rmsg.msg_name = &from;
    rmsg.msg_namelen = sizeof(from);
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;

    char payload[] = "udp-msg";

    iovec siov{payload, 7};

    msghdr smsg{};
    smsg.msg_name = &rxAddr;
    smsg.msg_namelen = sizeof(rxAddr);
    smsg.msg_iov = &siov;
    smsg.msg_iovlen = 1;

    int recvTag = 0;
    int sendTag = 0;

    CHECK(!ring.queueRecvMsg(rx.get(), &rmsg, &recvTag));
    CHECK(!ring.queueSendMsg(tx.get(), &smsg, &sendTag));

    std::vector<Done> done;

    CHECK(collect(ring, 2, done));

    const Done* r = find(done, &recvTag);
    const Done* s = find(done, &sendTag);

    CHECK(r && r->res == 7);
    CHECK(s && s->res == 7);
    CHECK(std::string(in.data(), 7) == "udp-msg");
    CHECK(rmsg.msg_namelen == sizeof(sockaddr_in));
    CHECK(from.sin_family == AF_INET);
    CHECK(from.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
}

void testAccept() {
    Fd listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));

    sockaddr_in addr{};

    if (listener.get() < 0 ||
        !bindLoopback(listener.get(), SOCK_STREAM, addr) ||
        ::listen(listener.get(), 4) != 0) {
        CHECK_MSG(false, "tcp listener setup failed");
        return;
    }

    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    sockaddr_in peer{};
    socklen_t peerLen = sizeof(peer);

    int tag = 0;

    CHECK(!ring.queueAccept(
        listener.get(),
        reinterpret_cast<sockaddr*>(&peer),
        &peerLen,
        &tag
    ));

    Fd client(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));

    CHECK(client.get() >= 0);
    CHECK(::connect(
        client.get(),
        reinterpret_cast<sockaddr*>(&addr),
        sizeof(addr)
    ) == 0);

    std::vector<Done> done;

    CHECK(collect(ring, 1, done));
    CHECK(done.size() == 1 && done[0].res >= 0);

    if (!done.empty() && done[0].res >= 0)
        ::close(done[0].res);
}

void testKernelErrorsArriveAsNegativeRes() {
    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    char buf[8];
    int tag = 0;

    CHECK(!ring.queueRecv(-1, buf, sizeof(buf), &tag));

    std::vector<Done> done;

    CHECK(collect(ring, 1, done));
    CHECK(done.size() == 1 && done[0].res == -EBADF);
}

void testRearmInsideCallback() {
    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    __kernel_timespec ts{0, 5'000'000};

    CHECK(!ring.queueTimeout(&ts));

    std::vector<int> seen;

    for (int rounds = 0; seen.size() < 2 && rounds < 50; ++rounds) {
        auto n = ring.wait([&](void*, int res) {
            seen.push_back(res);

            if (seen.size() == 1)
                CHECK(!ring.queueTimeout(&ts));
        });

        CHECK(n.has_value());
    }

    CHECK(seen.size() == 2);
    CHECK(seen[0] == -ETIME);
    CHECK(seen[1] == -ETIME);
}

void testEachCompletionIsDeliveredOnce() {
    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    int early = 0;
    int late = 0;

    __kernel_timespec tsEarly{0, 5'000'000};
    __kernel_timespec tsLate{0, 60'000'000};

    CHECK(!ring.queueTimeout(&tsEarly, &early));
    CHECK(!ring.queueTimeout(&tsLate, &late));

    int earlyCount = 0;
    int lateCount = 0;

    for (int rounds = 0; lateCount == 0 && rounds < 20; ++rounds) {
        auto n = ring.wait([&](void* data, int) {
            if (data == &early)
                ++earlyCount;

            if (data == &late)
                ++lateCount;
        });

        CHECK(n.has_value());
    }

    CHECK_MSG(
        earlyCount == 1,
        "the early timeout was delivered " << earlyCount << " times"
    );

    CHECK_MSG(
        lateCount == 1,
        "the late timeout was delivered " << lateCount << " times"
    );
}

void testQueueingMoreThanTheRingHolds() {
    IoUring ring;

    if (!makeRing(ring, 4))
        return;

    std::array<__kernel_timespec, 8> ts;
    std::array<int, 8> tags{};

    for (auto& t : ts)
        t = {0, 10'000'000};

    for (size_t i = 0; i < ts.size(); ++i) {
        auto q = ring.queueTimeout(&ts[i], &tags[i]);

        CHECK_MSG(
            !q,
            "queue " << i << " failed: " << q.message()
        );
    }

    std::vector<Done> done;

    CHECK(collect(ring, 8, done));

    for (size_t i = 0; i < tags.size(); ++i) {
        const Done* d = find(done, &tags[i]);

        CHECK_MSG(
            d && d->res == -ETIME,
            "timeout " << i << " did not complete"
        );
    }
}

void testExplicitSubmit() {
    IoUring ring;

    if (!makeRing(ring, 8))
        return;

    std::array<__kernel_timespec, 3> ts;

    for (auto& t : ts)
        t = {0, 5'000'000};

    for (auto& t : ts)
        CHECK(!ring.queueTimeout(&t));

    auto s = ring.submit();

    CHECK(s.has_value() && *s == 3);

    std::vector<Done> done;

    CHECK(collect(ring, 3, done));
}

} // namespace

int main() {
    ::alarm(30);

    {
        auto probe = IoUring::create(4, 0);

        if (!probe &&
            (probe.error() == std::errc::function_not_supported ||
             probe.error() == std::errc::operation_not_permitted)) {
            std::cout << "io_uring_test: SKIPPED (io_uring is not available here: "
                      << probe.error().message() << ")\n";
            return 0;
        }
    }

    testCreateCloseMove();
    testClosedRingReturnsErrors();
    testCreateWithBadArguments();
    testTimeout();
    testPipeReadWrite();
    testSendRecv();
    testUdpRecvMsgSendMsg();
    testAccept();
    testKernelErrorsArriveAsNegativeRes();
    testRearmInsideCallback();
    testEachCompletionIsDeliveredOnce();
    testQueueingMoreThanTheRingHolds();
    testExplicitSubmit();

    return finish("io_uring_test");
}