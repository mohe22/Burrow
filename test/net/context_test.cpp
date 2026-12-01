#include "test_util.hpp"

#include <burrow/net/context.hpp>
#include <burrow/net/io-uring.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <format>
#include <iostream>
#include <memory>
#include <set>
#include <string>
#include <type_traits>
#include <vector>

using namespace Burrow;
using Net::Address;
using Net::BasicPoolContext;
using Net::Context;

namespace {

using SmallPool = BasicPoolContext<4>;

static_assert(!std::is_copy_constructible_v<Context>);
static_assert(!std::is_copy_assignable_v<Context>);
static_assert(!std::is_move_constructible_v<Context>);
static_assert(!std::is_move_assignable_v<Context>);
static_assert(!std::is_copy_constructible_v<SmallPool>);
static_assert(!std::is_move_constructible_v<SmallPool>);
static_assert(SmallPool::capacity() == 4);

std::string bytesOf(Address& a) {
    return std::string(reinterpret_cast<const char*>(a.data()), a.length());
}

Address makeAddress(const std::string& text) {
    auto r = Address::make(text);
    if (!r) {
        CHECK_MSG(false, "Address::make failed for " << text << ": " << r.error().message());
        return Address{};
    }
    return std::move(*r);
}

template <typename Pool>
Context* take(Pool& pool) {
    auto r = pool.acquire();
    return r ? *r : nullptr;
}

void testContextDefaults() {
    Context c;
    CHECK(c.kind() == Context::Kind::Recv);
    CHECK(c.packetSize() == 0);
    CHECK(c.payload().empty());
    CHECK(c.buffer().size() == kBufferSize);
}

void testRecvMsg() {
    Context c;
    c.setPacketSize(100);
    msghdr* m = c.makeRecvMsg();
    CHECK(m != nullptr);
    if (!m) return;

    CHECK(c.kind() == Context::Kind::Recv);
    CHECK(c.packetSize() == 0);
    CHECK(m->msg_iovlen == 1);
    CHECK(m->msg_iov != nullptr);
    if (m->msg_iov) {
        CHECK(m->msg_iov[0].iov_base == c.buffer().data());
        CHECK(m->msg_iov[0].iov_len == c.buffer().size());
    }
    CHECK(m->msg_name == c.address().data());
    CHECK(m->msg_namelen == c.address().length());
    CHECK(m->msg_control == nullptr && m->msg_controllen == 0);
    CHECK(c.makeRecvMsg() == m);
}

void testSendMsg() {
    Context c;
    Address dest = makeAddress("127.0.0.1:9999");
    const std::string expected = bytesOf(dest);
    c.setAddress(dest);
    c.setPacketSize(42);

    msghdr* m = c.makeSendMsg();
    CHECK(m != nullptr);
    if (!m) return;

    CHECK(c.kind() == Context::Kind::Send);
    CHECK(c.packetSize() == 42);
    CHECK(m->msg_iovlen == 1);
    if (m->msg_iov) {
        CHECK(m->msg_iov[0].iov_base == c.buffer().data());
        CHECK(m->msg_iov[0].iov_len == 42);
    }
    CHECK(m->msg_name == c.address().data());
    CHECK(m->msg_namelen == c.address().length());
    CHECK(bytesOf(c.address()) == expected);

    c.setPacketSize(0);
    m = c.makeSendMsg();
    CHECK(m && m->msg_iov && m->msg_iov[0].iov_len == 0);
}

void testTunSpansAndTimer() {
    Context c;

    auto rd = c.makeTunRead();
    CHECK(c.kind() == Context::Kind::Read);
    CHECK(rd.data() == c.buffer().data() && rd.size() == kBufferSize);

    c.setPacketSize(30);
    auto wr = c.makeTunWrite();
    CHECK(c.kind() == Context::Kind::Write);
    CHECK(wr.data() == c.buffer().data() && wr.size() == 30);

    c.setPacketSize(0);
    CHECK(c.makeTunWrite().empty());

    c.makeTimeout();
    CHECK(c.kind() == Context::Kind::Timer);
}

void testPacketSizeIsCapped() {
    Context c;
    c.setPacketSize(kBufferSize + 1);
    CHECK(c.packetSize() == kBufferSize);
    c.setPacketSize(kBufferSize);
    CHECK(c.packetSize() == kBufferSize);
    c.setPacketSize(1u << 30);
    CHECK(c.packetSize() == kBufferSize);

    CHECK(c.packetSize() == kBufferSize);
    CHECK(c.payload().size() == kBufferSize);
}

void testPayloadIsTheStartOfTheBuffer() {
    Context c;
    auto buf = c.buffer();
    for (size_t i = 0; i < 16; ++i)
        buf[i] = static_cast<Byte>(i + 1);

    c.setPacketSize(5);
    auto p = c.payload();
    CHECK(p.data() == buf.data());
    CHECK(p.size() == 5);
    CHECK(p[0] == 1 && p[4] == 5);

    const Context& cc = c;
    CHECK(cc.payload().size() == 5);
    CHECK(cc.buffer().size() == kBufferSize);
}

void testSetAddress() {
    Context c;
    Address a = makeAddress("10.1.2.3:4567");
    const std::string first = bytesOf(a);
    c.setAddress(a);
    CHECK(bytesOf(c.address()) == first);

    Address b = makeAddress("192.168.0.9:80");
    const std::string second = bytesOf(b);
    c.setAddress(b);
    CHECK(bytesOf(c.address()) == second);
    CHECK(second != first);
}

void testPoolStartsFull() {
    SmallPool pool;
    CHECK(pool.capacity() == 4);
    CHECK(pool.available() == 4);
}

void testPoolHandsOutDistinctContextsThenRunsDry() {
    SmallPool pool;
    std::vector<Context*> got;
    for (int i = 0; i < 4; ++i) {
        auto r = pool.acquire();
        CHECK_MSG(r.has_value(), "acquire " << i << " failed: " << (r ? "" : r.error().message()));
        if (r) {
            CHECK(pool.owns(*r));
            got.push_back(*r);
        }
        CHECK(pool.available() == static_cast<size_t>(3 - i));
    }

    std::set<Context*> unique(got.begin(), got.end());
    CHECK(unique.size() == got.size());

    for (int i = 0; i < 2; ++i) {
        auto dry = pool.acquire();
        CHECK(!dry);
        if (!dry) {
            CHECK(dry.error() == Net::Error::Exhausted);
            CHECK(dry.error().category() == Net::category());
        }
    }
    CHECK(pool.available() == 0);

    pool.release(got.back());
    CHECK(pool.available() == 1);
    CHECK(pool.acquire().has_value());
    auto dryAgain = pool.acquire();
    CHECK(!dryAgain && dryAgain.error() == Net::Error::Exhausted);
}

void testReleaseNullIsHarmless() {
    SmallPool pool;
    pool.release(nullptr);
    CHECK(pool.available() == 4);
}

void testOwns() {
    SmallPool pool, other;
    Context* mine = take(pool);
    Context* theirs = take(other);
    Context stray;
    CHECK(mine && pool.owns(mine));
    CHECK(theirs && !pool.owns(theirs));
    CHECK(!pool.owns(&stray));
    CHECK(!pool.owns(nullptr));
}

void testAcquireGivesACleanContext() {
    SmallPool pool;

    std::vector<Context*> all;
    for (int i = 0; i < 4; ++i) {
        Context* c = take(pool);
        if (!c) {
            CHECK_MSG(false, "acquire failed");
            return;
        }
        Address a = makeAddress("10.9.8.7:6543");
        c->setAddress(a);
        c->setPacketSize(77);
        c->makeTimeout();
        (void)c->makeSendMsg();
        all.push_back(c);
    }

    for (Context* c : all)
        pool.release(c);

    for (int i = 0; i < 4; ++i) {
        Context* c = take(pool);
        if (!c) {
            CHECK_MSG(false, "acquire failed");
            return;
        }
        CHECK(c->kind() == Context::Kind::Recv);
        CHECK(c->packetSize() == 0);
        CHECK(c->payload().empty());
    }
}

void testChurn() {
    constexpr size_t N = 8;
    BasicPoolContext<N> pool;
    std::vector<Context*> held;
    std::set<Context*> heldSet;
    uint32_t seed = 12345;
    auto next = [&] {
        seed = seed * 1664525u + 1013904223u;
        return seed >> 8;
    };

    bool ok = true;
    for (int step = 0; step < 20000 && ok; ++step) {
        const bool wantAcquire = held.empty() || (held.size() < N && next() % 2 == 0);
        if (wantAcquire) {
            Context* c = take(pool);
            if (held.size() == N) {
                CHECK_MSG(c == nullptr, "step " << step << ": acquire from an empty pool returned a context");
            } else {
                CHECK_MSG(c != nullptr, "step " << step << ": acquire failed with free contexts left");
                if (!c) {
                    ok = false;
                    break;
                }
                CHECK_MSG(heldSet.insert(c).second, "step " << step << ": acquire returned a context that is in use");
                held.push_back(c);
            }
        } else {
            const size_t i = next() % held.size();
            pool.release(held[i]);
            heldSet.erase(held[i]);
            held.erase(held.begin() + static_cast<long>(i));
        }
        CHECK_MSG(pool.available() == N - held.size(), "step " << step << ": available() is wrong");
        if (g_failures > 0) ok = false;
    }
}

void testFullSizePool() {
    auto pool = std::make_unique<Net::PoolContext>();
    CHECK(pool->capacity() == kRingEntries);

    std::vector<Context*> got;
    while (Context* c = take(*pool))
        got.push_back(c);

    CHECK(got.size() == kRingEntries);
    CHECK(std::set<Context*>(got.begin(), got.end()).size() == got.size());
    CHECK(pool->available() == 0);

    for (Context* c : got)
        pool->release(c);

    CHECK(pool->available() == kRingEntries);
}

void testMisuseIsRefused() {
    {
        SmallPool pool;
        Context* a = take(pool);
        CHECK(!pool.release(a));
        CHECK(pool.release(a) == Net::Error::InvalidFreeListEntry);
        CHECK(pool.available() == 4);
    }

    {
        SmallPool pool, other;
        Context* a = take(other);
        CHECK(pool.release(a) == Net::Error::InvalidFreeListEntry);
        CHECK(pool.available() == 4);
        CHECK(other.available() == 3);
        CHECK(!other.release(a));
        CHECK(other.available() == 4);
    }

    {
        SmallPool pool;
        Context stray;
        CHECK(pool.release(&stray) == Net::Error::InvalidFreeListEntry);
        CHECK(pool.available() == 4);
    }

    {
        SmallPool pool;
        CHECK(pool.release(nullptr) == Net::Error::NullPointer);
        CHECK(pool.available() == 4);
    }

    {
        SmallPool pool;
        Context* a = take(pool);
        (void)pool.release(a);
        (void)pool.release(a);
        std::set<Context*> got;
        while (Context* c = take(pool))
            got.insert(c);
        CHECK(got.size() == 4);
    }
}

void testUdpRoundTripThroughContexts() {
    SmallPool pool;

    auto created = Net::IoUring::create(8, 0);
    if (!created) {
        std::cout << "context_test: round trip SKIPPED (io_uring unavailable: "
                  << created.error().message() << ")\n";
        return;
    }
    Net::IoUring ring = std::move(*created);

    const int rx = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    const int tx = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    sockaddr_in local{};
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(local);

    const bool ready = rx >= 0 && tx >= 0 &&
                       ::bind(rx, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0 &&
                       ::getsockname(rx, reinterpret_cast<sockaddr*>(&local), &len) == 0;

    if (!ready) {
        CHECK_MSG(false, "socket setup failed");
        if (rx >= 0) ::close(rx);
        if (tx >= 0) ::close(tx);
        return;
    }

    Context* recvCtx = take(pool);
    Context* sendCtx = take(pool);
    if (!recvCtx || !sendCtx) {
        CHECK_MSG(false, "acquire failed");
        ::close(rx);
        ::close(tx);
        return;
    }

    msghdr* rmsg = recvCtx->makeRecvMsg();
    CHECK(!ring.queueRecvMsg(rx, rmsg, recvCtx));

    const std::string payload = "through-context";
    std::memcpy(sendCtx->buffer().data(), payload.data(), payload.size());
    sendCtx->setPacketSize(payload.size());

    Address dest = makeAddress(
        std::format("127.0.0.1:{}", ntohs(local.sin_port))
    );
    sendCtx->setAddress(dest);

    msghdr* smsg = sendCtx->makeSendMsg();
    CHECK(!ring.queueSendMsg(tx, smsg, sendCtx));

    int recvRes = -1;
    int sendRes = -1;

    for (int rounds = 0; (recvRes < 0 || sendRes < 0) && rounds < 50; ++rounds) {
        auto n = ring.wait([&](void* data, int res) {
            auto* ctx = static_cast<Context*>(data);
            if (res >= 0) {
                switch (ctx->kind()) {
                    case Context::Kind::Recv:
                    case Context::Kind::Read:
                        ctx->setPacketSize(static_cast<size_t>(res));
                        break;
                    case Context::Kind::Send:
                    case Context::Kind::Write:
                        break;
                    case Context::Kind::Timer:
                        break;
                }
            }

            if (ctx->kind() == Context::Kind::Recv)
                recvRes = res;
            else if (ctx->kind() == Context::Kind::Send)
                sendRes = res;
        });
        CHECK(n.has_value());
    }

    CHECK(sendRes == static_cast<int>(payload.size()));
    CHECK(recvRes == static_cast<int>(payload.size()));
    CHECK(sendCtx->packetSize() == payload.size());

    if (recvRes > 0) {
        CHECK(recvCtx->packetSize() == payload.size());
        CHECK(std::string(
            reinterpret_cast<const char*>(recvCtx->payload().data()),
            recvCtx->payload().size()
        ) == payload);

        CHECK(rmsg->msg_namelen == sizeof(sockaddr_in));
        const auto* from = reinterpret_cast<const sockaddr_in*>(recvCtx->address().data());
        CHECK(from->sin_family == AF_INET);
        CHECK(from->sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        CHECK(from->sin_port != 0);
    }

    pool.release(recvCtx);
    pool.release(sendCtx);
    CHECK(pool.available() == 4);

    ::close(rx);
    ::close(tx);
}

}

int main() {
    ::alarm(30);

    testContextDefaults();
    testRecvMsg();
    testSendMsg();
    testTunSpansAndTimer();
    testPacketSizeIsCapped();
    testPayloadIsTheStartOfTheBuffer();
    testSetAddress();

    testPoolStartsFull();
    testPoolHandsOutDistinctContextsThenRunsDry();
    testReleaseNullIsHarmless();
    testOwns();
    testAcquireGivesACleanContext();
    testChurn();
    testFullSizePool();
    testMisuseIsRefused();

    testUdpRoundTripThroughContexts();
    return finish("context_test");
}