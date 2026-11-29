#include "../test_util.hpp"

#include <burrow/crypto/replay_window.hpp>

using Burrow::Crypto::ReplayWindow;

namespace {

void testBasics() {
    ReplayWindow w;
    CHECK(w.check(0));        // first packet is accepted, even counter 0
    CHECK(!w.check(0));       // duplicate
    CHECK(w.check(1));
    CHECK(!w.check(1));
    CHECK(w.check(5));        // jump forward
    CHECK(w.check(3));        // out of order but inside the window, never seen
    CHECK(!w.check(3));       // now it is a duplicate
    CHECK(w.check(2));
    CHECK(w.check(4));
}

void testWindowEdges() {
    ReplayWindow w;
    CHECK(w.check(100));
    CHECK(w.check(37));       // 100 - 37 = 63: last slot inside the window
    CHECK(!w.check(36));      // 100 - 36 = 64: too old
    CHECK(!w.check(5));       // far too old
    CHECK(!w.check(100));     // duplicate of the highest
}

void testBigJump() {
    ReplayWindow w;
    CHECK(w.check(10));
    CHECK(w.check(10 + 64));  // jump of exactly 64: whole bitmap is replaced
    CHECK(!w.check(10));      // old one is now outside the window
    CHECK(w.check(10 + 63));  // inside the window, not seen yet
    CHECK(w.check(1'000'000));
    CHECK(!w.check(10 + 64));
}

void testReset() {
    ReplayWindow w;
    CHECK(w.check(50));
    CHECK(!w.check(50));
    w.reset();
    CHECK(w.check(50));       // after reset the same counter is new again
    CHECK(w.check(0));        // and old counters are accepted (first window)
}

void testHighCounters() {
    ReplayWindow w;
    const uint64_t big = 0xFFFF'FFFF'FFFF'FF00ULL;
    CHECK(w.check(big));
    CHECK(!w.check(big));
    CHECK(w.check(big + 10));
    CHECK(w.check(big + 5));
    CHECK(!w.check(big + 5));
}

} // namespace

int main() {
    testBasics();
    testWindowEdges();
    testBigJump();
    testReset();
    testHighCounters();
    return finish("replay_window_test");
}