#pragma once
#include <chrono>

namespace Burrow{
    using Monotonic = std::chrono::steady_clock;
    using WallClock = std::chrono::system_clock;

    using MonoTime = Monotonic::time_point;
    using WallTime = WallClock::time_point;

    using TimestampMs = uint64_t;

    [[]]inline MonoTime monoNow() noexcept {
        return Monotonic::now();
    }

    inline WallTime wallNow() noexcept {
        return WallClock::now();
    }
    [[nodiscard]] inline TimestampMs wallNowMs() noexcept {
        return static_cast<TimestampMs>(duration_cast<std::chrono::milliseconds>(wallNow().time_since_epoch()).count());
    }


    template <typename Clock, typename Duration, typename Timeout>
    inline bool isExpired(const std::chrono::time_point<Clock, Duration>& timer,const Timeout& timeout) noexcept {
        return Clock::now() - timer >= timeout;
    }
    template <typename Clock, typename Duration>
    inline auto elapsed(const std::chrono::time_point<Clock, Duration>& timer) noexcept {
        return Clock::now() - timer;
    }

    template <typename Clock, typename Duration>
    inline void resetTimer(std::chrono::time_point<Clock, Duration>& timer) noexcept {
        timer = Clock::now();
    }
    
    [[nodiscard]] inline bool isTimestampFresh(TimestampMs ts, std::chrono::milliseconds maxSkew) noexcept {
        const TimestampMs now  = wallNowMs();
        const TimestampMs diff = ts > now ? ts - now : now - ts;
        return diff <= static_cast<TimestampMs>(maxSkew.count());
    }

    
} // namespace Burrow
