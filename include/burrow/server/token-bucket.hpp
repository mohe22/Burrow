#pragma once

#include <burrow/core/timer.hpp>

#include <algorithm>
#include <chrono>

namespace Burrow::Server {

   
    // Note: Per-session token bucket.
    // This allow basic rate limiting but does not prevent handshake
    // starvation, an attacker can exhaust resources before a legitimate
    // client establishes its session.
    
    // Example: An attacker knows Client A's public key and sends
    // Hello packets on its behalf, exhausting Client A's token bucket.
    // so, legitimate Hello packets from Client A rejected,
    // preventing it from establishing a VPN session.

    // production DDoS protection and network-level rate limiting will be
    // implemented in the kernel using eBPF/XDP.
    class TokenBucket {
    public:
        TokenBucket(double ratePerSecond, double burst) noexcept
            : rate_{ratePerSecond}, burst_{burst}, tokens_{burst} {}

        // Takes one token. false = budget spent, drop the work.
        [[nodiscard]] bool take(MonoTime now) noexcept {
            if (!started_) {
                last_ = now;
                started_ = true;
            }
            // 10:0:5 - 10:0:1 = 4 
            const std::chrono::duration<double> elapsed = now - last_;
            last_ = now; 
            // T = min(C, T + (Δt × R))
            // T = Current number of available tokens.
            // C = Maximum bucket capacity (burst_).
            // Δt = Elapsed time in seconds (now - last_).
            // R = Refill rate in tokens per second (rate_).
            tokens_ = std::min(burst_, tokens_ + elapsed.count() * rate_);

            if (tokens_ < 1.0)
                return false;

            tokens_ -= 1.0;
            return true;
        }

    private:
        double rate_; // How many tokens are generated per second.
        double burst_; // Maximum bucket capacity
        double tokens_; // Current number of available tokens.
        MonoTime last_{};
        bool started_{false};
    };

} // namespace Burrow