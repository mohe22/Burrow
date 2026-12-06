#pragma once

#include <cstdint>

namespace Burrow::Crypto {

    // Sliding window over the last 64 packet counters (anti-replay).
    // Call check() ONLY after the packet passed authentication, so forged
    // packets can never move the window.
    class ReplayWindow {
        public:
            ReplayWindow(const ReplayWindow&) = delete;
            ReplayWindow& operator=(const ReplayWindow&) = delete;
            ReplayWindow() = default;

            void reset() noexcept {
                highest = 0;
                bitmap = 0;
                initialized = false;
            }
            // true = counter is new (nothing is recorded)
            [[nodiscard]] bool mayAccept(std::uint64_t id) const noexcept;


            // true  = counter is new and now recorded
            // false = duplicate, or older than the 64-packet window
            bool check(uint64_t newId) noexcept;
            
        private:
            uint64_t highest{0};      // Highest sequence number received.
            uint64_t bitmap{0};       // Tracks the last 64 sequence numbers.
            bool initialized{false};  // Indicates whether the first packet arrived.
    };

} // namespace Burrow::Crypto