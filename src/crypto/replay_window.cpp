#include <burrow/crypto/replay_window.hpp>

namespace Burrow::Crypto {

    bool ReplayWindow::check(uint64_t newId) noexcept {
        // First packet: initialize the replay window.
        if (!initialized) {
            highest = newId;
            bitmap = 1;   // bit 0 = highest sequence number
            initialized = true;
            return true;
        }

        // New packet (greater than highest): slide the window forward.
        if (newId > highest) {
            uint64_t diff = newId - highest;
            bitmap = (diff >= 64) ? 1 : (bitmap << diff) | 1;
            highest = newId;
            return true;
        }

        // Old packet: offset from the highest accepted number.
        uint64_t off = highest - newId;

        // Outside the 64-bit window: too old.
        if (off >= 64)
            return false;

        // Already received.
        if ((bitmap >> off) & 1)
            return false;

        // Inside the window and new: mark it received.
        bitmap |= (1ULL << off);
        return true;
    }

} // namespace Burrow::Crypto