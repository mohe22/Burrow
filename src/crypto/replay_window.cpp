#include <burrow/crypto/replay_window.hpp>

namespace Burrow::Crypto {

    bool ReplayWindow::mayAccept(std::uint64_t id) const noexcept {
        if (!initialized || id > highest)
            return true;
      
        const std::uint64_t off = highest - id;
        return off < 64 && ((bitmap >> off) & 1ULL) == 0;
    }
    bool ReplayWindow::check(uint64_t id) noexcept {
        if (!mayAccept(id))
            return false;

        // First packet: initialize the replay window.
        if (!initialized) {
            highest = id;
            bitmap = 1;   // bit 0 = highest sequence number
            initialized = true;
            return true;
        }

        // New packet (greater than highest): slide the window forward.
        if (id > highest) {
            uint64_t diff = id - highest;
            bitmap = (diff >= 64) ? 1 : (bitmap << diff) | 1;
            highest = id;
            return true;
        }

        // Inside the window and not seen yet.
        bitmap |= 1ULL << (highest - id);
        return true;
    }

} // namespace Burrow::Crypto