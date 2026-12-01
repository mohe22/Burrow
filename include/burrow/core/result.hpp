#pragma once

#include <expected>
#include <system_error>

namespace Burrow {
    
    // Every function that can fail returns this. The error is a std::error_code
    // from any module (Crypto, Protocol, Net, Server ...), or from the OS.
    template <typename T>
    using Result = std::expected<T, std::error_code>;

    // Shorthand for the failure branch: return fail(Error::Replay);
    [[nodiscard]] inline std::unexpected<std::error_code> fail(std::error_code ec) noexcept {
        return std::unexpected(ec);
    }

  

} // namespace Burrow