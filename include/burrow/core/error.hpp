#pragma once

#include <cerrno>
#include <system_error>

namespace Burrow {

    // syscall that returned -1: read errno right now.
    [[nodiscard]] inline std::error_code fromErrno() noexcept {
        return {errno, std::system_category()};
    }

    // io_uring completion: >= 0 is a byte count (success), < 0 is -errno.
    [[nodiscard]] inline std::error_code fromRes(int res) noexcept {
        return res < 0 ? std::error_code(-res, std::system_category()) : std::error_code{};
    }

} // namespace Burrow