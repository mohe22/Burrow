#pragma once
#include <cstddef>
namespace Burrow {
    // Largest MTU the buffers are built for. The configured MTU must not exceed it.
    inline constexpr std::size_t kMaxMtu = 1500;
    inline constexpr std::size_t kBufferSize = 1500;

    inline constexpr std::size_t kRingEntries = 256;
}