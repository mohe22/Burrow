#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace Burrow {
    // one byte of binary data (keys, nonces, packets).
    using Byte = unsigned char;

    using Bytes = std::vector<Byte>;

    // Non-owning views over bytes.
    using ByteSpan = std::span<Byte>;
    using ConstByteSpan = std::span<const Byte>;

} // namespace Burrow