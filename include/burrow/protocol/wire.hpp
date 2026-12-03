
#pragma once

#include <array>
#include <bit>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <burrow/core/bytes.hpp>
namespace Burrow::Protocol {

    template <typename T>
    concept WireInteger = std::same_as<T, std::uint8_t>  || std::same_as<T, std::uint16_t> || std::same_as<T, std::uint32_t> || std::same_as<T, std::uint64_t>;

    template <WireInteger T>
    [[nodiscard]] constexpr T hostToNetwork(T value) noexcept {
        // is CPU network order?
        if constexpr (std::endian::native == std::endian::big)
            return value;
        else
            return std::byteswap(value);
    }

    template <WireInteger T>
    [[nodiscard]] constexpr T networkToHost(T value) noexcept {
        return hostToNetwork(value);
    }

    inline void putU8(std::span<std::uint8_t> out,std::size_t& offset,std::uint8_t value) noexcept {
        out[offset++] = value;
    }

    inline std::uint8_t getU8(std::span<const std::uint8_t> in,std::size_t& offset) noexcept {
        return in[offset++];
    }

    template <WireInteger T>
    inline void putBE(ByteSpan out,std::size_t& offset,T value) noexcept {
        value = hostToNetwork(value);
        std::memcpy(out.data() + offset, &value, sizeof(T));
        offset += sizeof(T);
    }

    template <WireInteger T>
    [[nodiscard]] inline T getBE(ConstByteSpan in,std::size_t& offset) noexcept {
        T value{};
        std::memcpy(&value, in.data() + offset, sizeof(T));
        offset += sizeof(T);
        return networkToHost(value);
    }

    template <std::size_t N>
    inline void putBytes(ByteSpan out,std::size_t& offset,const std::array<std::uint8_t, N>& value) noexcept {
        std::memcpy(out.data() + offset, value.data(), N);
        offset += N;
    }

    template <std::size_t N>
    inline void getBytes(ConstByteSpan in,std::size_t& offset,std::array<std::uint8_t, N>& value) noexcept {
        std::memcpy(value.data(), in.data() + offset, N);
        offset += N;
    }

}
