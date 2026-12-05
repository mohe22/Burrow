#pragma once

#include <burrow/core/result.hpp>
#include <burrow/net/address.hpp>

namespace Burrow::Net {

    // Owns a non-blocking UDP socket and closes it on destruction. Move only.
    class UdpSocket {
    public:
        // Server: listens on local.
        [[nodiscard]] static Result<UdpSocket> bind(const Address& local) noexcept;
        // Client: talks only to remote the kernel picks the local port.
        [[nodiscard]] static Result<UdpSocket> connect(const Address& remote) noexcept;

        UdpSocket() noexcept = default;
        ~UdpSocket();

        UdpSocket(UdpSocket&& other) noexcept;
        UdpSocket& operator=(UdpSocket&& other) noexcept;
        UdpSocket(const UdpSocket&) = delete;
        UdpSocket& operator=(const UdpSocket&) = delete;

        [[nodiscard]] int fd() const noexcept { return fd_; }
        [[nodiscard]] bool isOpen() const noexcept { return fd_ >= 0; }

        // Closes the socket now. Safe to call twice.
        void close() noexcept;

    private:
        explicit UdpSocket(int fd) noexcept : fd_{fd} {}

        static Result<UdpSocket> open(const Address& address) noexcept;

        int fd_ = -1;
    };

}