#include <burrow/net/udp-socket.hpp>
#include <burrow/net/error.hpp>
#include <utility>
#include <unistd.h>

namespace Burrow::Net {

    Result<UdpSocket> UdpSocket::open(const Address& address) noexcept {
        const int fd = socket(address.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            return fail(Error::UdpSocketFailed);
        }
        int sz = 16 * 1024 * 1024;

        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
        return UdpSocket{fd};
    }

    Result<UdpSocket> UdpSocket::bind(const Address& local) noexcept {
        auto sock = open(local);
        if (!sock)
            return sock;

        if (::bind(sock->fd_, local.data(), local.length()) < 0) {
            const int err = errno;
            if (err == EADDRINUSE)
                return fail(Error::AddressInUse);
            if (err == EACCES)
                return fail(Error::PermissionDenied);
            return fail(Error::BindFailed);
        }
        return sock;
    }

    Result<UdpSocket> UdpSocket::connect(const Address& remote) noexcept {
        auto sock = open(remote);
        if (!sock)
            return sock;

        if (::connect(sock->fd_, remote.data(), remote.length()) < 0) {
            return fail(Error::ConnectFailed);
        }
        return sock;
    }

    UdpSocket::~UdpSocket() {
        close();
    }

    UdpSocket::UdpSocket(UdpSocket&& other) noexcept : fd_{std::exchange(other.fd_, -1)} {}

    UdpSocket& UdpSocket::operator=(UdpSocket&& other) noexcept {
        if (this != &other) {
            close();
            fd_ = std::exchange(other.fd_, -1);
        }
        return *this;
    }

    void UdpSocket::close() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

}