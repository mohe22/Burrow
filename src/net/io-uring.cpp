#include <burrow/net/io-uring.hpp>

#include <new>

namespace Burrow::Net {

    Result<IoUring> IoUring::create(unsigned entries, unsigned flags) noexcept {
        auto* raw = new (std::nothrow) io_uring{};
        if (!raw)
            return fail(std::make_error_code(std::errc::not_enough_memory));
        if (const int rc = io_uring_queue_init(entries, raw, flags); rc < 0) {
            delete raw;                       
            return fail(fromRes(rc));
        }
        IoUring ring;
        ring.ring_.reset(raw);            
        return ring;
    }

    Result<io_uring_sqe*> IoUring::getSlot() noexcept {
        if (!ring_)
            return fail(notOpen());

        io_uring_sqe* sqe = io_uring_get_sqe(ring_.get());
        // full: push what we have, then try once more
        if (!sqe) {                           
            if (auto submitted = submit(); !submitted)
                return fail(submitted.error());

            sqe = io_uring_get_sqe(ring_.get());
            if (!sqe)
                return fail(std::make_error_code(std::errc::resource_unavailable_try_again));
        }
        return sqe;
    }

    Result<int> IoUring::submit() noexcept {
        if (!ring_)
            return fail(notOpen());

        int ret = 0;
        do {
            ret = io_uring_submit(ring_.get());
        // interrupted by a signal: just try again
        } while (ret == -EINTR);            
        if (ret < 0)
            return fail(fromRes(ret));
        return ret;
    }

    std::error_code IoUring::queueRead(int fd, void* buf, std::size_t len, void* data) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_read(sqe, fd, buf, static_cast<unsigned>(len), 0);
        });
    }

    std::error_code IoUring::queueWrite(int fd, const void* buf, std::size_t len, void* data) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_write(sqe, fd, buf, static_cast<unsigned>(len), 0);
        });
    }

    std::error_code IoUring::queueRecv(int fd, void* buf, std::size_t len, void* data, int flags) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_recv(sqe, fd, buf, len, flags);
        });
    }

    std::error_code IoUring::queueSend(int fd, const void* buf, std::size_t len, void* data, int flags) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_send(sqe, fd, buf, len, flags);
        });
    }

    std::error_code IoUring::queueRecvMsg(int fd, msghdr* msg, void* data, int flags) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_recvmsg(sqe, fd, msg, static_cast<unsigned>(flags));
        });
    }

    std::error_code IoUring::queueSendMsg(int fd, const msghdr* msg, void* data, int flags) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_sendmsg(sqe, fd, msg, static_cast<unsigned>(flags));
        });
    }

    std::error_code IoUring::queueAccept(int fd, sockaddr* addr, socklen_t* len, void* data, int flags) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_accept(sqe, fd, addr, len, flags);
        });
    }

    std::error_code IoUring::queueTimeout(__kernel_timespec* ts, void* data) noexcept {
        return queueWith(data, [&](io_uring_sqe* sqe) {
            io_uring_prep_timeout(sqe, ts, 0, 0);
        });
    }

} // namespace Burrow::Net