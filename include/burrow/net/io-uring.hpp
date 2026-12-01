#pragma once

#include <burrow/core/error.hpp>
#include <burrow/core/result.hpp>

#include <liburing.h>
#include <sys/socket.h>

#include <cstddef>
#include <cstdint>
#include <memory>

namespace Burrow::Net {

/**
 * wrapper over one io_uring instance.
 * NOT thread-safe (shoud be?): use one IoUring per thread.
 *
 * queue*() only fills a submission slot, nothing reaches the kernel yet.
 * wait() submits everything queued and then waits for completions.
 * Buffers, msghdr, addresses and timespecs passed to queue*() must stay valid
 * and must not move until the completion arrives.
 *
 * Errors are std::error_code: a kernel failure is system_category() with the errno,
 * a full queue is EAGAIN, a closed ring is EBADF.
 */
class IoUring {
public:
    IoUring() = default;
    IoUring(const IoUring&) = delete;
    IoUring& operator=(const IoUring&) = delete;
    IoUring(IoUring&&) noexcept = default;
    IoUring& operator=(IoUring&&) noexcept = default;
    ~IoUring() = default;

    [[nodiscard]] static Result<IoUring> create(unsigned entries, unsigned flags) noexcept;

    void close() noexcept { ring_.reset(); }
    [[nodiscard]] bool valid() const noexcept { return ring_ != nullptr; }

    // `data` comes back untouched in the completion callback. len must fit in an unsigned int.
    // Read and write use offset 0, meant for streams (TUN, pipes) where the offset is ignored.
    [[nodiscard]] std::error_code queueRead(int fd, void* buf, std::size_t len, void* data = nullptr) noexcept;
    [[nodiscard]] std::error_code queueWrite(int fd, const void* buf, std::size_t len, void* data = nullptr) noexcept;
    [[nodiscard]] std::error_code queueRecv(int fd, void* buf, std::size_t len, void* data = nullptr, int flags = 0) noexcept;
    [[nodiscard]] std::error_code queueSend(int fd, const void* buf, std::size_t len, void* data = nullptr, int flags = MSG_NOSIGNAL) noexcept;
    [[nodiscard]] std::error_code queueRecvMsg(int fd, msghdr* msg, void* data = nullptr, int flags = 0) noexcept;
    [[nodiscard]] std::error_code queueSendMsg(int fd, const msghdr* msg, void* data = nullptr, int flags = MSG_NOSIGNAL) noexcept;
    [[nodiscard]] std::error_code queueAccept(int fd, sockaddr* addr, socklen_t* len, void* data = nullptr, int flags = 0) noexcept;

    // Relative timeout, completes with -ETIME when it expires. `ts` must stay valid until wait()/submit() ran.
    [[nodiscard]] std::error_code queueTimeout(__kernel_timespec* ts, void* data = nullptr) noexcept;

    // Submit everything queued. Returns how many entries were submitted.
    [[nodiscard]] Result<int> submit() noexcept;

    /**
     * Submit pending entries, block until at least one completion is ready,
     * then call cb(void* data, int res) for every ready completion.
     * res is the byte count (or result), or -errno on failure.
     * Returns the number of completions handled (0 if interrupted by a signal).
     *
     * cb may call queue*() to re-arm. cb must not throw.
     */
    template <typename Callback>
    [[nodiscard]] Result<unsigned> wait(Callback&& cb) noexcept {
        if (!ring_)
            return fail(notOpen());

        const int ret = io_uring_submit_and_wait(ring_.get(), 1);
        if (ret < 0 && ret != -EINTR)
            return fail(fromRes(ret));

        unsigned head = 0;
        unsigned n = 0;
        io_uring_cqe* cqe = nullptr;
        io_uring_for_each_cqe(ring_.get(), head, cqe) {
            cb(io_uring_cqe_get_data(cqe), cqe->res);
            ++n;
        }
        io_uring_cq_advance(ring_.get(), n);
        return n;
    }

private:
    struct RingDeleter {
        void operator()(io_uring* ring) const noexcept {
            io_uring_queue_exit(ring);
            delete ring;
        }
    };

    [[nodiscard]] static std::error_code notOpen() noexcept {
        return std::make_error_code(std::errc::bad_file_descriptor);
    }

    [[nodiscard]] Result<io_uring_sqe*> getSlot() noexcept;

    // Get a slot, let `Callback` fill it, attach `data`.
    template <typename Callback>
    [[nodiscard]] std::error_code queueWith(void* data, Callback&& callback) noexcept {
        auto sqe = getSlot();
        if (!sqe)
            return sqe.error();
        callback(*sqe);
        io_uring_sqe_set_data(*sqe, data);
        return {};
    }
    std::unique_ptr<io_uring, RingDeleter> ring_;
};

} // namespace Burrow::Net