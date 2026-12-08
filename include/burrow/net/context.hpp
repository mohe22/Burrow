#pragma once

#include <sys/socket.h>
#include <sys/uio.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <burrow/core/log.hpp>
#include <burrow/core/bytes.hpp>
#include <burrow/core/constants.hpp>
#include <burrow/net/address.hpp>

namespace Burrow::Net {

template <std::size_t Entries>
class BasicPoolContext;

// One in-flight I/O operation: owns its buffer, peer address and msghdr.
// Contexts are never created on their own: they live inside a pool and are
// handed out as non-owning pointers see BasicPoolContext.
class Context {
public:
    // Recv  = receive UDP packet,  Send = send UDP packet
    // Read  = read from TUN,Write = write to TUN
    // Timer = timeout event
    enum class Kind : std::uint8_t { Recv, Send, Read, Write, Timer };
    static constexpr std::string_view toString(Kind k) noexcept {
        switch (k) {
            case Context::Kind::Recv:  return "udp-recv";
            case Context::Kind::Send:  return "udp-send";
            case Context::Kind::Read:  return "tun-read";
            case Context::Kind::Write: return "tun-write";
            case Context::Kind::Timer: return "timer";
        }
        return "unknown";
    }
    Context() = default;
    ~Context() = default;
    Context(const Context&) = delete;
    Context& operator=(const Context&) = delete;
    Context(Context&&) = delete;
    Context& operator=(Context&&) = delete;


    // Returns the msghdr to pass to io_uring_prep_recvmsg().
    [[nodiscard]] msghdr* makeRecvMsg() noexcept {
        kind_ = Kind::Recv;
        packetSize_ = 0;
        return udpMessage_.configure(buffer_.data(), buffer_.size(), address_);
    }

    // Returns the msghdr to pass to io_uring_prep_sendmsg().
    // Call setPacketSize() (and setAddress()) first.
    [[nodiscard]] msghdr* makeSendMsg() noexcept {
        kind_ = Kind::Send;
        return udpMessage_.configure(buffer_.data(), packetSize_, address_);
    }

   

    // Reads a packet from the TUN interface into the buffer starting at `offset`.
    // Reserving space at the beginning allows the protocol header to be prepended
    // later without allocating another buffer or moving the packet.
    [[nodiscard]] ByteSpan makeTunRead(size_t offset) noexcept {
        kind_ = Kind::Read;
        packetSize_ = 0;

        if (offset > buffer_.size())
            return {};

        return {buffer_.data() + offset, buffer_.size() - offset};
    }
    // Returns the packet data starting at `offset`.
    // Used when writing a decrypted packet to the TUN interface, skipping
    // the protocol header that precedes the actual IP packet.
    [[nodiscard]] ConstByteSpan makeTunWrite(size_t offset) noexcept {
        kind_ = Kind::Write;
        if (offset > buffer_.size() || packetSize_ > buffer_.size() - offset)
            return {};

        return {buffer_.data() + offset, packetSize_};
    }

    void makeTimeout() noexcept { kind_ = Kind::Timer; }




    [[nodiscard]] Kind kind() const noexcept { return kind_; }

    void setPacketSize(std::size_t size) noexcept {
        packetSize_ = std::min(size, buffer_.size());
    }
    [[nodiscard]] std::size_t packetSize() const noexcept { return packetSize_; }

    void setAddress(const Address& address) noexcept { address_ = address; }
    [[nodiscard]] Address& address() noexcept { return address_; }
    [[nodiscard]] const Address& address() const noexcept { return address_; }

    // Full buffer (for writing a packet into it).
    [[nodiscard]] ByteSpan buffer() noexcept { return buffer_; }
    [[nodiscard]] ConstByteSpan buffer() const noexcept { return buffer_; }

    // Just the valid packet bytes [0, packetSize).
    [[nodiscard]] ByteSpan payload() noexcept { return {buffer_.data(), packetSize_}; }
    [[nodiscard]] ConstByteSpan payload() const noexcept { return {buffer_.data(), packetSize_}; }

    
private:
    template <std::size_t>
    friend class BasicPoolContext;
    // the reset is used only by the pool. 
    void reset() noexcept {
        kind_ = Kind::Recv;
        packetSize_ = 0;
        udpMessage_ = {};
        address_.reset();
    }

    struct UDPMessage {
        msghdr header{};
        iovec iov{};

        msghdr* configure(void* data, std::size_t len, Address& address) noexcept {
            iov = {.iov_base = data, .iov_len = len};
            header = {};
            header.msg_name = address.data();
            header.msg_namelen = address.length();
            header.msg_iov = &iov;
            header.msg_iovlen = 1;
            return &header;
        }
    };

    std::array<Byte, kBufferSize> buffer_{};
    UDPMessage udpMessage_{};
    Address address_{};
    // number of valid bytes in buffer_
    std::size_t packetSize_{0}; 
    Kind kind_{Kind::Recv};
    // guards against double acquire/release
    bool inUse_{false};           
};

// Fixed-size pool with an O(1) free list. Not thread-safe (one per ring).
// Ownership model: the pool owns every Context acquire() hands out a
// non-owning Context*. Give it back with release().
template <std::size_t Entries>
class BasicPoolContext {
    static_assert(Entries > 0);
    using Index = std::conditional_t<(Entries <= 0xFFFF), std::uint16_t, std::uint32_t>;

public:
    BasicPoolContext() noexcept {
        for (std::size_t i = 0; i < Entries; ++i)
            freeList_[i] = i;
    }
    ~BasicPoolContext() = default;
    BasicPoolContext(const BasicPoolContext&) = delete;
    BasicPoolContext& operator=(const BasicPoolContext&) = delete;
    BasicPoolContext(BasicPoolContext&&) = delete;
    BasicPoolContext& operator=(BasicPoolContext&&) = delete;
  
    [[nodiscard]] Result<Context*> acquire() noexcept {
        if (freeCount_ == 0) {
            return fail(Error::Exhausted);
        }
        const Index idx = freeList_[--freeCount_];
        Context& ctx = contexts_[idx];
        if (ctx.inUse_) {
            ++freeCount_;
            return fail(Error::InvalidFreeListEntry);
        }
        ctx.reset();
        ctx.inUse_ = true;
        Log::trace("acquire ctx {} (free {}/{})", idx, freeCount_, Entries);
        return &ctx;
    }

    std::error_code release(Context* ctx) noexcept {
        if (ctx == nullptr) {
            Log::error("release: null context");
            return make_error_code(Error::NullPointer);
        }
        if (!owns(ctx)) {
            return make_error_code(Error::InvalidFreeListEntry);
        }
        const auto idx = static_cast<Index>(ctx - contexts_.data());
        if (!ctx->inUse_) {
            return make_error_code(Error::InvalidFreeListEntry);
        }
        ctx->inUse_ = false;
        freeList_[freeCount_++] = idx;
        Log::trace("release ctx {} (free {}/{})", idx, freeCount_, Entries);
        return {};
    }

    [[nodiscard]] std::size_t available() const noexcept { return freeCount_; }
    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return Entries; }
    [[nodiscard]] bool owns(const Context* ctx) const noexcept {
        return ctx >= contexts_.data() && ctx < contexts_.data() + Entries;
    }
private:
    std::array<Context, Entries> contexts_{};
    std::array<Index, Entries> freeList_{};
    std::size_t freeCount_{Entries};
};

using PoolContext = BasicPoolContext<kRingEntries>;

} // namespace Burrow::Net