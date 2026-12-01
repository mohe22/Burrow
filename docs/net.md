# Net module

The net module moves packets between two places:

* a **UDP socket**: the encrypted tunnel to the other side
* a **TUN device**: the virtual network card that the operating system sends traffic into

It runs on one thread and uses Linux `io_uring`. It does not allocate memory for each packet.

| Part | What it is |
|---|---|
| `EventLoop` | The main class. You write a class that derives from it. |
| `Context` and `PoolContext` | One packet in progress, and the fixed set of them |
| `IoUring` | A small wrapper around one `io_uring` |
| `Address` | An IPv4 address and port |
| `Net::Error` | The error codes of this module |

---

## 1. EventLoop

### 1.1 What it does

The event loop waits for packets and calls your code when one arrives.

```
 UDP packet arrives  ──►  onUdpPacket()  ──►  you answer: Drop / WriteTun / SendUdp
 TUN packet arrives  ──►  onTunPacket()  ──►  you answer: Drop / WriteTun / SendUdp
 every second        ──►  onTick()
```

Your code does not start any I/O. You only look at the packet and say what should happen to it. The loop does the rest.

At the start, the loop will arm `kRecvDepth` which is 8 by defualt for UDP receive, `kTunReadDepth` is 8 for TUN receive, and 1 for timer.

### 1.2 Example

```cpp
class Tunnel final : public EventLoop {
public:
   Tunnel(int udp, int tun, std::string peer)
        : udp_(udp), tun_(tun), peer_(std::move(peer)) {}

protected:
    // A packet came from the other side: write it to the TUN device.
    Result<Action> onUdpPacket(Context*, size_t) override {
        return Action::WriteTun;
    }

    // The OS gave us a packet: send it to the other side.
    Result<Action> onTunPacket(Context* ctx, size_t) override {
        auto address = Address::make(peer_);     // parsed every time only to keep the example short
        if (!address)
            return fail(address.error());
        ctx->setAddress(*address);               // where to send it
        return Action::SendUdp;
    }

    void onTick() override {}

    int udpFd() noexcept override { return udp_; }
    int tunFd() noexcept override { return tun_; }

private:
    int udp_, tun_;
    std::string peer_;
};

int main() {
    // open the UDP socket and the TUN device first
    auto loop = std::make_unique<Tunnel>(udp, tun, "203.0.113.5:51820");
    if (auto result = loop->run(); !result)
        Log::critical("event loop failed: {}", result.error().message());
}
```

Create the loop with `std::make_unique`. It contains all the packet buffers, which is too much for the stack.

### 1.3 What you write

You must write these five functions:

| Function | When it is called | What you do |
|---|---|---|
| `onUdpPacket(ctx, size)` | A UDP packet arrived. | Look at it, change it, return an `Action`. |
| `onTunPacket(ctx, size)` | A packet came from the TUN device. | Same. |
| `onTick()` | Every second. | Do timer work (timeouts, keepalives). |
| `udpFd()` | The loop needs the UDP socket. | Return it. |
| `tunFd()` | The loop needs the TUN file descriptor. | Return it. |

You can also write these. They already have a default that does nothing, or only logs.

| Function | When it is called |
|---|---|
| `onUdpSendComplete(ctx, size)` | A UDP packet was sent. |
| `onTunSendComplete(ctx, size)` | A packet was written to the TUN device. |
| `onUdpError(ctx, kind, error)` | A UDP operation failed, or `onUdpPacket` returned an error. |
| `onTunError(ctx, kind, error)` | A TUN operation failed, or `onTunPacket` returned an error. |

### 1.4 What you return

The two packet functions return `Result<Action>`:

| You return | What the loop does |
|---|---|
| `Action::Drop` | Throws the packet away. |
| `Action::WriteTun` | Writes the packet to the TUN device. |
| `Action::SendUdp` | Sends the packet over UDP to `ctx->address()`. |
| an error, like `fail(...)` | Throws the packet away and calls `onUdpError` or `onTunError`. |

### 1.5 Working with the packet

The packet is in `ctx`:

| Function | What it gives you |
|---|---|
| `ctx->payload()` | The bytes of the packet. |
| `ctx->buffer()` | The whole buffer, where you can write your answer. |
| `ctx->setPacketSize(n)` | Says how many bytes to send or write. |
| `ctx->address()` | After a UDP receive: who sent it. |
| `ctx->setAddress(a)` | Where to send it. |

* The answer goes into the **same buffer**, and it must start at the beginning of the buffer.
* After a UDP receive, `ctx->address()` is the sender. If you return `SendUdp` without calling `setAddress`, the answer goes back to the sender.
* For a packet that came from the TUN device there is no sender, so call `setAddress` first.
* If you change the packet in place, call `setPacketSize` with the new length.
* `setAddress` makes a **copy** of the address you give it. Your own `Address` stays the same, so you can keep one and use it for every packet.
### 1.6 Rules for your functions

1. **Never call `release(ctx)`.** The loop gives the context back by itself.
2. **Do not keep the `Context*`** after you return. It is not yours anymore.
3. **Do not throw.** An exception ends the program.
4. **Do not wait or sleep.** There is only one thread. If one function is slow, all traffic stops.

### 1.7 What happens to one packet

1. The packet arrives and the loop calls your function.
2. You return an `Action`.
3. The loop takes a **new** context from the pool, so it can keep waiting for the next packet.
4. The old context, which holds your packet, is used to send or write it.
5. When the send or write is done, the context goes back to the pool.

With `Drop`, or with an error, no new context is needed. The same context starts waiting again.

If the pool is empty when you return `SendUdp` or `WriteTun`, the packet is **dropped**, and the same context starts waiting again. This is normal for UDP. If you see it often, make `kRingEntries` bigger.

### 1.8 Errors

Errors can come from three places:

* a receive or a read failed
* a send or a write failed
* your packet function returned an error

All of them go to `onUdpError` (for UDP) or `onTunError` (for TUN). You decide what happens next:

| You return | What the loop does |
|---|---|
| `ErrorAction::Continue` | Keeps running. |
| `ErrorAction::Stop` | Stops the loop. |

The default only writes a debug log and continues. Return `Stop` only when nothing can work anymore, for example when the socket is closed.

```cpp
ErrorAction onUdpError(const Context&, Context::Kind kind, std::error_code ec) noexcept override {
    if (ec == std::errc::bad_file_descriptor)
        return ErrorAction::Stop;
    return ErrorAction::Continue;       // one bad packet is not a reason to stop
}
```

### 1.9 Starting and stopping

* `run()` blocks the thread. It returns success after `stop()`, or an error if something fatal happened.
* `run()` fails right away if the ring cannot be created (for example `io_uring` is blocked in a container) or if the first operations cannot be started.
* `stop()` can be called from another thread or from a signal handler. It only sets a flag.
* The loop sees the flag when the next event arrives. The timer fires every second, so it stops within one second.
* **You can call `run()` only once for each loop object.** To start again, make a new object.

```cpp
EventLoop* gLoop = nullptr;
void onSignal(int) { if (gLoop) gLoop->stop(); }

gLoop = loop.get();
std::signal(SIGINT, onSignal);
std::signal(SIGTERM, onSignal);
auto result = loop->run();
gLoop = nullptr;
```



## 2. Context and the pool

A `Context` is one packet in progress. It holds a buffer of `kBufferSize` bytes, an address, and what the kernel needs to read or write them. While an operation is running, the kernel uses the context, so a context **cannot be copied or moved**.

Every context has a **kind**. It says what the context is doing now:

| Kind | Meaning |
|---|---|
| `Recv` | waiting for a UDP packet |
| `Send` | sending a UDP packet |
| `Read` | waiting for a packet from TUN |
| `Write` | writing a packet to TUN |
| `Timer` | waiting for the timer |

The **pool** (`PoolContext`) owns `kRingEntries` contexts. The loop takes one with `acquire()` and gives it back with `release()`.

| Function | What it does |
|---|---|
| `acquire()` | Gives a free context, already clean. It returns `Error::Exhausted` if none is free. |
| `release(ctx)` | Gives a context back. If you pass something wrong (`nullptr`, a context that is already free, or one from another pool), it returns an error and the pool stays as it was. |
| `available()` | How many contexts are free. |

`acquire()` and `release()` take the same time for any pool size. The buffer is not cleared when a context is reused, so only trust the first `packetSize` bytes.

---

## 3. IoUring

`IoUring` owns one `io_uring`. You can move it but not copy it. Use one per thread.

Working with it has two steps:

1. **`queue...()`** puts a request in the queue. The kernel does not know about it yet.
2. **`wait(callback)`** sends all queued requests to the kernel, then waits. It calls your callback once for each finished request with two values: the `data` you gave when you queued it (the event loop gives the `Context*`), and `res`. `res` is the number of bytes, or a negative error number.

| Function | Request |
|---|---|
| `queueRead`, `queueWrite` | read or write a file descriptor, such as the TUN device |
| `queueRecv`, `queueSend` | receive or send on a connected socket |
| `queueRecvMsg`, `queueSendMsg` | receive or send a datagram with an address |
| `queueAccept` | accept a connection |
| `queueTimeout` | wait some time, then complete with `-ETIME` |
| `submit()` | send the queued requests now, without waiting |

Everything you pass to `queue...()` (buffers, addresses, timeouts) must stay where it is until the request is done.

An error from these functions is a `std::error_code`:

* the kernel said no: the code holds the error number
* the queue is full: `EAGAIN`
* the ring is closed: `EBADF`

Be careful with the two result styles:

```cpp
if (auto ec = ring.queueRead(...))      // std::error_code: true means ERROR
if (auto r  = ring.submit())            // Result<T>: true means it WORKED
```

---

## 4. Address

An `Address` is an IPv4 address and a port, stored so it can be given directly to the kernel.

| Function | What it does |
|---|---|
| `Address::make("1.2.3.4:51820")` | Reads an address from text. It returns an error if the text is wrong. |
| `toString()` | The address as text. |
| `data()`, `length()` | The values you give to socket functions. |
| `reset()` | Makes the address empty. |

An `Address` can be moved but not copied (see the note in section 1.5).

---

## 5. Errors

`Net::Error` works as a `std::error_code`. You can return it directly and compare it:

```cpp
if (r.error() == Net::Error::Exhausted) { ... }
```

| Error | Meaning |
|---|---|
| `UnsupportedFamily` | The address is not IPv4. |
| `InvalidAddress` | The address text is wrong. |
| `InvalidPort` | The port is not between 1 and 65535. |
| `NullPointer` | A null pointer was given. |
| `ConvertFailed` | The IP text could not be converted. |
| `Exhausted` | The pool has no free context. |
| `InvalidFreeListEntry` | A context was in the wrong state when the pool used it. |