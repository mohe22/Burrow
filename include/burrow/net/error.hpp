#pragma once


#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>

namespace Burrow::Net {
    enum class Error : int {
        // Address
        UnsupportedFamily = 1,
        InvalidAddress,
        InvalidPort,
        NullPointer,
        ConvertFailed,

        // Context
        Exhausted,
        InvalidFreeListEntry,

        // Interface
        InvalidInterfaceName,
        InterfaceNotOpen,
        InvalidMtu,
        InvalidPrefix,
        InterfaceNotFound,

        // System operations
        OpenFailed,
        SocketFailed,
        IoctlFailed,
        PermissionDenied,
      

        // UDP socket
        UdpSocketFailed,
        BindFailed,
        AddressInUse,
        ConnectFailed,
        SocketNotOpen,

        // IPv4 packet
        InvalidPacketSize,
        InvalidIPVersion,
        InvalidIPHeaderLength,
        InvalidIPTotalLength,
        InvalidIPTTL,
        InvalidIPChecksum,
        InvalidIPFragment,
        SpoofedIpAddress
    };

    constexpr std::string_view toString(Error e) noexcept {
        switch (e) {
            case Error::UnsupportedFamily:
                return "Unsupported address family";
            case Error::InvalidAddress:
                return "Invalid address";
            case Error::InvalidPort:
                return "Invalid port (valid range: 1-65535)";
            case Error::NullPointer:
                return "Null pointer";
            case Error::ConvertFailed:
                return "Address conversion failed";
            case Error::Exhausted:
                return "Context pool exhausted (no available contexts)";
            case Error::InvalidFreeListEntry:
                return "Invalid free list entry (context is already in use)";
            case Error::InvalidInterfaceName:
                return "Invalid interface name";
            case Error::InterfaceNotOpen:
                return "Network interface is not open";
            case Error::InvalidMtu:
                return "Invalid MTU";
            case Error::InvalidPrefix:
                return "Invalid address prefix length";
            case Error::InterfaceNotFound:
                return "Network interface not found";
            case Error::OpenFailed:
                return "Failed to open TUN device";

            case Error::SocketFailed:
                return "Failed to open control socket";

            case Error::IoctlFailed:
                return "Network ioctl operation failed";

            case Error::PermissionDenied:
                return "Permission denied; CAP_NET_ADMIN is required";
            case Error::UdpSocketFailed:
                return "Failed to create UDP socket";
            case Error::BindFailed:
                return "Failed to bind UDP socket";
            case Error::AddressInUse:
                return "Address already in use (another process is on this port)";
            case Error::ConnectFailed:
                return "Failed to connect UDP socket to the server";
            case Error::SocketNotOpen:
                return "UDP socket is not open";
            case Error::InvalidPacketSize:
                return "Invalid IPv4 packet size";
            case Error::InvalidIPVersion:
                return "Unsupported IP version";
            case Error::InvalidIPHeaderLength:
                return "Invalid IPv4 header length";
            case Error::InvalidIPTotalLength:
                return "Invalid IPv4 total length";
            case Error::InvalidIPTTL:
                return "Invalid IPv4 TTL";
            case Error::InvalidIPChecksum:
                return "Invalid IPv4 header checksum";
            case Error::InvalidIPFragment:
                return "IPv4 fragmentation is not supported";
            case Error::SpoofedIpAddress:
                return "Src Address is spoofed from another session";
        }

        return "Unknown Net::Error value";
    }

    class ErrorCategory final : public std::error_category {
    public:
        const char* name() const noexcept override { return "Net"; }
        std::string message(int c) const override {
            return std::string(toString(static_cast<Error>(c)));
        }
    };

    // one object for the whole program
    inline const std::error_category& category() noexcept {
        static const ErrorCategory c;      
        return c;
    }

    inline std::error_code make_error_code(Error e) noexcept {
        return {static_cast<int>(e), category()};
    }

} // namespace Burrow::Net

// this will allow an implicit coverstion from our Eum "Error" to error_code.
template <>
struct std::is_error_code_enum<Burrow::Net::Error> : std::true_type {};