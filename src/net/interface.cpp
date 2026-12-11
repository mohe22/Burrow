#include <burrow/net/Interface.hpp>
#include <burrow/core/error.hpp>

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/route.h>
#include <unistd.h>

#include <cstdint>
#include <utility>


namespace Burrow::Net {
    namespace {
    
        bool copyInterfaceName(ifreq& request,std::string_view name) noexcept {
            
            if (name.empty() || name.size() >= IFNAMSIZ)
                return false;
            std::memcpy(request.ifr_name,name.data(),name.size());
            return true;
        }


        int openControlSocket() noexcept {
            return socket(AF_INET,SOCK_DGRAM | SOCK_CLOEXEC,0);
        }


        std::uint32_t prefixToMask(std::uint8_t prefix) noexcept {
            if (prefix == 0)
                return 0;
            if (prefix == 32)
                return UINT32_MAX;
            return UINT32_MAX << (32U - prefix);
        }
        std::error_code changeRoute(unsigned long request, const std::string& name, const Interface::RouteConfig& config) noexcept {
            if (config.prefix > 32)
                return Error::InvalidPrefix;

            rtentry route{};

            auto* dst = reinterpret_cast<sockaddr_in*>(&route.rt_dst);
            dst->sin_family = AF_INET;
            if (inet_pton(AF_INET, config.destination.c_str(), &dst->sin_addr) != 1)
                return Error::InvalidAddress;

            auto* mask = reinterpret_cast<sockaddr_in*>(&route.rt_genmask);
            mask->sin_family = AF_INET;
            mask->sin_addr.s_addr = htonl(prefixToMask(config.prefix));
            // get the network address by applying the mask to the destination address
            dst->sin_addr.s_addr &= mask->sin_addr.s_addr;

            char dev[IFNAMSIZ]{};
            std::memcpy(dev, name.data(), name.size());
            route.rt_dev = dev;
            route.rt_flags = RTF_UP;

            int control = openControlSocket();
            if (control < 0)
                return Error::SocketFailed;

            const int rc = ioctl(control, request, &route);
            close(control);
            if (rc < 0)
                return Error::IoctlFailed;
            return {};
        }

    } // namespace


    Interface::~Interface() noexcept {
        if (fd_ >= 0)
            close(fd_);
    }


    Interface::Interface(Interface&& other) noexcept
        : fd_(std::exchange(other.fd_, -1)),
        name_(std::move(other.name_)),
        index_(std::exchange(other.index_, 0)) {
    }


    Interface& Interface::operator=(Interface&& other) noexcept {
        
        if (this == &other)
            return *this;

        if (fd_ >= 0)
            close(fd_);

        fd_ = std::exchange(other.fd_, -1);
        name_ = std::move(other.name_);
        index_ = std::exchange(other.index_, 0);

        return *this;
    }


    Result<Interface> Interface::create(std::string_view requestedName) noexcept {
        
        if (requestedName.empty() || requestedName.size() >= IFNAMSIZ) {
            return fail(Error::InvalidInterfaceName);
        }

        int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0)
            return fail(fromErrno()); 

        ifreq request{};
        // IFF_TUN:The interface carries IP packets.
        // IFF_NO_PI: do not provide packet information (protocol, flags) in the
        request.ifr_flags = IFF_TUN | IFF_NO_PI;

        if (!copyInterfaceName(request, requestedName)) {
            close(fd);
            return fail(Error::InvalidInterfaceName);
        }

        // Create the interface.
        if (ioctl(fd, TUNSETIFF, &request) < 0) {
            close(fd);
            return fail(Error::IoctlFailed);
        }

        ifreq indexRequest{};
        // copy the name of the interface created by the kernel into the index request
        if (!copyInterfaceName(indexRequest,request.ifr_name)) {
            close(fd);
            return fail(Error::InvalidInterfaceName);
        }
        // Open control socket. This socket is not used to send packets.
        // it's only used to send configuration requests.
        int control = openControlSocket();

        if (control < 0) {
            close(fd);
            return fail(Error::SocketFailed);
        }

        // request the index of the interface created by the kernel.
        if (ioctl(control,SIOCGIFINDEX,&indexRequest) < 0) {
            close(control);
            close(fd);
            return fail(Error::InterfaceNotFound);
        }

        close(control);

        return Interface(
            fd,
            request.ifr_name,
            indexRequest.ifr_ifindex
        );
    }


    std::error_code Interface::setMtu(std::uint32_t mtuValue) noexcept {
        if (fd_ < 0 || name_.empty())
            return Error::InterfaceNotOpen;

        if (mtuValue == 0)
            return Error::InvalidMtu;

        ifreq request{};

        if (!copyInterfaceName(request, name_))
            return Error::InvalidInterfaceName;

        request.ifr_mtu = static_cast<int>(mtuValue);

        int control = openControlSocket();

        if (control < 0)
            return Error::SocketFailed;

        if (ioctl(control,SIOCSIFMTU,&request) < 0) {
            close(control);
            return Error::IoctlFailed;
        }

        close(control);
        return {};
    }


    Result<std::uint32_t> Interface::mtu() const noexcept {
        if (fd_ < 0 || name_.empty())
            return fail(Error::InterfaceNotOpen);

        ifreq request{};

        if (!copyInterfaceName(request, name_))
            return fail(Error::InvalidInterfaceName);

        int control = openControlSocket();

        if (control < 0)
            return fail(Error::SocketFailed);

        if (ioctl(control,SIOCGIFMTU,&request) < 0) {
            close(control);
            return fail(Error::IoctlFailed);
        }

        close(control);

        return static_cast<std::uint32_t>(request.ifr_mtu);
    }


    std::error_code Interface::addAddress(const AddressConfig& config) noexcept {
        
        if (fd_ < 0 || name_.empty())
            return Error::InterfaceNotOpen;

        if (config.address.empty())
            return Error::InvalidAddress;

        if (config.prefix > 32)
            return Error::InvalidPrefix;

        in_addr address{};

        if (inet_pton(AF_INET,config.address.data(),&address) != 1) {
            return Error::InvalidAddress;
        }

        int control = openControlSocket();

        if (control < 0)
            return Error::SocketFailed;

        ifreq addressRequest{};

        if (!copyInterfaceName(addressRequest,name_)) {
            close(control);
            return Error::InvalidInterfaceName;
        }

        sockaddr_in addressData{};
        addressData.sin_family = AF_INET;
        addressData.sin_addr = address;

        std::memcpy(&addressRequest.ifr_addr,&addressData,sizeof(addressData));

        if (ioctl(control,SIOCSIFADDR,&addressRequest) < 0) {
            close(control);
            return Error::IoctlFailed;
        }

        ifreq maskRequest{};

        if (!copyInterfaceName(maskRequest,name_)) {
            close(control);
            return Error::InvalidInterfaceName;
        }

        sockaddr_in maskData{};
        maskData.sin_family = AF_INET;
        maskData.sin_addr.s_addr = htonl(prefixToMask(config.prefix));

        std::memcpy(&maskRequest.ifr_netmask,&maskData,sizeof(maskData));

        if (ioctl(control,SIOCSIFNETMASK,&maskRequest) < 0) {
            close(control);
            return Error::IoctlFailed;
        }

        close(control);
        return {};
    }


    std::error_code Interface::removeAddress(const AddressConfig& config) noexcept {
        
        if (fd_ < 0 || name_.empty())
            return Error::InterfaceNotOpen;

        if (config.address.empty())
            return Error::InvalidAddress;

        in_addr address{};

        if (inet_pton(AF_INET,config.address.data(),&address) != 1) {
            return Error::InvalidAddress;
        }

        int control = openControlSocket();

        if (control < 0)
            return Error::SocketFailed;

        ifreq request{};

        if (!copyInterfaceName(request, name_)) {
            close(control);
            return Error::InvalidInterfaceName;
        }

        sockaddr_in addressData{};
        addressData.sin_family = AF_INET;

        /*
        * The legacy IPv4 ioctl API removes the primary
        * address by setting it to zero.
        */
        addressData.sin_addr.s_addr = 0;

        std::memcpy(&request.ifr_addr,&addressData,sizeof(addressData));

        if (ioctl(control,SIOCSIFADDR,&request) < 0) {
            close(control);
            return Error::IoctlFailed;
        }

        close(control);
        return {};
    }


    std::error_code Interface::setUp(bool up) noexcept {
        
        if (fd_ < 0 || name_.empty())
            return Error::InterfaceNotOpen;

        int control = openControlSocket();

        if (control < 0)
            return Error::SocketFailed;

        ifreq request{};

        if (!copyInterfaceName(request, name_)) {
            close(control);
            return Error::InvalidInterfaceName;
        }

        if (ioctl(control,SIOCGIFFLAGS,&request) < 0) {
            close(control);
            return Error::IoctlFailed;
        }

        if (up)
            request.ifr_flags |= IFF_UP;
        else
            request.ifr_flags &= static_cast<short>(~IFF_UP);

        if (ioctl(control,SIOCSIFFLAGS, &request) < 0) {
            close(control);
            return Error::IoctlFailed;
        }

        close(control);
        return {};
    }


    Result<bool> Interface::isUp() const noexcept {
        
        if (fd_ < 0 || name_.empty())
            return fail(Error::InterfaceNotOpen);

        int control = openControlSocket();

        if (control < 0)
            return fail(Error::SocketFailed);

        ifreq request{};

        if (!copyInterfaceName(request, name_)) {
            close(control);
            return fail(Error::InvalidInterfaceName);
        }

        if (ioctl(control,SIOCGIFFLAGS,&request) < 0) {
            close(control);
            return fail(Error::IoctlFailed);
        }

        close(control);

        return (request.ifr_flags & IFF_UP) != 0;
    }

    std::error_code Interface::addRoute(const RouteConfig& config) noexcept {
        if (fd_ < 0 || name_.empty())
            return Error::InterfaceNotOpen;
        return changeRoute(SIOCADDRT, name_, config);
    }

    std::error_code Interface::removeRoute(const RouteConfig& config) noexcept {
        if (fd_ < 0 || name_.empty())
            return Error::InterfaceNotOpen;
        return changeRoute(SIOCDELRT, name_, config);
    }

    std::error_code Interface::configure(std::uint32_t mtuValue,std::string_view address,std::uint8_t prefix,bool bringUp) noexcept {
        std::error_code error = setMtu(mtuValue);

        if (error)
            return error;

        error = addAddress({
            .address = address,
            .prefix = prefix,
            .replace = false
        });

        if (error)
            return error;

        if (bringUp)
            return setUp(true);

        return {};
    }

} // namespace Burrow::Net