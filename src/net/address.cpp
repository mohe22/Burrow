#include <burrow/net/address.hpp>

#include <arpa/inet.h>
#include <charconv>
#include <cstring>

namespace Burrow::Net {

    bool Address::validIP(const std::string_view ip) noexcept {
        if (ip.empty() || ip.size() >= INET_ADDRSTRLEN)
            return false;

        char buffer[INET_ADDRSTRLEN];

        std::memcpy(buffer, ip.data(), ip.size());
        buffer[ip.size()] = '\0';

        in_addr addr{};
        return inet_pton(AF_INET, buffer, &addr) == 1;
    }

    bool Address::validPort(const uint32_t port) noexcept {
        return port >= 1 && port <= 65535;
    }

    
    Result<sockaddr_in> Address::parseAddress(std::string_view addr) noexcept {
        const auto colon = addr.rfind(':');

        if (colon == std::string_view::npos ||colon == 0 || colon + 1 >= addr.size())
            return fail(Error::InvalidAddress);

        const auto ipStr = addr.substr(0, colon);
        const auto portStr = addr.substr(colon + 1);

        sockaddr_in result{};
        result.sin_family = AF_INET;

        if (ipStr.size() >= INET_ADDRSTRLEN)
            return fail(Error::ConvertFailed);

        char ipBuffer[INET_ADDRSTRLEN]{};
        std::memcpy(ipBuffer, ipStr.data(), ipStr.size());

        if (inet_pton(AF_INET, ipBuffer, &result.sin_addr) != 1)
            return fail(Error::ConvertFailed);

        uint32_t port = 0;
    
        const auto [ptr, ec] = std::from_chars(portStr.data(),portStr.data() + portStr.size(),port);

        if (ec != std::errc{} || ptr != portStr.data() + portStr.size() ||!validPort(port))
            return fail(Error::InvalidPort);

        result.sin_port = htons(static_cast<uint16_t>(port));

        return result;
    }
        
    
    Result<Address> Address::from(const sockaddr_in& addr) noexcept {
        if (addr.sin_family != AF_INET)
            return fail(Error::InvalidAddress);
        Address result{};
        result.addr_ = addr;
        result.length_ = sizeof(sockaddr_in);
        return result;
    }
    Result<Address> Address::make(const std::string_view str) noexcept {
        auto parsed = parseAddress(str);

        if (!parsed)
            return fail(parsed.error());

        Address result{};
        result.addr_ = parsed.value();
        return result;
    }
    bool Address::setIP(const std::string_view ip) noexcept {
        if (ip.empty() || ip.size() >= INET_ADDRSTRLEN)
            return false;

        char buffer[INET_ADDRSTRLEN];

        std::memcpy(buffer, ip.data(), ip.size());
        buffer[ip.size()] = '\0';

        in_addr result{};

        if (inet_pton(AF_INET, buffer, &result) != 1)
            return false;

        addr_.sin_addr = result;
        return true;
    }

    bool Address::setPort(const uint16_t port) noexcept {
        if (!validPort(port))
            return false;

        addr_.sin_port = htons(port);
        return true;
    }

    sa_family_t Address::family() const noexcept {
        return addr_.sin_family;
    }

    uint32_t Address::ip() const noexcept {
        return ntohl(addr_.sin_addr.s_addr);
    }

    uint16_t Address::port() const noexcept {
        return ntohs(addr_.sin_port);
    }

    std::string Address::toString() const {
        char buffer[INET_ADDRSTRLEN]{};

        if (inet_ntop(AF_INET, &addr_.sin_addr,
                      buffer, sizeof(buffer)) == nullptr)
            return {};

        return std::string(buffer) + ":" + std::to_string(port());
    }

    sockaddr* Address::data() noexcept {
        return reinterpret_cast<sockaddr*>(&addr_);
    }

    const sockaddr* Address::data() const noexcept {
        return reinterpret_cast<const sockaddr*>(&addr_);
    }

    socklen_t* Address::lengthPtr() noexcept {
        return &length_;
    }

    const socklen_t* Address::lengthPtr() const noexcept {
        return &length_;
    }

    socklen_t Address::length() const noexcept {
        return length_;
    }
    void Address::reset() noexcept {
        addr_ = {};
        addr_.sin_family = AF_INET;
        length_ = sizeof(sockaddr_in);
    }

    bool Address::operator==(const Address& other) const noexcept {
        return addr_.sin_family == other.addr_.sin_family &&
               addr_.sin_port == other.addr_.sin_port &&
               addr_.sin_addr.s_addr == other.addr_.sin_addr.s_addr;
    }
 
}