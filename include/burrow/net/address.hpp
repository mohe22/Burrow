#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <string>
#include <string_view>

#include <burrow/core/result.hpp>
#include <burrow/net/error.hpp>

namespace Burrow::Net {

    class Address {
    public:
        Address() = default;

        Address(const Address&) = default;
        Address& operator=(const Address&) = default;
        
        Address(Address&&) noexcept = default;
        Address& operator=(Address&&) noexcept = default;
        
        static Result<Address> from(const sockaddr_in& addr) noexcept;
        static Result<Address> make(std::string_view) noexcept;
        static Result<sockaddr_in> parseAddress(std::string_view) noexcept;

        static bool validIP(std::string_view) noexcept;
        static bool validPort(const uint32_t port) noexcept;

        // Setters
        bool setIP(std::string_view) noexcept;
        bool setPort(uint16_t) noexcept;

        // Getters
        [[nodiscard]] sa_family_t family() const noexcept;
        [[nodiscard]] uint32_t ip() const noexcept;
        [[nodiscard]] uint16_t port() const noexcept;
        [[nodiscard]] std::string toString() const;

        // Socket address
        [[nodiscard]] sockaddr* data() noexcept;
        [[nodiscard]] const sockaddr* data() const noexcept;

        [[nodiscard]] socklen_t* lengthPtr() noexcept;
        [[nodiscard]] const socklen_t* lengthPtr() const noexcept;
        [[nodiscard]] socklen_t length() const noexcept;
        // Reset
        void reset() noexcept;

        // Comparison
        bool operator==(const Address& other) const noexcept;

    private:
        sockaddr_in addr_{};
        socklen_t length_{sizeof(sockaddr_in)};
    };

}