#pragma once

#include <burrow/core/result.hpp>
#include <burrow/net/error.hpp>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace Burrow::Net {

    class Interface {
    public:
        struct RouteConfig {
            std::string destination;
            std::uint8_t prefix = 24;
            std::optional<std::string> gateway;
            std::optional<std::string> device;
        };

        struct AddressConfig {
            std::string_view address;
            std::uint8_t prefix = 24;
            bool replace = false;
        };

        Interface() noexcept = default;
        ~Interface() noexcept;

        Interface(const Interface&) = delete;
        Interface& operator=(const Interface&) = delete;
        Interface(Interface&& other) noexcept;
        Interface& operator=(Interface&& other) noexcept;

        // Creates a layer-3 TUN device. A name such as "tun%d" lets the kernel
        // choose the first available name, for example "tun0".
        [[nodiscard]] static Result<Interface>
        create(std::string_view name) noexcept;

        [[nodiscard]] std::string_view name() const noexcept { return name_; }
        [[nodiscard]] int fd() const noexcept { return fd_; }
        [[nodiscard]] int index() const noexcept { return index_; }

        [[nodiscard]] std::error_code setMtu(std::uint32_t mtu) noexcept;
        [[nodiscard]] Result<std::uint32_t> mtu() const noexcept;

        [[nodiscard]] std::error_code addAddress(const AddressConfig& config) noexcept;
        [[nodiscard]] std::error_code removeAddress(const AddressConfig& config) noexcept;

        [[nodiscard]] std::error_code setUp(bool up = true) noexcept;
        [[nodiscard]] Result<bool> isUp() const noexcept;

        [[nodiscard]] std::error_code addRoute(const RouteConfig& config) noexcept;
        [[nodiscard]] std::error_code removeRoute(const RouteConfig& config) noexcept;


        // Applies the configuration supplied by ServerInterface.
        [[nodiscard]] std::error_code configure(std::uint32_t mtu,std::string_view address,std::uint8_t prefix,bool bringup = true) noexcept;

    private:
        explicit Interface(int fd, std::string name, int index) noexcept
            : fd_(fd), name_(std::move(name)), index_(index) {}

        int fd_ = -1;
        std::string name_;
        int index_ = 0;
    };



} // namespace Burrow::Net
