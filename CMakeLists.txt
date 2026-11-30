cmake_minimum_required(VERSION 3.20)

project(burrow LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(URING REQUIRED IMPORTED_TARGET liburing)

# Core
add_library(burrow_core INTERFACE)
target_include_directories(burrow_core INTERFACE
    ${CMAKE_SOURCE_DIR}/include
)

# Crypto
add_library(burrow_crypto STATIC
    src/crypto/crypto.cpp
    src/crypto/replay_window.cpp
)
target_link_libraries(burrow_crypto
    PUBLIC
        burrow_core
    PRIVATE
        PkgConfig::SODIUM
)
target_compile_options(burrow_crypto PRIVATE -Wall -Wextra)

# Networking
add_library(burrow_net STATIC
    src/net/address.cpp
    src/net/io-uring.cpp
)
target_link_libraries(burrow_net
    PUBLIC
        burrow_core
    PRIVATE
        PkgConfig::URING
)
target_compile_options(burrow_net PRIVATE -Wall -Wextra)

add_subdirectory(lib/tomlplusplus)

# Configuration
add_library(burrow_config STATIC
    src/config/config.cpp
)
target_link_libraries(burrow_config
    PUBLIC
        burrow_core
        burrow_net
        burrow_crypto
        tomlplusplus::tomlplusplus
)
target_compile_options(burrow_config PRIVATE -Wall -Wextra)

enable_testing()
add_subdirectory(test)
