
cmake_minimum_required(VERSION 3.20)

project(burrow LANGUAGES CXX)

# C++ configuration
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Generate compile_commands.json for clangd
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)


# Dependencies

find_package(PkgConfig REQUIRED)

pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)


# Core (header-only)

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

target_compile_options(burrow_crypto PRIVATE
    -Wall
    -Wextra
)

# Networking

add_library(burrow_net STATIC
    src/net/address.cpp
)

target_link_libraries(burrow_net
    PUBLIC
        burrow_core
)

target_compile_options(burrow_net PRIVATE
    -Wall
    -Wextra
)

# add_executable(burrow src/main.cpp)

# target_link_libraries(burrow PRIVATE
#     burrow_crypto
#     logging_lib
#     tomlplusplus::tomlplusplus
# )
    

# Tests

enable_testing()

add_subdirectory(test)
