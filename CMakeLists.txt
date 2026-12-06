
cmake_minimum_required(VERSION 3.20)

project(burrow LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Dependencies
find_package(PkgConfig REQUIRED)
pkg_check_modules(URING REQUIRED IMPORTED_TARGET liburing)

# Explicitly use the libsodium installation under /usr/local.
find_path(BURROW_SODIUM_INCLUDE_DIR
    NAMES sodium.h
    PATHS /usr/local/include
    NO_DEFAULT_PATH
    REQUIRED
)

find_library(BURROW_SODIUM_LIBRARY
    NAMES sodium
    PATHS /usr/local/lib
    NO_DEFAULT_PATH
    REQUIRED
)

add_library(Sodium::Sodium UNKNOWN IMPORTED GLOBAL)

set_target_properties(Sodium::Sodium PROPERTIES
    IMPORTED_LOCATION "${BURROW_SODIUM_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${BURROW_SODIUM_INCLUDE_DIR}"
)

# spdlog
find_package(spdlog QUIET)

if(NOT spdlog_FOUND)
    if(EXISTS "${CMAKE_SOURCE_DIR}/lib/spdlog/CMakeLists.txt")
        add_subdirectory(lib/spdlog)
    else()
        include(FetchContent)

        FetchContent_Declare(spdlog
            GIT_REPOSITORY https://github.com/gabime/spdlog.git
            GIT_TAG v1.15.3
            GIT_SHALLOW TRUE
        )

        FetchContent_MakeAvailable(spdlog)
    endif()
endif()

# Core
add_library(burrow_core INTERFACE)

target_include_directories(burrow_core INTERFACE
    "${CMAKE_SOURCE_DIR}/include"
)

# Logging
add_library(burrow_log STATIC
    src/core/log.cpp
)

target_link_libraries(burrow_log
    PUBLIC
        burrow_core
        spdlog::spdlog
)

target_compile_options(burrow_log PRIVATE
    -Wall
    -Wextra
)

# Crypto
add_library(burrow_crypto STATIC
    src/crypto/crypto.cpp
    src/crypto/replay_window.cpp
)

target_link_libraries(burrow_crypto
    PUBLIC
        burrow_core
        burrow_log
        Sodium::Sodium
)

target_compile_options(burrow_crypto PRIVATE
    -Wall
    -Wextra
)

# Protocol
add_library(burrow_protocol STATIC
    src/protocol/data.cpp
)

target_link_libraries(burrow_protocol
    PUBLIC
        burrow_core
        burrow_crypto
)

target_compile_options(burrow_protocol PRIVATE
    -Wall
    -Wextra
)

# Networking
add_library(burrow_net STATIC
    src/net/address.cpp
    src/net/io-uring.cpp
    src/net/event-loop.cpp
    src/net/interface.cpp
    src/net/udp-socket.cpp
)

target_link_libraries(burrow_net
    PUBLIC
        burrow_core
        burrow_log
    PRIVATE
        PkgConfig::URING
)

target_compile_options(burrow_net PRIVATE
    -Wall
    -Wextra
)

# Session
add_library(burrow_session STATIC
    src/session/base-session.cpp
)

target_link_libraries(burrow_session
    PUBLIC
        burrow_core
        burrow_log
        burrow_crypto
        burrow_net
)

target_compile_options(burrow_session PRIVATE
    -Wall
    -Wextra
)

# TOML++
add_subdirectory(lib/tomlplusplus)

# Configuration
add_library(burrow_config STATIC
    src/config/config.cpp
)

target_link_libraries(burrow_config
    PUBLIC
        burrow_core
        burrow_log
        burrow_net
        burrow_crypto
        tomlplusplus::tomlplusplus
)

target_compile_options(burrow_config PRIVATE
    -Wall
    -Wextra
)

# Server
add_library(burrow_server STATIC
    src/server/server-session.cpp
    src/server/session-manager.cpp
    src/server/engine.cpp
)

target_link_libraries(burrow_server
    PUBLIC
        burrow_core
        burrow_log
        burrow_session
        burrow_config
        burrow_net
        burrow_crypto
        burrow_protocol
)

target_compile_options(burrow_server PRIVATE
    -Wall
    -Wextra
)

# Executable
add_executable(burrow
    src/core/main.cpp
)

target_link_libraries(burrow
    PRIVATE
        burrow_server
        burrow_protocol
)

target_compile_options(burrow PRIVATE
    -Wall
    -Wextra
)
# Client
add_library(burrow_client STATIC
    src/client/client-session.cpp
    src/client/engine.cpp
)

target_link_libraries(burrow_client
    PUBLIC
        burrow_core
        burrow_log
        burrow_session
        burrow_config
        burrow_net
        burrow_crypto
        burrow_protocol
)

target_compile_options(burrow_client PRIVATE
    -Wall
    -Wextra
)

# Client Executable
add_executable(burrow-client
    src/client/main.cpp
)

target_link_libraries(burrow-client
    PRIVATE
        burrow_client
)

target_compile_options(burrow-client PRIVATE
    -Wall
    -Wextra
)

# Tests
# enable_testing()
# add_subdirectory(test)
