cmake_minimum_required(VERSION 3.20)

project(burrow LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(URING REQUIRED IMPORTED_TARGET liburing)

# spdlog: use the system package if present, else lib/spdlog, else download it.
find_package(spdlog QUIET)
if(NOT spdlog_FOUND)
    if(EXISTS ${CMAKE_SOURCE_DIR}/lib/spdlog/CMakeLists.txt)
        add_subdirectory(lib/spdlog)
    else()
        include(FetchContent)
        FetchContent_Declare(spdlog
            GIT_REPOSITORY https://github.com/gabime/spdlog.git
            GIT_TAG        v1.15.3
            GIT_SHALLOW    TRUE
        )
        FetchContent_MakeAvailable(spdlog)
    endif()
endif()

# Core
add_library(burrow_core INTERFACE)
target_include_directories(burrow_core INTERFACE
    ${CMAKE_SOURCE_DIR}/include
)

# Logging
add_library(burrow_log STATIC
    src/core/log.cpp
)
target_link_libraries(burrow_log
    PUBLIC
        burrow_core
        spdlog::spdlog      # PUBLIC: log.hpp includes spdlog headers
)
target_compile_options(burrow_log PRIVATE -Wall -Wextra)

# Crypto
add_library(burrow_crypto STATIC
    src/crypto/crypto.cpp
    src/crypto/replay_window.cpp
)
target_link_libraries(burrow_crypto
    PUBLIC
        burrow_core
        burrow_log
    PRIVATE
        PkgConfig::SODIUM
)
target_compile_options(burrow_crypto PRIVATE -Wall -Wextra)

# Protocol
add_library(burrow_protocol STATIC
    src/protocol/hello.cpp
    src/protocol/reply.cpp
    src/protocol/data.cpp
)
target_link_libraries(burrow_protocol
    PUBLIC
        burrow_core
        burrow_crypto
)
target_compile_options(burrow_protocol PRIVATE -Wall -Wextra)

# Networking
add_library(burrow_net STATIC
    src/net/address.cpp
    src/net/io-uring.cpp
    src/net/event-loop.cpp
    src/net/interface.cpp
)
target_link_libraries(burrow_net
    PUBLIC
        burrow_core
        burrow_log
    PRIVATE
        PkgConfig::URING
)
target_compile_options(burrow_net PRIVATE -Wall -Wextra)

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
target_compile_options(burrow_session PRIVATE -Wall -Wextra)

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
target_compile_options(burrow_config PRIVATE -Wall -Wextra)

# Executable
add_executable(burrow
    src/core/main.cpp
)
target_link_libraries(burrow
    PRIVATE
        burrow_session
        burrow_protocol
        burrow_config     # also brings in net, crypto, log and core
)
target_compile_options(burrow PRIVATE -Wall -Wextra)

enable_testing()
add_subdirectory(test)