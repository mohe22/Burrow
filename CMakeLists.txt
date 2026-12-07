cmake_minimum_required(VERSION 3.20)

project(burrow LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
endif()

# Build checks (all optional)
#
#   -DBURROW_WERROR=ON                       warnings become errors
#   -DBURROW_SANITIZE=address,undefined      runtime memory / UB checks
#   -DBURROW_SANITIZE=thread                 data races (do not mix with address)
#   -DBURROW_CLANG_TIDY=ON                   static analysis (use clang++)
#   -DBURROW_CPPCHECK=ON                     static analysis
option(BURROW_WERROR     "Treat warnings as errors" OFF)
option(BURROW_CLANG_TIDY "Run clang-tidy while compiling" OFF)
option(BURROW_CPPCHECK   "Run cppcheck while compiling" OFF)
set(BURROW_SANITIZE "" CACHE STRING "Sanitizers, e.g. address,undefined or thread")

add_library(burrow_options INTERFACE)

target_compile_options(burrow_options INTERFACE
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wnon-virtual-dtor
    -Woverloaded-virtual
    -Wold-style-cast
    -Wcast-align
    -Wnull-dereference
    -Wdouble-promotion
    -Wformat=2
    -Wimplicit-fallthrough
    -Wunused
    -Wmissing-field-initializers
    -fstack-protector-strong
    -fno-omit-frame-pointer
)

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    target_compile_options(burrow_options INTERFACE
        -Wduplicated-cond
        -Wduplicated-branches
        -Wlogical-op
    )
endif()

# Release-like builds: fortified libc calls. Debug builds: bounds checks
# on std::array / std::span / std::vector.
target_compile_options(burrow_options INTERFACE
    $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>
    $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>
)
target_compile_definitions(burrow_options INTERFACE
    $<$<CONFIG:Debug>:_GLIBCXX_ASSERTIONS>
)

if(BURROW_WERROR)
    target_compile_options(burrow_options INTERFACE -Werror)
endif()

if(BURROW_SANITIZE)
    target_compile_options(burrow_options INTERFACE -fsanitize=${BURROW_SANITIZE} -g -O1)
    target_link_options(burrow_options INTERFACE -fsanitize=${BURROW_SANITIZE})
endif()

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

# SYSTEM include: warnings from sodium's own headers are not reported.
set_target_properties(Sodium::Sodium PROPERTIES
    IMPORTED_LOCATION "${BURROW_SODIUM_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${BURROW_SODIUM_INCLUDE_DIR}"
    INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${BURROW_SODIUM_INCLUDE_DIR}"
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

# TOML++
add_subdirectory(lib/tomlplusplus)

# Libraries

# Core (headers only)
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

# Protocol
add_library(burrow_protocol STATIC
    src/protocol/data.cpp
)

target_link_libraries(burrow_protocol
    PUBLIC
        burrow_core
        burrow_crypto
)

# Networking
add_library(burrow_net STATIC
    src/net/address.cpp
    src/net/io-uring.cpp
    src/net/event-loop.cpp
    src/net/interface.cpp
    src/net/udp-socket.cpp
    src/net/ipv4.cpp

)

target_link_libraries(burrow_net
    PUBLIC
        burrow_core
        burrow_log
    PRIVATE
        PkgConfig::URING
)

# Session (shared by server and client)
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

# Executables

# Server
add_executable(burrow
    src/core/main.cpp
)

target_link_libraries(burrow
    PRIVATE
        burrow_server
        burrow_protocol
)

# Client
add_executable(burrow-client
    src/client/main.cpp
)

target_link_libraries(burrow-client
    PRIVATE
        burrow_client
)

# Apply the checks to every Burrow target (not to third-party code)
set(BURROW_TARGETS
    burrow_log
    burrow_crypto
    burrow_protocol
    burrow_net
    burrow_session
    burrow_config
    burrow_server
    burrow_client
    burrow
    burrow-client
)

foreach(target IN LISTS BURROW_TARGETS)
    target_link_libraries(${target} PRIVATE burrow_options)

    if(BURROW_CLANG_TIDY)
        set_target_properties(${target} PROPERTIES
            CXX_CLANG_TIDY "clang-tidy;--quiet")
    endif()

    if(BURROW_CPPCHECK)
        set_target_properties(${target} PROPERTIES
            CXX_CPPCHECK "cppcheck;--enable=warning,performance,portability;--inline-suppr;--suppress=missingIncludeSystem;--quiet")
    endif()
endforeach()

# Tests (disabled for now)
# enable_testing()
# add_subdirectory(test)