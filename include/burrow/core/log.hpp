#pragma once

#include <memory>
#include <string>
#include <system_error>
#include <utility>

#include <spdlog/spdlog.h>

namespace Burrow {

// Static only call Log::init() once at startup
// (before any other thread starts), then Log::info(...).
//
// Before init() it logs to stderr at info level, so early messages
// (e.g. config errors) are never lost.
//
//   Log::info("listening on {}", addr);
//   Log::warn("pool exhausted, dropped packet from {}", peer);
class Log {
public:
    // Config parses the TOML file into this struct, then passes it to Log::init().
    struct Options {
        std::string path;      // log file; empty = no file
        bool console = true;   // also log to stderr (colored)
        int level = 2;         // 0 trace, 1 debug, 2 info, 3 warn, 4 error, 5 critical, 6 off
    };

    Log() = delete;

    //  Returns an error if the log file can't be opened;
    // the console/default logger keeps working in that case.
    [[nodiscard]] static std::error_code init(const Options& options) noexcept;

    static void setLevel(int level) noexcept;
    static void flush() noexcept;
    static void shutdown() noexcept;   

    template <typename... Args>
    static void trace(spdlog::format_string_t<Args...> fmt, Args&&... args) {
        logger().trace(fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    static void debug(spdlog::format_string_t<Args...> fmt, Args&&... args) {
        logger().debug(fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    static void info(spdlog::format_string_t<Args...> fmt, Args&&... args) {
        logger().info(fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    static void warn(spdlog::format_string_t<Args...> fmt, Args&&... args) {
        logger().warn(fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    static void error(spdlog::format_string_t<Args...> fmt, Args&&... args) {
        logger().error(fmt, std::forward<Args>(args)...);
    }
    template <typename... Args>
    static void critical(spdlog::format_string_t<Args...> fmt, Args&&... args) {
        logger().critical(fmt, std::forward<Args>(args)...);
    }

    // Cheap check to skip building expensive log arguments:
    //   if (Log::enabled(spdlog::level::debug)) Log::debug("{}", dump(pkt));
    [[nodiscard]] static bool enabled(spdlog::level::level_enum level) noexcept {
        return logger().should_log(level);
    }

    [[nodiscard]] static bool enabledTrace() noexcept {
        return logger().should_log(spdlog::level::trace);
    }
    [[nodiscard]] static bool enabledDebug() noexcept {
        return logger().should_log(spdlog::level::debug);
    }
    [[nodiscard]] static spdlog::logger& logger() noexcept { return *instance(); }

private:
    // Function-local static: safe to use from other static initializers.
    static std::shared_ptr<spdlog::logger>& instance() noexcept;
};
} // namespace Burrow