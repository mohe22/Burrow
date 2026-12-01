#include <burrow/core/log.hpp>



#include <spdlog/sinks/basic_file_sink.h>
#include <spdlog/sinks/stdout_color_sinks.h>

namespace Burrow {
namespace {

constexpr const char* kPattern = "[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] %v";
constexpr const char* kName = "burrow";

spdlog::level::level_enum toLevel(int level) noexcept {
    // 0..6 maps 1:1 onto spdlog's trace..off
    return static_cast<spdlog::level::level_enum>(std::clamp(level, 0, 6));
}

std::shared_ptr<spdlog::logger> makeDefault() {
    auto sink = std::make_shared<spdlog::sinks::stderr_color_sink_mt>();
    auto logger = std::make_shared<spdlog::logger>(kName, std::move(sink));
    logger->set_pattern(kPattern);
    logger->set_level(spdlog::level::info);
    return logger;
}

} // namespace

std::shared_ptr<spdlog::logger>& Log::instance() noexcept {
    static std::shared_ptr<spdlog::logger> logger = makeDefault();
    return logger;
}

std::error_code Log::init(const Options& options) noexcept {
    try {
        std::vector<spdlog::sink_ptr> sinks;
        if (options.console)
            sinks.push_back(std::make_shared<spdlog::sinks::stderr_color_sink_mt>());
        if (!options.path.empty())
            sinks.push_back(std::make_shared<spdlog::sinks::basic_file_sink_mt>(options.path));

        auto logger = std::make_shared<spdlog::logger>(kName, sinks.begin(), sinks.end());
        logger->set_pattern(kPattern);
        logger->set_level(toLevel(options.level));
        logger->flush_on(spdlog::level::warn);  

        instance() = std::move(logger);
        return {};
    }
    catch (const spdlog::spdlog_ex& e) {
        instance()->error("log init failed: {}", e.what());
        return std::make_error_code(std::errc::io_error);
    }
    catch (...) {
        return std::make_error_code(std::errc::not_enough_memory);
    }
}

void Log::setLevel(int level) noexcept { instance()->set_level(toLevel(level)); }

void Log::flush() noexcept {
    try { instance()->flush(); } catch (...) {}
}

void Log::shutdown() noexcept {
    flush();
    try { instance() = makeDefault(); } catch (...) {}
}

} // namespace Burrow