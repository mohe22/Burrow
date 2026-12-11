#include <burrow/config/config.hpp>
#include <burrow/core/log.hpp>
#include <burrow/server/engine.hpp>

#include <csignal>
#include <cstdlib>

namespace {

    Burrow::Server::Engine* gEngine = nullptr;

    void onSignal(int) {
        if (gEngine)
            gEngine->stop();
    }

}

int main(int argc, char** argv) {
    using namespace Burrow;

    const char* configPath = argc > 1 ? argv[1] : "config/server.config.example.toml";
    Crypto::init();

    // load config
    if (auto loaded = Config::Server::load(configPath); !loaded) {
        Log::error("failed to load {}: {} ({})", configPath, loaded.error().message(), Config::lastErrorDetail());
        return EXIT_FAILURE;
    }
    const auto& lg = Config::Server::instance().logs();
    if (auto ec = Log::init({lg.path, lg.console, lg.level}))
        Log::warn("log init failed: {}", ec.message());
    // create engin
    auto engine = Server::Engine::create(Config::Server::instance());
    if (!engine) {
        Log::error("failed to start engine: {}", engine.error().message());
        return EXIT_FAILURE;
    }

    gEngine = engine->get();
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);

    Log::info("server running, press Ctrl+C to stop");

    auto result = (*engine)->run();
    gEngine = nullptr;

    if (!result) {
        Log::error("event loop stopped with error: {}", result.error().message());
        return EXIT_FAILURE;
    }

    Log::info("server stopped");
    return EXIT_SUCCESS;
}