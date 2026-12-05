
#include <burrow/client/engine.hpp>
#include <burrow/config/config.hpp>
#include <burrow/crypto/crypto.hpp>

#include <cstdlib>
#include <iostream>

int main() {
    constexpr auto CONFIG_PATH =
        "/home/mohe/Documents/c++/Burrow/config/client.config.example.toml";

    // Initialize libsodium.
    auto crypto = Burrow::Crypto::init();
    if (!crypto) {
        std::cerr << "Crypto initialization failed: "
                  << crypto.error().message() << '\n';
        return EXIT_FAILURE;
    }

    // Load client configuration.
    auto config = Burrow::Config::Client::make(CONFIG_PATH);
    if (!config) {
        std::cerr << "Client configuration failed: "
                  << config.error().message() << '\n';
        return EXIT_FAILURE;
    }

    // Create client engine.
    auto engine = Burrow::Client::Engine::create(*config);
    if (!engine) {
        std::cerr << "Client initialization failed: "
                  << engine.error().message() << '\n';
        return EXIT_FAILURE;
    }

    // Run client.
    auto result = (*engine)->run();
    if (!result) {
        std::cerr << "Client execution failed: "
                  << result.error().message() << '\n';
        return EXIT_FAILURE;
    }

    return EXIT_SUCCESS;
}
