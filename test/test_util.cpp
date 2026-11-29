#pragma once

#include <iostream>

// Tiny test helper, no dependencies.
inline int g_failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__                             \
                      << "  CHECK failed: " #cond "\n";                          \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)

    
#define SECTION(name)                                                            \
    if (std::cout << "--- " << (name) << " ---\n") {} else

// Call at the end of main(): returns the process exit code.
inline int finish(const char* name) {
    if (g_failures == 0) {
        std::cout << name << ": all checks passed\n";
        return 0;
    }
    std::cerr << name << ": " << g_failures << " check(s) FAILED\n";
    return 1;
}