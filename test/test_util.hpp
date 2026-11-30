
#pragma once

#include <iostream>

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
    for (bool section_once =                                                     \
             (std::cout << "--- " << (name) << " ---\n", true);                  \
         section_once;                                                           \
         section_once = false)
#define CHECK_MSG(cond, msg)                                                     \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << "  " << msg << "\n";     \
            ++g_failures;                                                        \
        }                                                                        \
    } while (0)
inline int finish(const char* name) {
    if (g_failures == 0) {
        std::cout << name << ": all checks passed\n";
        return 0;
    }

    std::cerr << name << ": " << g_failures << " check(s) FAILED\n";
    return 1;
}
