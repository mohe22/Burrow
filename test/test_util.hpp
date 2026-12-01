
#pragma once

#include <iostream>

// Tiny test helper, no dependencies.
extern int g_failures;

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

// Call at the end of main(): returns the process exit code.
int finish(const char* name);
