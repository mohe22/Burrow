# test/CMakeLists.txt

add_library(test_util test_util.cpp)

target_include_directories(test_util
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}
)

target_compile_options(test_util PRIVATE -Wall -Wextra -Werror)

function(burrow_test name library)
    add_executable(${name} ${name}.cpp)

    target_link_libraries(${name}
        PRIVATE
            ${library}
            test_util
    )

    target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)

    add_test(NAME ${name} COMMAND ${name})
endfunction()

add_subdirectory(crypto)
add_subdirectory(net)
add_subdirectory(config)
add_subdirectory(protocol)
add_subdirectory(server)