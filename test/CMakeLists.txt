# test/CMakeLists.txt

function(burrow_test name library)
    add_executable(${name} ${name}.cpp)

    target_link_libraries(${name} PRIVATE ${library})

    target_compile_options(${name} PRIVATE
        -Wall
        -Wextra
        -Werror
    )

    add_test(NAME ${name} COMMAND ${name})
endfunction()

add_subdirectory(crypto)
add_subdirectory(net)