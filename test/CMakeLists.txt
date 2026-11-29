# test/CMakeLists.txt

function(burrow_test name)
    add_executable(${name} ${name}.cpp)
    target_link_libraries(${name} PRIVATE burrow_crypto)
    target_compile_options(${name} PRIVATE -Wall -Wextra)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

# Only add the crypto subdirectory here. 
# We will handle replay_window_test separately if it stayed in test/.
add_subdirectory(crypto)

