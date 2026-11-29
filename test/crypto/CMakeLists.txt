# test/crypto/CMakeLists.txt

# Because we defined burrow_test() in the parent CMakeLists.txt, 
# we can use it here. CMake looks for the .cpp file relative to THIS directory.
burrow_test(crypto_test)
burrow_test(replay_window_test)