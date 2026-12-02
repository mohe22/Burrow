#/test/net/cmake
burrow_test(address_test burrow_net)
burrow_test(io_uring_test burrow_net)
burrow_test(context_test burrow_net)
burrow_test(event_loop burrow_net)
burrow_test(interface_test burrow_net)
set_tests_properties(interface_test PROPERTIES SKIP_RETURN_CODE 77)