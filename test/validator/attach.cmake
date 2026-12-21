function(add_validator_nft_tests)
  add_executable(validator_nft_tests EXCLUDE_FROM_ALL
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/main.cpp"
    "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/nft_cases.cpp")
  target_include_directories(validator_nft_tests PRIVATE
    "${CMAKE_SOURCE_DIR}/src" "${CMAKE_BINARY_DIR}/src")
  target_link_libraries(validator_nft_tests PRIVATE
    core_interface unftcoin_node unftcoin_unft Boost::headers)
endfunction()

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  cmake_language(DEFER CALL add_validator_nft_tests)
endif()
