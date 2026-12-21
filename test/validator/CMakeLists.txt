add_executable(validator_nft_tests main.cpp nft_cases.cpp)
target_include_directories(validator_nft_tests PRIVATE
  "${PROJECT_SOURCE_DIR}/src"
  "${PROJECT_BINARY_DIR}/src"
)
target_link_libraries(validator_nft_tests PRIVATE
  core_interface
  unftcoin_node
  unftcoin_unft
  Boost::headers
)
add_test(NAME validator_nft_tests COMMAND validator_nft_tests)
