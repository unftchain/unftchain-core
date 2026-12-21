# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

function(generate_setup_nsi)
  set(abs_top_srcdir ${PROJECT_SOURCE_DIR})
  set(abs_top_builddir ${PROJECT_BINARY_DIR})
  set(CLIENT_URL ${PROJECT_HOMEPAGE_URL})
  set(CLIENT_TARNAME "unftcoin")
  set(UNFTCOIN_GUI_NAME "unftcoin-qt")
  set(UNFTCOIN_DAEMON_NAME "unftcoind")
  set(UNFTCOIN_CLI_NAME "unftcoin-cli")
  set(UNFTCOIN_TX_NAME "unftcoin-tx")
  set(UNFTCOIN_WALLET_TOOL_NAME "unftcoin-wallet")
  set(UNFTCOIN_TEST_NAME "test_unftcoin")
  set(EXEEXT ${CMAKE_EXECUTABLE_SUFFIX})
  configure_file(${PROJECT_SOURCE_DIR}/share/setup.nsi.in ${PROJECT_BINARY_DIR}/unftcoin-win64-setup.nsi USE_SOURCE_PERMISSIONS @ONLY)
endfunction()
