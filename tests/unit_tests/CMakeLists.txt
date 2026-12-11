# Copyright (c) 2014-2018, The Monero Project
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

add_executable(unit_tests
  accrued_history.cpp
  account.cpp
  account_kv.cpp
  apply_permutation.cpp
  archive_rewards_checksums.cpp
  base58.cpp
  blockchain_db.cpp
  block_queue.cpp
  block_reward.cpp
  bls.cpp
  bls381.cpp
  bls381_registration.cpp
  bls381_signing.cpp
  bls_aggregation.cpp
  bulletproofs.cpp
  chacha.cpp
  checkpoints.cpp
  command_line.cpp
  crypto.cpp
  device.cpp
  epee_utils.cpp
  expect.cpp
  guts.cpp
  hashchain.cpp
  hmac_keccak.cpp
  ipv4.cpp
  keccak.cpp
  kv_json.cpp
  levin.cpp
  levin_connection.cpp
  levin_frame.cpp
  levin_kv.cpp
  levin_kv_compat.cpp
  l2_events.cpp
  logging.cpp
  oxen_name_system.cpp
  main.cpp
  median.cpp
  mnemonics.cpp
  mul_div.cpp
  multiexp.cpp
  multisig.cpp
  net.cpp
  node_removal.cpp
  node_server.cpp
  notify.cpp
  output_distribution.cpp
  p2p_formats.cpp
  parse_amount.cpp
  parse_address.cpp
  peer_history.cpp
  random.cpp
  rpc_history.cpp
  rpc_responder.cpp
  serialization.cpp
  service_nodes.cpp
  service_nodes_bls381.cpp
  service_nodes_swarm.cpp
  sha256.cpp
  spawn.cpp
  sqlite.cpp
  string_util.cpp
  subaddress.cpp
  test_tx_utils.cpp
  test_peerlist.cpp
  test_protocol_pack.cpp
  threadpool.cpp
  unbound.cpp
  uptime_proof.cpp
  uri.cpp
  varint.cpp
  ringct.cpp
  output_selection.cpp
  vercmp.cpp
  ringdb.cpp
  cleared_string.cpp
  aligned.cpp)

target_link_libraries(unit_tests
  PRIVATE
    ringct
    cryptonote_protocol
    cryptonote_core
    blockchain_db
    rpc
    net
    wallet
    p2p
    levin_kv
    version
    sqlitedb
    Boost::thread
    gtest
    logging
    extra)
set_property(TARGET unit_tests
  PROPERTY
    FOLDER "tests")

if (NOT MSVC)
  set_property(TARGET unit_tests
    APPEND_STRING
    PROPERTY
      COMPILE_FLAGS " -Wno-undef -Wno-sign-compare")
endif ()

SET_PROPERTY(SOURCE main.cpp PROPERTY COMPILE_FLAGS -DDEFAULT_DATA_DIR="\\"${CMAKE_SOURCE_DIR}/tests/data\\"")

add_test(
  NAME    unit_tests
  COMMAND unit_tests --data-dir "${TEST_DATA_DIR}")

add_executable(test_notifier test_notifier.cpp)
target_link_libraries(test_notifier extra)
set_property(TARGET test_notifier PROPERTY FOLDER "tests")
add_dependencies(unit_tests test_notifier)
set_property(SOURCE notify.cpp APPEND PROPERTY COMPILE_DEFINITIONS TEST_NOTIFIER="$<TARGET_FILE:test_notifier>")
