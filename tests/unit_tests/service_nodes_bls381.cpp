#include <gtest/gtest.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "bls/bls381.h"
#include "common/guts.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_core/bls381_registration.h"
#include "cryptonote_core/service_node_list.h"
#include "rpc/core_rpc_server.h"

using namespace std::literals;

namespace {

using state_t = service_nodes::service_node_list::state_t;
using service_nodes::service_node_info;

template <typename T>
T sequence(uint8_t start) {
    T result;
    for (size_t i = 0; i < sizeof(T); i++)
        result.data()[i] = static_cast<uint8_t>(start + i);
    return result;
}

eth::bls381_public_key bls381_pubkey(uint8_t seed) {
    std::array<uint8_t, 32> ikm{};
    ikm[0] = seed;
    return eth::bls381::get_pubkey(eth::bls381::keygen(ikm));
}

using cryptonote::hf;
using cryptonote::network_type;
using recently_removed_node = service_nodes::service_node_list::recently_removed_node;
using confirm_metadata = state_t::confirm_metadata;

constexpr auto NETTYPE = network_type::TESTNET;
constexpr auto HF = cryptonote::feature::BLS381_EVENTS;

eth::address address(uint8_t byte) {
    eth::address a;
    a.data_.fill(byte);
    return a;
}

// A service node with an Ed25519 keypair, and its BLS12-381 key as derived from it.
struct test_node {
    crypto::public_key pubkey;
    crypto::ed25519_secret_key seckey;
    eth::bls381_public_key bls381_pubkey;

    explicit test_node() {
        crypto::ed25519_public_key edpk;
        crypto_sign_ed25519_keypair(edpk.data(), seckey.data());
        std::memcpy(pubkey.data(), edpk.data(), pubkey.size());
        bls381_pubkey = eth::bls381::get_pubkey(eth::bls381::derive_from_ed25519(seckey));
    }

    crypto::ed25519_signature sign(std::span<const uint8_t> msg) const {
        crypto::ed25519_signature sig;
        crypto_sign_detached(sig.data(), nullptr, msg.data(), msg.size(), seckey.data());
        return sig;
    }

    // Returns this node's BLS12-381 registration, with one contributor staking the whole
    // requirement.
    eth::event::NewServiceNodeV3 registration_v3() const {
        eth::event::NewServiceNodeV3 reg{1000};
        reg.sn_pubkey = pubkey;
        reg.bls381_pubkey = bls381_pubkey;
        reg.ed_signature = sign(bls381_registration::make_ed25519_v2_message(
                crypto::ed25519_public_key{pubkey}, eth::bls381::uncompress(bls381_pubkey)));
        reg.fee = 0;
        auto& c = reg.contributors.emplace_back();
        c.address = c.beneficiary = address(0x11);
        c.amount = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
        return reg;
    }

    // Returns a BN254 registration of this node, with the given BN254 key.
    eth::event::NewServiceNodeV2 registration_v2(const eth::bls_public_key& bls_pubkey) const {
        eth::event::NewServiceNodeV2 reg{0, 1000};
        reg.sn_pubkey = pubkey;
        reg.bls_pubkey = bls_pubkey;
        service_nodes::registration_details details{};
        details.service_node_pubkey = pubkey;
        details.bls_pubkey = bls_pubkey;
        auto msg = service_nodes::get_eth_registration_message_for_signing(details);
        reg.ed_signature = sign(msg);
        auto& c = reg.contributors.emplace_back();
        c.address = c.beneficiary = address(0x11);
        c.amount = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
        return reg;
    }
};

// Returns a state on testnet at the first height of the BLS12-381 events fork, with no nodes.
state_t make_state() {
    state_t state{nullptr};
    state.height = *cryptonote::hard_fork_begins(NETTYPE, HF) + 100;
    return state;
}

confirm_metadata confirm_at(const state_t& state) {
    return confirm_metadata{
            .nettype = NETTYPE,
            .hf_version = HF,
            .height = state.height - 5,
            .confirmed_height = state.height,
            .vote_index = 0,
            .tx_index = 0,
            .my_keys = nullptr,
    };
}

// Adds a registered node directly to the state, as a confirmed registration would, with an
// operator contribution from address 0x11..11.
const service_node_info& add_node(
        state_t& state,
        const crypto::public_key& pubkey,
        const eth::bls381_public_key& bls381_pubkey = {}) {
    auto info = std::make_shared<service_node_info>();
    info->registration_height = state.height - 1000;
    info->staking_requirement = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    info->total_contributed = info->total_reserved = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    info->bls_public_key = sequence<eth::bls_public_key>(pubkey[0]);
    info->bls381_public_key = bls381_pubkey;
    auto& c = info->contributors.emplace_back();
    c.amount = c.reserved = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    c.ethereum_address = c.ethereum_beneficiary = address(0x11);
    auto& result = *info;
    state.insert_info(pubkey, std::move(info));
    return result;
}

recently_removed_node& add_removed_node(state_t& state, const crypto::public_key& pubkey) {
    auto& node = state.recently_removed_nodes.emplace_back();
    node.height = state.height - 10;
    node.liquidation_height = state.height + 100;
    node.type = recently_removed_node::type_t::voluntary_exit;
    node.service_node_pubkey = pubkey;
    node.info.registration_height = state.height - 1000;
    node.info.staking_requirement = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    auto& c = node.info.contributors.emplace_back();
    c.amount = c.reserved = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    c.ethereum_address = c.ethereum_beneficiary = address(0x11);
    return node;
}

const service_node_info* find_info(const state_t& state, const crypto::public_key& pubkey) {
    auto it = state.service_nodes_infos.find(pubkey);
    return it == state.service_nodes_infos.end() ? nullptr : it->second.get();
}

}  // namespace

// This is a state with one registered node and one recently removed node, as stored by oxend before
// the BLS12-381 activation flag and the nodes' BLS12-381 keys were added: it was produced by
// serialize_state built from the commit before that change.
constexpr auto STATE_BEFORE_BLS381 =
        "01d20901a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf08e80700000000e807"
        "000080f4f6905d0080f4f6905d0000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000010111213"
        "1415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
        "4142434445464748494a4b4c4d4e4f000000000000000000000000000000000000000000000000000000000000"
        "00000000404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f008081828384858687"
        "88898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f80f4f6905d0102cc08b00900000060616263646566"
        "6768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f08e80700000000e807000080f4f6905d0080f4f6"
        "905d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000101112131415161718191a1b1c1d1e"
        "1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b"
        "4c4d4e4f000000000000000000000000000000000000000002"sv;

TEST(service_nodes_bls381, stored_state_before_bls381_loads) {
    state_t state{nullptr};
    service_nodes::deserialize_state(oxenc::from_hex(STATE_BEFORE_BLS381), state);

    EXPECT_EQ(state.height, 1234);
    EXPECT_FALSE(state.bls381_active);
    ASSERT_EQ(state.service_nodes_infos.size(), 1);
    const auto& [pubkey, info] = *state.service_nodes_infos.begin();
    EXPECT_EQ(pubkey, sequence<crypto::public_key>(0xa0));
    EXPECT_EQ(info->bls_public_key, sequence<eth::bls_public_key>(0x10));
    EXPECT_FALSE(info->bls381_public_key);
    EXPECT_EQ(info->version, service_node_info::version_t::v9_bls381_pubkey);
    ASSERT_EQ(state.recently_removed_nodes.size(), 1);
    EXPECT_FALSE(state.recently_removed_nodes[0].info.bls381_public_key);
    EXPECT_EQ(
            state.recently_removed_nodes[0].info.version,
            service_node_info::version_t::v9_bls381_pubkey);

    // A key set on a loaded record must survive storing and loading it again.
    const_cast<service_node_info&>(*info).bls381_public_key = bls381_pubkey(1);
    state.recently_removed_nodes[0].info.bls381_public_key = bls381_pubkey(2);
    state.bls381_active = true;
    auto stored = service_nodes::serialize_state(state);

    state_t reloaded{nullptr};
    service_nodes::deserialize_state(stored, reloaded);
    EXPECT_TRUE(reloaded.bls381_active);
    ASSERT_EQ(reloaded.service_nodes_infos.size(), 1);
    EXPECT_EQ(reloaded.service_nodes_infos.begin()->second->bls381_public_key, bls381_pubkey(1));
    ASSERT_EQ(reloaded.recently_removed_nodes.size(), 1);
    EXPECT_EQ(reloaded.recently_removed_nodes[0].info.bls381_public_key, bls381_pubkey(2));
    EXPECT_EQ(service_nodes::serialize_state(reloaded), stored);
}

TEST(service_nodes_bls381, keys_loaded) {
    auto state = make_state();
    test_node registered, removed, unknown;
    add_node(state, registered.pubkey);
    add_removed_node(state, removed.pubkey);

    eth::event::BLS381PubkeysLoaded loaded{1000};
    loaded.pubkeys = {
            {registered.pubkey, bls381_pubkey(1)},
            {removed.pubkey, bls381_pubkey(2)},
            {unknown.pubkey, bls381_pubkey(3)}};
    EXPECT_TRUE(state.process_confirmed_event(loaded, confirm_at(state)).success);
    EXPECT_EQ(find_info(state, registered.pubkey)->bls381_public_key, bls381_pubkey(1));
    EXPECT_EQ(state.recently_removed_nodes[0].info.bls381_public_key, bls381_pubkey(2));
    EXPECT_EQ(state.service_nodes_infos.size(), 1);
    EXPECT_EQ(state.recently_removed_nodes.size(), 1);

    // A later load replaces a key, and within one event the last key given for a node wins.
    loaded.pubkeys = {{registered.pubkey, bls381_pubkey(4)}, {registered.pubkey, bls381_pubkey(5)}};
    EXPECT_TRUE(state.process_confirmed_event(loaded, confirm_at(state)).success);
    EXPECT_EQ(find_info(state, registered.pubkey)->bls381_public_key, bls381_pubkey(5));
    EXPECT_EQ(state.recently_removed_nodes[0].info.bls381_public_key, bls381_pubkey(2));

    // Loading works the same once BLS12-381 is active.
    state.bls381_active = true;
    loaded.pubkeys = {{removed.pubkey, bls381_pubkey(6)}};
    EXPECT_TRUE(state.process_confirmed_event(loaded, confirm_at(state)).success);
    EXPECT_EQ(state.recently_removed_nodes[0].info.bls381_public_key, bls381_pubkey(6));
}

TEST(service_nodes_bls381, registration_v3) {
    auto state = make_state();
    test_node node;
    auto reg = node.registration_v3();

    // Before the activation is confirmed a BLS12-381 registration is ignored.
    EXPECT_FALSE(state.process_confirmed_event(reg, confirm_at(state)).success);
    EXPECT_FALSE(find_info(state, node.pubkey));

    state.bls381_active = true;
    auto result = state.process_confirmed_event(reg, confirm_at(state));
    EXPECT_TRUE(result.success);
    auto* info = find_info(state, node.pubkey);
    ASSERT_TRUE(info);
    EXPECT_EQ(info->bls381_public_key, node.bls381_pubkey);
    EXPECT_FALSE(info->bls_public_key);
    EXPECT_EQ(info->operator_ethereum_address, address(0x11));
    ASSERT_EQ(info->contributors.size(), 1);
    EXPECT_EQ(info->contributors[0].amount, oxen::SESH_STAKING_REQUIREMENT_TESTNET);
    EXPECT_FALSE(state.find_public_key(eth::bls_public_key{}));

    // A registration with a key that a registered node already has is ignored.
    test_node other;
    auto dup = other.registration_v3();
    dup.bls381_pubkey = node.bls381_pubkey;
    dup.ed_signature = other.sign(bls381_registration::make_ed25519_v2_message(
            crypto::ed25519_public_key{other.pubkey}, eth::bls381::uncompress(dup.bls381_pubkey)));
    EXPECT_FALSE(state.process_confirmed_event(dup, confirm_at(state)).success);
    EXPECT_FALSE(find_info(state, other.pubkey));

    // A registration whose Ed25519 signature is not of the node's pubkey and BLS12-381 key is
    // rejected.
    auto bad_sig = other.registration_v3();
    bad_sig.ed_signature.data()[0] ^= 1;
    EXPECT_FALSE(state.process_confirmed_event(bad_sig, confirm_at(state)).success);
    EXPECT_FALSE(find_info(state, other.pubkey));

    // A signature of the BN254-style message (the pubkey followed by a key) is not accepted either.
    auto wrong_msg = other.registration_v3();
    std::vector<uint8_t> msg(other.pubkey.begin(), other.pubkey.end());
    msg.insert(msg.end(), other.bls381_pubkey.begin(), other.bls381_pubkey.end());
    wrong_msg.ed_signature = other.sign(msg);
    EXPECT_FALSE(state.process_confirmed_event(wrong_msg, confirm_at(state)).success);
    EXPECT_FALSE(find_info(state, other.pubkey));

    EXPECT_TRUE(state.process_confirmed_event(other.registration_v3(), confirm_at(state)).success);
    EXPECT_TRUE(find_info(state, other.pubkey));
}

TEST(service_nodes_bls381, registration_v2_ignored_when_active) {
    auto state = make_state();
    test_node first, second;

    EXPECT_TRUE(state.process_confirmed_event(
                             first.registration_v2(sequence<eth::bls_public_key>(1)),
                             confirm_at(state))
                        .success);
    auto* info = find_info(state, first.pubkey);
    ASSERT_TRUE(info);
    EXPECT_EQ(info->bls_public_key, sequence<eth::bls_public_key>(1));
    EXPECT_FALSE(info->bls381_public_key);

    state.bls381_active = true;
    EXPECT_FALSE(state.process_confirmed_event(
                              second.registration_v2(sequence<eth::bls_public_key>(2)),
                              confirm_at(state))
                         .success);
    EXPECT_FALSE(find_info(state, second.pubkey));
}

TEST(service_nodes_bls381, exit_request_v2) {
    auto state = make_state();
    test_node node, unknown;
    add_node(state, node.pubkey, bls381_pubkey(1));

    eth::event::ServiceNodeExitRequestV2 unlock{1000};
    unlock.sn_pubkey = unknown.pubkey;
    EXPECT_FALSE(state.process_confirmed_event(unlock, confirm_at(state)).success);

    unlock.sn_pubkey = node.pubkey;
    EXPECT_TRUE(state.process_confirmed_event(unlock, confirm_at(state)).success);
    auto& netconf = cryptonote::get_config(NETTYPE);
    EXPECT_EQ(
            find_info(state, node.pubkey)->requested_unlock_height,
            state.height + netconf.BLOCKS_IN(netconf.UNLOCK_DURATION));

    // A second request for a node that is already unlocking changes nothing.
    EXPECT_FALSE(state.process_confirmed_event(unlock, confirm_at(state)).success);
}

TEST(service_nodes_bls381, exit_v2) {
    auto state = make_state();
    test_node node, other;
    add_removed_node(state, node.pubkey);
    // The node has no BN254 key, as a node registered with a BLS12-381 key would not, which a BN254
    // exit event with a null key must not match.
    add_removed_node(state, other.pubkey);

    eth::event::ServiceNodeExit old_exit{0, 1000};
    old_exit.returned_amount = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    EXPECT_FALSE(state.process_confirmed_event(old_exit, confirm_at(state)).success);
    EXPECT_EQ(state.recently_removed_nodes.size(), 2);

    eth::event::ServiceNodeExitV2 exit{1000};
    exit.sn_pubkey = node.pubkey;
    exit.returned_amount = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
    auto confirm = confirm_at(state);
    auto result = state.process_confirmed_event(exit, confirm);
    EXPECT_TRUE(result.success);
    ASSERT_EQ(result.exit_stakes.size(), 1);
    EXPECT_EQ(result.exit_stakes[0].addr, address(0x11));
    EXPECT_EQ(
            result.exit_stakes[0].amount,
            cryptonote::reward_money::from_coin(oxen::SESH_STAKING_REQUIREMENT_TESTNET));
    EXPECT_EQ(result.exit_stakes[0].liquidation, cryptonote::reward_money{});
    EXPECT_EQ(result.exit_stakes[0].block_height, confirm.height);
    EXPECT_EQ(result.payout_height, state.height + 1);
    ASSERT_EQ(state.recently_removed_nodes.size(), 1);
    EXPECT_EQ(state.recently_removed_nodes[0].service_node_pubkey, other.pubkey);

    // The node is gone, so a repeat of the exit does nothing.
    EXPECT_FALSE(state.process_confirmed_event(exit, confirm).success);
}

TEST(service_nodes_bls381, purge_v2) {
    auto state = make_state();
    test_node node, unknown;
    add_node(state, node.pubkey, bls381_pubkey(1));

    eth::event::ServiceNodePurgeV2 purge{1000};
    purge.sn_pubkey = unknown.pubkey;
    EXPECT_FALSE(state.process_confirmed_event(purge, confirm_at(state)).success);

    purge.sn_pubkey = node.pubkey;
    auto result = state.process_confirmed_event(purge, confirm_at(state));
    EXPECT_TRUE(result.success);
    EXPECT_TRUE(result.need_swarm_update);
    ASSERT_EQ(result.exit_stakes.size(), 1);
    EXPECT_EQ(result.exit_stakes[0].addr, address(0x11));
    EXPECT_FALSE(find_info(state, node.pubkey));
}

TEST(service_nodes_bls381, staking_requirement_v2) {
    auto state = make_state();
    eth::event::StakingRequirementUpdatedV2 req{1000};
    req.staking_requirement = 12'345 * oxen::COIN;
    EXPECT_TRUE(state.process_confirmed_event(req, confirm_at(state)).success);
    EXPECT_EQ(state.get_staking_requirement(NETTYPE), 12'345 * oxen::COIN);
}

TEST(service_nodes_bls381, activation) {
    auto state = make_state();
    test_node a, b, removed;
    add_node(state, a.pubkey, bls381_pubkey(1));
    add_node(state, b.pubkey);
    // A recently removed node without a key does not stop the activation: only registered nodes
    // must have one.
    add_removed_node(state, removed.pubkey);

    eth::event::BLS381Activated activation{1000};
    activation.total_nodes = 2;

    // Confirming the activation while a registered node has no key makes the block invalid.
    EXPECT_FALSE(state.all_registered_have_bls381_key());
    EXPECT_THROW(state.process_confirmed_event(activation, confirm_at(state)), std::runtime_error);
    EXPECT_FALSE(state.bls381_active);

    // A decommissioned node counts as registered.
    eth::event::BLS381PubkeysLoaded loaded{1000};
    loaded.pubkeys = {{b.pubkey, bls381_pubkey(2)}};
    EXPECT_TRUE(state.process_confirmed_event(loaded, confirm_at(state)).success);
    test_node decommissioned;
    const_cast<service_node_info&>(add_node(state, decommissioned.pubkey)).active_since_height =
            -1;
    EXPECT_FALSE(state.all_registered_have_bls381_key());
    EXPECT_THROW(state.process_confirmed_event(activation, confirm_at(state)), std::runtime_error);

    loaded.pubkeys = {{decommissioned.pubkey, bls381_pubkey(3)}};
    EXPECT_TRUE(state.process_confirmed_event(loaded, confirm_at(state)).success);
    EXPECT_TRUE(state.all_registered_have_bls381_key());
    EXPECT_TRUE(state.process_confirmed_event(activation, confirm_at(state)).success);
    EXPECT_TRUE(state.bls381_active);

    // A repeated activation changes nothing.
    activation.l2_height = 2000;
    EXPECT_TRUE(state.process_confirmed_event(activation, confirm_at(state)).success);
    EXPECT_TRUE(state.bls381_active);
}

// The proof dump that the BLS12-381 keys loaded into the contract come from has the raw proofs of
// every node the contract may still hold: the registered nodes and the recently removed ones.
TEST(service_nodes_bls381, dumped_uptime_proofs) {
    using cryptonote::rpc::dumps_uptime_proof;
    uptime_proof::Proof proof;
    proof.serialized_proof = "d1:ti1700000000ee";
    EXPECT_TRUE(dumps_uptime_proof(proof, true, false));
    EXPECT_TRUE(dumps_uptime_proof(proof, false, true));
    EXPECT_FALSE(dumps_uptime_proof(proof, false, false));

    // A proof that was not kept raw (one received before --keep-uptime-proofs) is not dumped.
    uptime_proof::Proof not_raw;
    EXPECT_FALSE(dumps_uptime_proof(not_raw, true, false));
    EXPECT_FALSE(dumps_uptime_proof(not_raw, false, true));
}

// The service node RPCs report whether a node that oxend has a record of is removable from the
// rewards contract (it is in the recently removed list) and liquidatable (it is there, and its
// liquidation height has been reached), by its service node pubkey, whether or not it has a BN254
// key.
TEST(service_nodes_bls381, rpc_removable_fields) {
    using cryptonote::rpc::removable_nodes;
    using nlohmann::json;
    const auto with_bn254 = sequence<crypto::public_key>(0x10);
    const auto bls381_only = sequence<crypto::public_key>(0x20);
    const auto registered = sequence<crypto::public_key>(0x30);
    state_t state = make_state();
    auto& removed_bn254 = add_removed_node(state, with_bn254);
    removed_bn254.info.bls_public_key = sequence<eth::bls_public_key>(1);
    removed_bn254.liquidation_height = 150;
    auto& removed_bls381 = add_removed_node(state, bls381_only);
    removed_bls381.info.bls381_public_key = bls381_pubkey(3);
    removed_bls381.liquidation_height = 200;

    auto fields = [&](uint64_t height,
                      const crypto::public_key& pubkey,
                      const std::unordered_set<std::string>& requested = {}) {
        removable_nodes removable{height};
        for (const auto& node : state.recently_removed_nodes)
            removable.add(node);
        json entry = json::object();
        removable.set_fields(entry, requested, pubkey);
        return entry;
    };
    const json removable_only{{"is_removable", true}, {"is_liquidatable", false}};
    const json liquidatable{{"is_removable", true}, {"is_liquidatable", true}};
    const json neither{{"is_removable", false}, {"is_liquidatable", false}};

    EXPECT_EQ(fields(149, with_bn254), removable_only);
    EXPECT_EQ(fields(150, with_bn254), liquidatable);
    EXPECT_EQ(fields(150, bls381_only), removable_only);
    EXPECT_EQ(fields(199, bls381_only), removable_only);
    EXPECT_EQ(fields(200, bls381_only), liquidatable);
    EXPECT_EQ(fields(200, registered), neither);

    // Only the requested fields are set.
    EXPECT_EQ(fields(200, bls381_only, {"is_liquidatable"}), (json{{"is_liquidatable", true}}));
}

TEST(service_nodes_bls381, rpc_pubkey_fields) {
    using cryptonote::rpc::set_bls381_pubkey_fields;
    using fmt = tools::json_binary_proxy::fmt;
    const auto recorded = bls381_pubkey(1), from_proof = bls381_pubkey(2);
    auto hex = [](const auto& v) { return oxenc::to_hex(v.begin(), v.end()); };

    // The recorded key wins over the proof's, and is not marked as from a proof.
    nlohmann::json entry = nlohmann::json::object();
    set_bls381_pubkey_fields(entry, fmt::hex, {}, recorded, from_proof);
    EXPECT_EQ(entry["pubkey_bls381"], hex(recorded));
    EXPECT_EQ(entry["pubkey_bls381_uncompressed"], hex(eth::bls381::uncompress(recorded)));
    EXPECT_FALSE(entry.contains("pubkey_bls381_proofonly"));

    entry = nlohmann::json::object();
    set_bls381_pubkey_fields(entry, fmt::hex, {}, recorded, {});
    EXPECT_EQ(entry["pubkey_bls381"], hex(recorded));
    EXPECT_FALSE(entry.contains("pubkey_bls381_proofonly"));

    // Without a recorded key, the proof's is shown and marked.
    entry = nlohmann::json::object();
    set_bls381_pubkey_fields(entry, fmt::hex, {}, {}, from_proof);
    EXPECT_EQ(entry["pubkey_bls381"], hex(from_proof));
    EXPECT_EQ(entry["pubkey_bls381_uncompressed"], hex(eth::bls381::uncompress(from_proof)));
    EXPECT_EQ(entry["pubkey_bls381_proofonly"], true);

    // With neither, none of the fields is set.
    entry = nlohmann::json::object();
    set_bls381_pubkey_fields(entry, fmt::hex, {}, {}, {});
    EXPECT_TRUE(entry.empty());

    // Only the requested fields are set.
    entry = nlohmann::json::object();
    set_bls381_pubkey_fields(entry, fmt::hex, {"pubkey_bls381_proofonly"}, {}, from_proof);
    EXPECT_EQ(entry, (nlohmann::json{{"pubkey_bls381_proofonly", true}}));

    // A bt-encoded response carries the keys as bytes.
    entry = nlohmann::json::object();
    set_bls381_pubkey_fields(entry, fmt::bt, {}, recorded, {});
    EXPECT_EQ(entry["pubkey_bls381"].get<std::string>(), tools::view_guts(recorded));
    EXPECT_EQ(entry["pubkey_bls381_uncompressed"].get<std::string>().size(), 96);
}

namespace {

// Drives state_t::process_l2_votes, the part of update_from_block that applies the votes of a
// block to the pending L2 events, without a blockchain database: the transactions of the pending
// events are kept here instead.
struct l2_vote_harness {
    state_t& state;
    std::map<crypto::hash, state_t::mined_l2_tx> mined;

    // Adds a pending event, mined at `mined_height` as the transaction at `tx_index` of that
    // block, that needs one more full vote to be accepted.
    template <typename Event>
    void add_pending(
            uint8_t hash_byte, const Event& event, uint64_t mined_height, size_t tx_index) {
        crypto::hash txhash{};
        txhash.data()[0] = hash_byte;
        cryptonote::transaction tx;
        tx.version = cryptonote::txversion::v4_tx_types;
        tx.type = Event::txtype;
        ASSERT_TRUE(cryptonote::add_l2_event_to_tx_extra(tx.extra, event));
        mined[txhash] = {std::move(tx), tx_index};
        using unconfirmed = service_nodes::service_node_list::unconfirmed_l2_tx;
        state.unconfirmed_l2_txes.emplace(
                txhash, unconfirmed{mined_height, 4 * unconfirmed::FULL_SCORE, 0});
    }

    // Applies a (non-pulse) block at the state's height that votes for every pending event.
    service_nodes::block_add_result vote_all_yes() {
        cryptonote::block block;
        block.major_version = HF;
        block.l2_votes.assign(state.unconfirmed_l2_txes.size(), true);
        service_nodes::block_add_result result;
        bool need_swarm_update = false;
        state.process_l2_votes(
                block,
                NETTYPE,
                nullptr,
                [this](const crypto::hash& txhash, uint64_t) { return mined.at(txhash); },
                result,
                need_swarm_update);
        return result;
    }
};

eth::event::BLS381Activated activation_event() {
    eth::event::BLS381Activated activation{1000};
    activation.total_nodes = 1;
    return activation;
}

auto stake_fields(const service_nodes::eth_stake& s) {
    return std::make_tuple(
            s.sn, s.addr, s.amount, s.liquidation, s.block_height, s.tx_index, s.contributor_index);
}

}  // namespace

TEST(service_nodes_bls381, activation_applied_before_registration_in_same_block) {
    // As control, the registration on its own is valid and registers the node.
    {
        auto state = make_state();
        test_node existing, registering;
        add_node(state, existing.pubkey, bls381_pubkey(1));
        l2_vote_harness harness{state};
        harness.add_pending(
                0x10,
                registering.registration_v2(sequence<eth::bls_public_key>(9)),
                state.height - 5,
                1);
        harness.vote_all_yes();
        EXPECT_TRUE(find_info(state, registering.pubkey));
    }

    // When a BN254 registration and the activation are confirmed by the same block, the activation
    // is applied first, whichever comes first in tx hash order, and the registration, which would
    // leave a node without a BLS12-381 key, is then ignored.
    for (auto [reg_hash, act_hash] : {std::pair<uint8_t, uint8_t>{0x10, 0x20}, {0x20, 0x10}}) {
        SCOPED_TRACE("registration hash {:02x}, activation hash {:02x}"_format(reg_hash, act_hash));
        auto state = make_state();
        test_node existing, registering;
        add_node(state, existing.pubkey, bls381_pubkey(1));
        l2_vote_harness harness{state};
        harness.add_pending(
                reg_hash,
                registering.registration_v2(sequence<eth::bls_public_key>(9)),
                state.height - 5,
                1);
        harness.add_pending(act_hash, activation_event(), state.height - 5, 2);

        service_nodes::block_add_result result;
        EXPECT_NO_THROW(result = harness.vote_all_yes());
        EXPECT_TRUE(state.bls381_active);
        EXPECT_FALSE(find_info(state, registering.pubkey));
        EXPECT_TRUE(result.locked_stakes.empty());
        EXPECT_TRUE(state.unconfirmed_l2_txes.empty());
    }
}

TEST(service_nodes_bls381, other_events_unaffected_by_activation_in_same_block) {
    test_node a, b, c;
    auto apply = [&](bool with_activation) {
        auto state = make_state();
        add_node(state, a.pubkey, bls381_pubkey(1));
        add_node(state, b.pubkey, bls381_pubkey(2));
        add_removed_node(state, c.pubkey);
        l2_vote_harness harness{state};

        eth::event::ServiceNodeExitRequestV2 unlock{1000};
        unlock.sn_pubkey = a.pubkey;
        harness.add_pending(0x10, unlock, state.height - 7, 3);
        eth::event::StakingRequirementUpdatedV2 req{1000};
        req.staking_requirement = 12'345 * oxen::COIN;
        harness.add_pending(0x20, req, state.height - 7, 4);
        if (with_activation)
            harness.add_pending(0x30, activation_event(), state.height - 6, 8);
        eth::event::ServiceNodePurgeV2 purge{1000};
        purge.sn_pubkey = b.pubkey;
        harness.add_pending(0x40, purge, state.height - 6, 5);
        eth::event::ServiceNodeExitV2 exit{1000};
        exit.sn_pubkey = c.pubkey;
        exit.returned_amount = oxen::SESH_STAKING_REQUIREMENT_TESTNET;
        harness.add_pending(0x50, exit, state.height - 6, 6);
        eth::event::BLS381PubkeysLoaded loaded{1000};
        loaded.pubkeys = {{a.pubkey, bls381_pubkey(7)}};
        harness.add_pending(0x60, loaded, state.height - 7, 7);

        auto result = harness.vote_all_yes();
        EXPECT_EQ(state.bls381_active, with_activation);
        EXPECT_TRUE(state.unconfirmed_l2_txes.empty());
        return std::make_pair(std::move(state), std::move(result));
    };

    auto [without, without_result] = apply(false);
    auto [with, with_result] = apply(true);

    ASSERT_EQ(without.service_nodes_infos.size(), 1);
    ASSERT_EQ(with.service_nodes_infos.size(), 1);
    auto* a_without = find_info(without, a.pubkey);
    auto* a_with = find_info(with, a.pubkey);
    ASSERT_TRUE(a_without && a_with);
    EXPECT_TRUE(*a_without == *a_with);
    EXPECT_EQ(a_with->bls381_public_key, bls381_pubkey(7));
    EXPECT_NE(a_with->requested_unlock_height, 0);
    EXPECT_EQ(with.get_staking_requirement(NETTYPE), 12'345 * oxen::COIN);
    EXPECT_EQ(without.get_staking_requirement(NETTYPE), 12'345 * oxen::COIN);
    EXPECT_TRUE(with.recently_removed_nodes.empty());
    EXPECT_TRUE(without.recently_removed_nodes.empty());

    ASSERT_EQ(with_result.purged_stakes.size(), 1);
    ASSERT_EQ(without_result.purged_stakes.size(), 1);
    EXPECT_EQ(stake_fields(with_result.purged_stakes[0]), stake_fields(without_result.purged_stakes[0]));
    EXPECT_EQ(with_result.purged_stakes[0].tx_index, 5);
    EXPECT_EQ(with_result.purged_stakes[0].block_height, with.height - 6);

    ASSERT_EQ(with_result.exited_stakes.size(), 1);
    ASSERT_EQ(without_result.exited_stakes.size(), 1);
    EXPECT_EQ(
            stake_fields(with_result.exited_stakes[0].stake),
            stake_fields(without_result.exited_stakes[0].stake));
    EXPECT_EQ(with_result.exited_stakes[0].payout_height, without_result.exited_stakes[0].payout_height);
    EXPECT_EQ(with_result.exited_stakes[0].stake.tx_index, 6);
}

TEST(service_nodes_bls381, block_confirming_activation_with_keyless_node_rejected) {
    auto state = make_state();
    test_node keyed, keyless;
    add_node(state, keyed.pubkey, bls381_pubkey(1));
    add_node(state, keyless.pubkey);
    const auto infos_before = state.service_nodes_infos;
    const auto requirement_before = state.get_staking_requirement(NETTYPE);

    l2_vote_harness harness{state};
    eth::event::StakingRequirementUpdatedV2 req{1000};
    req.staking_requirement = 12'345 * oxen::COIN;
    harness.add_pending(0x10, req, state.height - 5, 1);
    harness.add_pending(0x20, activation_event(), state.height - 5, 2);

    EXPECT_THROW(harness.vote_all_yes(), std::runtime_error);

    // The activation is applied first, so the block is found invalid before any of its events
    // has changed the state.  (Only the vote counts of the pending events have changed; the
    // rejection of the block restores the state from before it.)
    EXPECT_FALSE(state.bls381_active);
    EXPECT_EQ(state.get_staking_requirement(NETTYPE), requirement_before);
    EXPECT_EQ(state.service_nodes_infos, infos_before);
    EXPECT_EQ(state.unconfirmed_l2_txes.size(), 2);
}

TEST(service_nodes_bls381, own_key_mismatch_message) {
    service_nodes::service_node_keys keys;
    keys.pub_bls381 = bls381_pubkey(1);

    EXPECT_FALSE(service_nodes::own_bls381_key_mismatch(keys, {}));
    EXPECT_FALSE(service_nodes::own_bls381_key_mismatch(keys, bls381_pubkey(1)));

    auto mismatch = service_nodes::own_bls381_key_mismatch(keys, bls381_pubkey(2));
    ASSERT_TRUE(mismatch);
    EXPECT_NE(mismatch->find("{}"_format(bls381_pubkey(1))), std::string::npos) << *mismatch;
    EXPECT_NE(mismatch->find("{}"_format(bls381_pubkey(2))), std::string::npos) << *mismatch;
    EXPECT_NE(mismatch->find("reject every uptime proof"), std::string::npos) << *mismatch;
    EXPECT_NE(mismatch->find("reloads the correct key"), std::string::npos) << *mismatch;

    // Loading a different key for this node is logged, but is otherwise applied as for any node.
    auto state = make_state();
    test_node me;
    keys.pub = me.pubkey;
    add_node(state, me.pubkey, bls381_pubkey(1));
    eth::event::BLS381PubkeysLoaded loaded{1000};
    loaded.pubkeys = {{me.pubkey, bls381_pubkey(2)}};
    auto confirm = confirm_at(state);
    confirm.my_keys = &keys;
    EXPECT_TRUE(state.process_confirmed_event(loaded, confirm).success);
    EXPECT_EQ(find_info(state, me.pubkey)->bls381_public_key, bls381_pubkey(2));
}
