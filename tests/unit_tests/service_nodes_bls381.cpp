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
