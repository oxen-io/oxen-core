#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include <ethyl/logs.hpp>

#include "bls/bls381.h"
#include "common/guts.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_core/ethereum_transactions.h"
#include "l2_tracker/events.h"
#include "l2_tracker/l2_tracker_proxy.h"
#include "l2_tracker/rewards_contract.h"
#include "serialization/binary_utils.h"

using namespace std::literals;

namespace {

// The expected encodings below were computed with a separate Python script from the layout of each
// event (its tx_extra tag followed by its fields in order, with integers as varints, keys and
// signatures as raw bytes, and a present/absent byte before an optional value), not with oxend's
// serialization code.

constexpr uint64_t CHAIN_ID = 421614;
constexpr uint64_t L2_HEIGHT = 98765432;

// Returns `n` bytes counting up from `start`.
template <typename T>
T sequence(uint8_t start) {
    T result;
    for (size_t i = 0; i < sizeof(T); i++)
        result.data()[i] = static_cast<uint8_t>(start + i);
    return result;
}

const auto SN_PUBKEY = sequence<crypto::public_key>(0xa0);
const auto BLS_PUBKEY = sequence<eth::bls_public_key>(0x01);
const auto SIGNATURE = sequence<crypto::ed25519_signature>(0xc0);
const auto SN_PUBKEY_2 = sequence<crypto::public_key>(0x60);

// Two BLS12-381 public keys (from the ethereum/bls12-381-tests vectors that bls381.cpp uses), whose
// X || Y coordinates are given in the ABI-encoded event data below.
const auto BLS381_PUBKEY_A = tools::make_from_hex_guts<eth::bls381_public_key>(
        "a491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a"sv);
const auto BLS381_PUBKEY_B = tools::make_from_hex_guts<eth::bls381_public_key>(
        "b301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491"
        "af75d0707adab3b70c6a6a580217bf81"sv);

eth::address repeated_address(uint8_t byte) {
    eth::address a;
    a.data_.fill(byte);
    return a;
}

template <typename Contributor>
std::vector<Contributor> make_contributors() {
    std::vector<Contributor> result(2);
    result[0].address = result[0].beneficiary = repeated_address(0x11);
    result[0].amount = 12'000'000'000;
    result[1].address = repeated_address(0x22);
    result[1].beneficiary = repeated_address(0x33);
    result[1].amount = 3000;
    return result;
}

// Checks that the tx_extra holding `event` is exactly `expected_hex`, and that it parses back to an
// equal event.
template <typename Event>
void check_encoding(const Event& event, std::string_view expected_hex) {
    std::vector<uint8_t> extra;
    ASSERT_TRUE(cryptonote::add_l2_event_to_tx_extra(extra, event));
    EXPECT_EQ(oxenc::to_hex(extra.begin(), extra.end()), expected_hex);

    Event parsed;
    ASSERT_TRUE(cryptonote::get_field_from_tx_extra(extra, parsed));
    EXPECT_EQ(parsed, event);
}

}  // namespace

TEST(l2_events, legacy_encodings) {
    eth::event::NewServiceNodeV2 reg{CHAIN_ID, L2_HEIGHT};
    reg.sn_pubkey = SN_PUBKEY;
    reg.bls_pubkey = BLS_PUBKEY;
    reg.ed_signature = SIGNATURE;
    reg.fee = 1234;
    reg.contributors = make_contributors<eth::event::ContributorV2>();
    check_encoding(
            reg,
            "7e00eedd19f8948c2f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
            "d209"
            "02"
            "01" "1111111111111111111111111111111111111111" "00" "80f085da2c"
            "01" "2222222222222222222222222222222222222222"
            "01" "3333333333333333333333333333333333333333" "b817"sv);

    eth::event::ServiceNodeExitRequest unlock{CHAIN_ID, L2_HEIGHT};
    unlock.bls_pubkey = BLS_PUBKEY;
    check_encoding(
            unlock,
            "7d00eedd19f8948c2f"
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"sv);

    eth::event::ServiceNodeExit exit{CHAIN_ID, L2_HEIGHT};
    exit.bls_pubkey = BLS_PUBKEY;
    exit.returned_amount = 15'000'000'000;
    check_encoding(
            exit,
            "7f00eedd19f8948c2f"
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"
            "80acc7f037"sv);

    eth::event::StakingRequirementUpdated req{CHAIN_ID, L2_HEIGHT};
    req.staking_requirement = 20'000'000'000;
    check_encoding(req, "7b00eedd19f8948c2f8090dfc04a"sv);

    eth::event::ServiceNodePurge purge{CHAIN_ID, L2_HEIGHT};
    purge.bls_pubkey = BLS_PUBKEY;
    check_encoding(
            purge,
            "8000eedd19f8948c2f"
            "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"sv);
}

TEST(l2_events, bls381_encodings) {
    eth::event::NewServiceNodeV3 reg{L2_HEIGHT};
    reg.sn_pubkey = SN_PUBKEY;
    reg.bls381_pubkey = BLS381_PUBKEY_A;
    reg.ed_signature = SIGNATURE;
    reg.fee = 1234;
    reg.contributors = make_contributors<eth::event::ContributorV3>();
    check_encoding(
            reg,
            "81f8948c2f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "a491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
            "d6e10c1b77654d067c0618f6e5a7f79a"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
            "d209"
            "02"
            "1111111111111111111111111111111111111111" "00" "80f085da2c"
            "2222222222222222222222222222222222222222"
            "01" "3333333333333333333333333333333333333333" "b817"sv);

    eth::event::ServiceNodeExitRequestV2 unlock{L2_HEIGHT};
    unlock.sn_pubkey = SN_PUBKEY;
    check_encoding(
            unlock,
            "82f8948c2f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"sv);

    eth::event::ServiceNodeExitV2 exit{L2_HEIGHT};
    exit.sn_pubkey = SN_PUBKEY;
    exit.returned_amount = 15'000'000'000;
    check_encoding(
            exit,
            "83f8948c2f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "80acc7f037"sv);

    eth::event::StakingRequirementUpdatedV2 req{L2_HEIGHT};
    req.staking_requirement = 20'000'000'000;
    check_encoding(req, "84f8948c2f8090dfc04a"sv);

    eth::event::ServiceNodePurgeV2 purge{L2_HEIGHT};
    purge.sn_pubkey = SN_PUBKEY;
    check_encoding(
            purge,
            "85f8948c2f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"sv);

    eth::event::BLS381PubkeysLoaded loaded{L2_HEIGHT};
    loaded.pubkeys = {{SN_PUBKEY, BLS381_PUBKEY_A}, {SN_PUBKEY_2, BLS381_PUBKEY_B}};
    check_encoding(
            loaded,
            "86f8948c2f"
            "02"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "a491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
            "d6e10c1b77654d067c0618f6e5a7f79a"
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
            "b301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491"
            "af75d0707adab3b70c6a6a580217bf81"sv);

    eth::event::BLS381Activated activated{L2_HEIGHT};
    activated.total_nodes = 123;
    check_encoding(activated, "87f8948c2f7b"sv);
}

namespace {

// The event signatures (topic 0) and data of rewards contract logs below were produced with the
// Python eth_abi and eth_utils packages, encoding the arguments of each event as it is declared in
// eth-sn-contracts' ServiceNodeRewards.sol (the indexed service node ID is a topic, and so is not
// in the data).  The initiator is 0x4444...44, and the keys, signature and contributors are those
// used above.

// NewServiceNodeV3
constexpr auto NEWSERVICENODEV3_TOPIC = "8ffbcf71ba46cf8a28f18f8c427fcfddf49c3d5e9e90bf8bf6e6112364d98b69"sv;
constexpr auto NEWSERVICENODEV3_DATA =
        "0000000000000000000000004444444444444444444444444444444444444444"
        "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a17cd7061575d3e8034fcea62adaa1a3b"
        "c38dca4b50e4c5c01d04dd78037c9cee914e17944ea99e7ad84278e5d49f36c4"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        "00000000000000000000000000000000000000000000000000000000000004d2"
        "0000000000000000000000000000000000000000000000000000000000000120"
        "0000000000000000000000000000000000000000000000000000000000000002"
        "0000000000000000000000001111111111111111111111111111111111111111"
        "0000000000000000000000001111111111111111111111111111111111111111"
        "00000000000000000000000000000000000000000000000000000002cb417800"
        "0000000000000000000000002222222222222222222222222222222222222222"
        "0000000000000000000000003333333333333333333333333333333333333333"
        "0000000000000000000000000000000000000000000000000000000000000bb8"sv;
// ServiceNodeExitRequestV2
constexpr auto SERVICENODEEXITREQUESTV2_TOPIC = "de21af17d91bada68447b289cf11666ad86061e5572809aa98b89d915677aba8"sv;
constexpr auto SERVICENODEEXITREQUESTV2_DATA =
        "0000000000000000000000004444444444444444444444444444444444444444"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a17cd7061575d3e8034fcea62adaa1a3b"
        "c38dca4b50e4c5c01d04dd78037c9cee914e17944ea99e7ad84278e5d49f36c4"sv;
// ServiceNodeExitV2
constexpr auto SERVICENODEEXITV2_TOPIC = "d7491b38aac1bffd36cb15b6d2e0944008d2dc50a732ecb8b149349b8e3d5e79"sv;
constexpr auto SERVICENODEEXITV2_DATA =
        "0000000000000000000000004444444444444444444444444444444444444444"
        "000000000000000000000000000000000000000000000000000000037e11d600"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a17cd7061575d3e8034fcea62adaa1a3b"
        "c38dca4b50e4c5c01d04dd78037c9cee914e17944ea99e7ad84278e5d49f36c4"sv;
// BLS381PubkeysLoaded
constexpr auto BLS381PUBKEYSLOADED_TOPIC = "32a385c82e8328eb8ea06dde52b246a35f979041d96c058a6ca9b2f71948eb27"sv;
constexpr auto BLS381PUBKEYSLOADED_DATA =
        "0000000000000000000000000000000000000000000000000000000000000040"
        "00000000000000000000000000000000000000000000000000000000000000a0"
        "0000000000000000000000000000000000000000000000000000000000000002"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "0000000000000000000000000000000000000000000000000000000000000002"
        "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a17cd7061575d3e8034fcea62adaa1a3b"
        "c38dca4b50e4c5c01d04dd78037c9cee914e17944ea99e7ad84278e5d49f36c4"
        "1301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491"
        "af75d0707adab3b70c6a6a580217bf810e4efa61b558d043cd3fed5c44ac7541"
        "5de0d032586fecb22acbb67d508cde9f9536a7609d69c1d6e60450843e4ec59a"sv;
// BLS381Activated
constexpr auto BLS381ACTIVATED_TOPIC = "cdf9300938d45649125ca720cf7f22f64171907b7b2344521a115c74e31b5cc5"sv;
constexpr auto BLS381ACTIVATED_DATA =
        "000000000000000000000000000000000000000000000000000000000000007b"sv;
// StakingRequirementUpdated
constexpr auto STAKINGREQUIREMENTUPDATED_TOPIC = "006b7a1ea14ff2794527a64af37d55a2040e351f8b4c1adcdc9aea80d64e0429"sv;
constexpr auto STAKINGREQUIREMENTUPDATED_DATA =
        "00000000000000000000000000000000000000000000000000000004a817c800"sv;
// ServiceNodeLiquidatedV2
constexpr auto SERVICENODELIQUIDATEDV2_TOPIC = "c0de6b3df381b5819c15942c110726316b2a7d6ae1755a2a54f6992fd5869908"sv;

constexpr uint64_t LOG_HEIGHT = 7777;

ethyl::LogEntry make_log(std::string_view topic, std::string_view data) {
    ethyl::LogEntry log{};
    log.topics.push_back("0x" + std::string{topic});
    log.data = "0x" + std::string{data};
    log.blockNumber = LOG_HEIGHT;
    return log;
}

constexpr auto HF_BEFORE = cryptonote::hf::hf22_eth_fixup;
constexpr auto HF_BLS381 = cryptonote::feature::BLS381_EVENTS;

}  // namespace

TEST(l2_events, parse_bls381_logs) {
    {
        auto ev = eth::get_log_event(
                CHAIN_ID, make_log(NEWSERVICENODEV3_TOPIC, NEWSERVICENODEV3_DATA), HF_BLS381);
        auto* reg = std::get_if<eth::event::NewServiceNodeV3>(&ev);
        ASSERT_TRUE(reg);
        eth::event::NewServiceNodeV3 expected{LOG_HEIGHT};
        expected.sn_pubkey = SN_PUBKEY;
        expected.bls381_pubkey = BLS381_PUBKEY_A;
        expected.ed_signature = SIGNATURE;
        expected.fee = 1234;
        expected.contributors = make_contributors<eth::event::ContributorV3>();
        EXPECT_EQ(*reg, expected);
    }
    {
        auto ev = eth::get_log_event(
                CHAIN_ID,
                make_log(SERVICENODEEXITREQUESTV2_TOPIC, SERVICENODEEXITREQUESTV2_DATA),
                HF_BLS381);
        auto* unlock = std::get_if<eth::event::ServiceNodeExitRequestV2>(&ev);
        ASSERT_TRUE(unlock);
        EXPECT_EQ(unlock->l2_height, LOG_HEIGHT);
        EXPECT_EQ(unlock->sn_pubkey, SN_PUBKEY);
    }
    {
        auto ev = eth::get_log_event(
                CHAIN_ID, make_log(SERVICENODEEXITV2_TOPIC, SERVICENODEEXITV2_DATA), HF_BLS381);
        auto* exit = std::get_if<eth::event::ServiceNodeExitV2>(&ev);
        ASSERT_TRUE(exit);
        EXPECT_EQ(exit->l2_height, LOG_HEIGHT);
        EXPECT_EQ(exit->sn_pubkey, SN_PUBKEY);
        EXPECT_EQ(exit->returned_amount, 15'000'000'000);
    }
    {
        auto ev = eth::get_log_event(
                CHAIN_ID, make_log(BLS381PUBKEYSLOADED_TOPIC, BLS381PUBKEYSLOADED_DATA), HF_BLS381);
        auto* loaded = std::get_if<eth::event::BLS381PubkeysLoaded>(&ev);
        ASSERT_TRUE(loaded);
        EXPECT_EQ(loaded->l2_height, LOG_HEIGHT);
        std::vector<eth::event::BLS381LoadedPubkey> expected{
                {SN_PUBKEY, BLS381_PUBKEY_A}, {SN_PUBKEY_2, BLS381_PUBKEY_B}};
        EXPECT_EQ(loaded->pubkeys, expected);
    }
    {
        auto ev = eth::get_log_event(
                CHAIN_ID, make_log(BLS381ACTIVATED_TOPIC, BLS381ACTIVATED_DATA), HF_BLS381);
        auto* activated = std::get_if<eth::event::BLS381Activated>(&ev);
        ASSERT_TRUE(activated);
        EXPECT_EQ(activated->l2_height, LOG_HEIGHT);
        EXPECT_EQ(activated->total_nodes, 123);
    }

    // The contract's staking requirement event is unchanged; from the fork it becomes the new
    // event type.
    {
        auto log = make_log(STAKINGREQUIREMENTUPDATED_TOPIC, STAKINGREQUIREMENTUPDATED_DATA);
        auto before = eth::get_log_event(CHAIN_ID, log, HF_BEFORE);
        auto* old_req = std::get_if<eth::event::StakingRequirementUpdated>(&before);
        ASSERT_TRUE(old_req);
        EXPECT_EQ(old_req->chain_id, CHAIN_ID);
        EXPECT_EQ(old_req->staking_requirement, 20'000'000'000);

        auto after = eth::get_log_event(CHAIN_ID, log, HF_BLS381);
        auto* req = std::get_if<eth::event::StakingRequirementUpdatedV2>(&after);
        ASSERT_TRUE(req);
        EXPECT_EQ(req->l2_height, LOG_HEIGHT);
        EXPECT_EQ(req->staking_requirement, 20'000'000'000);
    }

    // oxend ignores liquidations, as it does the BN254 ServiceNodeLiquidated: the exit that
    // follows a liquidation is what removes the node.
    EXPECT_TRUE(std::holds_alternative<std::monostate>(eth::get_log_event(
            CHAIN_ID,
            make_log(SERVICENODELIQUIDATEDV2_TOPIC, SERVICENODEEXITREQUESTV2_DATA),
            HF_BLS381)));
}

TEST(l2_events, parse_bls381_logs_rejects_invalid_keys) {
    // The registration's key X (word 2) with the last byte of Y (word 4) changed is not on the
    // curve.
    std::string bad_reg{NEWSERVICENODEV3_DATA};
    bad_reg[4 * 64 - 1] = bad_reg[4 * 64 - 1] == '0' ? '1' : '0';
    EXPECT_THROW(
            eth::get_log_event(CHAIN_ID, make_log(NEWSERVICENODEV3_TOPIC, bad_reg), HF_BLS381),
            std::invalid_argument);

    // The same change to the first of the loaded keys: words 0-1 are the offsets, 2-4 are the
    // Ed25519 pubkeys array, 5 is the keys array length, and 6-8 the first key.
    std::string bad_loaded{BLS381PUBKEYSLOADED_DATA};
    bad_loaded[9 * 64 - 1] = bad_loaded[9 * 64 - 1] == '0' ? '1' : '0';
    EXPECT_THROW(
            eth::get_log_event(
                    CHAIN_ID, make_log(BLS381PUBKEYSLOADED_TOPIC, bad_loaded), HF_BLS381),
            std::invalid_argument);

    // A non-canonical encoding of the loaded keys (an offset that does not point where the
    // contract's encoding puts the array) is rejected rather than parsed.
    std::string bad_offset{BLS381PUBKEYSLOADED_DATA};
    bad_offset[2 * 64 - 1] = 'f';
    EXPECT_THROW(
            eth::get_log_event(
                    CHAIN_ID, make_log(BLS381PUBKEYSLOADED_TOPIC, bad_offset), HF_BLS381),
            std::invalid_argument);
}

TEST(l2_events, invalid_loaded_key_tx_rejected) {
    auto make_tx = [](const eth::event::BLS381PubkeysLoaded& loaded) {
        cryptonote::transaction tx;
        tx.version = cryptonote::txversion::v4_tx_types;
        tx.type = loaded.txtype;
        EXPECT_TRUE(cryptonote::add_l2_event_to_tx_extra(tx.extra, loaded));
        return tx;
    };

    eth::event::BLS381PubkeysLoaded loaded{L2_HEIGHT};
    loaded.pubkeys = {{SN_PUBKEY, BLS381_PUBKEY_A}, {SN_PUBKEY_2, BLS381_PUBKEY_B}};
    std::string reason;
    EXPECT_TRUE(eth::validate_event_tx(
            loaded.txtype, HF_BLS381, cryptonote::network_type::MAINNET, 1, make_tx(loaded), &reason))
            << reason;

    // A null key would clear the node's key, and a key that is not a point of G1 (the compressed
    // encoding of NOT_IN_G1 in bls381.cpp) would leave the node with an unusable one.
    for (auto bad : {eth::bls381_public_key{},
                     tools::make_from_hex_guts<eth::bls381_public_key>(
                             "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                             "0123456789abcdef0123456789abcdef"sv)}) {
        loaded.pubkeys[1].bls381_pubkey = bad;
        reason.clear();
        EXPECT_FALSE(eth::validate_event_tx(
            loaded.txtype, HF_BLS381, cryptonote::network_type::MAINNET, 1, make_tx(loaded), &reason));
        EXPECT_NE(reason.find("invalid BLS12-381 pubkey"), std::string::npos) << reason;
    }
}

TEST(l2_events, parse_all_service_node_ids_v2) {
    // The result of allServiceNodeIDsV2() for nodes 5 and 9, the second of which has no BLS12-381
    // key (all zeros), encoded with eth_abi as the function is declared in ServiceNodeRewards.sol.
    constexpr auto RESULT =
            "0x"
            "0000000000000000000000000000000000000000000000000000000000000060"
            "00000000000000000000000000000000000000000000000000000000000000c0"
            "0000000000000000000000000000000000000000000000000000000000000120"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "0000000000000000000000000000000000000000000000000000000000000005"
            "0000000000000000000000000000000000000000000000000000000000000009"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
            "0000000000000000000000000000000000000000000000000000000000000002"
            "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
            "d6e10c1b77654d067c0618f6e5a7f79a17cd7061575d3e8034fcea62adaa1a3b"
            "c38dca4b50e4c5c01d04dd78037c9cee914e17944ea99e7ad84278e5d49f36c4"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000000"
            "0000000000000000000000000000000000000000000000000000000000000000"sv;
    eth::ServiceNodeIDsV2 expected{{5, SN_PUBKEY, BLS381_PUBKEY_A}, {9, SN_PUBKEY_2, {}}};
    EXPECT_EQ(eth::RewardsContract::parse_all_service_node_ids_v2(RESULT), expected);

    // The data cut short of the last key.
    EXPECT_THROW(
            eth::RewardsContract::parse_all_service_node_ids_v2(RESULT.substr(0, RESULT.size() - 64)),
            std::invalid_argument);
}

TEST(l2_events, proxy_state_serialization) {
    eth::L2State state;
    state.chain_id = CHAIN_ID;
    state.rewards_contract = "0x1234";
    state.latest_height = state.synced_height = 9000;
    eth::event::BLS381Activated activated{8000};
    activated.total_nodes = 3;
    state.recent<eth::event::BLS381Activated>().add(eth::event::BLS381Activated{activated}, 8000);
    eth::event::ServiceNodeExitV2 exit{8001};
    exit.sn_pubkey = SN_PUBKEY;
    state.recent<eth::event::ServiceNodeExitV2>().add(eth::event::ServiceNodeExitV2{exit}, 8001);

    auto data = serialization::dump_binary(state);
    eth::L2State loaded;
    serialization::parse_binary(data, loaded);
    EXPECT_TRUE(loaded.recent<eth::event::BLS381Activated>().contains(activated));
    EXPECT_TRUE(loaded.recent<eth::event::ServiceNodeExitV2>().contains(exit));
    EXPECT_FALSE(loaded.recent<eth::event::NewServiceNodeV3>().contains(
            eth::event::NewServiceNodeV3{8000}));

    // The state of a proxy that has not been upgraded is version 1, which lacks the new events.
    data[0] = 1;
    EXPECT_THROW(serialization::parse_binary(data, loaded), std::runtime_error);

    eth::L2PurgeState purge;
    purge.chain_id = CHAIN_ID;
    purge.rewards_contract = "0x1234";
    purge.latest_height = 9000;
    EXPECT_FALSE(purge.has_node_list());
    purge.in_contract.insert(sequence<eth::bls_public_key>(1));
    EXPECT_TRUE(purge.has_node_list());
    purge.in_contract_ed25519.emplace();
    EXPECT_FALSE(purge.has_node_list());
    purge.in_contract_ed25519->insert(SN_PUBKEY);
    EXPECT_TRUE(purge.has_node_list());

    auto purge_data = serialization::dump_binary(purge);
    eth::L2PurgeState purge_loaded;
    serialization::parse_binary(purge_data, purge_loaded);
    EXPECT_EQ(purge_loaded.in_contract, purge.in_contract);
    EXPECT_EQ(purge_loaded.in_contract_ed25519, purge.in_contract_ed25519);
    purge_data[0] = 1;
    EXPECT_THROW(serialization::parse_binary(purge_data, purge_loaded), std::runtime_error);
}

TEST(l2_events, old_staking_requirement_and_purge_types_from_hf23) {
    using cryptonote::network_type;
    auto make_tx = [](const auto& event) {
        cryptonote::transaction tx;
        tx.version = cryptonote::txversion::v4_tx_types;
        tx.type = event.txtype;
        EXPECT_TRUE(cryptonote::add_l2_event_to_tx_extra(tx.extra, event));
        return tx;
    };
    eth::event::StakingRequirementUpdated req{CHAIN_ID, L2_HEIGHT};
    req.staking_requirement = 20'000'000'000;
    eth::event::ServiceNodePurge purge{CHAIN_ID, L2_HEIGHT};
    purge.bls_pubkey = BLS_PUBKEY;
    eth::event::StakingRequirementUpdatedV2 req_v2{L2_HEIGHT};
    req_v2.staking_requirement = 20'000'000'000;
    eth::event::ServiceNodePurgeV2 purge_v2{L2_HEIGHT};
    purge_v2.sn_pubkey = SN_PUBKEY;
    const auto req_tx = make_tx(req), purge_tx = make_tx(purge), req_v2_tx = make_tx(req_v2),
               purge_v2_tx = make_tx(purge_v2);

    // `block_height` is the height of the block for block validation, nullopt for the mempool.
    auto valid = [](const cryptonote::transaction& tx,
                    cryptonote::hf hf,
                    network_type net,
                    std::optional<uint64_t> block_height) {
        std::string reason;
        return eth::validate_event_tx(tx.type, hf, net, block_height, tx, &reason);
    };

    for (auto net :
         {network_type::MAINNET, network_type::TESTNET, network_type::DEVNET, network_type::FAKECHAIN}) {
        for (std::optional<uint64_t> height : {std::optional<uint64_t>{}, std::optional<uint64_t>{1000}}) {
            SCOPED_TRACE("net {} {}"_format(
                    static_cast<int>(net), height ? "block" : "mempool"));
            EXPECT_TRUE(valid(req_tx, HF_BEFORE, net, height));
            EXPECT_TRUE(valid(purge_tx, HF_BEFORE, net, height));
            EXPECT_FALSE(valid(req_tx, HF_BLS381, net, height));
            EXPECT_FALSE(valid(purge_tx, HF_BLS381, net, height));
            EXPECT_TRUE(valid(req_v2_tx, HF_BLS381, net, height));
            EXPECT_TRUE(valid(purge_v2_tx, HF_BLS381, net, height));
        }
    }

    // Testnet's chain has an old-type purge in its block at height 935576, which stays valid
    // there, and only there: not at the heights around it, not in the mempool, not on another
    // network, and not for the old staking requirement type.
    EXPECT_TRUE(valid(purge_tx, HF_BLS381, network_type::TESTNET, 935576));
    EXPECT_FALSE(valid(purge_tx, HF_BLS381, network_type::TESTNET, 935575));
    EXPECT_FALSE(valid(purge_tx, HF_BLS381, network_type::TESTNET, 935577));
    EXPECT_FALSE(valid(purge_tx, HF_BLS381, network_type::TESTNET, std::nullopt));
    EXPECT_FALSE(valid(purge_tx, HF_BLS381, network_type::MAINNET, 935576));
    EXPECT_FALSE(valid(purge_tx, HF_BLS381, network_type::DEVNET, 935576));
    EXPECT_FALSE(valid(req_tx, HF_BLS381, network_type::TESTNET, 935576));
}
