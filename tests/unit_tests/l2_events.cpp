#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "common/guts.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/tx_extra.h"
#include "l2_tracker/events.h"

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
