#include <gtest/gtest.h>
#include <oxenc/hex.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

#include "bls/bls381.h"
#include "common/guts.h"
#include "cryptonote_core/service_node_list.h"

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
