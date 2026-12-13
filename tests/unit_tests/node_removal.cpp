#include "cryptonote_core/node_removal.h"

#include <gtest/gtest.h>

namespace {

using cryptonote::node_removable;
using cryptonote::node_removal_facts;

constexpr uint64_t HEIGHT = 1000;

bool removable(const node_removal_facts& f) {
    return node_removable(f, HEIGHT, false, "test node");
}
bool liquidatable(const node_removal_facts& f) {
    return node_removable(f, HEIGHT, true, "test node");
}

}  // namespace

TEST(node_removal, recently_removed) {
    // A recently removed node is removable whatever else is true of it, and liquidatable from its
    // liquidation height.
    for (bool other : {false, true}) {
        node_removal_facts f{
                .liquidation_height = HEIGHT + 1,
                .pending_registration = other,
                .registered = other,
                .in_contract = other};
        EXPECT_TRUE(removable(f));
        EXPECT_FALSE(liquidatable(f));
        f.liquidation_height = HEIGHT;
        EXPECT_TRUE(removable(f));
        EXPECT_TRUE(liquidatable(f));
    }
}

TEST(node_removal, in_contract_only) {
    node_removal_facts f{.in_contract = true};
    EXPECT_TRUE(removable(f));
    EXPECT_TRUE(liquidatable(f));

    // Not if a registration of it is pending, if it is registered, if it is not in the contract, or
    // if there is no contract list.
    for (auto change :
         {+[](node_removal_facts& f) { f.pending_registration = true; },
          +[](node_removal_facts& f) { f.registered = true; },
          +[](node_removal_facts& f) { f.in_contract = false; },
          +[](node_removal_facts& f) { f.in_contract.reset(); }}) {
        node_removal_facts g = f;
        change(g);
        EXPECT_FALSE(removable(g));
        EXPECT_FALSE(liquidatable(g));
    }
}

TEST(node_removal, pending_registrations) {
    crypto::public_key pk{}, other_pk{};
    pk.data()[0] = 1;
    other_pk.data()[0] = 2;
    eth::bls_public_key bls{}, other_bls{};
    bls.data()[0] = 1;
    other_bls.data()[0] = 2;

    eth::event::NewServiceNodeV2 v2;
    v2.sn_pubkey = pk;
    v2.bls_pubkey = bls;
    eth::event::NewServiceNodeV3 v3;
    v3.sn_pubkey = pk;
    eth::event::ServiceNodeExitRequestV2 unlock;
    unlock.sn_pubkey = pk;

    // By BN254 key, only a BN254 registration with that key matches, as before.
    EXPECT_TRUE(cryptonote::registers(v2, bls));
    EXPECT_FALSE(cryptonote::registers(v2, other_bls));
    EXPECT_FALSE(cryptonote::registers(v2, eth::bls_public_key{}));
    EXPECT_FALSE(cryptonote::registers(v3, bls));
    EXPECT_FALSE(cryptonote::registers(unlock, bls));

    // By pubkey, either kind of registration of that pubkey matches.
    EXPECT_TRUE(cryptonote::registers(v2, pk));
    EXPECT_TRUE(cryptonote::registers(v3, pk));
    EXPECT_FALSE(cryptonote::registers(v2, other_pk));
    EXPECT_FALSE(cryptonote::registers(v3, other_pk));
    EXPECT_FALSE(cryptonote::registers(unlock, pk));
}
