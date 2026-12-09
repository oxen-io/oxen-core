#include "cryptonote_core/bls381_registration.h"

#include <gtest/gtest.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <array>
#include <cstring>
#include <string>
#include <string_view>

#include "bls/bls381.h"
#include "common/bigint.h"
#include "common/guts.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "cryptonote_config.h"
#include "cryptonote_core/service_node_list.h"
#include "cryptonote_core/uptime_proof.h"
#include "networks.h"

using namespace std::literals;

namespace {

using cryptonote::network_type;

// The tag is spelled out here, rather than taken from bls381_registration::DST, so that a change to
// the constant fails this test: the updated rewards contract checks proofs of possession under this
// tag.
constexpr auto REGISTRATION_DST = "SessionSN-Registration-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_"sv;

// These are the coordinates of the public key a491d1b0...a7f79a from the ethereum/bls12-381-tests
// vectors, which the BLS381.uncompress test checks.
constexpr auto PUBKEY_X =
        "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a"sv;
constexpr auto PUBKEY_Y =
        "17cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
        "914e17944ea99e7ad84278e5d49f36c4"sv;
constexpr auto OPERATOR = "0102030405060708090a0b0c0d0e0f1011121314"sv;
constexpr auto SN_PUBKEY = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"sv;

eth::bls381::pubkey_coordinates pubkey_coordinates() {
    return tools::make_from_hex_guts<eth::bls381::pubkey_coordinates>(
            std::string{PUBKEY_X} + std::string{PUBKEY_Y});
}

eth::address address(std::string_view hex) {
    return tools::make_from_hex_guts<eth::address>(hex);
}

// Returns the keys of a service node whose Ed25519 seed is 32 copies of `seed_byte`, so that a
// failure can be reproduced.
service_nodes::service_node_keys make_keys(unsigned char seed_byte) {
    std::array<unsigned char, crypto_sign_ed25519_SEEDBYTES> seed;
    seed.fill(seed_byte);
    service_nodes::service_node_keys keys;
    crypto_sign_ed25519_seed_keypair(keys.pub_ed25519.data(), keys.key_ed25519.data(), seed.data());
    keys.key_bls381 = eth::bls381::derive_from_ed25519(keys.key_ed25519);
    keys.pub_bls381 = eth::bls381::get_pubkey(keys.key_bls381);
    return keys;
}

template <typename Bytes>
std::string hex(const Bytes& bytes) {
    return oxenc::to_hex(bytes.begin(), bytes.end());
}

}  // namespace

TEST(BLS381Registration, dst) {
    EXPECT_EQ(bls381_registration::DST, REGISTRATION_DST);
}

TEST(BLS381Registration, pop_message) {
    auto msg = bls381_registration::make_pop_message(
            network_type::MAINNET,
            pubkey_coordinates(),
            address(OPERATOR),
            tools::make_from_hex_guts<crypto::ed25519_public_key>(SN_PUBKEY));
    EXPECT_EQ(
            hex(msg),
            // Mainnet's chain id, 42161 (Arbitrum One):
            "000000000000000000000000000000000000000000000000000000000000a4b1"
            // Mainnet's rewards contract:
            "c2b9fc251ac068763ebdfdecc792e3352e351c00"
            // The public key's X:
            "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
            "d6e10c1b77654d067c0618f6e5a7f79a"
            // The public key's Y:
            "17cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
            "914e17944ea99e7ad84278e5d49f36c4"
            // The operator:
            "0102030405060708090a0b0c0d0e0f1011121314"
            // The service node's Ed25519 public key:
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf");
}

TEST(BLS381Registration, ed25519_v2_message) {
    auto msg = bls381_registration::make_ed25519_v2_message(
            tools::make_from_hex_guts<crypto::ed25519_public_key>(SN_PUBKEY), pubkey_coordinates());
    EXPECT_EQ(
            hex(msg),
            // The service node's Ed25519 public key:
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            // The BLS12-381 public key's X:
            "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
            "d6e10c1b77654d067c0618f6e5a7f79a"
            // The BLS12-381 public key's Y:
            "17cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
            "914e17944ea99e7ad84278e5d49f36c4");
}

TEST(BLS381Registration, sign) {
    auto keys = make_keys(0x42);
    auto other_keys = make_keys(0x43);
    auto op = address(OPERATOR);
    auto reg = bls381_registration::sign(network_type::MAINNET, keys, op);

    EXPECT_EQ(reg.pubkey, eth::bls381::uncompress(keys.pub_bls381));

    // verify takes a compressed signature, but the proof of possession is given as coordinates.
    // BLS signatures are deterministic, so signing the same message again gives the compressed
    // encoding of the same signature, which must have the same coordinates.
    auto msg = bls381_registration::make_pop_message(
            network_type::MAINNET, reg.pubkey, op, keys.pub_ed25519);
    auto pop = eth::bls381::sign(keys.key_bls381, msg, REGISTRATION_DST);
    ASSERT_EQ(eth::bls381::uncompress(pop), reg.proof_of_possession);
    EXPECT_TRUE(eth::bls381::verify(pop, keys.pub_bls381, msg, REGISTRATION_DST));

    EXPECT_FALSE(eth::bls381::verify(pop, keys.pub_bls381, msg, uptime_proof::BLS381_DST));

    auto other_operator = bls381_registration::make_pop_message(
            network_type::MAINNET,
            reg.pubkey,
            address("1111111111111111111111111111111111111111"sv),
            keys.pub_ed25519);
    EXPECT_FALSE(eth::bls381::verify(pop, keys.pub_bls381, other_operator, REGISTRATION_DST));

    auto other_sn_pubkey = bls381_registration::make_pop_message(
            network_type::MAINNET, reg.pubkey, op, other_keys.pub_ed25519);
    EXPECT_FALSE(eth::bls381::verify(pop, keys.pub_bls381, other_sn_pubkey, REGISTRATION_DST));

    auto other_chain = msg;
    auto testnet_chain_id = tools::encode_integer_be<bls381_registration::CHAIN_ID_SIZE>(
            get_config(network_type::TESTNET).ETHEREUM_CHAIN_ID);
    std::memcpy(other_chain.data(), testnet_chain_id.data(), testnet_chain_id.size());
    ASSERT_NE(other_chain, msg);
    EXPECT_FALSE(eth::bls381::verify(pop, keys.pub_bls381, other_chain, REGISTRATION_DST));

    // Devnet uses mainnet's chain id, but has a rewards contract of its own.
    ASSERT_EQ(
            get_config(network_type::DEVNET).ETHEREUM_CHAIN_ID,
            get_config(network_type::MAINNET).ETHEREUM_CHAIN_ID);
    auto other_contract = bls381_registration::make_pop_message(
            network_type::DEVNET, reg.pubkey, op, keys.pub_ed25519);
    EXPECT_FALSE(eth::bls381::verify(pop, keys.pub_bls381, other_contract, REGISTRATION_DST));

    auto ed_msg = std::string{tools::view_guts(keys.pub_ed25519)} +
                  std::string{tools::view_guts(reg.pubkey)};
    auto ed_msg_bytes = reinterpret_cast<const unsigned char*>(ed_msg.data());
    EXPECT_EQ(
            crypto_sign_ed25519_verify_detached(
                    reg.ed_signature_v2.data(),
                    ed_msg_bytes,
                    ed_msg.size(),
                    keys.pub_ed25519.data()),
            0);
    EXPECT_NE(
            crypto_sign_ed25519_verify_detached(
                    reg.ed_signature_v2.data(),
                    ed_msg_bytes,
                    ed_msg.size(),
                    other_keys.pub_ed25519.data()),
            0);
}
