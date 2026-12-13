#include "cryptonote_core/uptime_proof.h"

#include <gtest/gtest.h>
#include <oxenc/bt_serialize.h>
#include <oxenc/bt_value.h>
#include <sodium/crypto_sign.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>

#include "bls/bls381.h"
#include "bls/bls_crypto.h"
#include "common/guts.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "cryptonote_config.h"
#include "cryptonote_core/service_node_list.h"

using namespace std::literals;

namespace {

using cryptonote::hf;
using cryptonote::network_type;
using request = cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request;

constexpr hf FROM_FORK = cryptonote::feature::PROOF_BLS381;
constexpr hf BEFORE_FORK = static_cast<hf>(static_cast<uint8_t>(FROM_FORK) - 1);

// The tag is spelled out here, rather than taken from uptime_proof::BLS381_DST, so that a change to
// the constant fails this test: signatures made under a different tag would not verify on nodes
// that still use this one.
constexpr auto UPTIME_PROOF_DST = "SessionSN-UptimeProof-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_"sv;

// The encoded dict entries that wrap the BLS12-381 pubkey and the two signatures.  Each is the
// bt-encoded key followed by the length prefix of the bt-encoded value.
constexpr auto B_ENTRY = "1:B48:"sv;
constexpr auto ED_SIG_ENTRY = "1:~64:"sv;
constexpr auto BLS381_SIG_ENTRY = "2:~B96:"sv;

service_nodes::service_node_keys make_keys() {
    service_nodes::service_node_keys keys;
    crypto_sign_ed25519_keypair(keys.pub_ed25519.data(), keys.key_ed25519.data());
    std::memcpy(keys.pub.data(), keys.pub_ed25519.data(), keys.pub.size());
    keys.key_bls = eth::generate_bls_key();
    keys.pub_bls = eth::get_pubkey(keys.key_bls);
    keys.key_bls381 = eth::bls381::derive_from_ed25519(keys.key_ed25519);
    keys.pub_bls381 = eth::bls381::get_pubkey(keys.key_bls381);
    return keys;
}

uptime_proof::Proof make_proof(
        hf hardfork,
        const service_nodes::service_node_keys& keys,
        network_type net,
        bool bls381_active = false) {
    return uptime_proof::Proof{
            hardfork,
            bls381_active,
            net,
            oxen::quic::ipv4{"203.0.113.7"},
            22021,
            22020,
            {2, 11, 0},
            22025,
            123456,
            {0, 9, 5},
            {0, 9, 13},
            keys};
}

std::string ed25519_sign(std::string_view msg, const crypto::ed25519_secret_key& key) {
    crypto::ed25519_signature sig;
    crypto_sign_detached(
            sig.data(),
            nullptr,
            reinterpret_cast<const unsigned char*>(msg.data()),
            msg.size(),
            key.data());
    return tools::copy_guts(sig);
}

std::string bls381_sign(std::string_view msg, const eth::bls381_secret_key& key) {
    return tools::copy_guts(eth::bls381::sign(
            key, {reinterpret_cast<const uint8_t*>(msg.data()), msg.size()}, UPTIME_PROOF_DST));
}

bool ed25519_verify(
        std::string_view sig, std::string_view msg, const crypto::ed25519_public_key& pubkey) {
    return sig.size() == crypto_sign_BYTES &&
           0 == crypto_sign_verify_detached(
                        reinterpret_cast<const unsigned char*>(sig.data()),
                        reinterpret_cast<const unsigned char*>(msg.data()),
                        msg.size(),
                        pubkey.data());
}

// Returns the outer signature that the p2p message carries alongside the proof before the fork: an
// Ed25519 signature of keccak(proof).
std::string outer_sig(std::string_view proof, const crypto::ed25519_secret_key& key) {
    auto hash = crypto::keccak(proof);
    return ed25519_sign(tools::view_guts(hash), key);
}

// The parts of an encoded proof, split at the offsets of the "B", "~" and "~B" entries: `body` is
// everything from "bk" through the value of "v".
struct proof_parts {
    std::string b_value;
    std::string body;
    std::string ed_sig;
    std::string bls381_sig;
};

proof_parts split(std::string_view proof) {
    const size_t b_size = B_ENTRY.size() + sizeof(eth::bls381_public_key);
    const size_t ed_size = ED_SIG_ENTRY.size() + sizeof(crypto::ed25519_signature);
    const size_t bls_size = BLS381_SIG_ENTRY.size() + sizeof(eth::bls381_signature);
    const size_t ed_pos = proof.size() - 1 - bls_size - ed_size;
    const size_t bls_pos = proof.size() - 1 - bls_size;

    EXPECT_EQ(proof.front(), 'd');
    EXPECT_EQ(proof.back(), 'e');
    EXPECT_EQ(proof.substr(1, B_ENTRY.size()), B_ENTRY);
    EXPECT_EQ(proof.substr(1 + b_size, 4), "2:bk"sv);
    EXPECT_EQ(proof.substr(ed_pos, ED_SIG_ENTRY.size()), ED_SIG_ENTRY);
    EXPECT_EQ(proof.substr(bls_pos, BLS381_SIG_ENTRY.size()), BLS381_SIG_ENTRY);

    proof_parts parts;
    parts.b_value = proof.substr(1 + B_ENTRY.size(), sizeof(eth::bls381_public_key));
    parts.body = proof.substr(1 + b_size, ed_pos - 1 - b_size);
    parts.ed_sig = proof.substr(ed_pos + ED_SIG_ENTRY.size(), sizeof(crypto::ed25519_signature));
    parts.bls381_sig =
            proof.substr(bls_pos + BLS381_SIG_ENTRY.size(), sizeof(eth::bls381_signature));
    return parts;
}

// Builds an encoded proof from its parts; a part that is nullopt is left out.  A signature given as
// an empty string is replaced by a valid signature, with the given keys, of the data before it.
// `after` is appended after the "~B" entry, inside the dict.
std::string assemble(
        const std::optional<std::string>& b_value,
        std::string_view body,
        std::optional<std::string> ed_sig,
        std::optional<std::string> bls381_sig,
        const service_nodes::service_node_keys& keys,
        std::string_view after = ""sv) {
    std::string proof = "d";
    if (b_value) {
        proof += B_ENTRY;
        proof += *b_value;
    }
    proof += body;
    if (ed_sig) {
        if (ed_sig->empty())
            ed_sig = ed25519_sign(proof, keys.key_ed25519);
        proof += ED_SIG_ENTRY;
        proof += *ed_sig;
    }
    if (bls381_sig) {
        if (bls381_sig->empty())
            bls381_sig = bls381_sign(proof, keys.key_bls381);
        proof += BLS381_SIG_ENTRY;
        proof += *bls381_sig;
    }
    proof += after;
    proof += 'e';
    return proof;
}

// Returns a request for the given encoded proof: with a valid outer signature before the fork, and
// without one from the fork.
request make_request(hf hardfork, std::string proof, const service_nodes::service_node_keys& keys) {
    request req;
    if (hardfork < FROM_FORK)
        req.ed_sig = outer_sig(proof, keys.key_ed25519);
    req.proof = std::move(proof);
    return req;
}

bool accepted(
        hf hardfork,
        const request& req,
        network_type net = network_type::TESTNET,
        bool bls381_active = false) {
    try {
        uptime_proof::Proof{hardfork, bls381_active, net, req};
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

std::string flip_bit(std::string s, size_t i, unsigned char mask) {
    s[i] = static_cast<char>(static_cast<unsigned char>(s[i]) ^ mask);
    return s;
}

class UptimeProof : public ::testing::Test {
  protected:
    service_nodes::service_node_keys keys = make_keys();
    service_nodes::service_node_keys other_keys = make_keys();
};

}  // namespace

TEST_F(UptimeProof, round_trip) {
    for (auto net : {network_type::MAINNET, network_type::TESTNET}) {
        for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
            SCOPED_TRACE("hf{} on {}"_format(static_cast<int>(hardfork), static_cast<int>(net)));
            auto sent = make_proof(hardfork, keys, net);
            auto req = sent.generate_request();
            if (hardfork < FROM_FORK) {
                ASSERT_EQ(req.ed_sig.size(), sizeof(crypto::ed25519_signature));
                EXPECT_TRUE(ed25519_verify(
                        req.ed_sig, tools::view_guts(crypto::keccak(req.proof)), keys.pub_ed25519));
            } else {
                EXPECT_TRUE(req.ed_sig.empty());
                EXPECT_FALSE(sent.sig_ed25519);
            }

            uptime_proof::Proof received{hardfork, false, net, req};
            EXPECT_TRUE(received == sent);
            EXPECT_EQ(received.pubkey_bls381, keys.pub_bls381);
            EXPECT_EQ(received.pubkey_ed25519, keys.pub_ed25519);
            EXPECT_EQ(received.sig_ed25519, sent.sig_ed25519);
        }
    }
}

TEST_F(UptimeProof, signed_bytes) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        auto req = make_proof(hardfork, keys, network_type::TESTNET).generate_request();
        std::string_view proof = req.proof;

        // "~" signs everything before its own entry, starting with the dict's opening "d"; "~B"
        // signs everything before its own entry, which includes the whole "~" entry.
        auto ed_pos = proof.find(ED_SIG_ENTRY);
        auto bls_pos = proof.find(BLS381_SIG_ENTRY);
        ASSERT_NE(ed_pos, std::string_view::npos);
        ASSERT_EQ(bls_pos, ed_pos + ED_SIG_ENTRY.size() + sizeof(crypto::ed25519_signature));
        ASSERT_EQ(
                proof.size(),
                bls_pos + BLS381_SIG_ENTRY.size() + sizeof(eth::bls381_signature) + 1);

        auto ed_sig = proof.substr(ed_pos + ED_SIG_ENTRY.size(), sizeof(crypto::ed25519_signature));
        auto bls_sig = tools::make_from_guts<eth::bls381_signature>(
                proof.substr(bls_pos + BLS381_SIG_ENTRY.size(), sizeof(eth::bls381_signature)));
        auto ed_msg = proof.substr(0, ed_pos);
        auto bls_msg = proof.substr(0, bls_pos);
        std::span<const uint8_t> bls_msg_span{
                reinterpret_cast<const uint8_t*>(bls_msg.data()), bls_msg.size()};

        ASSERT_EQ(proof.substr(1, B_ENTRY.size()), B_ENTRY);
        EXPECT_EQ(
                proof.substr(1 + B_ENTRY.size(), sizeof(eth::bls381_public_key)),
                tools::view_guts(keys.pub_bls381));

        EXPECT_TRUE(ed25519_verify(ed_sig, ed_msg, keys.pub_ed25519));
        EXPECT_TRUE(eth::bls381::verify(bls_sig, keys.pub_bls381, bls_msg_span, UPTIME_PROOF_DST));

        // The signatures cover exactly those bytes: not one byte more or less, and the BLS12-381
        // signature only under the uptime proof tag.
        EXPECT_FALSE(ed25519_verify(ed_sig, proof.substr(0, ed_pos + 1), keys.pub_ed25519));
        EXPECT_FALSE(ed25519_verify(ed_sig, proof.substr(0, ed_pos - 1), keys.pub_ed25519));
        EXPECT_FALSE(eth::bls381::verify(
                bls_sig, keys.pub_bls381, bls_msg_span.first(bls_pos - 1), UPTIME_PROOF_DST));
        EXPECT_FALSE(eth::bls381::verify(
                bls_sig,
                keys.pub_bls381,
                bls_msg_span,
                "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"sv));
        EXPECT_EQ(uptime_proof::BLS381_DST, UPTIME_PROOF_DST);
    }
}

TEST_F(UptimeProof, assembled_proofs_match) {
    // These check the test's own proof assembly, which the rejection tests below rely on to change
    // only what each of them means to change.
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        auto req = make_proof(hardfork, keys, network_type::TESTNET).generate_request();
        auto parts = split(req.proof);
        EXPECT_EQ(
                assemble(parts.b_value, parts.body, parts.ed_sig, parts.bls381_sig, keys),
                req.proof);
        EXPECT_EQ(assemble(parts.b_value, parts.body, ""s, ""s, keys), req.proof);
        EXPECT_TRUE(accepted(
                hardfork,
                make_request(hardfork, assemble(parts.b_value, parts.body, ""s, ""s, keys), keys)));
    }
}

TEST_F(UptimeProof, changed_byte) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        SCOPED_TRACE("hf{}"_format(static_cast<int>(hardfork)));
        auto req = make_proof(hardfork, keys, network_type::TESTNET).generate_request();
        ASSERT_TRUE(accepted(hardfork, req));
        for (size_t i = 0; i < req.proof.size(); i++) {
            for (unsigned char mask : {0x01, 0x80}) {
                auto changed = req;
                changed.proof = flip_bit(req.proof, i, mask);
                EXPECT_FALSE(accepted(hardfork, changed)) << "byte " << i << " ^ " << +mask;
            }
        }
    }
}

TEST_F(UptimeProof, wrong_signatures) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        SCOPED_TRACE("hf{}"_format(static_cast<int>(hardfork)));
        auto parts =
                split(make_proof(hardfork, keys, network_type::TESTNET).generate_request().proof);
        auto check = [&](std::string proof) {
            return accepted(hardfork, make_request(hardfork, std::move(proof), keys));
        };
        // Returns the data that a signature appended after the given parts would sign.
        auto signed_data = [&](std::optional<std::string> ed_sig) {
            auto proof = assemble(parts.b_value, parts.body, std::move(ed_sig), std::nullopt, keys);
            proof.pop_back();
            return proof;
        };

        EXPECT_FALSE(check(
                assemble(parts.b_value, parts.body, flip_bit(parts.ed_sig, 10, 0x01), ""s, keys)));
        EXPECT_FALSE(check(assemble(
                parts.b_value,
                parts.body,
                ed25519_sign(signed_data(std::nullopt), other_keys.key_ed25519),
                ""s,
                keys)));

        EXPECT_FALSE(check(assemble(
                parts.b_value, parts.body, ""s, flip_bit(parts.bls381_sig, 50, 0x01), keys)));
        EXPECT_FALSE(check(assemble(
                parts.b_value,
                parts.body,
                ""s,
                bls381_sign(signed_data(""s), other_keys.key_bls381),
                keys)));

        // "B" replaced by another valid key, keeping the original signatures; then with both
        // signatures made again by the node's keys, so that only the "~B" signature fails to
        // match the key in "B".
        auto other_b = std::make_optional(tools::copy_guts(other_keys.pub_bls381));
        EXPECT_FALSE(check(assemble(other_b, parts.body, parts.ed_sig, parts.bls381_sig, keys)));
        EXPECT_FALSE(check(assemble(other_b, parts.body, ""s, ""s, keys)));
        // With "~B" made by the key in "B" the proof is accepted, which shows that the rejection
        // above comes only from the mismatch between "B" and "~B".
        auto other_signed = assemble(other_b, parts.body, ""s, std::nullopt, keys);
        other_signed.pop_back();
        EXPECT_TRUE(check(assemble(
                other_b, parts.body, ""s, bls381_sign(other_signed, other_keys.key_bls381), keys)));
    }
}

TEST_F(UptimeProof, partial_bls381_fields) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        SCOPED_TRACE("hf{}"_format(static_cast<int>(hardfork)));
        auto parts =
                split(make_proof(hardfork, keys, network_type::TESTNET).generate_request().proof);
        // Every combination of "B", "~" and "~B" other than all three or none, with whichever
        // signatures are present made validly over the data before them.
        for (int present = 1; present < 0b111; present++) {
            SCOPED_TRACE("fields present: {:03b}"_format(present));
            auto proof = assemble(
                    present & 0b100 ? std::make_optional(parts.b_value) : std::nullopt,
                    parts.body,
                    present & 0b010 ? std::make_optional(""s) : std::nullopt,
                    present & 0b001 ? std::make_optional(""s) : std::nullopt,
                    keys);
            EXPECT_FALSE(accepted(hardfork, make_request(hardfork, std::move(proof), keys)));
        }
    }
}

TEST_F(UptimeProof, data_after_signatures) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        SCOPED_TRACE("hf{}"_format(static_cast<int>(hardfork)));
        auto parts =
                split(make_proof(hardfork, keys, network_type::TESTNET).generate_request().proof);

        // A key after "~B" is where a later version would append a further signature.
        auto extra_key = assemble(parts.b_value, parts.body, ""s, ""s, keys, "2:~Ci1e"sv);
        EXPECT_TRUE(accepted(hardfork, make_request(hardfork, extra_key, keys)));

        // What follows "~B" is skipped, but must still be well-formed.
        for (auto malformed : {"2:~C"sv, "2:~Cx"sv, "2:~C5:abc"sv, "i1e"sv}) {
            auto proof = assemble(parts.b_value, parts.body, ""s, ""s, keys, malformed);
            EXPECT_FALSE(accepted(hardfork, make_request(hardfork, proof, keys))) << malformed;
        }

        for (auto trailing : {"x"s, "e"s, "de"s, "1:~0:"s}) {
            auto proof = assemble(parts.b_value, parts.body, ""s, ""s, keys) + trailing;
            EXPECT_FALSE(accepted(hardfork, make_request(hardfork, proof, keys))) << trailing;
        }
    }
}

TEST_F(UptimeProof, outer_signature) {
    auto before = make_proof(BEFORE_FORK, keys, network_type::TESTNET).generate_request();
    ASSERT_TRUE(accepted(BEFORE_FORK, before));

    auto missing = before;
    missing.ed_sig.clear();
    EXPECT_FALSE(accepted(BEFORE_FORK, missing));

    auto altered = before;
    altered.ed_sig = flip_bit(altered.ed_sig, 0, 0x01);
    EXPECT_FALSE(accepted(BEFORE_FORK, altered));

    auto other_key = before;
    other_key.ed_sig = outer_sig(before.proof, other_keys.key_ed25519);
    EXPECT_FALSE(accepted(BEFORE_FORK, other_key));

    auto truncated = before;
    truncated.ed_sig.pop_back();
    EXPECT_FALSE(accepted(BEFORE_FORK, truncated));

    auto from = make_proof(FROM_FORK, keys, network_type::TESTNET).generate_request();
    ASSERT_TRUE(accepted(FROM_FORK, from));
    auto with_outer = from;
    with_outer.ed_sig = outer_sig(from.proof, keys.key_ed25519);
    EXPECT_FALSE(accepted(FROM_FORK, with_outer));
}

TEST_F(UptimeProof, old_style_proof) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        auto parts =
                split(make_proof(hardfork, keys, network_type::TESTNET).generate_request().proof);
        auto old_style = assemble(std::nullopt, parts.body, std::nullopt, std::nullopt, keys);

        request with_outer;
        with_outer.proof = old_style;
        with_outer.ed_sig = outer_sig(old_style, keys.key_ed25519);
        request without_outer;
        without_outer.proof = old_style;

        if (hardfork < FROM_FORK) {
            uptime_proof::Proof received{hardfork, false, network_type::TESTNET, with_outer};
            EXPECT_FALSE(received.pubkey_bls381);
            EXPECT_EQ(received.pubkey_ed25519, keys.pub_ed25519);
            EXPECT_EQ(tools::view_guts(received.sig_ed25519), with_outer.ed_sig);
            EXPECT_FALSE(accepted(hardfork, without_outer));
        } else {
            EXPECT_FALSE(accepted(hardfork, with_outer));
            EXPECT_FALSE(accepted(hardfork, without_outer));
        }
    }
}

namespace {
std::vector<std::string> dict_keys(std::string_view proof) {
    std::vector<std::string> result;
    for (const auto& [key, value] : oxenc::bt_deserialize<oxenc::bt_dict>(proof))
        result.push_back(key);
    return result;
}
}  // namespace

TEST_F(UptimeProof, bn254_fields_after_bls381_activation) {
    for (auto hardfork : {BEFORE_FORK, FROM_FORK}) {
        SCOPED_TRACE("hf{}"_format(static_cast<int>(hardfork)));
        auto with_bn254 = make_proof(hardfork, keys, network_type::TESTNET).generate_request();
        auto bn254_keys = dict_keys(with_bn254.proof);
        EXPECT_NE(std::find(bn254_keys.begin(), bn254_keys.end(), "bk"), bn254_keys.end());
        EXPECT_NE(std::find(bn254_keys.begin(), bn254_keys.end(), "bp"), bn254_keys.end());

        // Once BLS12-381 is active, a node's proofs leave out the BN254 key and its proof of
        // possession.
        auto sent = make_proof(hardfork, keys, network_type::TESTNET, true);
        auto without_bn254 = sent.generate_request();
        auto active_keys = dict_keys(without_bn254.proof);
        EXPECT_EQ(std::find(active_keys.begin(), active_keys.end(), "bk"), active_keys.end());
        EXPECT_EQ(std::find(active_keys.begin(), active_keys.end(), "bp"), active_keys.end());
        EXPECT_EQ(active_keys.size() + 2, bn254_keys.size());
        EXPECT_FALSE(sent.pubkey_bls);
        EXPECT_FALSE(sent.pop_bls);

        uptime_proof::Proof received{hardfork, true, network_type::TESTNET, without_bn254};
        EXPECT_TRUE(received == sent);
        EXPECT_EQ(received.pubkey_bls381, keys.pub_bls381);

        // Before the activation the BN254 fields are required; after it they are not allowed.
        EXPECT_TRUE(accepted(hardfork, with_bn254, network_type::TESTNET, false));
        EXPECT_FALSE(accepted(hardfork, without_bn254, network_type::TESTNET, false));
        EXPECT_FALSE(accepted(hardfork, with_bn254, network_type::TESTNET, true));
        EXPECT_TRUE(accepted(hardfork, without_bn254, network_type::TESTNET, true));
    }
}

TEST_F(UptimeProof, key_mismatch) {
    using service_nodes::proof_key_mismatch;
    service_nodes::service_node_info info;
    info.bls_public_key = keys.pub_bls;

    auto proof = make_proof(FROM_FORK, keys, network_type::TESTNET);
    auto other = make_proof(FROM_FORK, other_keys, network_type::TESTNET);
    EXPECT_FALSE(proof_key_mismatch(proof, info, FROM_FORK, false));
    EXPECT_TRUE(proof_key_mismatch(other, info, FROM_FORK, false));

    // Before a BLS12-381 key is recorded, any is accepted (the other proof's only mismatch is its
    // BN254 key, which is not checked once BLS12-381 is active).
    EXPECT_FALSE(proof_key_mismatch(other, info, FROM_FORK, true));

    // Once one is recorded, the proof must carry it.
    info.bls381_public_key = keys.pub_bls381;
    EXPECT_FALSE(proof_key_mismatch(proof, info, FROM_FORK, false));
    info.bls381_public_key = other_keys.pub_bls381;
    auto mismatch = proof_key_mismatch(proof, info, FROM_FORK, false);
    ASSERT_TRUE(mismatch);
    EXPECT_NE(mismatch->find("BLS12-381"), std::string::npos) << *mismatch;
    EXPECT_TRUE(proof_key_mismatch(proof, info, FROM_FORK, true));

    // After the activation the proof has no BN254 key, which must not count as a mismatch.
    info.bls381_public_key = keys.pub_bls381;
    auto active = make_proof(FROM_FORK, keys, network_type::TESTNET, true);
    EXPECT_FALSE(proof_key_mismatch(active, info, FROM_FORK, true));
}
