#include "uptime_proof.h"

#include <common/guts.h>
#include <crypto/crypto.h>
#include <cryptonote_config.h>
#include <logging/oxen_logger.h>
#include <oxenc/bt_producer.h>
#include <version.h>

#include "bls/bls381.h"
#include "bls/bls_crypto.h"
#include "service_node_list.h"

extern "C" {
#include <sodium/crypto_sign.h>
}

namespace uptime_proof {

using cryptonote::hf;
namespace feature = cryptonote::feature;

// Constructor for the uptime proof, will take the service node keys as a param and sign
Proof::Proof(
        hf hardfork,
        bool bls381_active,
        cryptonote::network_type nettype,
        oxen::quic::ipv4 sn_public_ip,
        uint16_t sn_storage_https_port,
        uint16_t sn_storage_omq_port,
        const std::array<uint16_t, 3> ss_version,
        uint16_t quorumnet_port,
        uint64_t l2_height,
        const std::array<uint16_t, 3> sr_version,
        const std::array<uint16_t, 3> lokinet_version,
        const service_nodes::service_node_keys& keys) :
        version{OXEN_VERSION},
        storage_server_version{ss_version},
        session_router_version{sr_version},
        lokinet_version{lokinet_version},
        timestamp{static_cast<uint64_t>(time(nullptr))},
        pubkey_ed25519{keys.pub_ed25519},
        pubkey_bls{bls381_active ? eth::bls_public_key{} : keys.pub_bls},
        pubkey_bls381{keys.pub_bls381},
        l2_height{l2_height},
        public_ip{sn_public_ip},
        storage_https_port{sn_storage_https_port},
        storage_omq_port{sn_storage_omq_port},
        qnet_port{quorumnet_port},
        version_tag(OXEN_VERSION_TAG) {

    if (!bls381_active &&
        (hardfork == feature::ETH_TRANSITION || nettype == cryptonote::network_type::LOCALDEV ||
         hardfork >= hf::hf22_eth_fixup)) {

        assert(keys.pub_bls);
        pop_bls = eth::sign(
                nettype,
                keys.key_bls,
                tools::concat_guts<uint8_t>(keys.pub_bls, keys.pub),
                &crypto::null<eth::address>);
    }

    serialized_proof = bt_encode_uptime_proof(bls381_active, nettype, keys);

    if (hardfork < feature::PROOF_BLS381) {
        auto hash = crypto::keccak(serialized_proof);
        crypto_sign_detached(
                sig_ed25519.data(), nullptr, hash.data(), hash.size(), keys.key_ed25519.data());
    }
}

Proof::Proof(
        cryptonote::hf hardfork,
        bool bls381_active,
        cryptonote::network_type nettype,
        const cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request& req) {

    using namespace oxenc;

    auto proof = oxenc::bt_dict_consumer{req.proof};
    // NB: we must consume in sorted key order

    // A proof carries its BLS12-381 pubkey ("B") and the "~" and "~B" signatures that follow "v"
    // either all together or not at all.
    auto bls381 = proof.maybe<std::string_view>("B");
    if (bls381)
        pubkey_bls381 = tools::make_from_guts<eth::bls381_public_key>(*bls381);
    else if (hardfork >= feature::PROOF_BLS381)
        throw std::runtime_error{"BLS12-381 pubkey missing from proof"};

    if (bls381_active) {
        if (proof.skip_until("bk") || proof.skip_until("bp"))
            throw std::runtime_error{
                    "BN254 pubkey or signature in a proof after the switch to BLS12-381 keys"};
    } else {
        pubkey_bls =
                tools::make_from_guts<eth::bls_public_key>(proof.require<std::string_view>("bk"sv));
        pop_bls =
                tools::make_from_guts<eth::bls_signature>(proof.require<std::string_view>("bp"sv));
    }

    if (nettype != cryptonote::network_type::MAINNET) {
        if (proof.skip_until("gh")) {
            version_tag = proof.consume_string();
        }
        if (version_tag.size() > 100)
            throw std::runtime_error{"version tag too long"};
    }

    try {
        public_ip = oxen::quic::ipv4{proof.require<std::string>("ip")};
    } catch (const std::invalid_argument&) {
        throw std::runtime_error{"Invalid IP address in proof"};
    }
    if (public_ip == oxen::quic::ipv4{})
        throw std::runtime_error{"Invalid IP address in proof"};

    l2_height = proof.require<uint64_t>("l2");
    if (l2_height == 0)
        throw std::runtime_error{"Invalid L2 height in proof"};

    lokinet_version =
            proof.maybe<std::array<uint16_t, 3>>("lv").value_or(std::array<uint16_t, 3>{0, 0, 0});

    pubkey_ed25519 = tools::make_from_guts<crypto::ed25519_public_key>(
            proof.require<std::string_view>("pke"sv));

    qnet_port = proof.require<uint16_t>("q");
    if (qnet_port == 0)
        throw std::runtime_error{"Invalid omq port in proof"};

    // Unlike qnet_port, these *can* be zero (on devnet); but this is checked elsewhere.
    storage_https_port = proof.require<uint16_t>("shp");
    storage_omq_port = proof.require<uint16_t>("sop");

    // TODO: we can .require instead of .maybe this after HF23 has happened:
    session_router_version =
            proof.maybe<std::array<uint16_t, 3>>("srv").value_or(std::array<uint16_t, 3>{0, 0, 0});

    storage_server_version = proof.require<std::array<uint16_t, 3>>("sv");

    timestamp = proof.require<uint64_t>("t");

    version = proof.require<std::array<uint16_t, 3>>("v");

    if (bls381) {
        proof.require_signature(
                "~",
                [this](std::span<const unsigned char> msg, std::span<const unsigned char> sig) {
                    if (sig.size() != sizeof(crypto::ed25519_signature) ||
                        0 != crypto_sign_verify_detached(
                                     sig.data(), msg.data(), msg.size(), pubkey_ed25519.data()))
                        throw std::runtime_error{"Ed25519 proof signature validation failed"};
                });
        proof.require_signature(
                "~B",
                [this](std::span<const unsigned char> msg, std::span<const unsigned char> sig) {
                    if (!eth::bls381::verify(
                                tools::make_from_guts<eth::bls381_signature>(sig),
                                pubkey_bls381,
                                msg,
                                BLS381_DST))
                        throw std::runtime_error{"BLS12-381 proof signature validation failed"};
                });
        // Keys after "~B" are accepted and skipped, so that a later version can append another
        // signature there (such as "~C") without nodes running this version rejecting the proof.
        // The dict must still be the whole of the proof string.
        proof.finish();
    } else if (proof.skip_until("~") || proof.skip_until("~B")) {
        throw std::runtime_error{"Proof signatures without a BLS12-381 pubkey"};
    }

    if (hardfork >= feature::PROOF_BLS381) {
        if (!req.ed_sig.empty())
            throw std::runtime_error{"Unexpected Ed25519 signature alongside the proof"};
    } else {
        sig_ed25519 = tools::make_from_guts<crypto::ed25519_signature>(req.ed_sig);
        auto hash = crypto::keccak(req.proof);
        if (0 != crypto_sign_verify_detached(
                         sig_ed25519.data(), hash.data(), hash.size(), pubkey_ed25519.data()))
            throw std::runtime_error{"Ed25519 signature validation failed"};
    }
}

crypto::public_key Proof::pubkey() const {
    crypto::public_key pk;
    std::memcpy(pk.data(), pubkey_ed25519.data(), sizeof(crypto::public_key));
    return pk;
}

bool Proof::contact_info_changed(const Proof& other) const {
    auto fields = [](const Proof& p) {
        return std::tie(
                p.version,
                p.storage_server_version,
                p.session_router_version,
                p.lokinet_version,
                p.pubkey_ed25519,
                p.public_ip,
                p.storage_https_port,
                p.storage_omq_port,
                p.qnet_port);
    };
    return fields(*this) != fields(other);
}

std::string Proof::bt_encode_uptime_proof(
        bool bls381_active,
        cryptonote::network_type nettype,
        const service_nodes::service_node_keys& keys) const {
    // NOTE: New fields can be added to the encoded proof without a hard fork, because receivers
    // ignore fields that they don't know about.  A new field's key must sort before "~", so that
    // both of the signatures appended at the end cover it; only further signatures belong after
    // them.

    // NB: must append in ascii order
    oxenc::bt_dict_producer proof;

    proof.append("B", tools::view_guts(pubkey_bls381));
    if (!bls381_active) {
        proof.append("bk", tools::view_guts(pubkey_bls));
        proof.append("bp", tools::view_guts(pop_bls));
    }
    if (nettype != cryptonote::network_type::MAINNET)
        proof.append("gh", version_tag);
    proof.append("ip", public_ip.to_string());
    proof.append("l2", l2_height);
    proof.append("lv", lokinet_version);
    proof.append("pke", tools::view_guts(pubkey_ed25519));
    proof.append("q", qnet_port);
    proof.append("shp", storage_https_port);
    proof.append("sop", storage_omq_port);
    proof.append("srv", session_router_version);
    proof.append("sv", storage_server_version);
    proof.append("t", timestamp);
    proof.append("v", version);
    proof.append_signature("~", [&keys](std::span<const unsigned char> msg) {
        crypto::ed25519_signature sig;
        crypto_sign_detached(sig.data(), nullptr, msg.data(), msg.size(), keys.key_ed25519.data());
        return sig;
    });
    proof.append_signature("~B", [&keys](std::span<const unsigned char> msg) {
        return eth::bls381::sign(keys.key_bls381, msg, BLS381_DST);
    });
    return std::move(proof).str();
}

cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request Proof::generate_request() const {
    cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request request;
    assert(!serialized_proof.empty());
    request.proof = serialized_proof;
    if (sig_ed25519)
        request.ed_sig = tools::view_guts(sig_ed25519);

    return request;
}

inline constexpr static auto proof_tuple(const Proof& p) {
    return std::tie(
            p.timestamp,
            p.pubkey_ed25519,
            p.sig_ed25519,
            p.pubkey_bls,
            p.pop_bls,
            p.pubkey_bls381,
            p.public_ip,
            p.storage_https_port,
            p.storage_omq_port,
            p.qnet_port,
            p.l2_height,
            p.version,
            p.storage_server_version,
            p.session_router_version,
            p.lokinet_version);
}

bool Proof::operator==(const Proof& o) const {
    return proof_tuple(*this) == proof_tuple(o);
}

}  // namespace uptime_proof
