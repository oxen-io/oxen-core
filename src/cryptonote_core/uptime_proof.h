#pragma once

#include <oxen/quic/ip.hpp>
#include <string_view>

#include "crypto/crypto.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"

namespace service_nodes {
struct service_node_keys;
}

namespace uptime_proof {

// The domain separation tag of the BLS12-381 signature in an uptime proof.  Its first part,
// `SessionSN-UptimeProof-V01`, names Session service nodes, uptime proofs and version 1 of the
// signed proof.  The comment at the top of bls/bls381.h explains what a domain separation tag is,
// why each kind of signed message has its own, and what the rest of this tag means.
inline constexpr std::string_view BLS381_DST =
        "SessionSN-UptimeProof-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_";

// Class containing uptime proof details and serialization code.
//
// Note that members of this class are publicly exposed and non-const for convenience, but generally
// should be treated as read-only (as changes will not propagate to the proof's serialization or
// signature).
class Proof {

  public:
    std::array<uint16_t, 3> version{};
    std::array<uint16_t, 3> storage_server_version{};
    std::array<uint16_t, 3> session_router_version{};
    std::array<uint16_t, 3> lokinet_version{};

    uint64_t timestamp{};
    crypto::ed25519_public_key pubkey_ed25519{};

    // The Ed25519 signature of keccak(serialized proof) that is sent alongside the proof before
    // feature::PROOF_BLS381.  It is null from that hard fork on, when the proof carries only the
    // signatures inside its serialized dict.
    crypto::ed25519_signature sig_ed25519{};

    // The node's BN254 pubkey, which proofs carry until the rewards contract has switched to
    // BLS12-381 keys (see service_node_list::bls381_active), and is null in a proof after that.
    eth::bls_public_key pubkey_bls{};

    // The service node's BLS12-381 pubkey, or null for a proof that did not include one (which only
    // proofs from before feature::PROOF_BLS381 may omit).
    eth::bls381_public_key pubkey_bls381{};

    uint64_t l2_height{};

    // Copies the pubkey_ed25519 into a crypto::public_key for convenience.
    crypto::public_key pubkey() const;

    // Our proof of possession here is the BLS signature of H(pubkey_bls || service_node_pubkey); we
    // can't use the same PoP that we use for the smart contract because for transitioning nodes in
    // HF20 (where we need/use this) there isn't an operator or contributor contract ETH address
    // associated with the SN.
    eth::bls_signature pop_bls{};

    oxen::quic::ipv4 public_ip{};
    uint16_t storage_https_port{};
    uint16_t storage_omq_port{};
    uint16_t qnet_port{};

    // Returns true if this Proof and the given Proof value have different contact-dependent fields:
    // that is, if oxend/lokinet/SS version, the ed/X pubkeys, IP, or ports of various services are
    // different across the two proofs.
    bool contact_info_changed(const Proof& other) const;

    // Non-consensus field: stores the current git version or release tag to assist debugging.
    std::string version_tag;

    // The proof's bt-encoded dict, exactly as it is sent on the network.  This is set for a proof
    // built locally, and for a proof received from the network when the daemon keeps raw proofs
    // (--keep-uptime-proofs), which the database then stores along with sig_ed25519.  It is empty
    // otherwise.
    std::string serialized_proof;

    Proof() = default;

    // Builds and signs this node's proof.  `bls381_active` is true once the rewards contract's
    // switch to BLS12-381 keys has been confirmed, after which the proof no longer carries the
    // BN254 pubkey and its proof of possession.
    Proof(cryptonote::hf hardfork,
          bool bls381_active,
          cryptonote::network_type nettype,
          oxen::quic::ipv4 sn_public_ip,
          uint16_t sn_storage_https_port,
          uint16_t sn_storage_omq_port,
          std::array<uint16_t, 3> ss_version,
          uint16_t quorumnet_port,
          uint64_t l2_height,
          std::array<uint16_t, 3> sr_version,
          std::array<uint16_t, 3> lokinet_version,
          const service_nodes::service_node_keys& keys);

    // Deserializes a proof received from the network and verifies its signatures against the
    // pubkeys that the proof contains.  `hardfork` is the hard fork in effect for the proof being
    // received, which decides which signatures the proof must carry (see feature::PROOF_BLS381).
    // `bls381_active` is true once the rewards contract's switch to BLS12-381 keys has been
    // confirmed: the BN254 pubkey and proof of possession ("bk" and "bp") are then not allowed in
    // the proof, and before that they are required.  Throws if the proof cannot be parsed, does not
    // carry valid signatures, or does not follow those rules.
    Proof(cryptonote::hf hardfork,
          bool bls381_active,
          cryptonote::network_type nettype,
          const cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request& req);

    cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request generate_request() const;

    bool operator==(const Proof& other) const;

  private:
    std::string bt_encode_uptime_proof(
            bool bls381_active,
            cryptonote::network_type nettype,
            const service_nodes::service_node_keys& keys) const;
};

}  // namespace uptime_proof
