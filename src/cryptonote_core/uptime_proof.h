#pragma once

#include <oxen/quic/ip.hpp>
#include <string_view>

#include "crypto/crypto.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"

namespace service_nodes {
struct service_node_keys;
}

namespace uptime_proof {

// The domain separation tag of the BLS12-381 signature in an uptime proof.
//
// A domain separation tag is a fixed string that is mixed into the step of every BLS12-381
// signature that hashes the message to a curve point, so that a signature made under one tag never
// verifies under any other.  The same BLS12-381 key will also sign other kinds of message (such as
// rewards, exits and registrations), and each kind must have its own tag so that the signature of
// an uptime proof can never be used as the signature of one of those.
//
// The first part, `SessionSN-UptimeProof-V01`, is ours: it names the application (Session service
// nodes), the purpose (uptime proofs) and the version of this signed message.
//
// The rest, `BLS12381G2_XMD:SHA-256_SSWU_RO_`, is the name that RFC 9380 gives to the
// hash-to-curve suite that is used, which is the one that blst's hash to G2 implements:
// - `BLS12381G2` says that the result is a point in the group G2 of the BLS12-381 curve.
// - `XMD:SHA-256` says that the message is first expanded into uniformly random bytes by the RFC's
//   expand_message_xmd function, using SHA-256.
// - `SSWU` says that those bytes are mapped to a curve point by the simplified
//   Shallue-van de Woestijne-Ulas map.
// - `RO` says that this is the "random oracle" variant of the suite, whose output is uniformly
//   distributed, rather than the cheaper `NU` ("nonuniform") variant, whose output is not.
// Ending a tag with the suite name is the convention that the RFC recommends.  It is only a label:
// the tag does not select the algorithm, so changing the suite name here would not change how the
// message is hashed.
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
    Proof(cryptonote::hf hardfork,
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
    // Throws if the proof cannot be parsed or does not carry valid signatures.
    Proof(cryptonote::hf hardfork,
          cryptonote::network_type nettype,
          const cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request& req);

    cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request generate_request() const;

    bool operator==(const Proof& other) const;

  private:
    std::string bt_encode_uptime_proof(
            cryptonote::network_type nettype, const service_nodes::service_node_keys& keys) const;
};

}  // namespace uptime_proof
