#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "bls/bls381.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "cryptonote_config.h"

namespace service_nodes {
struct service_node_keys;
}

// These are the BLS12-381 values that a service node provides for its registration with the
// rewards contract, and the messages that its keys sign to produce them.
namespace bls381_registration {

/// The domain separation tag of the BLS12-381 proof of possession in a service node registration,
/// which signs the message that `make_pop_message` builds.  Its first part,
/// `SessionSN-Registration-V01`, names Session service nodes, registrations and version 1 of that
/// message.  The comment at the top of bls/bls381.h explains what a domain separation tag is, why
/// each kind of signed message has its own, and what the rest of this tag means.
inline constexpr std::string_view DST =
        "SessionSN-Registration-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_";

/// The size of the chain id in the proof of possession message, which is a big-endian integer of
/// the size of the contract's uint256.
inline constexpr size_t CHAIN_ID_SIZE = 32;

/// Holds the message that a registration's proof of possession signs.
using pop_message = std::array<
        uint8_t,
        CHAIN_ID_SIZE + sizeof(eth::address) + sizeof(eth::bls381::pubkey_coordinates) +
                sizeof(eth::address) + sizeof(crypto::ed25519_public_key)>;

/// Returns the message that a service node's BLS12-381 key signs, under the tag `DST`, as the
/// proof of possession of that key in a registration with `nettype`'s rewards contract.  The
/// message is the concatenation of:
/// - the chain id of `nettype`'s L2 network (its ETHEREUM_CHAIN_ID) as a big-endian integer of
///   CHAIN_ID_SIZE bytes;
/// - the 20-byte address of `nettype`'s rewards contract (its ETHEREUM_REWARDS_CONTRACT);
/// - the BLS12-381 public key as X || Y, as returned by eth::bls381::uncompress;
/// - the 20-byte address of the operator;
/// - the service node's 32-byte Ed25519 public key.
///
/// The public key is in uncompressed form because the contract cannot decompress a key, so that
/// is the only form from which it can rebuild the message.  The message does not start with a tag
/// (as the BN254 proof of possession message does), because the domain separation tag says what
/// the signature is for and the first two fields say which network and contract it is for.
pop_message make_pop_message(
        cryptonote::network_type nettype,
        const eth::bls381::pubkey_coordinates& pubkey,
        const eth::address& operator_addr,
        const crypto::ed25519_public_key& sn_pubkey);

/// Holds the message that a registration's second ("v2") Ed25519 signature signs.
using ed25519_v2_message = std::array<
        uint8_t,
        sizeof(crypto::ed25519_public_key) + sizeof(eth::bls381::pubkey_coordinates)>;

/// Returns the message that a service node's Ed25519 key signs to show that the BLS12-381 key in
/// its registration is its own: the 32-byte Ed25519 public key followed by the BLS12-381 public
/// key as X || Y, as returned by eth::bls381::uncompress.  While the rewards contract uses BN254
/// keys, a registration also carries a BN254 key, with a separate Ed25519 signature of that key;
/// once the contract has switched to BLS12-381, a registration has only the BLS12-381 key and
/// this signature.
ed25519_v2_message make_ed25519_v2_message(
        const crypto::ed25519_public_key& sn_pubkey, const eth::bls381::pubkey_coordinates& pubkey);

/// Holds the BLS12-381 values of a service node registration, with the key and signature
/// uncompressed because the rewards contract cannot decompress them.
struct details {
    /// The service node's BLS12-381 public key.
    eth::bls381::pubkey_coordinates pubkey;
    /// The signature of `make_pop_message`'s message by the BLS12-381 key under `DST`.
    eth::bls381::signature_coordinates proof_of_possession;
    /// The signature of `make_ed25519_v2_message`'s message by the Ed25519 key.
    crypto::ed25519_signature ed_signature_v2;
};

/// Produces the BLS12-381 values of a registration, on `nettype`, of the service node whose keys
/// are `keys`, with `operator_addr` as its operator.
details sign(
        cryptonote::network_type nettype,
        const service_nodes::service_node_keys& keys,
        const eth::address& operator_addr);

}  // namespace bls381_registration
