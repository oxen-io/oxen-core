#pragma once

#include <crypto/crypto.h>
#include <crypto/eth.h>

#include <array>
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

// These functions implement BLS signatures over BLS12-381, with public keys in G1 and signatures in
// G2.  Messages are hashed to G2 with the RFC 9380 suite BLS12381G2_XMD:SHA-256_SSWU_RO_, using the
// domain separation tag that the caller passes in.
namespace eth::bls381 {

// The aggregators' points are only defined in bls381.cpp, which keeps blst.h out of this header:
// blst.h declares names such as `byte` and `limb_t` in the global namespace.
struct g1;
struct g2;

/// Derives a secret key from 32 bytes of secret input keying material using the KeyGen procedure of
/// draft-irtf-cfrg-bls-signature-04, which is the KeyGen of later drafts with the salt set to
/// SHA256("BLS-SIG-KEYGEN-SALT-") and an empty key_info, and is also EIP-2333's derive_master_SK.
bls381_secret_key keygen(std::span<const uint8_t, 32> ikm);

/// Derives a service node's BLS12-381 secret key from its Ed25519 secret key.  The input keying
/// material is BLAKE2b, with a 32-byte output, no key and an all-zero salt, of the 32-byte Ed25519
/// seed (the first half of the 64-byte libsodium secret key) using the 16-byte personalization
/// "SessionSN_BLS381"; the secret key is `keygen` of that input keying material.
///
/// Deriving the key means that a service node needs only its `key_ed25519` file: there is no
/// separate BLS12-381 key file to generate, back up or lose.  Because the key is published as part
/// of a service node's identity, this construction must never change.
bls381_secret_key derive_from_ed25519(const crypto::ed25519_secret_key& ed25519_seckey);

/// Obtains the public key (G1 point) of the given secret key.  Throws std::invalid_argument if the
/// secret key is not a valid scalar (i.e. it is 0, or not less than the group order).
bls381_public_key get_pubkey(const bls381_secret_key& seckey);

/// The size of an element of BLS12-381's base field, such as a coordinate of a point, encoded as a
/// big-endian integer.
inline constexpr size_t FIELD_ELEMENT_SIZE = 48;

/// Holds the affine coordinates of a public key's G1 point, each encoded as a big-endian integer.
struct pubkey_coordinates {
    std::array<uint8_t, FIELD_ELEMENT_SIZE> x;
    std::array<uint8_t, FIELD_ELEMENT_SIZE> y;
};

/// Returns the affine coordinates of the given public key's point, which is the form needed by a
/// consumer that cannot decompress a public key itself, such as the rewards contract.  Throws
/// std::invalid_argument if the public key is not a valid encoding of a point in G1 other than the
/// point at infinity.
pubkey_coordinates uncompress(const bls381_public_key& pubkey);

/// Signs `msg` with the given secret key, returning the signature (G2 point).  `dst` is the domain
/// separation tag used when hashing the message to G2.  Throws std::invalid_argument if the secret
/// key is not a valid scalar.
bls381_signature sign(
        const bls381_secret_key& seckey, std::span<const uint8_t> msg, std::string_view dst);

/// Verifies that `signature` is a signature of `msg` by `pubkey` using domain separation tag `dst`.
/// Returns false, rather than throwing, for any invalid input: a malformed encoding, a point that
/// is not on the curve or not in the prime-order subgroup, or an infinite public key or signature.
bool verify(
        const bls381_signature& signature,
        const bls381_public_key& pubkey,
        std::span<const uint8_t> msg,
        std::string_view dst);

/// Help class that aggregates pubkeys.  Construct it, then call it repeatedly with all the pubkeys
/// to be aggregated, then retrieve the aggregate.
class pubkey_aggregator {
    std::unique_ptr<g1> aggregate_;

  public:
    pubkey_aggregator();
    ~pubkey_aggregator();

    // Adds a pubkey to the aggregate.  Throws std::invalid_argument if the public key is not a
    // valid encoding of a point in G1 other than the point at infinity.
    void add(const bls381_public_key& pk);

    // Subtracts a pubkey from the aggregate.  Throws std::invalid_argument if the public key is not
    // a valid encoding of a point in G1 other than the point at infinity.
    void subtract(const bls381_public_key& pk);

    // Returns the current aggregate pubkey.  Throws std::invalid_argument if nothing has been added
    // or subtracted.
    bls381_public_key get() const;
};

/// Help class that aggregates signatures.  Construct it, then call it repeatedly with all the
/// signatures to be aggregated, then retrieve the aggregate.
class signature_aggregator {
    std::unique_ptr<g2> aggregate_;

  public:
    signature_aggregator();
    ~signature_aggregator();

    // Adds a signature to the aggregate.  Throws std::invalid_argument if the signature is not a
    // valid encoding of a point in G2 other than the point at infinity.
    void add(const bls381_signature& sig);

    // Subtracts a signature from the aggregate.  Throws std::invalid_argument if the signature is
    // not a valid encoding of a point in G2 other than the point at infinity.
    void subtract(const bls381_signature& sig);

    // Returns the current aggregate signature.  Throws std::invalid_argument if nothing has been
    // added or subtracted.
    bls381_signature get() const;
};

}  // namespace eth::bls381
