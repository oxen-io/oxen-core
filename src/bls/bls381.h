#pragma once

#include <crypto/crypto.h>
#include <crypto/eth.h>

#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

// These functions implement BLS signatures over BLS12-381, with public keys in G1 and signatures in
// G2.  Messages are hashed to G2 with the RFC 9380 suite BLS12381G2_XMD:SHA-256_SSWU_RO_, using the
// domain separation tag that the caller passes in.
//
// A domain separation tag is a fixed string that is mixed into the step of every BLS12-381
// signature that hashes the message to a curve point, so that a signature made under one tag never
// verifies under any other.  A service node's BLS12-381 key signs several kinds of message (such as
// uptime proofs, registrations, rewards and exits), and each kind has its own tag so that the
// signature of one kind can never be used as the signature of another.
//
// Each of our tags has two parts.  The first part, such as `SessionSN-UptimeProof-V01`, is ours: it
// names the application (Session service nodes), the kind of message (here, uptime proofs) and the
// version of that signed message.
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
// the tag does not select the algorithm, so changing the suite name in a tag would not change how
// the message is hashed.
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

/// Holds the affine coordinates of a public key's G1 point, as produced by `uncompress`.
struct pubkey_coordinates : crypto::bytes<2 * FIELD_ELEMENT_SIZE, true> {};

/// Returns the affine coordinates of the given public key's point as X || Y, each a big-endian
/// integer of FIELD_ELEMENT_SIZE bytes.  This is the form needed by a consumer that cannot
/// decompress a public key itself, such as the rewards contract.  Throws std::invalid_argument if
/// the public key is not a valid encoding of a point in G1 other than the point at infinity.
pubkey_coordinates uncompress(const bls381_public_key& pubkey);

/// Returns the compressed public key of the point whose affine coordinates are given as X || Y,
/// each a big-endian integer of FIELD_ELEMENT_SIZE bytes; this is the inverse of `uncompress`, for
/// a public key that arrives in the form in which the rewards contract holds it.  Throws
/// std::invalid_argument unless the coordinates are a point in G1 other than the point at infinity:
/// a coordinate that is not less than the field modulus, a point that is not on the curve, a point
/// that is not in the prime-order subgroup and the point at infinity (whichever way it is encoded)
/// are all rejected.
bls381_public_key compress(const pubkey_coordinates& coordinates);

/// Holds the affine coordinates of a signature's G2 point, as produced by `uncompress`.
struct signature_coordinates : crypto::bytes<4 * FIELD_ELEMENT_SIZE, true> {};

/// Returns the affine coordinates of the given signature's point, which is the form needed by a
/// consumer that cannot decompress a signature itself, such as the rewards contract.  Each
/// coordinate is an element c0 + c1 * u of the quadratic extension field Fp2, and the result is
/// X.c1 || X.c0 || Y.c1 || Y.c0, each a big-endian integer of FIELD_ELEMENT_SIZE bytes.  That is
/// the order of the standard (Zcash) serialization, which the compressed encoding of a signature
/// also uses, so every form of a signature that we produce puts c1 before c0.
///
/// The EIP-2537 precompiles take a G2 point differently: c0 before c1, with each element padded
/// with leading zeros to 64 bytes.  A contract that passes this value to a precompile does both as
/// it copies the elements into the precompile's input.
///
/// Throws std::invalid_argument if the signature is not a valid encoding of a point in G2 other
/// than the point at infinity.
signature_coordinates uncompress(const bls381_signature& signature);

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
