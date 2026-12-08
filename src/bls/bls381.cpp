#include "bls381.h"

#include <blst.h>

#include <stdexcept>

#include "common/format.h"
#include "crypto/cleared.h"

namespace eth::bls381 {

struct g1 : blst_p1 {};
struct g2 : blst_p2 {};

namespace {

    using blst_secret_scalar = crypto::sodium_cleared<blst_scalar>;

    const uint8_t* dst_bytes(std::string_view dst) {
        return reinterpret_cast<const uint8_t*>(dst.data());
    }

    // Describes the errors that blst_p1_uncompress and blst_p2_uncompress can return.
    std::string_view describe_decode_error(BLST_ERROR err) {
        switch (err) {
            case BLST_BAD_ENCODING: return "bad encoding";
            case BLST_POINT_NOT_ON_CURVE: return "point not on curve";
            case BLST_POINT_NOT_IN_GROUP: return "point not in group";
            default: return "unexpected decoding error";
        }
    }

    blst_secret_scalar load_secret_key(const bls381_secret_key& seckey) {
        blst_secret_scalar sk;
        blst_scalar_from_bendian(&sk, seckey.data());
        if (!blst_sk_check(&sk))
            throw std::invalid_argument{"Invalid BLS12-381 secret key"};
        return sk;
    }

    // Decodes a public key for aggregation, throwing std::invalid_argument if it cannot be part of
    // one.  blst_p1_uncompress rejects malformed encodings and points not on the curve, but accepts
    // the point at infinity and points outside G1, so those are checked here.
    //
    // blst_aggregate_in_g1 must not be used for this: it also accepts the 96-byte uncompressed
    // encoding, selected by the flag bits of the first byte, and so reads past the end of a 48-byte
    // key whose compression bit is clear.
    blst_p1 aggregatable_pubkey(const bls381_public_key& pk) {
        blst_p1_affine affine;
        if (auto err = blst_p1_uncompress(&affine, pk.data()); err != BLST_SUCCESS)
            throw std::invalid_argument{
                    "Invalid BLS12-381 public key: {}"_format(describe_decode_error(err))};
        if (blst_p1_affine_is_inf(&affine))
            throw std::invalid_argument{"Invalid BLS12-381 public key: point at infinity"};
        if (!blst_p1_affine_in_g1(&affine))
            throw std::invalid_argument{"Invalid BLS12-381 public key: point not in G1"};
        blst_p1 p;
        blst_p1_from_affine(&p, &affine);
        return p;
    }

    // Decodes a signature for aggregation; this is the G2 counterpart of aggregatable_pubkey, and
    // avoids blst_aggregate_in_g2 for the same reason.
    blst_p2 aggregatable_signature(const bls381_signature& sig) {
        blst_p2_affine affine;
        if (auto err = blst_p2_uncompress(&affine, sig.data()); err != BLST_SUCCESS)
            throw std::invalid_argument{
                    "Invalid BLS12-381 signature: {}"_format(describe_decode_error(err))};
        if (blst_p2_affine_is_inf(&affine))
            throw std::invalid_argument{"Invalid BLS12-381 signature: point at infinity"};
        if (!blst_p2_affine_in_g2(&affine))
            throw std::invalid_argument{"Invalid BLS12-381 signature: point not in G2"};
        blst_p2 p;
        blst_p2_from_affine(&p, &affine);
        return p;
    }

    void accumulate(std::unique_ptr<g1>& aggregate, const blst_p1& p) {
        if (!aggregate)
            aggregate = std::make_unique<g1>(g1{p});
        else
            blst_p1_add_or_double(aggregate.get(), aggregate.get(), &p);
    }

    void accumulate(std::unique_ptr<g2>& aggregate, const blst_p2& p) {
        if (!aggregate)
            aggregate = std::make_unique<g2>(g2{p});
        else
            blst_p2_add_or_double(aggregate.get(), aggregate.get(), &p);
    }

}  // namespace

bls381_secret_key keygen(std::span<const uint8_t, 32> ikm) {
    blst_secret_scalar sk;
    blst_keygen(&sk, ikm.data(), ikm.size(), nullptr, 0);
    bls381_secret_key result;
    blst_bendian_from_scalar(result.data(), &sk);
    return result;
}

bls381_public_key get_pubkey(const bls381_secret_key& seckey) {
    auto sk = load_secret_key(seckey);
    blst_p1 pk;
    blst_sk_to_pk_in_g1(&pk, &sk);
    bls381_public_key result;
    blst_p1_compress(result.data(), &pk);
    return result;
}

bls381_signature sign(
        const bls381_secret_key& seckey, std::span<const uint8_t> msg, std::string_view dst) {
    auto sk = load_secret_key(seckey);
    blst_p2 hash;
    blst_hash_to_g2(&hash, msg.data(), msg.size(), dst_bytes(dst), dst.size(), nullptr, 0);
    blst_p2 sig;
    blst_sign_pk_in_g1(&sig, &hash, &sk);
    bls381_signature result;
    blst_p2_compress(result.data(), &sig);
    return result;
}

bool verify(
        const bls381_signature& signature,
        const bls381_public_key& pubkey,
        std::span<const uint8_t> msg,
        std::string_view dst) {
    // Decoding rejects malformed encodings and points not on the curve.  The infinite public key
    // and the subgroup checks of both points are left to blst_core_verify_pk_in_g1.
    blst_p1_affine pk;
    if (blst_p1_uncompress(&pk, pubkey.data()) != BLST_SUCCESS)
        return false;
    blst_p2_affine sig;
    if (blst_p2_uncompress(&sig, signature.data()) != BLST_SUCCESS)
        return false;

    // blst_core_verify_pk_in_g1 skips over an infinite signature (because it might be an aggregate)
    // and leaves its rejection to the pairing check, which only fails for it as long as the message
    // does not hash to the point at infinity.  Rejecting it here does not depend on that.
    if (blst_p2_affine_is_inf(&sig))
        return false;

    return blst_core_verify_pk_in_g1(
                   &pk,
                   &sig,
                   /*hash_or_encode=*/true,
                   msg.data(),
                   msg.size(),
                   dst_bytes(dst),
                   dst.size(),
                   nullptr,
                   0) == BLST_SUCCESS;
}

pubkey_aggregator::pubkey_aggregator() = default;
pubkey_aggregator::~pubkey_aggregator() = default;

void pubkey_aggregator::add(const bls381_public_key& pk) {
    accumulate(aggregate_, aggregatable_pubkey(pk));
}

void pubkey_aggregator::subtract(const bls381_public_key& pk) {
    auto p = aggregatable_pubkey(pk);
    blst_p1_cneg(&p, true);
    accumulate(aggregate_, p);
}

bls381_public_key pubkey_aggregator::get() const {
    if (!aggregate_)
        throw std::invalid_argument{"Cannot extract aggregate pubkey: no pubkeys added"};
    bls381_public_key agg;
    blst_p1_compress(agg.data(), aggregate_.get());
    return agg;
}

signature_aggregator::signature_aggregator() = default;
signature_aggregator::~signature_aggregator() = default;

void signature_aggregator::add(const bls381_signature& sig) {
    accumulate(aggregate_, aggregatable_signature(sig));
}

void signature_aggregator::subtract(const bls381_signature& sig) {
    auto p = aggregatable_signature(sig);
    blst_p2_cneg(&p, true);
    accumulate(aggregate_, p);
}

bls381_signature signature_aggregator::get() const {
    if (!aggregate_)
        throw std::invalid_argument{"Cannot extract aggregate signature: no signatures added"};
    bls381_signature agg;
    blst_p2_compress(agg.data(), aggregate_.get());
    return agg;
}

}  // namespace eth::bls381
