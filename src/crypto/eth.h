#pragma once

#include "base.h"
#include "cleared.h"

namespace eth {

struct address : crypto::bytes<20, true, uint32_t> {
    // Returns true if non-null, i.e. not all 0.
    explicit operator bool() const { return data_ != crypto::null<address>.data_; }
};

struct bls_public_key : crypto::bytes<64, true> {
    // Returns true if non-null, i.e. not all 0.
    explicit operator bool() const { return data_ != crypto::null<bls_public_key>.data_; }
};

struct bls_signature : crypto::bytes<128, true> {
    // Returns true if non-null, i.e. not 0.
    explicit operator bool() const { return data_ != crypto::null<bls_signature>.data_; }
};

struct bls_secret_key_ : crypto::bytes<32> {};
using bls_secret_key = crypto::sodium_cleared<bls_secret_key_>;

// Holds a BLS12-381 public key, which is a G1 point in the standard 48-byte compressed encoding.
struct bls381_public_key : crypto::bytes<48, true> {
    // Returns true if non-null, i.e. not all 0.
    explicit operator bool() const { return data_ != crypto::null<bls381_public_key>.data_; }
};

// Holds a BLS12-381 signature, which is a G2 point in the standard 96-byte compressed encoding.
struct bls381_signature : crypto::bytes<96, true> {
    // Returns true if non-null, i.e. not all 0.
    explicit operator bool() const { return data_ != crypto::null<bls381_signature>.data_; }
};

// Holds a BLS12-381 secret key, which is a scalar in the standard 32-byte big-endian encoding.
struct bls381_secret_key_ : crypto::bytes<32> {};
using bls381_secret_key = crypto::sodium_cleared<bls381_secret_key_>;

}  // namespace eth

template <>
struct std::hash<eth::bls_public_key> : crypto::raw_hasher<eth::bls_public_key> {};
template <>
struct std::hash<eth::bls381_public_key> : crypto::raw_hasher<eth::bls381_public_key> {};
template <>
struct std::hash<eth::address> : crypto::raw_hasher<eth::address> {};

// For an eth address, override the default format of lower-case hex to be 0x...hEx... instead,
// using the usual ETH address checksum capitalization.  (But don't override for non-default
// formatting, so that something like "{:x}" can still output the expected straight hex).
template <>
struct fmt::formatter<eth::address> : formattable::hex_span_formatter {
    fmt::format_context::iterator default_format(
            std::span<const unsigned char> val, fmt::format_context::iterator& out) const override;
};
