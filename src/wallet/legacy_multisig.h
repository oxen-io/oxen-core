#pragma once

#include <boost/serialization/version.hpp>
#include <stdexcept>

// Wallet caches and transaction files written before multisig support was removed have fields for
// multisig data, which are always empty for an ordinary wallet.  These types stand in for the types
// those fields held, so that the files keep their format: only empty containers of them are ever
// written, and finding an element when reading means the file came from a multisig wallet.
namespace wallet::legacy {

struct multisig_info {};
struct multisig_sig {};

[[noreturn]] inline void multisig_unsupported() {
    throw std::runtime_error{"This file contains multisig data; multisig is no longer supported"};
}

template <class Archive>
void serialize_object(Archive&, multisig_info&) {
    multisig_unsupported();
}

}  // namespace wallet::legacy

// The class versions are written into the files, even for empty containers, so they must stay the
// versions of the types these replace.
BOOST_CLASS_VERSION(wallet::legacy::multisig_info, 1)
BOOST_CLASS_VERSION(wallet::legacy::multisig_sig, 0)

namespace boost::serialization {

template <class Archive>
void serialize(Archive&, wallet::legacy::multisig_info&, const unsigned int) {
    wallet::legacy::multisig_unsupported();
}

template <class Archive>
void serialize(Archive&, wallet::legacy::multisig_sig&, const unsigned int) {
    wallet::legacy::multisig_unsupported();
}

}  // namespace boost::serialization
