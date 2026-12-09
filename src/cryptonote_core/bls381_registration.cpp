#include "bls381_registration.h"

#include <sodium/crypto_sign_ed25519.h>

#include "common/bigint.h"
#include "common/guts.h"
#include "networks.h"
#include "service_node_list.h"

namespace bls381_registration {

pop_message make_pop_message(
        cryptonote::network_type nettype,
        const eth::bls381::pubkey_coordinates& pubkey,
        const eth::address& operator_addr,
        const crypto::ed25519_public_key& sn_pubkey) {
    const auto& config = get_config(nettype);
    return tools::concat_guts<uint8_t>(
            tools::encode_integer_be<CHAIN_ID_SIZE>(config.ETHEREUM_CHAIN_ID),
            tools::make_from_hex_guts<eth::address>(config.ETHEREUM_REWARDS_CONTRACT),
            pubkey,
            operator_addr,
            sn_pubkey);
}

ed25519_v2_message make_ed25519_v2_message(
        const crypto::ed25519_public_key& sn_pubkey,
        const eth::bls381::pubkey_coordinates& pubkey) {
    return tools::concat_guts<uint8_t>(sn_pubkey, pubkey);
}

details sign(
        cryptonote::network_type nettype,
        const service_nodes::service_node_keys& keys,
        const eth::address& operator_addr) {
    details result{.pubkey = eth::bls381::uncompress(keys.pub_bls381)};

    auto pop_msg = make_pop_message(nettype, result.pubkey, operator_addr, keys.pub_ed25519);
    result.proof_of_possession =
            eth::bls381::uncompress(eth::bls381::sign(keys.key_bls381, pop_msg, DST));

    auto ed_msg = make_ed25519_v2_message(keys.pub_ed25519, result.pubkey);
    crypto_sign_ed25519_detached(
            result.ed_signature_v2.data(),
            nullptr,
            ed_msg.data(),
            ed_msg.size(),
            keys.key_ed25519.data());

    return result;
}

}  // namespace bls381_registration
