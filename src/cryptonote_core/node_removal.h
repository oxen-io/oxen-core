#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <type_traits>

#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "l2_tracker/events.h"

namespace cryptonote {

// The facts about one node that decide whether the network signs its removal from the rewards
// contract (see Blockchain::is_node_removable).
struct node_removal_facts {
    // The node's liquidation height, if it is in the recently removed list.
    std::optional<uint64_t> liquidation_height;
    // True if a registration of the node is awaiting confirmation.
    bool pending_registration = false;
    // True if the node is a registered service node.
    bool registered = false;
    // Whether the node is in the contract's node list as the L2 tracker last fetched it, or nullopt
    // without such a list (or without an L2 tracker).
    std::optional<bool> in_contract;
};

// Returns true if the node that `facts` describe is removable at blockchain height `height`, or,
// with `liquidatable`, liquidatable:
// - a recently removed node is removable, and liquidatable from its liquidation height;
// - otherwise, a node is removable and liquidatable only if no registration of it is pending, it is
//   not registered, and it is in the contract.
// `node` describes the node for the debug log.
bool node_removable(
        const node_removal_facts& facts, uint64_t height, bool liquidatable, std::string_view node);

// Returns true if `event` is a registration of the node with the BN254 key `key`.
template <typename Event>
bool registers(const Event& event, const eth::bls_public_key& key) {
    if constexpr (std::is_same_v<Event, eth::event::NewServiceNodeV2>)
        return key && event.bls_pubkey == key;
    return false;
}

// Returns true if `event` is a registration (with either kind of key) of the node with the pubkey
// `key`.
template <typename Event>
bool registers(const Event& event, const crypto::public_key& key) {
    if constexpr (
            std::is_same_v<Event, eth::event::NewServiceNodeV2> ||
            std::is_same_v<Event, eth::event::NewServiceNodeV3>)
        return event.sn_pubkey == key;
    return false;
}

}  // namespace cryptonote
