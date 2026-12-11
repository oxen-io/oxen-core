#pragma once
#include <common/formattable.h>
#include <crypto/crypto.h>
#include <crypto/eth.h>
#include <cryptonote_config.h>
#include <oxen_economy.h>  // oxen::MAX_CONTRIBUTORS_HF19

#include <functional>
#include <string>
#include <unordered_set>

#include "events.h"

namespace ethyl {
struct Provider;
struct LogEntry;
};  // namespace ethyl

namespace eth {

// Parses an L2 log of the rewards contract into the oxend event that it gives rise to, or returns
// std::monostate if the log is not of an event that oxend tracks.  `hf_version` is the current hard
// fork, which decides the event type of a staking requirement change.  Throws if the log is of a
// tracked event but its data is invalid.
event::StateChangeVariant get_log_event(
        uint64_t chain_id, const ethyl::LogEntry& log, cryptonote::hf hf_version);
inline bool is_state_change(const event::StateChangeVariant& v) {
    return v.index() > 0;
}

struct ContractServiceNode {
    bool good;
    uint64_t next;
    uint64_t prev;
    address operatorAddr;
    bls_public_key pubkey;
    uint64_t addedTimestamp;
    uint64_t leaveRequestTimestamp;
    uint64_t deposit;
    std::array<event::ContributorV2, oxen::MAX_CONTRIBUTORS_HF19> contributors;
    size_t contributorsSize;
};

using ServiceNodeIDs = std::vector<std::pair<uint64_t, bls_public_key>>;

// A node in the result of the contract's `allServiceNodeIDsV2()`.
struct ServiceNodeIDV2 {
    uint64_t id;
    crypto::public_key ed25519_pubkey;
    // The node's BLS12-381 key, compressed; null if the contract has none for it (which can only
    // be the case before the contract's switch to BLS12-381).
    bls381_public_key bls381_pubkey;

    bool operator==(const ServiceNodeIDV2&) const = default;
};
using ServiceNodeIDsV2 = std::vector<ServiceNodeIDV2>;

class RewardsContract {
  public:
    // Constructor
    RewardsContract(cryptonote::network_type nettype, ethyl::Provider& provider);

    std::string_view address() const { return contract_address; }

    static ServiceNodeIDs parse_all_service_node_ids(std::string_view call_result_hex);

    // Parses the result of the contract's `allServiceNodeIDsV2()`, returning the contract ID,
    // Ed25519 pubkey and BLS12-381 key of each node.  Throws if the result is not a valid encoding,
    // or if a key is neither all zeros nor a valid BLS12-381 public key.
    static ServiceNodeIDsV2 parse_all_service_node_ids_v2(std::string_view call_result_hex);

    // Executes `allServiceNodeIDs` on the smart contract and retrieve all the BLS public keys and
    // the ID allocated for each key in the contract.  Asynchronous; invokes the given callback when
    // the result completes (or with nullopt on error).
    void all_service_node_ids(
            std::optional<uint64_t> block_number,
            std::function<void(std::optional<ServiceNodeIDs>)> callback);

    // Executes `allServiceNodeIDsV2` on the smart contract.  Asynchronous; invokes the given
    // callback when the result completes, with the nodes, or with nullopt on error.  The error is
    // `unsupported` (true) if the call reverted, as it does on a contract that has not been
    // upgraded for BLS12-381.
    void all_service_node_ids_v2(
            std::optional<uint64_t> block_number,
            std::function<void(std::optional<ServiceNodeIDsV2> nodes, bool unsupported)> callback);

  private:
    std::string contract_address;
    ethyl::Provider& provider;
};

}  // namespace eth
