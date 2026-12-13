// Copyright (c) 2018-2020, The Loki Project
// Copyright (c) 2014-2019, The Monero Project
//
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
//
// Parts of this file are originally copyright (c) 2012-2013 The Cryptonote developers

#pragma once

// vim help for nicely wrapping/formatting comments in here:
// Global options for wrapping and indenting lists within comments with gq:
//
//     set formatoptions+=n
//     set formatlistpat=^\\s*\\d\\+[\\]:.)}\\t\ ]\\s\\+\\\\|^\\s*[-+*]\\s\\+
//
// cpp-specific options to properly recognize `///` as a comment when wrapping, to go in
// ~/.vim/after/ftplugin/cpp.vim:
//
//     setlocal comments-=://
//     setlocal comments+=:///
//     setlocal comments+=://

#include <oxenc/bt_serialize.h>

#include <nlohmann/json.hpp>
#include <type_traits>
#include <unordered_set>

#include "checkpoints/checkpoints.h"
#include "common/meta.h"
#include "common/oxen.h"
#include "common/varint.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "crypto/hash.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_basic_impl.h"
#include "cryptonote_basic/difficulty.h"
#include "cryptonote_basic/verification_context.h"
#include "cryptonote_config.h"
#include "cryptonote_core/service_node_list.h"
#include "cryptonote_core/service_node_quorum_cop.h"
#include "cryptonote_core/service_node_voting.h"
#include "cryptonote_protocol/cryptonote_protocol_defs.h"
#include "rpc/common/command_decorators.h"
#include "rpc/common/rpc_version.h"
#include "serialization/levin_kv/fwd.h"

namespace cryptonote {
void to_json(nlohmann::json& j, const checkpoint_t& c);

}

namespace service_nodes {
void to_json(nlohmann::json& j, const key_image_blacklist_entry& b);
void to_json(nlohmann::json& j, const quorum_signature& s);
}  // namespace service_nodes

/// Namespace for core RPC commands.  Every RPC commands gets defined here (including its name(s),
/// access, and data type), and added to `core_rpc_types` list at the bottom of the file.
namespace cryptonote::rpc {

// When making *any* change here, bump minor
// If the change is incompatible, then bump major and set minor to 0
// This ensures rpc::VERSION always increases, that every change
// has its own version, and that clients can just test major to see
// whether they can talk to a given daemon without having to know in
// advance which version they will stop working with
constexpr version_t VERSION = {4, 1};

const static std::string STATUS_OK = "OK", STATUS_FAILED = "FAILED", STATUS_BUSY = "BUSY",
                         STATUS_NOT_MINING = "NOT MINING",
                         STATUS_TX_LONG_POLL_TIMED_OUT =
                                 "Long polling client timed out before txpool had an update";

/// RPC: blockchain/get_height
///
/// Get the node's current height.
///
/// Inputs: none.
///
/// Outputs:
///
/// - `height` -- The current blockchain height according to the queried daemon.
/// - `status` -- Generic RPC error code. "OK" is the success value.
/// - `hash` -- Hash of the block at the current height
/// - `immutable_height` -- The latest height in the blockchain that cannot be reorganized
///   because of a hardcoded checkpoint or 2 SN checkpoints.  Omitted if not available.
/// - `immutable_hash` -- Hash of the highest block in the chain that cannot be reorganized.
///
/// Example-JSON-Fetch
struct GET_HEIGHT : PUBLIC, LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("get_height", "getheight"); }
};

/// RPC: blockchain/get_transactions
///
/// Look up one or more transactions by hash.
///
/// Inputs:
///
/// - `tx_hashes` -- List of transaction hashes to look up.  (Will also be accepted as json input
///   key `"txs_hashes"` for backwards compatibility).  Exclusive of `memory_pool`.
/// - `memory_pool` -- If true then return all transactions and spent key images currently in the
///   memory pool.  This field is exclusive of `tx_hashes`.
/// - `tx_extra` -- If set to true then parse and return tx-extra information
/// - `tx_extra_raw` -- If set to true then include the raw tx-extra information in the
///   `tx_extra_raw` field.  This will be hex-encoded for json, raw bytes for bt-encoded requests.
/// - `data` -- Controls whether the `data` (or `pruned`, if pruned) field containing raw tx data
///   is included.  By default it is not included; you typically want `details` rather than this
///   field.
/// - `split` -- If set to true then always split transactions into non-prunable and prunable
///   parts in the response.
/// - `prune` -- Like `split`, but also omits the prunable part of transactions from the response
///   details.
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
/// - `missed_tx` -- set of transaction hashes that were not found.  If all were found then this
///   field is omitted.  There is no particular ordering of hashes in this list.
/// - `txs` -- list of transaction details; each element is a dict containing:
///   - `tx_hash` -- Transaction hash.
///   - `size` -- Size of the transaction, in bytes. Note that if the transaction has been pruned
///     this is the post-pruning size, not the original size.
///   - `in_pool` -- Will be set to true if the transaction is in the transaction pool (`true`)
///     and omitted if mined into a block.
///   - `blink` -- True if this is an approved, blink transaction; this information is generally
///     only available for approved in-pool transactions and txes in very recent blocks.
///   - `fee` -- the transaction fee (in atomic OXEN) incurred in this transaction (not including
///     any burned amount).
///   - `burned` -- the amount of OXEN (in atomic units) burned by this transaction.
///   - `block_height` -- Block height including the transaction.  Omitted for tx pool
///     transactions.
///   - `block_timestamp` -- Unix time at which the block has been added to the blockchain.
///     Omitted for tx pool transactions.
///   - `output_indices` -- List of transaction indexes.  Omitted for tx pool transactions.
///   - `relayed` -- For `in_pool` transactions this field will be set to indicate whether the
///     transaction has been relayed to the network.
///   - `double_spend_seen` -- Will be set to true for tx pool transactions that are
///     double-spends (and thus cannot be added to the blockchain).  Omitted for mined
///     transactions.
///   - `received_timestamp` -- Timestamp transaction was received in the pool.  Omitted for
///     mined blocks.
///   - `max_used_block` -- the hash of the highest block referenced by this transaction; only
///     for mempool transactions.
///   - `max_used_height` -- the height of the highest block referenced by this transaction; only
///     for mempool transactions.
///   - `last_failed_block` -- the hash of the last block where this transaction was attempted to
///     be mined (but failed).
///   - `last_failed_height` -- the height of the last block where this transaction failed to be
///     acceptable for a block.
///   - `weight` -- the transaction "weight" which is the size of the transaction with padding
///     removed.  Only included for mempool transactions (for mined transactions the size and
///     weight at the same and so only `size` is included).
///   - `kept_by_block` will be present and true if this is a mempool transaction that was added
///     to the mempool after being popped off a block (e.g. because of a blockchain
///     reorganization).
///   - `last_relayed_time` indicates the last time this block was relayed to the network; only
///     for mempool transactions.
///   - `do_not_relay` -- set to true for mempool blocks that are marked "do not relay"
///   - `double_spend_seen` -- set to true if one or more outputs in this mempool transaction
///     have already been spent (and thus the tx cannot currently be added to the blockchain).
///   - `data` -- Full, unpruned transaction data.  For a json request this is hex-encoded; for a
///     bt-encoded request this is raw bytes.  This field is omitted if any of `tx_extra`,
///     `split`, or `prune` is requested; or if the transaction has been pruned in the database.
///   - `pruned` -- The non-prunable part of the transaction, encoded as hex (for json requests).
///     Always included if `split` or `prune` are specified; without those options it will be
///     included instead of `data` if the transaction has been pruned.
///   - `prunable` -- The prunable part of the transaction.  Only included when `split` is
///     specified, the transaction is prunable, and the tx has not been pruned from the database.
///   - `prunable_hash` -- The hash of the prunable part of the transaction.  Will be provided if
///     either: the tx has been pruned; or the tx is prunable and either of `prune` or `split` are
///     specified.
///   - `extra` -- Parsed "extra" transaction information; omitted unless specifically requested
///     (via the `tx_extra` request parameter).  This is a dict containing one or more of the
///     following keys.
///     - `pubkey` -- The tx extra public key
///     - `burn_amount` -- The amount of OXEN that this transaction burns, if any.
///     - `extra_nonce` -- Optional extra nonce value (in hex); will be empty if nonce is
///       recognized as a payment id
///     - `payment_id` -- The payment ID, if present. This is either a 16 hex character (8-byte)
///       encrypted payment id, or a 64 hex character (32-byte) deprecated, unencrypted payment ID
///     - `mm_depth` -- (Merge-mining) the merge-mined depth
///     - `mm_root` -- (Merge-mining) the merge mining merkle root hash
///     - `additional_pubkeys` -- Additional public keys
///     - `sn_winner` -- Service node block reward winner public key
///     - `sn_pubkey` -- Service node public key (e.g. for registrations, stakes, unlocks)
///     - `sn_contributor` -- Service node contributor wallet address (for stakes)
///     - `tx_secret_key` -- The transaction secret key, included in registrations/stakes to
///       decrypt transaction amounts and recipients
///     - `locked_key_images` -- Key image(s) locked by the transaction (for registrations,
///       stakes)
///     - `key_image_unlock` -- A key image being unlocked in a stake unlock request (an unlock
///       will be started for *all* key images locked in the same SN contributions).
///     - `sn_registration` -- Service node registration details; this is a dict containing:
///       - `fee` the operator fee expressed in millionths (i.e. 234567 == 23.4567%)
///       - `expiry` the unix timestamp at which the registration signature expires
///       - `contributors`: dict of (wallet => portion) pairs indicating the staking portions
///         reserved for the operator and any reserved contribution spots in the registration.
///         Portion is expressed in millionths (i.e. 250000 = 25% staking portion).
///     - `sn_state_change` -- Information for a "state change" transaction such as a
///       deregistration, decommission, recommission, or ip change reset transaction.  This is a
///       dict containing:
///       - `old_dereg` will be set to true if this is an "old" deregistration transaction
///         (before the Loki 4 hardfork), omitted for more modern state change txes.
///       - `type` string indicating the state change type: "dereg", "decomm", "recomm", or "ip"
///         for a deregistration, decommission, recommission, or ip change penalty transaction.
///       - `height` the voting block height for the changing service node and voting service
///         nodes that produced this state change transaction.
///       - `index` the position of the affected node in the random list of tested nodes for this
///         `height`.
///       - `voters` the positions of validators in the testing quorum for this `height` who
///         tested and voted for this state change.  This typically contains the first 7 voters
///         who voted for the state change (out of a possible set of 10).
///       - `reasons` list of reported reasons for a decommission or deregistration as reported
///         by the voting quorum.  This contains any reasons that all 7+ voters agreed on, and
///         contains one or more of:
///         - `"uptime"` -- the service node was missing uptime proofs
///         - `"checkpoints"` -- the service node missed too many recent checkpoint votes
///         - `"pulse"` -- the service node missed too many recent pulse votes
///         - `"storage"` -- the service node's storage server was unreachable for too long
///         - `"lokinet"` -- the service node's lokinet router was unreachable for too long
///         - `"timecheck"` -- the service node's oxend was not reachable for too many recent
///           time synchronization checks.  (This generally means oxend's quorumnet port is not
///           reachable).
///         - `"timesync"` -- the service node's clock was too far out of sync
///         - `"l2"` -- the service node's L2 height was too far behind
///         - `"hf21_transition"` -- the service node did not transition at HF21
///         - `"session_router"` -- the service node's session router was unreachable for too long
///         The list is omitted entirely if there are no reasons at all or if there are no reasons
///         that were agreed upon by all voting service nodes.
///       - `reasons_maybe` list of reported reasons that some but not all service nodes provided
///         for the deregistration/decommission.  Possible values are identical to the above.
///         This list is omitted entirely if it would be empty (i.e. there are no reasons at all,
///         or all voting service nodes agreed on all given reasons).
///     - `ons` -- ONS registration or update transaction details.  This contains keys:
///       - `buy` -- set to true if this is an ONS buy record; omitted otherwise.
///       - `update` -- set to true if this is an ONS record update; omitted otherwise.
///       - `renew` -- set to true if this is an ONS renewal; omitted otherwise.
///       - `type` -- the ONS request type string.  For registrations: "lokinet", "session",
///         "wallet"; for a record update: "update".
///       - `blocks` -- The registration length in blocks; omitted for registrations (such as
///         Session/Wallets) that do not expire.
///       - `name_hash` -- The hashed name of the record being purchased/updated.  Encoded in hex
///         for json requests.  Note that the actual name is not provided on the blockchain.
///       - `prev_txid` -- For an update this field is set to the txid of the previous ONS update
///         or registration (i.e. the most recent transaction that this record is updating).
///       - `value` -- The encrypted value of the record (in hex for json requests) being
///         set/updated.  See [`ons_resolve`](#ons_resolve) for details on encryption/decryption.
///       - `owner` -- the owner of this record being set in a registration or update; this can
///         be a primary wallet address, wallet subaddress, or a plain public key.
///       - `backup_owner` -- an optional backup owner who also has permission to edit the
///         record.
///     - For an L2 event transaction, `type` names the event and the other keys are its fields.
///       Every one has `l2_height`, the height of the L2 block that the event is from; the others
///       are, for each `type`:
///       - `ethereum_new_service_node_v2`: `service_node_pubkey`, `bls_pubkey` (BN254), `signature`
///         (Ed25519), `fee` (in hundredths of a percent) and `contributors` (each with `address`,
///         `beneficiary` and `amount`).
///       - `ethereum_new_service_node_v3`: as `ethereum_new_service_node_v2`, but with
///         `bls381_pubkey` (the node's BLS12-381 pubkey) in place of `bls_pubkey`.
///       - `ethereum_service_node_exit_request`: `bls_pubkey`.
///       - `ethereum_service_node_exit_request_v2`: `service_node_pubkey`.
///       - `ethereum_service_node_exit`: `bls_pubkey`, `returned_amount`.
///       - `ethereum_service_node_exit_v2`: `service_node_pubkey`, `returned_amount`.
///       - `ethereum_staking_requirement_update` and `ethereum_staking_requirement_update_v2`:
///         `staking_requirement`.
///       - `ethereum_service_node_purge`: `bls_pubkey`.
///       - `ethereum_service_node_purge_v2`: `service_node_pubkey`.
///       - `ethereum_bls381_pubkeys_loaded`: `bls381_pubkeys`, a list of the loaded keys, each
///         with `service_node_pubkey` and `bls381_pubkey`.
///       - `ethereum_bls381_activated`: `total_nodes`, the number of nodes in the contract when it
///         switched to BLS12-381 keys.
///   - `stake_amount` -- Set to the calculated transaction stake amount (only applicable if the
///     transaction is a service node registration or stake).
/// - `mempool_key_images` -- dict of spent key images of mempool transactions.  Only included
///   when `memory_pool` is set to true.  Each key is the key image (in hex, for json requests)
///   and each value is a list of transaction hashes that spend that key image (typically just
///   one, but in the case of conflicting transactions there can be multiple).
struct GET_TRANSACTIONS : PUBLIC, LEGACY {
    static constexpr auto names() { return NAMES("get_transactions", "gettransactions"); }

    struct request_parameters {
        std::vector<crypto::hash> tx_hashes;
        bool memory_pool = false;
        bool tx_extra = false;
        bool tx_extra_raw = false;
        bool data = false;
        bool split = false;
        bool prune = false;
    } request;
};

/// RPC: daemon/get_transaction_pool
///
/// DEPRECATED.  This endpoint is for backwards compatibility for old clients obtaining
/// transactions in the transaction pool.  The replacement is to use `get_transactions` with
/// `"memory_pool": true`.
///
/// Inputs:
///
/// - Takes all the same inputs as get_transactions, except for `memory_pool` and `tx_hashes`.
///
/// Outputs:
///
/// - Same as get_transactions with `"memory_pool": true`.
struct GET_TRANSACTION_POOL : GET_TRANSACTIONS {
    static constexpr auto names() { return NAMES("get_transaction_pool"); }
};

/// RPC: blockchain/is_key_image_spent
///
/// Queries whether outputs have been spent using the key image associated with the output.
///
/// Inputs:
///
/// - `key_images` -- list of key images to check.  For json requests these must be hex or
///   base64-encoded; for bt-requests they can be hex/base64 or raw bytes.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `spent_status` -- array of status codes returned in the same order as the `key_images` input.
///   Each value is one of:
///   - `0` -- the key image is unspent
///   - `1` -- the key image is spent in a mined block
///   - `2` -- the key image is spent in a transaction currently in the mempool
struct IS_KEY_IMAGE_SPENT : PUBLIC, LEGACY {
    static constexpr auto names() { return NAMES("is_key_image_spent"); }

    enum class SPENT : uint8_t {
        UNSPENT = 0,
        BLOCKCHAIN = 1,
        POOL = 2,
    };

    struct request_parameters {
        std::vector<crypto::key_image> key_images;
    } request;
};

/// RPC: blockchain/get_outs
///
/// Retrieve transaction outputs
///
/// Inputs:
///
/// - `outputs` -- Array of output indices.  For backwards compatibility these may also be passed as
///   an array of {"amount":0,"index":n} dicts.
/// - `get_txid` -- Request the TXID (i.e. hash) of the transaction as well.
/// - `as_tuple` -- Requests the returned outs variable as a tuple of values rather than a dict.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `outs` -- List of outkey information; if `as_tuple` is not set then these are dicts containing
///   keys:
///   - `key` -- The public key of the output.
///   - `mask`
///   - `unlocked` -- States if output is locked (`false`) or not (`true`).
///   - `height` -- Block height of the output.
///   - `txid` -- Transaction id; only present if requested via the `get_txid` parameter.
///   Otherwise, when `as_tuple` is set, these are 4- or 5-element arrays (depending on whether
///   `get_txid` is desired) containing the values in the order listed above.
struct GET_OUTPUTS : PUBLIC, LEGACY {
    static constexpr auto names() { return NAMES("get_outs"); }

    /// Maximum outputs that may be requested in a single request (unless admin)
    static constexpr size_t MAX_COUNT = 5000;

    struct request_parameters {
        bool get_txid = false;
        bool as_tuple = false;
        std::vector<uint64_t> output_indices;
    } request;
};

/// RPC: blockchain/submit_transaction
///
/// Submit a transaction to be broadcast to the network.
///
/// Inputs:
///
/// - `tx` -- the full transaction data itself.  Can be hex- or base64-encoded for json requests;
///   can also be those or raw bytes for bt-encoded requests.  For backwards compatibility,
///   hex-encoded data can also be passed in a json request via the parameter `tx_as_hex` but
///   that is deprecated and will eventually be removed.
/// - `blink` -- Should be set to true if this transaction is a blink transaction that should be
///   submitted to a blink quorum rather than distributed through the mempool.
///
/// Output:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `reason` -- String containing additional information on why a transaction failed.
/// - `blink_status` -- Set to the result of submitting this transaction to the Blink quorum.  1
///   means the quorum rejected the transaction; 2 means the quorum accepted it; 3 means there was
///   a timeout connecting to or waiting for a response from the blink quorum.  Note that a
///   timeout response does *not* necessarily mean the transaction has not made it to the network.
/// - `not_relayed` -- will be set to true if some problem with the transactions prevents it from
///   being relayed to the network, omitted otherwise.
/// - `reason_codes` -- If the transaction was rejected this will be set to a set of reason string
///   codes indicating why the transaction failed:
///   - `"failed"` -- general "bad transaction" code
///   - `"altchain"` -- the transaction is spending outputs that exist on an altchain.
///   - `"mixin"` -- the transaction has the wrong number of decoys
///   - `"double_spend"` -- the transaction is spending outputs that are already spent
///   - `"invalid_input"` -- one or more inputs in the transaction are invalid
///   - `"invalid_output"` -- out or more outputs in the transaction are invalid
///   - `"too_few_outputs"` -- the transaction does not create enough outputs (at least two are
///     required, currently).
///   - `"too_big"` -- the transaction is too large
///   - `"overspend"` -- the transaction spends (via outputs + fees) more than the inputs
///   - `"fee_too_low"` -- the transaction fee is insufficient
///   - `"invalid_version"` -- the transaction version is invalid (the wallet likely needs an
///     update).
///   - `"invalid_type"` -- the transaction type is invalid
///   - `"snode_locked"` -- one or more outputs are currently staked to a registred service node
///     and thus are not currently spendable on the blockchain.
///   - `"blacklisted"` -- the outputs are currently blacklisted (from being in the 30-day penalty
///     period following a service node deregistration).
///   - `"blink"` -- the blink transaction failed (see `blink_status`)
struct SUBMIT_TRANSACTION : PUBLIC, LEGACY {
    static constexpr auto names() {
        return NAMES("submit_transaction", "send_raw_transaction", "sendrawtransaction");
    }

    struct request_parameters {
        std::string tx;
        bool blink = false;
    } request;
};

/// RPC: daemon/start_mining
///
/// Start mining on the daemon
///
/// Inputs:
///
/// - `miner_address` -- Account address to mine to, or `"none"` to mine to the 0 address
///   (discarding any possible rewards).
/// - `threads_count` -- Number of mining threads to run.  Defaults to 1 thread if omitted or 0.
/// - `num_blocks` -- Mine until the blockchain has this many new blocks, then stop (no limit if 0,
///   the default).
/// - `slow_mining` -- Do slow mining (i.e. don't allocate RandomX cache); primarily intended for
///   testing.
///
/// Outputs:
///
/// `status` -- General RPC status string. `"OK"` means everything looks good.
struct START_MINING : LEGACY {
    static constexpr auto names() { return NAMES("start_mining"); }

    struct request_parameters {
        std::string miner_address;
        int threads_count = 1;
        int num_blocks = 0;
        bool slow_mining = false;
    } request;
};

/// RPC: daemon/stop_mining
///
/// Stop mining on the daemon.
///
/// Inputs: none
///
/// Outputs:
///
/// `status` -- General RPC status string. `"OK"` means everything looks good.
struct STOP_MINING : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("stop_mining"); }
};

/// RPC: daemon/mining_status
///
/// Get the mining status of the daemon.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `active` -- States if mining is enabled (`true`) or disabled (`false`).
/// - `speed` -- Mining power in hashes per seconds.
/// - `threads_count` -- Number of running mining threads.
/// - `address` -- Account address daemon is mining to. Empty if not mining.
/// - `pow_algorithm` -- Current hashing algorithm name
/// - `block_target` -- The expected time to solve per block, i.e. TARGET_BLOCK_TIME
/// - `block_reward` -- Block reward for the current block being mined.
/// - `difficulty` -- The difficulty for the current block being mined.
struct MINING_STATUS : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("mining_status"); }
};

/// RPC: network/get_info
///
/// Retrieve general information about the state of the node and the network.
///
/// Inputs: none.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `height` -- Current length of longest chain known to daemon.
/// - `l2_height` -- Current Arbitrum height that the network is synchronized to, i.e. in the
///   current top block.
/// - `l2_tracker_height` -- The current L2 height known by this node's L2 tracker.  Omitted if this
///   node does not have an L2 tracker.
/// - `target_height` -- The height of the next block in the chain.
/// - `history` -- How many of the most recent blocks this node keeps in full (their bodies and
///   transactions, and the service node state and checkpoints of their heights), as set with
///   `--history`; 0 if it keeps all of them.
/// - `history_start` -- The height of the earliest block this node still has in full: requests
///   that need anything from before it fail with error -18 (not available on this node).  0 if it
///   keeps all of them.
/// - `immutable_height` -- The latest height in the blockchain that can not be reorganized (i.e.
///   is backed by at least 2 Service Node, or 1 hardcoded checkpoint, 0 if N/A).  Omitted if it
///   cannot be determined (typically because the node is still syncing).
/// - `pulse` -- will be true if the next expected block is a pulse block, false otherwise.
/// - `pulse_ideal_timestamp` -- For pulse blocks this is the ideal timestamp of the next block,
///   that is, the timestamp if the network was operating with perfect 2-minute blocks since the
///   pulse hard fork.
/// - `pulse_target_timestamp` -- For pulse blocks this is the target timestamp of the next block,
///   which targets 2 minutes after the previous block but will be slightly faster/slower if the
///   previous block is behind/ahead of the ideal timestamp.
/// - `difficulty` -- Network mining difficulty; omitted when the network is expecting a pulse
///   block.
/// - `target` -- Current target for next proof of work.
/// - `tx_count` -- Total number of non-coinbase transaction in the chain.
/// - `tx_pool_size` -- Number of transactions that have been broadcast but not included in a block.
/// - `mainnet` -- Indicates whether the node is on the main network (`true`) or not (`false`).
/// - `nettype` -- String value of the network type (mainnet, stagenet, testnet, devnet, localdev,
/// or fakechain).
/// - `top_block_hash` -- Hash of the highest block in the chain.  Will be hex for JSON requests,
///   32-byte binary value for bt requests.
/// - `immutable_block_hash` -- Hash of the highest block in the chain that can not be reorganized.
///   Hex string for json, bytes for bt.
/// - `cumulative_difficulty` -- Cumulative difficulty of all blocks in the blockchain.
/// - `block_size_limit` -- Maximum allowed block weight (always 600000).
/// - `block_size_median` -- Block weight above which (pre-HF21) block rewards are penalized (always
///   300000).
/// - `ons_counts` -- ONS registration counts, as a three-element list: [session, wallet, lokinet]
/// - `offline` -- Indicates that the node is offline, if true.  Omitted for online nodes.
/// - `database_size` -- Current size of Blockchain data.  Over public RPC this is rounded up to the
///   next-largest GB value.
/// - `version` -- Current version of this daemon, as a string.  For a public node this will just be
///   the major and minor version (e.g. "9"); for an admin rpc endpoint this will return the full
///   version (e.g. "9.2.1").
/// - `status_line` -- A short one-line summary string of the node (requires an admin/unrestricted
///   connection for most details)
///
/// If the endpoint is a restricted (i.e. admin) endpoint then the following fields are also
/// included:
///
/// - `alt_blocks_count` -- Number of alternative blocks to main chain.
/// - `outgoing_connections_count` -- Number of peers that you are connected to and getting
///   information from.
/// - `incoming_connections_count` -- Number of peers connected to and pulling from your node.
/// - `white_peerlist_size` -- White Peerlist Size
/// - `grey_peerlist_size` -- Grey Peerlist Size
/// - `service_node` -- Will be true if the node is running in --service-node mode.
/// - `start_time` -- Start time of the daemon, as UNIX time.
/// - `last_storage_server_ping` -- Last ping time of the storage server (0 if never; omitted if not
///   running as a service node)
/// - `last_lokinet_ping` -- Last ping time of lokinet (0 if never; omitted if not running as a
///   service node)
/// - `last_session_router_ping` -- Last ping time of the Session Router server (0 if never; omitted
///   if not running as a service node)
/// - `free_space` -- Available disk space on the node.
///
/// Example-JSON-Fetch
struct GET_INFO : PUBLIC, LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("get_info", "getinfo"); }
};

/// RPC: daemon/get_net_stats
///
/// Retrieve general information about the network statistics of the daemon.
///
/// Inputs: none.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `start_time` -- The unix timestamp at which the daemon started.
/// - `total_packets_in` -- The number of p2p messages (levin frames) received since then.
/// - `total_bytes_in` -- The bytes of those messages, headers included.
/// - `total_packets_out` -- The number of p2p messages sent since then.
/// - `total_bytes_out` -- The bytes of those messages, headers included.
struct GET_NET_STATS : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("get_net_stats"); }
};

/// RPC: daemon/save_bc
///
/// Save the blockchain. The blockchain does not need saving and is always saved when modified,
/// however it does a sync to flush the filesystem cache onto the disk for safety purposes,
/// against Operating System or Hardware crashes.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
struct SAVE_BC : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("save_bc"); }
};

/// RPC: blockchain/get_block_count
///
/// Look up how many blocks are in the longest chain known to the node.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `count` -- Number of blocks in logest chain seen by the node.
///
/// Example-JSON-Fetch
struct GET_BLOCK_COUNT : PUBLIC, NO_ARGS {
    static constexpr auto names() { return NAMES("get_block_count", "getblockcount"); }
};

/// RPC: blockchain/get_block_hash
///
/// Look up one or more blocks' hashes by their height.
///
/// Inputs:
/// - heights array of block heights of which to look up the block hashes.  Accepts at most 1000
///   heights per request.
///
/// Output:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `height` -- the current blockchain height of this node
/// - `"<height>"` the block hash of the block with the given height.  Note that each height key
///   is the stringified integer value, e.g. "3456" rather than 3456.
///
/// Example input:
///
/// ```json
/// { "heights": [42, 123456] }
/// ```
///
/// Example output:
///
/// ```json
/// {
///   "status": "OK",
///   "height": 123456,
///   "42": "b269367374fa87ec517405bf120f831e9b13b12c0ee6721dcca69d2c0fe73a0f",
///   "123456": "aa1f3b566aba42e522f8097403a3c513069206286ff08c2ff2871757dbc3e436"
/// }
/// ```
struct GET_BLOCK_HASH : PUBLIC {
    static constexpr auto names() {
        return NAMES("get_block_hash", "on_get_block_hash", "on_getblockhash");
    }

    static constexpr size_t MAX_HEIGHTS = 1000;

    struct request_parameters {
        std::vector<uint64_t> heights;
    } request;
};

/// RPC: blockchain/get_last_block_header
///
/// Block header information for the most recent block is easily retrieved with this method. No
/// inputs are needed.
///
/// Inputs:
/// - `fill_pow_hash` -- Tell the daemon if it should fill out pow_hash field.
/// - `get_tx_hashes` -- If true (default false) then include some extra info: hashes of
///   non-coinbase transactions, and pulse quorum block signatures.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `block_header` -- A dict containing block header information.  Contains keys:
///   - `major_version` -- The major version of the oxen protocol at this block height.
///   - `minor_version` -- The minor version of the oxen protocol at this block height.
///   - `timestamp` -- The unix time at which the block was recorded into the blockchain.
///   - `prev_hash` -- The hash of the block immediately preceding this block in the chain.
///   - `nonce` -- A cryptographic random one-time number used in mining a Loki block.
///   - `orphan_status` -- Usually `false`. If `true`, this block is not part of the longest
///     chain.
///   - `height` -- The number of blocks preceding this block on the blockchain.
///   - `depth` -- The number of blocks succeeding this block on the blockchain. A larger number
///     means an older block.
///   - `hash` -- The hash of this block.
///   - `difficulty` -- The strength of the Loki network based on mining power.
///   - `cumulative_difficulty` -- The cumulative strength of the Loki network based on mining
///     power.
///   - `reward` -- The amount of new OXEN (in atomic units) generated in this block and allocated
///     to service nodes and governance.  As of Oxen 10 (HF 19) this is the *earned* amount, but
///     not the *paid* amount which occurs in batches.
///   - `coinbase_payouts` -- The amount of OXEN paid out in this block.  As of Oxen 10 (HF 19),
///     this reflects the current batched amounts being paid from rewards batched over previous
///     blocks, not the amounts *earned* in the current block.
///   - `block_weight` -- The block weight (i.e. size of all transactions) in bytes.
///   - `block_size` -- The total block size in bytes (block data size + block_weight)
///   - `num_txes` -- Number of transactions in the block, not counting the coinbase tx.
///   - `pow_hash` -- The hash of the block's proof of work (requires `fill_pow_hash`)
///   - `miner_tx_hash` -- The TX hash of the miner transaction
///   - `tx_hashes` -- The TX hashes of all non-coinbase transactions (requires `get_tx_hashes`)
///   - `service_node_winner` -- Service node that received a reward for this block
///
/// Example input:
/// ```json
/// {}
/// ```
///
/// Example-JSON-Fetch
struct GET_LAST_BLOCK_HEADER : PUBLIC {
    static constexpr auto names() { return NAMES("get_last_block_header", "getlastblockheader"); }

    struct request_parameters {
        bool fill_pow_hash;
        bool get_tx_hashes;
    } request;
};

/// RPC: blockchain/get_block_header_by_hash
///
/// Block header information can be retrieved using either a block's hash or height. This method
/// includes a block's hash as an input parameter to retrieve basic information about the block.
///
/// Inputs:
/// - `hash` -- The block's hash.
/// - `hashes` -- Request multiple blocks via an array of hashes
/// - `fill_pow_hash` -- Tell the daemon if it should fill out pow_hash field.
/// - `get_tx_hashes` -- If true (default false) then include some extra info: hashes of
///   non-coinbase transactions, and pulse quorum block signatures.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `block_header` -- Block header information for the requested `hash` block
/// - `block_headers` -- Block header information for the requested `hashes` blocks
struct GET_BLOCK_HEADER_BY_HASH : PUBLIC {
    static constexpr auto names() {
        return NAMES("get_block_header_by_hash", "getblockheaderbyhash");
    }

    struct request_parameters {
        std::string hash;
        std::vector<std::string> hashes;
        bool fill_pow_hash;
        bool get_tx_hashes;
    } request;
};

/// RPC: blockchain/get_block_header_by_height
///
/// Similar to get_block_header_by_hash above, this method includes a block's height as an input
/// parameter to retrieve basic information about the block.
///
/// Inputs:
///
/// - `height` -- A block height to look up; returned in `block_header`
/// - `heights` -- Block heights to retrieve; returned in `block_headers`
/// - `fill_pow_hash` -- Tell the daemon if it should fill out pow_hash field.
/// - `get_tx_hashes` -- If true (default false) then include some extra info: hashes of
///   non-coinbase transactions, and pulse quorum block signatures.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `block_header` -- Block header information for the requested `height` block
/// - `block_headers` -- Block header information for the requested `heights` blocks
struct GET_BLOCK_HEADER_BY_HEIGHT : PUBLIC {
    static constexpr auto names() {
        return NAMES("get_block_header_by_height", "getblockheaderbyheight");
    }

    struct request_parameters {
        std::optional<uint64_t> height;
        std::vector<uint64_t> heights;
        bool fill_pow_hash;
        bool get_tx_hashes;
    } request;
};

/// RPC: blockchain/get_block
///
/// Full block information can be retrieved by either block height or hash, like with the above
/// block header calls.  For full block information, both lookups use the same method, but with
/// different input parameters.
///
/// Inputs:
///
/// - `hash` -- The block's hash.
/// - `height` -- A block height to look up; returned in `block_header`
/// - `fill_pow_hash` -- Tell the daemon if it should fill out pow_hash field.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `block_header` -- Block header information for the requested `height` block
/// - `tx_hashes` -- List of hashes of non-coinbase transactions in the block. If there are no
///   other transactions, this will be an empty list.
/// - `blob` -- Hexadecimal blob of block information.
/// - `json` -- JSON formatted block details.
///
/// Example input:
///
/// ```json
/// { "height": 42 }
/// ```
///
/// Example-JSON-Fetch
struct GET_BLOCK : PUBLIC {
    static constexpr auto names() { return NAMES("get_block", "getblock"); }

    struct request_parameters {
        std::string hash;
        std::optional<uint64_t> height;
        bool fill_pow_hash;
    } request;
};

/// RPC: daemon/get_peer_list
///
/// Get the list of current network peers known to this node.
///
/// Inputs: none
///
/// Output:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `white_list` -- list of "whitelist" peers (see below), that is, peers that were recorded
///   reachable the last time this node connected to them.  Peers that are unreachable or not
///   synchronized with the network are moved to the graylist.
/// - `gray_list` -- list of peers (see below) that this node knows of but has not (recently) tried
///   to connect to.
///
/// Each peer list is an array of dicts containing the following fields:
/// - `id` -- a unique integer locally identifying the peer
/// - `host` -- the peer's IP address (as a string)
/// - `port` -- the port on which the peer is reachable
/// - `last_seen` -- unix timestamp when this node last connected to the peer.  Will be omitted if
///   never connected (e.g. for a peer we received from another node but haven't yet tried).
/// - `history` -- how many of the most recent blocks the peer last said it keeps, 0 if it keeps
///   every block; omitted if it has never said (a peer from before this was sent, or an entry
///   relayed by one).
struct GET_PEER_LIST : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("get_peer_list"); }
};

/// RPC: daemon/set_log_level
///
/// Set the daemon log level. The level is separated by any number of commas or spaces, and can
/// contain a global level and/or category-specific log levels to update.  A level value should be
/// one of "critical", "error", "warning", "info", "debug", or "trace".  To set the level of a
/// specific category, use "category=LEVEL".  The category names are as provided in log messages,
/// e.g. in the log line:
///
///     [2024-07-10 21:06:59] [+0.001s] [daemon:info|daemon/daemon.cpp:336] Starting core
///
/// "daemon" is the category.
///
/// Setting the global level is done by putting a level without a category, e.g. "info", or using
/// the "*" category ("*=info").
///
/// For example:
///
///     warning, service_nodes=debug, rpc=error, cn=info
///
/// would reset all logging to the default "warning" log level, then apply the three specific
/// category levels overrides: "service_nodes" gets debug logging; "rpc" gets only error logging;
/// and "cn" logging gets set to info level.
///
/// For backwards compatibility you can pass a `level` integer set to 0-4: 0 means warning, 1 means
/// info, 2 means debug, and 3 or 4 mean trace.  This usage is deprecated and the string form should
/// be preferred.
///
/// Output:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `applied` -- array of actually applied log levels (which might be less than requested for
///   redundant or partially unparseable inputs).
struct SET_LOG_LEVEL : LEGACY {
    static constexpr auto names() { return NAMES("set_log_level", "set_log_categories"); }

    struct request_parameters {
        std::string categories;
    } request;
};

/// RPC: blockchain/get_transaction_pool_hashes
///
/// Get hashes from transaction pool.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `tx_hashes` -- List of transaction hashes,
struct GET_TRANSACTION_POOL_HASHES : PUBLIC, LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("get_transaction_pool_hashes"); }
};

/// RPC: blockchain/get_transaction_pool_stats
///
/// Get the transaction pool statistics.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `pool_stats` -- Dict of pool statistics:
///   - `bytes_total` -- the total size (in bytes) of the transactions in the transaction pool.
///   - `bytes_min` -- the size of the smallest transaction in the tx pool.
///   - `bytes_max` -- the size of the largest transaction in the pool.
///   - `bytes_med` -- the median transaction size in the pool.
///   - `fee_total` -- the total fees of all transactions in the transaction pool.
///   - `txs_total` -- the total number of transactions in the transaction pool
///   - `num_failing` -- the number of failing transactions: that is, transactions that are in the
///     mempool but are not currently eligible to be added to the blockchain.
///   - `num_10m` -- the number of transactions received within the last ten minutes
///   - `num_not_relayed` -- the number of transactions which are not being relayed to the
///     network.  Only included when the `include_unrelayed` request parameter is set to true.
///   - `num_double_spends` -- the number of transactions in the mempool that are marked as
///     double-spends of existing blockchain transactions.
///   - `oldest` -- the unix timestamp of the oldest transaction in the pool.
///   - `histo` -- pairs of [# txes, size of bytes] that form a histogram of transactions in the
///     mempool, if there are at least two transactions in the mempool (and omitted entirely
///     otherwise).  When present, this field will contain 10 pairs:
///     - When `histo_max` is given then `histo` consists of 10 equally-spaced bins from
///       newest to oldest where the newest bin begins at age 0 and the oldest bin ends at age
///       `histo_max`.  For example, bin `[3]` contains statistics for transactions with ages
///       between `3*histo_max/10` and `4*histo_max/10`.
///     - Otherwise `histo_98pc` will be present in which case `histo` contains 9 equally spaced
///       bins from newest to oldest where the newest bin begins at age 0 and the oldest bin ends
///       at age `histo_98pc`, and at least 98% of the mempool transactions will fall in these 9
///       bins.  The 10th bin contains statistics for all transactions with ages greater than
///       `histo_98pc`.
///   - `histo_98pc` -- See `histo` for details.
///   - `histo_max` -- See `histo` for details.
struct GET_TRANSACTION_POOL_STATS : PUBLIC, LEGACY {
    static constexpr auto names() { return NAMES("get_transaction_pool_stats"); }

    struct request_parameters {
        /// Whether to include transactions marked "do not relay" in the returned statistics.  False
        /// by default: since they are not relayed, they do not form part of the global network
        /// transaction pool.
        bool include_unrelayed = false;
    } request;
};

/// RPC: daemon/get_connections
///
/// Retrieve information about incoming and outgoing P2P connections to your node.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `connections` -- List of all connections and their info; each element is a dict containing:
///   - `incoming` -- bool of whether this connection was established by the remote to us (true) or
///     by us to the remove (false).
///   - `ip` -- address of the remote peer
///   - `port` -- the remote port of the peer connection
///   - `address_type` -- 1/2 for ipv4/ipv6, respectively.
///   - `peer_id` -- a string that uniquely identifies a peer node
///   - `recv_count` -- number of bytes of data received from this peer
///   - `recv_idle_ms` -- number of milliseconds since we last received data from this peer
///   - `send_count` -- number of bytes of data send to this peer
///   - `send_idle_ms` -- number of milliseconds since we last sent data to this peer
///   - `state` -- returns the current state of the connection with this peer as a string, one of:
///     - `"before_handshake"` -- the connection is still being established/negotiated
///     - `"synchronizing"` -- we are synchronizing the blockchain with this peer
///     - `"standby"` -- the peer is available for synchronizing but we are not currently using it
///     - `"normal"` -- this is a regular, synchronized peer
///   - `live_ms` -- number of milliseconds since this connection was initiated
///   - `avg_download` -- the average download speed from this peer in bytes per second
///   - `current_download` -- the current (i.e. average over a very recent period) download speed
///     from this peer in bytes per second.
///   - `avg_upload` -- the average upload speed to this peer in bytes per second
///   - `current_upload` -- the current upload speed to this peer in bytes per second
///   - `connection_id` -- a unique random string identifying this connection
///   - `height` -- the height of the peer
///   - `history` -- how many of the most recent blocks the peer keeps, 0 if it keeps every block;
///     omitted if the peer hasn't said (one from before this was sent).
///   - `host` -- the hostname for this peer; only included if not the same as `ip`
///   - `localhost` -- set to true if the peer is a localhost connection; omitted otherwise.
///   - `local_ip` -- set to true if the peer is a non-public, local network connection; omitted
///     otherwise.
///
/// Example output:
/// ```json
/// {
///   "connections": [
///     {
///       "address": "1.2.3.4:51890",
///       "address_type": 1,
///       "avg_download": 0,
///       "avg_upload": 2,
///       "connection_id": "abcdef0123456789abcdef0123456789",
///       "current_download": 0,
///       "current_upload": 0,
///       "height": 1088107,
///       "host": "1.2.3.4",
///       "incoming": true,
///       "ip": "1.2.3.4",
///       "live_time": 33,
///       "local_ip": false,
///       "localhost": false,
///       "peer_id": "fedcba9876543210",
///       "port": "51890",
///       "recv_count": 20628,
///       "recv_idle_time": 0,
///       "rpc_port": 0,
///       "send_count": 83253,
///       "send_idle_time": 0,
///       "state": "normal",
///       "support_flags": 1
///     },
///     {
///       "address": "5.6.7.8:22022",
///       "address_type": 1,
///       "avg_download": 1,
///       "avg_upload": 1,
///       "connection_id": "00112233445566778899aabbccddeeff",
///       "current_download": 0,
///       "current_upload": 0,
///       "height": 1088107,
///       "host": "5.6.7.8",
///       "incoming": false,
///       "ip": "5.6.7.8",
///       "live_time": 66,
///       "local_ip": false,
///       "localhost": false,
///       "peer_id": "ffddbb9977553311",
///       "port": "22022",
///       "recv_count": 95687,
///       "recv_idle_time": 0,
///       "rpc_port": 0,
///       "send_count": 85542,
///       "send_idle_time": 0,
///       "state": "normal",
///       "support_flags": 1
///     }
///   ],
///   "status": "OK"
/// }
/// ```
struct GET_CONNECTIONS : NO_ARGS {
    static constexpr auto names() { return NAMES("get_connections"); }
};

/// RPC: blockchain/get_block_headers_range
///
/// Similar to get_block_header_by_height above, but for a range of blocks.
/// This method includes a starting block height and an ending block height as
/// parameters to retrieve basic information about the range of blocks.
///
/// Inputs:
///
/// - `start_height` -- The starting block's height.  If negative then the value means relative to
///   the current chain height (e.g. "start_height": -10, "end_height": -1 would request the last 10
///   blocks).
/// - `end_height` -- The ending block's height (inclusive).  Must be less than start_height + 1000.
///   Negative values are relative to the current chain height.
/// - `fill_pow_hash` -- Tell the daemon if it should fill out pow_hash field.
/// - `get_tx_hashes` -- If true (default false) then include some extra info: hashes of
///   non-coinbase transactions, and pulse quorum block signatures.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `headers` -- Array of block_header (a structure containing block header information. See
///   get_last_block_header).
///
/// Example input:
/// ```json
/// { "start_height": 1087845, "end_height": 1087847, "get_tx_hashes": true }
/// ```
///
/// Example-JSON-Fetch
struct GET_BLOCK_HEADERS_RANGE : PUBLIC {
    static constexpr auto names() {
        return NAMES("get_block_headers_range", "getblockheadersrange");
    }

    // Used for this endpoint as well as the by_hash/by_height versions.
    static constexpr int64_t MAX_COUNT = 1000;

    struct request_parameters {
        int64_t start_height;
        int64_t end_height;
        bool fill_pow_hash;
        bool get_tx_hashes;
    } request;
};

/// RPC: daemon/stop_daemon
///
/// Stop the daemon.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
struct STOP_DAEMON : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("stop_daemon"); }
};

/// RPC: daemon/get_limit
///
/// Get daemon p2p bandwidth limits.
///
/// Inputs: none.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `limit_up` -- Upload limit in kiB/s
/// - `limit_down` -- Download limit in kiB/s
struct GET_LIMIT : LEGACY, NO_ARGS {
    static constexpr auto names() { return NAMES("get_limit"); }
};

/// RPC: daemon/set_limit
///
/// Set daemon p2p bandwidth limits.
///
/// Inputs:
///
/// - `limit_down` -- Download limit in kBytes per second.  -1 means reset to default; 0 (or
///   omitted) means don't change the current limit
/// - `limit_up` -- Upload limit in kBytes per second.  -1 means reset to default; 0 (or omitted)
///   means don't change the current limit
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `limit_up` -- The new (or existing, if unchanged) upload limit in kiB/s
/// - `limit_down` -- The new (or existing, if unchanged) download limit in kiB/s
struct SET_LIMIT : LEGACY {
    static constexpr auto names() { return NAMES("set_limit"); }

    struct request_parameters {
        int64_t limit_down = 0;
        int64_t limit_up = 0;
    } request;
};

/// RPC: daemon/out_peers
///
/// Limit number of Outgoing peers.
///
/// Inputs:
///
/// - `set` -- If true, set the number of outgoing peers, otherwise the response returns the current
///   limit of outgoing peers. (Defaults to true)
/// - `out_peers` -- Max number of outgoing peers
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `out_peers` -- The current limit set for outgoing peers.
struct OUT_PEERS : LEGACY {
    static constexpr auto names() { return NAMES("out_peers"); }

    struct request_parameters {
        bool set;
        uint32_t out_peers;
    } request;
};

/// RPC: daemon/in_peers
///
/// Limit number of Incoming peers.
///
/// Inputs:
///
/// - `set` -- If true, set the number of incoming peers, otherwise the response returns the current
///   limit of incoming peers. (Defaults to true)
/// - `in_peers` -- Max number of incoming peers
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `in_peers` -- The current limit set for incoming peers.
struct IN_PEERS : LEGACY {
    static constexpr auto names() { return NAMES("in_peers"); }

    struct request_parameters {
        bool set;
        uint32_t in_peers;
    } request;
};

/// RPC: network/hard_fork_info
///
/// Retrieves information about the current or a specific hard fork network rules.
///
/// Inputs:
///
/// - `version` -- If specified, this is the hard fork (i.e. major block) version for the fork.
///   Only one of `version` and `height` may be given; returns the current hard fork info if
///   neither is given.
/// - `height` -- Request hard fork info by querying a particular height.  Only one of `version`
///   and `height` may be given.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `version` -- The major version of the fork.  When using the `version` input, this returned
///   value will be higher than the requested version if the requested version was skipped on this
///   network; for example, stagenet jumps from v14 to v21 so requesting any of v15-v21 will return
///   the same v21 results on a stagenet node.
/// - `enabled` -- Indicates whether the hard fork is enforced on the blockchain (that is, whether
///   the blockchain height is at or above the requested hardfork).
/// - `earliest_height` -- Block height at which the hard fork will become enabled.
/// - `last_height` -- The last block height at which this hard fork will be active; will be
///   omitted if this oxend is not aware of any following hard fork.
///
/// Example input:
///
/// ```json
/// { "version": 19 }
/// ```
///
/// Example-JSON-Fetch
struct HARD_FORK_INFO : PUBLIC {
    static constexpr auto names() { return NAMES("hard_fork_info"); }

    struct request_parameters {
        uint8_t version = 0;
        uint64_t height = 0;
    } request;
};

/// RPC: daemon/get_bans
///
/// Get list of banned IPs.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `bans` -- List of banned nodes.  Each element is a dict containing:
///   - `host` -- Banned host (IP in A.B.C.D form).
///   - `seconds` -- Unix timestamp when the ban expires
///
/// Example output:
/// ```json
/// {
///   "bans": [
///     {
///       "host": "1.2.3.4",
///       "ip": 67305985,
///       "seconds": 5504
///     },
///     {
///       "host": "8.8.8.8",
///       "ip": 134744072,
///       "seconds": 679104
///     }
///   ],
///   "status": "OK"
/// }
/// ```
struct GET_BANS : NO_ARGS {
    static constexpr auto names() { return NAMES("get_bans"); }
};

struct ban {
    std::string host;
    uint32_t seconds;
};
inline void to_json(nlohmann::json& j, const ban& b) {
    j = nlohmann::json{{"host", b.host}, {"seconds", b.seconds}};
};

/// RPC: daemon/set_bans
///
/// Ban another node by IP.
///
/// Inputs:
/// - `host` -- Banned host (IP in A.B.C.D form).
/// - `seconds` -- Number of seconds to ban node
/// - `ban` -- Set true to ban, false to remove a ban.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
struct SET_BANS : RPC_COMMAND {
    static constexpr auto names() { return NAMES("set_bans"); }

    struct request_parameters {
        std::string host;
        uint32_t seconds;
        bool ban;
    } request;
};

/// RPC: daemon/banned
///
/// Determine whether a given IP address is banned
///
/// Inputs:
/// - `address` -- The IP address to check.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `banned` -- True if the given address is banned, false otherwise.
/// - `seconds` -- The number of seconds remaining in the ban.
///
/// Example input:
/// ```json
/// { "address": "1.2.3.4" }
/// ```
///
/// Example output:
/// ```json
/// {
///   "banned": true,
///   "seconds": 5710,
///   "status": "OK"
/// }
///
/// Example input:
/// ```json
/// { "addess": "4.3.2.1" }
/// ```
///
/// Example output:
/// ```json
/// {
///   "banned": false,
///   "seconds": 0,
///   "status": "OK"
/// }
/// ```
struct BANNED : RPC_COMMAND {
    static constexpr auto names() { return NAMES("banned"); }

    struct request_parameters {
        std::string address;
    } request;
};

/// RPC: daemon/flush_txpool
///
/// Flush tx ids from transaction pool..
///
/// Inputs:
/// - `txids` -- Optional, list of transactions IDs to flosh from pool (all tx ids flushed if empty)
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
struct FLUSH_TRANSACTION_POOL : RPC_COMMAND {
    static constexpr auto names() { return NAMES("flush_txpool"); }

    struct request_parameters {
        std::vector<std::string> txids;
    } request;
};

/// RPC: blockchain/get_output_histogram
///
/// Get a histogram of output amounts. For all amounts (possibly filtered by parameters),
/// gives the number of outputs on the chain for that amount. RingCT outputs counts as 0 amount.
///
/// Inputs:
///
/// - `amounts` -- list of amounts in Atomic Units.
/// - `min_count` -- The minimum amounts you are requesting.
/// - `max_count` -- The maximum amounts you are requesting.
/// - `unlocked` -- Look for locked only.
/// - `recent_cutoff`
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `histogram` -- List of histogram entries. Each element is structured as follows:
///   - `uint64_t` -- amount Output amount in atomic units.
///   - `uint64_t` -- total_instances
///   - `uint64_t` -- unlocked_instances
///   - `uint64_t` -- recent_instances
struct GET_OUTPUT_HISTOGRAM : PUBLIC {
    static constexpr auto names() { return NAMES("get_output_histogram"); }

    struct request_parameters {
        std::vector<uint64_t> amounts;
        uint64_t min_count;
        uint64_t max_count;
        bool unlocked;
        uint64_t recent_cutoff;
    } request;

    struct entry {
        uint64_t amount;
        uint64_t total_instances;
        uint64_t unlocked_instances;
        uint64_t recent_instances;
    };
};
void to_json(nlohmann::json& j, const GET_OUTPUT_HISTOGRAM::entry& c);
void from_json(const nlohmann::json& j, GET_OUTPUT_HISTOGRAM::entry& c);

/// RPC: daemon/get_version
///
/// Get current RPC protocol version.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `version` -- RPC current version.
struct GET_VERSION : PUBLIC, NO_ARGS {
    static constexpr auto names() { return NAMES("get_version"); }
};

/// RPC: blockchain/get_coinbase_tx_sum
///
/// Get the coinbase amount and the fees amount for n last blocks starting at particular height.
///
/// Note that this call can be extremely slow the first time it is called, particularly when
/// requesting the values for the entire chain (by specifying `height=0`), as it has to scan the
/// full blockchain to calculate the result.  As such this call is restricted to admin
/// connections.  Future versions may lift this restriction.
///
/// Inputs:
///
/// - `height` -- Block height from which getting the amounts.
/// - `count` -- Number of blocks to include in the sum.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `emission_amount` -- Amount of coinbase reward in atomic units.
/// - `fee_amount` -- Amount of fees in atomic units.
/// - `burn_amount` -- Amount of burnt oxen.
///
/// Example input:
/// ```json
/// {"height": 0, "count":1000000000}
/// ```
///
/// Example output:
/// ```json
/// {
///   "burn_amount": 720279959424405,
///   "emission_amount": 59537648307402880,
///   "fee_amount": 80671056941541,
///   "status": "OK"
/// }
/// ```
struct GET_COINBASE_TX_SUM : RPC_COMMAND {
    static constexpr auto names() { return NAMES("get_coinbase_tx_sum"); }

    struct request_parameters {
        uint64_t height;
        uint64_t count;
    } request;
};

/// RPC: network/get_fee_estimate
///
/// Gives an estimation of per-output + per-byte fees
///
/// Inputs: none.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `emission_amount` -- Amount of coinbase reward in atomic units.
/// - `fee_amount` -- Amount of fees in atomic units.
/// - `burn_amount` -- Amount of burnt oxen.
/// - `fee_per_byte` -- Amount of fees estimated per byte in atomic units
/// - `fee_per_output` -- Amount of fees per output generated by the tx (adds to the `fee_per_byte`
///   per-byte value)
/// - `blink_fee_per_byte` -- Value for sending a blink. The portion of the overall blink fee above
///   the overall base fee is burned.
/// - `blink_fee_per_output` -- Value for sending a blink. The portion of the overall blink fee
///   above the overall base fee is burned.
/// - `blink_fee_fixed` -- Fixed blink fee in addition to the per-output and per-byte amounts. The
///   portion of the overall blink fee above the overall base fee is burned.
/// - `quantization_mask`
///
/// Example input:
///
/// ```json
/// {}
/// ```
///
/// Example-JSON-Fetch
struct GET_FEE_ESTIMATE : PUBLIC, NO_ARGS {
    static constexpr auto names() { return NAMES("get_fee_estimate"); }
};

/// RPC: blockchain/get_alternative_chains
///
/// Display alternative chains seen by the node.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `chains` -- Array of Chains. Each element is contains the following keys:
///   - `block_hash` -- The block hash of the first diverging block of this alternative chain.
///   - `height` -- The block height of the first diverging block of this alternative chain.
///   - `length` -- The length in blocks of this alternative chain, after divergence.
///   - `difficulty` -- The cumulative difficulty of all blocks in the alternative chain.
///   - `block_hashes` -- List containing hex block hashes
///   - `main_chain_parent_block`
struct GET_ALTERNATE_CHAINS : NO_ARGS {
    static constexpr auto names() { return NAMES("get_alternative_chains"); }

    struct chain_info {
        std::string block_hash;
        uint64_t height;
        uint64_t length;
        uint64_t difficulty;
        std::vector<std::string> block_hashes;
        std::string main_chain_parent_block;
    };
};
void to_json(nlohmann::json& j, const GET_ALTERNATE_CHAINS::chain_info& c);
void from_json(const nlohmann::json& j, GET_ALTERNATE_CHAINS::chain_info& c);

/// RPC: daemon/relay_tx
///
/// Relay a list of transaction IDs.
///
/// Inputs:
///
/// - `txids` -- List of transactions IDs to relay from pool.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
struct RELAY_TX : RPC_COMMAND {
    static constexpr auto names() { return NAMES("relay_tx"); }

    struct request_parameters {
        std::vector<std::string> txids;
    } request;
};

/// RPC: daemon/sync_info
///
/// Get node synchronisation information.  This returns information on the node's syncing "spans"
/// which are block segments being downloaded from peers while syncing; spans are generally
/// downloaded out of order from multiple peers, and so these spans reflect in-progress downloaded
/// blocks that have not yet been added to the block chain: typically because the spans is not yet
/// complete, or because the span is for future blocks that are dependent on intermediate blocks
/// (likely in another span) being added to the chain first.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `height` -- Current block height
/// - `target_height` -- If the node is currently syncing then this is the target height the node
///   wants to reach.  If fully synced then this field is omitted.
/// - `peers` -- dict of connection information about peers.  The key is the peer connection_id; the
///   value is identical to the values of the `connections` field of the
///   [`get_connections`](#get_connections) endpoint.
/// - `span` -- array of span information of current in progress synchronization.  Each element
///   contains:
///   - `start_block_height` -- Block height of the first block in the span
///   - `nblocks` -- the number of blocks in the span
///   - `connection_id` -- the connection_id of the connection from which we are downloading the
///     span
///   - `rate` -- the most recent connection speed measurement
///   - `speed` -- the average connection speed over recent downloaded blocks
///   - `size` -- total number of block and transaction data stored in the span
/// - `overview` -- a string containing a one-line ascii-art depiction of the current sync status
struct SYNC_INFO : NO_ARGS {
    static constexpr auto names() { return NAMES("sync_info"); }
};

struct output_distribution_data {
    std::vector<std::uint64_t> distribution;
    std::uint64_t start_height;
    std::uint64_t base;
};

/// RPC: blockchain/get_output_distribution
///
/// This endpoint returns the output distribution of the blockchain.  Its primary use is for the
/// wallet to obtain the distribution of outputs on the blockchain so as to construct a feasible
/// decoy set.
///
/// Inputs:
///
/// - `amounts` -- Amounts to look for in atomic units.
/// - `from_height` -- starting height to check from.  Optional (default is 0).
/// - `to_height` -- ending height to check up to; 0 (or omitted) means the current chain height.
/// - `cumulative` -- if true then results are cumulative output counts up to the given block; if
///   false (or omitted) then results are the number of outputs added in the given block.
/// - `binary` -- request the result in binary format (ignored for JSON requests)
/// - `compressed` -- (required `binary`) -- use varint encoding of the binary result
///
/// Outputs:
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `distributions` -- array of distribution data; each element is an object containing keys:
///   - `amount` -- the requested amount
///   - `start_height` -- the requested start height
///   - `base` -- the number of outputs at the start_height
///   - `binary` -- true if the result is binary.  This will always be false for JSON-encoded
///     responses.
///   - `compressed` -- true if the result is binary and using varint encoding.  Will always be
///     false for JSON-encoded responses.
///   - `distribution` -- the distribution of rct outputs in blocks beginning after
///     `start_height`.  If `binary` and `compressed` are true then this is a binary value
///     consisting of varint-encoded values; if just `binary` is set then this is a raw dump of
///     unsigned 64-bit integer binary data of the values.  When `binary` is unset (i.e. for a
///     JSON response) this is an array of integer values.
///
/// Example input:
/// ```json
/// { "amounts": [0], "from_height": 100002, "to_height": 100008, "cumulative": false }
/// ```
///
/// Example-JSON-Fetch
struct GET_OUTPUT_DISTRIBUTION : PUBLIC {
    static constexpr auto names() { return NAMES("get_output_distribution"); }

    struct request {
        std::vector<uint64_t> amounts;  // Amounts to look for in atomic units.
        uint64_t from_height;           // (optional, default is 0) starting height to check from.
        uint64_t to_height;             // (optional, default is 0) ending height to check up to.
        bool cumulative;  // (optional, default is false) States if the result should be cumulative
                          // (true) or not (false).
        bool binary;
        bool compress;

        void serialize(levin_kv::archive& ar);
    };

    struct distribution {
        rpc::output_distribution_data data;
        uint64_t amount;
        std::string compressed_data;
        bool binary;
        bool compress;

        void serialize(levin_kv::archive& ar);
    };

    struct response {
        std::string status;  // General RPC error code. "OK" means everything looks good.
        std::vector<distribution> distributions;  //

        void serialize(levin_kv::archive& ar);
    };
};

/// RPC: daemon/pop_blocks
///
/// Pop blocks off the main chain
///
/// Inputs:
///
/// - `nblocks` -- Number of blocks in that span.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `height` -- Height of the blockchain after blocks have been popped.
struct POP_BLOCKS : LEGACY {
    static constexpr auto names() { return NAMES("pop_blocks"); }

    struct request_parameters {
        uint64_t nblocks;
    } request;
};

/// RPC: network/get_quorum_state
///
/// Accesses the list of public keys of the nodes who are participating or being tested in a quorum.
///
/// Inputs:
///
/// - `start_height` -- (Optional): Start height, omit both start and end height to request the
///   latest quorum. Note that "latest" means different heights for different types of quorums as
///   not all quorums exist at every block heights.
/// - `end_height` -- (Optional): End height, omit both start and end height to request the latest
///   quorum
/// - `quorum_type` -- (Optional): Set value to request a specific quorum, 0 = Obligation, 1 =
///   Checkpointing, 2 = Blink, 3 = Pulse, 255 = all quorums, default is all quorums. For Pulse
///   quorums, requesting the blockchain height (or latest) returns the primary pulse quorum
///   responsible for the next block; for heights with blocks this returns the actual quorum,
///   which may be a backup quorum if the primary quorum did not produce in time.
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `quorums` -- An array of quorums associated with the requested height. Each element is
///   structured with the following keys:
///   - `service_node_pubkey` -- The public key of the Service Node, in hex (json) or binary (bt).
///   - `height` -- The height the quorums are relevant for
///   - `quorum_type` -- The quorum type
///   - `quorum` -- Quorum of Service Nodes. Each element is structured with the following keys:
///     - `validators` -- List of service node public keys in the quorum. For obligations quorums
///       these are the testing nodes; for checkpoint and blink these are the participating nodes
///       (there are no workers); for Pulse blink quorums these are the block signers. This is hex
///       encoded, even for bt-encoded requests.
///     - `workers` -- Public key of the quorum workers. For obligations quorums these are the
///       nodes being tested; for Pulse quorums this is the block producer. Checkpoint and Blink
///       quorums do not populate this field. This is hex encoded, even for bt-encoded requests.
///
/// Example input:
///
/// ```json
/// { "quorum_type": 3 }
/// ```
///
/// Example-JSON-Fetch
struct GET_QUORUM_STATE : PUBLIC {
    static constexpr auto names() { return NAMES("get_quorum_state"); }

    static constexpr size_t MAX_COUNT = 256;
    struct request_parameters {
        std::optional<uint64_t> start_height;
        std::optional<uint64_t> end_height;
        std::optional<uint8_t> quorum_type;
    } request;

    struct quorum_t {
        std::vector<std::string> validators;
        std::vector<std::string> workers;
    };

    struct quorum_for_height {
        uint64_t height;
        uint8_t quorum_type;
        quorum_t quorum;
    };
};
void to_json(nlohmann::json& j, const GET_QUORUM_STATE::quorum_t& q);
void to_json(nlohmann::json& j, const GET_QUORUM_STATE::quorum_for_height& q);

/// RPC: service_node/get_service_node_registration_cmd_raw
///
/// Generates a signed service node registration command for use in the operator's Oxen wallet.
/// This endpoint is primarily for internal use by the `oxend prepare_registration` command.
///
/// Inputs:
///
/// - `args` -- (Developer) The list of arguments used in raw registration, i.e. portions
/// - `make_friendly` -- Provide information about how to use the command in the result.
/// - `staking_requirement` -- The staking requirement to become a Service Node the registration
///   command will be generated upon
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `registration_cmd` -- The command to execute in the wallet CLI to register the queried
///   daemon as a Service Node.
struct GET_SERVICE_NODE_REGISTRATION_CMD_RAW : RPC_COMMAND {
    static constexpr auto names() { return NAMES("get_service_node_registration_cmd_raw"); }

    struct request_parameters {
        std::vector<std::string> args;
        bool make_friendly;
        uint64_t staking_requirement;
    } request;
};

struct GET_SERVICE_NODE_REGISTRATION_CMD : RPC_COMMAND {
    static constexpr auto names() { return NAMES("get_service_node_registration_cmd"); }

    struct request {
        std::string operator_cut;  // The percentage of cut per reward the operator receives
                                   // expressed as a string, i.e. "1.1%"
        std::vector<std::string> contributor_addresses;
        std::vector<uint64_t> contributor_amounts;
        uint64_t staking_requirement;  // The staking requirement to become a Service Node the
                                       // registration command will be generated upon

    } request;
};

/// RPC: service_node/get_service_keys
///
/// Get the service public keys of the queried daemon, encoded in hex.  All three keys are used
/// when running as a service node; when running as a regular node only the x25519 key is regularly
/// used for some RPC and and node-to-SN communication requests.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `service_node_pubkey` -- The queried daemon's service node public key.  Will be omitted if not
///   running as a service node.
/// - `service_node_ed25519_pubkey` -- The daemon's ed25519 auxiliary public key.
/// - `service_node_x25519_pubkey` -- The daemon's x25519 auxiliary public key.
/// - `service_node_bls_pubkey` -- The daemon's BLS auxiliary public key.  Will be omitted if not
///   running as a service node.
/// - `service_node_bls381_pubkey` -- The daemon's BLS12-381 public key.  Will be omitted if not
///   running as a service node.
/// - `is_service_node` -- true/false indicating whether this daemon is configured and running in
///   service node mode.
struct GET_SERVICE_KEYS : NO_ARGS {
    static constexpr auto names() { return NAMES("get_service_keys", "get_service_node_key"); }
};

/// RPC: service_node/get_service_privkeys
///
/// Get the service private keys of the queried daemon, encoded in hex.  Do not ever share
/// these keys: they would allow someone to impersonate your service node.  All three keys are used
/// when running as a service node; when running as a regular node only the x25519 key is regularly
/// used for some RPC and and node-to-SN communication requests.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- General RPC status string. `"OK"` means everything looks good.
/// - `service_node_privkey` -- The queried daemon's service node private key.  Will be empty if
///   not running as a service node.
/// - `service_node_ed25519_privkey` -- The daemon's ed25519 private key (note that this is in
///   sodium's format, which consists of the private and public keys concatenated together)
/// - `service_node_x25519_privkey` -- The daemon's x25519 private key.
struct GET_SERVICE_PRIVKEYS : NO_ARGS {
    static constexpr auto names() {
        return NAMES("get_service_privkeys", "get_service_node_privkey");
    }
};

/// RPC: service_node/get_service_nodes
///
/// Get information on some, all, or a random subset of Service Nodes.
///
/// Inputs:
/// - `fields` -- Set of fields to return; listed fields apply to both the top level (such as
///   `"height"` or `"block_hash"`) and to keys inside `service_node_states`.  Fields should be
///   provided as a list of field names to include.  For backwards compatibility when making a
///   json request field names can also be provided as a dictionary of `{"field_name": true}`
///   pairs, but this usage is deprecated (and not supported for bt-encoded requests).
///
///     The special field name `"all"` can be used to request all available fields; this is the
///     default when no fields key are provided at all.  Be careful when requesting all fields:
///     the response can be very large.
///
///     When providing a list you may prefix a field name with a `-` (e.g. `"-funded"`) to remove
///     the field from the list; this is mainly useful when following `"all"` to remove some
///     fields from the returned results.  (There is no equivalent mode when using the deprecated
///     dict value).
///
/// - `service_node_pubkeys` -- Array of public keys of registered service nodes to request
///   information about.  Omit to query all service nodes.  For a JSON request pubkeys must be
///   specified in hex; for a bt-encoded request pubkeys can be hex or bytes.
///
/// - `active_only` -- If true then only return active service nodes.
///
/// - `limit` -- If specified and non-zero then only return a random selection of this number of
///   service nodes (in random order) from the result.  If negative then no limiting is performed
///   but the returned result is still shuffled.
///
/// - `poll_block_hash` -- If specified then only return results if the current top block hash is
///   different than the hash given here.  This is intended to allow quick polling of results
///   without needing to do anything if the block (and thus SN registrations) have not changed
///   since the last request.
///
/// Outputs:
///
/// Output variables available are as follows (you can request which parameters are returned; see
/// the request parameters description).  Note that OXEN values are returned in atomic OXEN units,
/// which are nano-OXEN (i.e. 1.000000000 OXEN will be returned as 1000000000).
///
/// - `height` -- the height of the current top block.  (Note that this is one less than the
///   "blockchain height" as would be returned by the [`get_info`](#get_info) endpoint).
/// - `target_height` -- the target height of the blockchain; will be greater than height+1 if this
///   node is still syncing the chain.
/// - `block_hash` -- the hash of the most recent block
/// - `hardfork` -- the current hardfork version of the daemon
/// - `snode_revision` -- the current snode revision for non-hardfork, but mandatory, service node
///   updates.
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `unchanged` -- when using poll_block_hash, this value is set to true and results are omitted
///   if the current block hash has not changed from the requested polling block hash.  If block
///   hash has changed this is set to false (and results included).  When not polling this value
///   is omitted entirely.
/// - `service_node_states` -- list of information about all known service nodes; each element is a
///   dict containing the following keys (which fields are included/omitted can be controlled via
///   the "fields" input parameter):
///   - `service_node_pubkey` -- The public key of the Service Node, in hex (json) or binary (bt).
///   - `registration_height` -- The height at which the registration for the Service Node arrived
///     on the blockchain.
///   - `registration_hf_version` -- The current hard fork at which the registration for the Service
///     Node arrived on the blockchain.
///   - `requested_unlock_height` -- If an unlock has been requested for this SN, this field
///     contains the height at which the Service Node registration expires and contributions will
///     be released.
///   - `last_reward_block_height` -- The height that determines when this service node will next
///     receive a reward.  This field is somewhat misnamed for historic reasons: it is updated
///     when receiving a reward, but is also updated when a SN is activated, recommissioned, or
///     has an IP change position reset, and so does not strictly indicate when a reward was
///     received.
///   - `last_reward_transaction_index` -- When multiple Service Nodes register (or become
///     active/reactivated) at the same height (i.e. have the same last_reward_block_height), this
///     field contains the activating transaction position in the block which is used to break
///     ties in determining which SN is next in the reward list.
///   - `active` -- True if fully funded and not currently decommissioned (and so `funded and not
///     active` implicitly defines decommissioned).
///   - `funded` -- True if the required stakes have been submitted to activate this Service Node.
///   - `state_height` -- Indicates the height at which the service node entered its current state:
///     - If `active` is true: this is the height at which the service node last became active
///       (i.e.  became fully staked, or was last recommissioned);
///     - If decommissioned (i.e. `funded and not active`): the decommissioning height;
///     - If awaiting contributions (i.e. `not funded`): the height at which the last contribution
///       (or registration) was processed.
///   - `decommission_count` -- The number of times the Service Node has been decommissioned since
///     registration
///   - `last_decommission_reason_consensus_all` -- The reason for the last decommission as voted by
///     the testing quorum SNs that decommissioned the node.  This is a numeric bitfield made up
///     of the sum of given reasons (multiple reasons may be given for a decommission).  Values
///     are included here if *all* quorum members agreed on the reasons:
///     - `0x01` - Missing uptime proofs
///     - `0x02` - Missed too many checkpoint votes
///     - `0x04` - Missed too many pulse blocks
///     - `0x08` - Storage server unreachable
///     - `0x10` - oxend quorumnet unreachable for timesync checks
///     - `0x20` - oxend system clock is too far off
///     - `0x40` - Lokinet unreachable
///     - `0x80` - L2 height too far behind
///     - `0x100` - Did not transition at HF21
///     - `0x200` - Session router unreachable
///     - other bit values are reserved for future use.
///   - `last_decommission_reason_consensus_any` -- The reason for the last decommission as voted
///     by *any* SNs.  Reasons are set here if *any* quorum member gave a reason, even if not all
///     quorum members agreed.  Bit values are the same as
///     `last_decommission_reason_consensus_all`.
///   - `decomm_reasons` -- a gentler version of the last_decommission_reason_consensus_all/_any
///     values: this is returned as a dict with two keys, `"all"` and `"some"`, containing a list
///     of short string identifiers of the reasons.  `"all"` contains reasons that are agreed upon
///     by all voting nodes; `"some"` contains reasons that were provided by some but not all
///     nodes (and is included only if there are at least one such value).  Note that,
///     unlike `last_decommission_reason_consensus_any`, the `"some"` field only includes reasons
///     that are *not* included in `"all"`.  Returned values in the lists are:
///     - `"uptime"`
///     - `"checkpoints"`
///     - `"pulse"`
///     - `"storage"`
///     - `"timecheck"`
///     - `"timesync"`
///     - `"lokinet"`
///     - `"l2"`
///     - `"hf21_transition"`
///     - `"session_router"`
///     - other values are reserved for future use.
///   - `last_ip_change_height` -- The last height at which the network applied an IP change penalty
///     to this service node.  Omitted if an IP change penalty has never been applied.
///   - `earned_downtime_blocks` -- The number of blocks earned towards decommissioning (if
///     currently active), or the number of blocks remaining until the service node is eligible
///     for deregistration (if currently decommissioned).
///   - `service_node_version` -- The three-element numeric version of the Service Node (as received
///     in the last uptime proof).  Omitted if we have never received a proof.
///   - `lokinet_version` -- The major, minor, patch version of the Service Node's lokinet router
///     (as received in the last uptime proof).  Omitted if we have never received a proof.
///   - `storage_server_version` -- The major, minor, patch version of the Service Node's storage
///     server (as received in the last uptime proof).  Omitted if we have never received a proof.
///   - `contributors` -- Array of contributors, contributing to this Service Node.  Each element is
///     a dict containing:
///     - `amount` -- The total amount of OXEN staked by this contributor into
///       this Service Node.
///     - `reserved` -- The amount of OXEN reserved by this contributor for this Service Node; this
///       field will be included only if the contributor has unfilled, reserved space in the
///       service node.
///     - `address` -- The wallet address of this contributor to which rewards are sent and from
///       which contributions were made.
///     - `locked_contributions` -- Array of contributions from this contributor; this field
///       (unlike the other fields inside `contributors`) is controlled by the `fields` input
///       parameter.  Each element contains:
///       - `key_image` -- The contribution's key image which is locked on the network.
///       - `key_image_pub_key` -- The contribution's key image, public key component.
///       - `amount` -- The amount of OXEN that is locked in this contribution.
///   - `total_contributed` -- The total amount of OXEN contributed to this Service Node.
///   - `total_reserved` -- The total amount of OXEN contributed or reserved for this Service Node.
///     Only included in the response if there are still unfilled reservations (i.e. if it is
///     greater than total_contributed).
///   - `staking_requirement` -- The total OXEN staking requirement in that is/was required to be
///     contributed for this Service Node.
///   - `portions_for_operator` -- The operator fee to take from the service node reward, as a
///     fraction of 18446744073709551612 (2^64 - 4) (that is, this number corresponds to 100%).
///     Note that some JSON parsers may silently change this value while parsing as typical values
///     do not fit into a double without loss of precision.
///   - `operator_fee` -- The operator fee expressed in millionths (and rounded to the nearest
///     integer value).  That is, 1000000 corresponds to a 100% fee, 34567 corresponds to a
///     3.4567% fee.  Note that this number is for human consumption; the actual value that
///     matters for the blockchain is the precise `portions_for_operator` value.
///   - `swarm_id` -- The numeric identifier of the Service Node's current swarm.  Note that
///     returned values can exceed the precision available in a double value, which can result in
///     (changed) incorrect values by some JSON parsers.  Consider using `swarm` instead if you
///     are not sure your JSON parser supports 64-bit values.
///   - `swarm` -- The swarm id, expressed in hexadecimal, such as `"f4ffffffffffffff"`.
///   - `operator_address` -- The wallet address of the Service Node operator.
///   - `public_ip` -- The public ip address of the service node; omitted if we have not yet
///     received a network proof containing this information from the service node.
///   - `storage_port` -- The port number associated with the storage server; omitted if we have no
///     uptime proof yet.
///   - `storage_lmq_port` -- The port number associated with the storage server (oxenmq interface);
///     omitted if we have no uptime proof yet.
///   - `quorumnet_port` -- The port for direct SN-to-SN oxend communication (oxenmq interface).
///     Omitted if we have no uptime proof yet.
///   - `pubkey_ed25519` -- The service node's ed25519 public key for auxiliary services. Omitted if
///     we have no uptime proof yet.  Note that for newer registrations this will be the same as
///     the `service_node_pubkey`.
///   - `pubkey_x25519` -- The service node's x25519 public key for auxiliary services (mainly
///     used for `quorumnet_port` and the `storage_lmq_port` OxenMQ encrypted connections).
///   - `pubkey_bls381` -- The service node's BLS12-381 public key: the key that the rewards
///     contract has for the node, once oxend has recorded it (from the contract's loading of the
///     keys of existing nodes, or from the registration of a new node), and otherwise the key from
///     its last uptime proof.  Omitted if the node has neither.
///   - `pubkey_bls381_uncompressed` -- The same key as its 96-byte X || Y coordinates, the form in
///     which the rewards contract holds it.
///   - `pubkey_bls381_proofonly` -- Set to `true` when `pubkey_bls381` is the key from the node's
///     last uptime proof because no key from the rewards contract has been recorded for it.
///     Omitted otherwise.
///   - `last_uptime_proof` -- The last time we received an uptime proof for this service node from
///     the network, in unix epoch time.  0 if we have never received one.
///   - `storage_server_reachable` -- True if this storage server is currently passing tests for the
///     purposes of SN node testing: true if the last test passed, or if it has been unreachable
///     for less than an hour; false if it has been failing tests for more than an hour (and thus
///     is considered unreachable).  This field is omitted if the queried oxend is not a service
///     node.
///   - `storage_server_first_unreachable` -- If the last test we received was a failure, this field
///     contains the timestamp when failures started.  Will be 0 if the last result was a success,
///     and will be omitted if the node has not yet been tested since this oxend last restarted.
///   - `storage_server_last_unreachable` -- The last time this service node's storage server failed
///     a ping test (regardless of whether or not it is currently failing). Will be omitted if it
///     has never failed a test since startup.
///   - `storage_server_last_reachable` -- The last time we received a successful ping response for
///     this storage server (whether or not it is currently failing). Will be omitted if we have
///     never received a successful ping response since startup.
///   - `storage_server_forced_unreachable` -- True if this service node's public IP is within one
///     of the queried oxend's `--force-unreachable` ranges, in which case the queried oxend votes
///     the storage server as unreachable in obligations quorums regardless of the test results
///     reported by the other `storage_server_*` fields.  This field is omitted if the queried oxend
///     is not a service node.
///   - `lokinet_reachable` -- Same as `storage_server_reachable`, but for lokinet router testing.
///   - `lokinet_first_unreachable` -- Same as `storage_server_first_unreachable`, but for lokinet
///     router testing.
///   - `lokinet_last_unreachable` -- Same as `storage_server_last_unreachable`, but for lokinet
///     router testing.
///   - `lokinet_last_reachable` -- Same as `storage_server_last_reachable`, but for lokinet router
///     testing.
///   - `lokinet_forced_unreachable` -- Same as `storage_server_forced_unreachable`, but for lokinet
///     router testing.
///   - `session_router_reachable`, `session_router_first_unreachable`,
///     `session_router_last_unreachable`, `session_router_last_reachable`,
///     `session_router_forced_unreachable` -- Same as the equivalent `storage_server_*` fields, but
///     for session router testing.
///   - `checkpoint_votes` -- dict containing recent received checkpoint voting information for this
///     service node.  Service node tests will fail if too many recent pulse blocks are missed.
///     Contains keys:
///     - `voted` -- list of blocks heights at which a required vote was received from this
///       service node
///     - `missed` -- list of block heights at which a vote from this service node was required
///       but not received.
///   - `pulse_votes` -- dict containing recent pulse blocks in which this service node was supposed
///     to have participated.  Service node testing will fail if too many recent pulse blocks are
///     missed.  Contains keys:
///     - `voted` -- list of `[<HEIGHT>, <ROUND>]` pairs in which an expected pulse participation
///       was recorded for this node.  `<ROUND>` starts at `0` and increments for backup pulse
///       quorums if a previous round does not broadcast a pulse block for the given height in
///       time.
///     - `missed` -- list of `[<HEIGHT>, <ROUND>]` pairs in which pulse participation by this
///       service node was expected but did not occur.
///   - `quorumnet_tests` -- array containing the results of recent attempts to connect to the
///     remote node's quorumnet port (while conducting timesync checks).  The array contains two
///     values: `[<SUCCESSES>, <FAILURES>]`, where `<SUCCESSES>` is the number of recent
///     successful connections and FAILURES is the number of recent connection and/or request
///     timeouts.  If there are two many failures then the service node will fail testing.
///   - `timesync_tests` -- array containing the results of recent time synchronization checks of
///     this service node.  Contains `[<SUCCESSES>, <FAILURES>]` counts where `<SUCCESSES>` is the
///     number of recent checks where the system clock was relatively close and FAILURES is the
///     number of recent checks where we received a significantly out-of-sync timestamp response
///     from the service node.  A service node fails tests if there are too many recent
///     out-of-sync responses.
///
/// Example input:
/// ```json
/// { "limit": 1 }
/// ```
///
/// Example-JSON-Fetch
struct GET_SERVICE_NODES : PUBLIC {
    static constexpr auto names() {
        return NAMES("get_service_nodes", "get_n_service_nodes", "get_all_service_nodes");
    }

    struct request_parameters {
        std::unordered_set<std::string> fields;
        std::vector<crypto::public_key> service_node_pubkeys;
        bool active_only = false;
        int limit = 0;
        crypto::hash poll_block_hash{};
        bool oxen10_compat_fields = false;
    } request;
};

/// RPC: service_node/get_all_uptime_proofs
///
/// Retrieves the latest uptime proof of every service node exactly as this daemon received it, so
/// that the proofs, and the keys and signatures they carry, can be verified offline (such as with
/// `oxen-bls --verify-bls-proofs-file`).  This is only available from a daemon started with
/// `--keep-uptime-proofs`; any other daemon returns an error.
///
/// Inputs: none.
///
/// Outputs:
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `proofs` -- list of the latest proofs of the registered, fully funded service nodes and of the
///   recently removed ones.  The recently removed nodes are included because they are still in the
///   rewards contract until they exit, and the contract can only switch to BLS12-381 keys once it
///   has a key for every node it holds, which these proofs are the source of.  A node is missing
///   from the list until this daemon, running with `--keep-uptime-proofs`, receives a proof from
///   it.  Each element is a dict containing:
///   - `pubkey_ed25519` -- the service node's Ed25519 public key.
///   - `pubkey_bls381` -- the service node's BLS12-381 public key, as given in the proof.  Omitted
///     if the proof does not include one.
///   - `proof` -- the bt-encoded proof.
///   - `ed_sig` -- the Ed25519 signature sent alongside the proof.  Omitted from hard fork 23 on,
///     when proofs are sent without one.
struct GET_ALL_UPTIME_PROOFS : PUBLIC, NO_ARGS {
    static constexpr auto names() { return NAMES("get_all_uptime_proofs"); }
};

/// RPC: service_node/get_service_node_status
///
/// Retrieves information on the current daemon's Service Node state.  The returned information is
/// the same as what would be returned by "get_service_nodes" when passed this service node's
/// public key.
///
/// Inputs: none.
///
/// Outputs:
/// - `service_node_state` -- if this is a registered service node then all available fields for
///   this service node.  See [`get_service_nodes`](#get_service_nodes) for the list of fields.
///   Note that some fields (such as remote testing results) will not be available (through this
///   call or [`get_service_nodes`](#get_service_nodes)) because a service node is incapable of
///   testing itself for remote connectivity.  If this daemon is running in service node mode but
///   not registered then only SN pubkey, ip, and port fields are returned.
/// - `height` -- current top block height at the time of the request (note that this is generally
///   one less than the "blockchain height").
/// - `block_hash` -- current top block hash at the time of the request
/// - `status` -- generic RPC error code; "OK" means the request was successful.
struct GET_SERVICE_NODE_STATUS : NO_ARGS {
    static constexpr auto names() { return NAMES("get_service_node_status"); }
};

/// RPC: blockchain/get_pending_events
///
/// Get information on L2 chain events that have been processed but not yet confirmed by the
/// network's pulse quorums.  These includes new service node registrations, unlock requests, and
/// exits, which require multiple pulse quorum votes/consensus before taking effect on the Oxen
/// chain.
///
/// Inputs:
/// - include_mempool -- if true, then include events that are in this node's internal event queue,
///   but not yet mined into a block.  If omitted (or false) then only events mined into at least
///   one block (but not yet confirmed) are included.  Note that such events are only from the
///   perspective of this single node, and do not necessarily reflect that an event will be properly
///   confirmed by the network.
///
/// Outputs:
/// - `registrations` -- array of unconfirmed registration events.  Once confirmed, these
///   will become new active Oxen service nodes.  Each element is a dict containing fields:
///   - `sn_pubkey` -- the service node pubkey of the registration.
///   - `bls_pubkey` -- the BN254 pubkey of a registration with a BN254 key.
///   - `bls381_pubkey` -- the BLS12-381 pubkey of a registration with a BLS12-381 key, which the
///     rewards contract emits instead once it has switched to BLS12-381 keys.
///   - `signature` -- the Oxen Ed25519 signature (i.e. signed by the sn_pubkey) of the
///     registration.  (Note that this is note the same as the BLS signature, which is verified in
///     the contract and not observed by the Oxen chain).
///   - `fee` -- the service node fee, as a floating point percentage.  (E.g. 12.34 = 12.34% fee).
///   - `contributors` -- array of contributor info; each is a dict containing `address`,
///     `beneficiary` and `amount`.  The *first* element of this array is the service node operator.
///   - SN info (see below), but note that having SN info is unusual/erroneous as a NewServiceNode
///     should not normally be submitted while there is still a registered or un-exited SN.
///   - common fields (see below)
///
/// - `unlocks` -- array of mined but not yet confirmed exit requests.  Once confirmed, these
///   will initiate the unlock timer after which the service node leaves active duty and can be
///   redeemed.  Fields:
///   - `bls_pubkey` -- BLS pubkey of the node to start unlocking; for an exit request from after
///     the rewards contract's switch to BLS12-381 keys, `sn_pubkey` is given instead.
///   - SN info (see below)
///   - common fields (see below)
///
/// - `exits`, `liquidations` -- array of exits and liquidations, respectively, arriving from the L2
///   communicating service nodes that have been removed from the contract.  Once confirmed, these
///   also remove and unlock contributors' stakes.  Each element contains fields:
///   - `bls_pubkey` -- BLS pubkey of the node removed from the smart contract; for an exit from
///     after the rewards contract's switch to BLS12-381 keys, `sn_pubkey` is given instead.
///   - `returned_amount` -- amount of SESH that is returned to contributors.  For normal unlocks
///     (i.e. nodes that completed an unlock without getting deregistered) this is the full service
///     node stake; for deregistrations this will have a small penalty removed (which is incurred by
///     the operator in the returned stakes).
///   - SN info (see below)
///   - common fields (see below)
///
/// - `purges` -- array of service nodes being purged by oxend.  Oxend service nodes issue purges
///   when a service node is discovered in oxend that does *not* exist in the contract.  Such cases
///   are typically only the result of some adverse network event (such as an L2 rollback) and serve
///   to let oxend sync the network state with what exists in the contract.  Each element contains
///   fields:
///   - `bls_pubkey` -- the BLS pubkey that exists in oxend, but not in the contract; from hard fork
///     23, purges name the node by `sn_pubkey` instead.
///   - SN info (see below)
///   - common fields (see below)
///
/// - `bls381_pubkeys_loaded` -- array of the loadings of service nodes' BLS12-381 pubkeys into the
///   rewards contract, which oxend records for the registered and recently removed nodes that they
///   name.  Each element contains fields:
///   - `pubkeys` -- the loaded keys, each a dict of `service_node_pubkey` and `bls381_pubkey`.
///   - common fields (see below)
///
/// - `bls381_activations` -- array of the rewards contract's switch from BN254 to BLS12-381 keys
///   (and of repeats of the event after the switch).  Each element contains fields:
///   - `total_nodes` -- the number of nodes in the contract when it emitted the event.
///   - `all_have_bls381_pubkeys` -- true if every registered service node has a recorded BLS12-381
///     pubkey, which is required for the switch to be confirmed.
///   - common fields (see below)
///
/// - `staking_requirement_updates` -- array of staking requirement changes; these are emitted in
///   the rare event that the staking requirement in the contract is changing; it is rare to see
///   this non-empty at all, and rarer still to see multiple events in it.  Each element contains
///   fields:
///   - `new_staking_requirement` -- the new staking requirement, in atomic SESH.
///   - `current_staking_requirement` -- the current oxen chain staking requirement (at the time of
///     the rpc call), in atomic SESH.
///   - common fields (see below)
///
/// - SN info fields, included for events that name a service node (basically everything except
///   staking requirement updates and the BLS12-381 key loadings and activations), will attempt a
///   lookup of the node in the registered and recently removed oxen service node lists.  If a
///   registered node is found then a key `registered` is included with a value set to the same info
///   as returned by `get_service_nodes`. If a matching recently removed node is found then
///   `recently_removed` will be set to a dict containing fields:
///   - `height` -- the (Oxen) height at which the service node left registered status.
///   - `liquidation_height` -- the (Oxen) height at which the Oxen network will begin allowing
///     liquidation signatures (to allow liquidation via the smart contract).
///   - `type` -- the recently removed type, one of "exit" (i.e. requested and exit and successfully
///     waited the unlock time), "deregistered" (kicked off the network via quorum testing
///     deregistration), "purged" (removed because the node's BLS key does not exist in the smart
///     contract).
///   - `info` -- service node details, as returned by `get_service_nodes`.
///
/// - Common fields included in all of the above entries:
///   - `chain_id` -- the ethereum chain ID of the L2 network from which this pending state chain
///     arrived.  Only the events from before the rewards contract's switch to BLS12-381 keys carry
///     it; it is omitted for the others.
///   - `l2_height` -- the height on the L2 network which contained this state change.
///   - `height` -- the Oxen chain height when this transaction was first mined.  Will be 0 if
///     this event is a mempool event (for `include_mempool` requests).
///   - `confirmations` -- the number of confirmation vote points.  The block being included in or
///     voted on by a primary pulse quorum = 1.0 votes; the first backup quorum = 0.5 votes, the Nth
///     backup quorum = 1.0 / (N+1) votes.
///   - `denial` -- the number of denial vote points received, with the same weight calculations as
///     confirmations.
///   - `required` -- the number of additional required confirmations for this event to be accepted
///     by the network, assuming no additional denials.  Rounding this up to the next integer is the
///     expected number of blocks for the event to take effect, assuming no disagreement and the
///     network is fully functional.
///
///     In order to be confirmed an event requires both a 2/3 confirmation majority of vote points
///     *and* a difference of at least 5 points between the confirmations and denials vote points.
///     For instance, 5 confirmations and 0 denials is the typical everything-working-properly
///     outcome.  With backup pulse quorums and some denials, you could however have a still
///     unresolved event with +7.375, -3.5 votes that would require an additional 1.125 confirmation
///     votes before reaching the acceptance conditions.
///
struct GET_PENDING_EVENTS : PUBLIC {
    static constexpr auto names() { return NAMES("get_pending_events"); }

    struct request_parameters {
        bool include_mempool = false;
    } request;
};

/// RPC: blockchain/get_accrued_rewards
///
/// Retrieve the current "balance" of accrued service node rewards for the given addresses.  Before
/// SESH, the returned balances are accumulated OXEN amounts to go into the next reward payout;
/// after SESH these are the lifetime earnings of the given address.
///
/// Inputs:
///  - `addresses` -- a set of addresses about which to query.  If omitted/empty then all addresses
///    with balances are returned.
///
/// Outputs:
///  - `balances` -- an array of objects containing the reward metadata for the associated addresses
///    in the same order as specified in the input `addresses`, irrespective of if the wallet exists
///    or not. Each object contains the following fields:
///    - `address` -- the address of the wallet this object is for. This matches 1:1 with the given
///    requested addresses in input. If no addresses were specified then all addresses are returned
///    and this field identifies said address it's describing.
///    - `amount` -- the total amount of claimable tokens for the given address. This includes the
///    earnt rewards as well as unlocked stakes that are available to be claimed.
///    - `found` -- flag that indicates if the address has ever participated in the network. When
///    false, all rewards metadata values will be 0.
///    - `lifetime_liquidated_stakes` -- the total amount of tokens in the lifetime of the network
///    that have been liquidated from the stakes for this address.
///    - `lifetime_locked_stakes` -- the total amount of tokens in the lifetime of the network that
///    has been staked into nodes for this address.
///    - `lifetime_rewards` -- the total amount of tokens in the lifetime of the network that has
///    been earnt from staking into nodes for this address.
///    - `lifetime_unlocked_stakes` -- the total amount of tokens in the lifetime of the network
///    that has been unlocked from the nodes this address has staked into.
///    - `locked_stakes` -- the amount of tokens currently locked into nodes on the network. This is
///    defined as `lifetime locked - lifetime unlocked`.
///    - `timelocked_stakes` -- the amount of tokens that have been unstaked from nodes but cannot
//     be claimed until the time lock on those individual stakes have been unlocked.

struct GET_ACCRUED_REWARDS : PUBLIC {
    static constexpr auto names() { return NAMES("get_accrued_rewards"); }
    struct request_parameters {
        std::vector<std::string> addresses;
        bool oxen10_compat = false;
    } request;
};

/// RPC: blockchain/get_accrued_batched_earnings
///
/// Deprecated version of GET_ACCRUED_REWARDS that returns results as two lists where element `[i]`
/// of the "addresses" array maps to element [i] of the "amounts" array.
///
/// Do not use: this is only provided for Oxen 10.x wallet compatibility, and will be removed once
/// all supported wallets are upgraded to use the Oxen 11.x code base.
///
/// Inputs:
///  - `addresses` -- a set of addresses about which to query.  If omitted/empty then all addresses
///    with balances are returned.
///
/// Outputs:
///  - `addresses` -- the resulting array of addresses.
///  - `amounts` -- the resulting array of amounts indicating the pending (unpaid) reward amount in
///    atomic OXEN units.
struct GET_ACCRUED_BATCHED_EARNINGS : GET_ACCRUED_REWARDS {
    static constexpr auto names() { return NAMES("get_accrued_batched_earnings"); }
};

/// Dev-RPC: service_node/storage_server_ping
///
/// Endpoint to receive an uptime ping from the connected storage server. This is used
/// to record whether the storage server is ready before the service node starts
/// sending uptime proofs. This is usually called internally from the storage server
/// and this endpoint is mostly available for testing purposes.
///
/// Inputs:
///
/// - `version` -- Storage server version (as an array of three integers).
/// - `https_port` -- Storage server https port to include in uptime proofs.
/// - `omq_port` -- Storage server oxenmq port to include in uptime proofs.
/// - `pubkey_ed25519` -- Service node Ed25519 pubkey for verifying that storage server is running
///   with the correct service node keys.
/// - `error` -- If given and non-empty then this is an error message telling oxend to *not*
///   submit an uptime proof and to report this error in the logs instead.  Oxend won't send
///   proofs until it gets another ping (without an error).
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
struct STORAGE_SERVER_PING : RPC_COMMAND {
    static constexpr auto names() { return NAMES("storage_server_ping"); }

    struct request_parameters {
        std::array<uint16_t, 3> version;
        uint16_t https_port;
        uint16_t omq_port;
        std::string pubkey_ed25519;
        std::string error;
    } request;
};

/// Dev-RPC: service_node/lokinet_ping
///
/// Endpoint to receive an uptime ping from the connected lokinet server. This is used
/// to record whether lokinet is ready before the service node starts sending uptime proofs.
/// This is usually called internally from Lokinet and this endpoint is mostly
/// available for testing purposes.
///
/// Inputs:
///
/// - `version` -- Lokinet version (as an array of three integers).
/// - `pubkey_ed25519` -- Service node Ed25519 pubkey for verifying that lokinet is running with
///   the correct service node keys.
/// - `error` -- If given and non-empty then this is an error message telling oxend to *not*
///   submit an uptime proof and to report this error in the logs instead.  Oxend won't send
///   proofs until it gets another ping (without an error).
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
struct LOKINET_PING : RPC_COMMAND {
    static constexpr auto names() { return NAMES("lokinet_ping"); }

    struct request_parameters {
        std::array<uint16_t, 3> version;
        std::string pubkey_ed25519;
        std::string error;
    } request;
};

/// Dev-RPC: service_node/session_router_ping
///
/// Endpoint to receive an uptime ping from the connected Session Router server. This is used to
/// record whether session-router is ready before the service node starts sending uptime proofs.
/// This is generally called internally from Session Router itself and not invoked directly.
///
/// Inputs:
///
/// - `version` -- Session Router version (as an array of three integers).
/// - `pubkey_ed25519` -- Service node Ed25519 pubkey for verifying that session router is running
///   with the correct service node keys.
/// - `error` -- If given and non-empty then this is an error message telling oxend to *not* submit
///   an uptime proof and to report the given (critical) error in the logs instead.  Oxend won't
///   send proofs after receiving such an error until it gets another ping *without* an error set.
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
struct SESSION_ROUTER_PING : RPC_COMMAND {
    static constexpr auto names() { return NAMES("session_router_ping"); }

    struct request_parameters {
        std::array<uint16_t, 3> version;
        std::string pubkey_ed25519;
        std::string error;
    } request;
};

/// RPC: service_node/get_staking_requirement
///
/// Get the required amount of Oxen to become a Service Node at the queried height.
/// For devnet and testnet values, ensure the daemon is started with the
/// `--devnet` or `--testnet` flags respectively.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `staking_requirement` -- The staking requirement in Oxen, in atomic units.
/// - `height` -- The current blockchain height for which the staking requirement applies.
struct GET_STAKING_REQUIREMENT : PUBLIC, NO_ARGS {
    static constexpr auto names() { return NAMES("get_staking_requirement"); }
};

/// RPC: blockchain/get_service_node_blacklisted_key_images
///
/// Get information on blacklisted Service Node key images.
///
/// Inputs: None
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `blacklist` -- Array of blacklisted key images, i.e. unspendable transactions. Each entry
///   contains:
///   - `key_image` -- The key image of the transaction that is blacklisted on the network.
///   - `unlock_height` -- The height at which the key image is removed from the blacklist and
///     becomes spendable.
///   - `amount` -- The total amount of locked Loki in atomic units in this blacklisted stake.
struct GET_SERVICE_NODE_BLACKLISTED_KEY_IMAGES : PUBLIC, NO_ARGS {
    static constexpr auto names() { return NAMES("get_service_node_blacklisted_key_images"); }
};

/// RPC: service_node/bls_exit_liquidation_list
///
/// Get the list of nodes that are eligible to be removed or liquidated from the network using an
/// aggregated signature. This request can never fail.
///
/// Inputs:
/// - `fields` -- specifies a list of service node info keys to return (see get_service_nodes).
///   Note that this only takes an array of keys, not the backwards compatible dict of fields that
///   older get_service_nodes used.
///
/// Outputs:
///
/// - `list` -- The list of nodes that can be removed or liquidated.  Contains keys:
///   - `height` -- the height at which this node left the active service node list.
///   - `liquidation_height` -- the earliest height at which this node may be liquidated.
///   - `service_node_pubkey` -- the service node pubkey of the node
///   - `type` -- string indicating how this node left the service node list: `"exit"` if it
///     successfully completed an unlock gracefully, or `"deregister"` if the node was deregistered.
///   - `info` -- the service node details; this is the same data that would be returned in the
///     get_service_nodes call for this node.
struct BLS_EXIT_LIQUIDATION_LIST : PUBLIC {
    static constexpr auto names() { return NAMES("bls_exit_liquidation_list"); }

    struct request_parameters {
        std::unordered_set<std::string> fields;
    } request;
};

/// RPC: service_node/bls_rewards_request
///
/// Sends a request out for all nodes to sign a BLS signature of the rewards amount that an address
/// is allowed to withdraw.  This signs the *lifetime earnings* of that address, not the payable
/// amount: the smart contract takes care of tracking how much has already been paid, and paying out
/// the difference.
///
/// Inputs:
///
/// - `address` -- this address will be looked up in the batching database at the requested height
///   to request the updated lifetime balance.
/// - `height` -- the block height at which to request the balance, or a relative height to the top
///   block.  If 0 or negative, then this is relative to the current top block height (as known by
///   *this* node).  That is: 0 returns the current value, -1 returns the balance from a block ago.
///   The default, if omitted, is -1: using -1 or -2 is recommended over 0 because lagging by a
///   blocks helps avoid signing problems where the oxend where this RPC request is being made has
///   an updated block that is still being distributed across the network to some service nodes, and
///   so there is a higher likelihood that some service nodes will be unable to sign the balance for
///   the 0 height request.
///
///   Note that regardless of whether absolute or relative heights are used, oxen nodes only keep
///   historic values for 5 blocks, so values less than -5 (or heights less than 5 blocks ago) will
///   most likely fail.
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `address` -- The requested address
/// - `amount` -- The lifetime amount that the address can submit to the smart contract (the claimed
///   amount allowed will be this minus any previously claimed amounts).
/// - `height` -- The oxen blockchain height that the rewards have been calculated for
/// - `signed_message` -- The message that has been signed by the network
/// - `signature` -- BLS signature of the message
/// - `signers_bls_pubkeys` -- array of bls pubkeys of the nodes that signed
struct BLS_REWARDS_REQUEST : PUBLIC {
    static constexpr auto names() { return NAMES("bls_rewards_request"); }

    struct request_parameters {
        eth::address address;
        int64_t height = -1;
    } request;
};

/// RPC: service_node/bls381_rewards_request
///
/// Asks the service nodes to sign, with their BLS12-381 keys, the lifetime rewards of an address,
/// and returns the aggregate signature in the form that the rewards contract's BLS12-381
/// `updateRewardsBalance` takes.  This signs the *lifetime earnings* of the address, not the
/// payable amount: the contract tracks how much has already been paid, and pays the difference.
///
/// The registered service nodes that have a BLS12-381 key recorded from the contract are asked,
/// and each signature is verified under that key.  The signatures are then matched with the
/// contract's node list (from its `allServiceNodeIDsV2()`): a contract node counts as a signer only
/// if the node with its Ed25519 pubkey signed and the key the signature was verified under is the
/// contract's key for it.  Signatures from any other node are left out of the aggregate.
///
/// This works whether or not the contract's switch to BLS12-381 has been confirmed (before the
/// switch it shows whether the keys loaded into the contract give a signature that the contract
/// would accept), but needs a contract with `allServiceNodeIDsV2()`, and an oxend with its own L2
/// provider.
///
/// Inputs:
///
/// - `address` -- the address whose lifetime rewards to sign.
/// - `height` -- the block height of the rewards, or, if 0 or negative, a height relative to the
///   current top block (as known by *this* node): 0 is the top block, -1 the block before it.  The
///   default is -1, which is recommended because a node that has not yet received the newest block
///   cannot sign its rewards.  Nodes keep the rewards of only the most recent few blocks.
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `address` -- the address whose rewards were signed.
/// - `amount` -- the lifetime rewards of the address, in atomic SESH.
/// - `height` -- the block height of the rewards.
/// - `message` -- the bytes that the nodes signed: the L2 chain ID (32 bytes, big-endian), the
///   rewards contract address (20 bytes), the address (20 bytes) and the amount (32 bytes,
///   big-endian).
/// - `signature` -- the aggregate BLS12-381 signature, as the 192 bytes of its uncompressed
///   coordinates (X.c1, X.c0, Y.c1, Y.c0, 48 bytes each), which is the `blsSignature` argument of
///   `updateRewardsBalance`.
/// - `aggregate_pubkey` -- the aggregate of the signers' BLS12-381 keys, as the 96 bytes of its
///   uncompressed coordinates (X, Y).  The contract does not take it: it is the contract's
///   `bls381AggregatePubkey()` less the keys of the non-signers, and can be checked against that.
/// - `non_signer_indices` -- the contract IDs of the nodes that did not sign, which is the `ids`
///   argument of `updateRewardsBalance`.
///
/// Binary values are hex for a JSON request, and bytes for a bt-encoded one.
struct BLS381_REWARDS_REQUEST : PUBLIC {
    static constexpr auto names() { return NAMES("bls381_rewards_request"); }

    struct request_parameters {
        eth::address address;
        int64_t height = -1;
    } request;
};

/// RPC: service_node/bls381_exit_request
///
/// Asks the service nodes to sign, with their BLS12-381 keys, the exit or the liquidation of a node
/// from the rewards contract, and returns the aggregate signature in the form that the contract's
/// BLS12-381 `exitBLSPublicKeyWithSignature` and `liquidateBLSPublicKeyWithSignature` take.  The
/// nodes are asked, and their signatures matched with the contract, as for
/// `bls381_rewards_request`, and the same requirements apply.
///
/// Each node only signs if, by its own state, the node to remove is removable (for an exit) or
/// liquidatable (for a liquidation): it is in the recently removed list (and, for a liquidation,
/// past its liquidation height), or it is in the contract (as its L2 tracker last fetched the
/// contract's node list) but neither registered nor the subject of a pending registration.
///
/// Inputs:
///
/// - `pubkey` -- the Ed25519 service node pubkey of the node to remove.
/// - `liquidate` -- required: true for a liquidation, false for an exit.  An exit is available to
///   a node that has left the network; a liquidation pays the wallet that submits it a share of
///   the operator's stake, and is only available once the node may be liquidated.
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `pubkey` -- the Ed25519 service node pubkey of the node to remove.
/// - `timestamp` -- the unix time in the signed message, which the contract checks has not
///   expired.
/// - `message` -- the bytes that the nodes signed: the L2 chain ID (32 bytes, big-endian), the
///   rewards contract address (20 bytes), the pubkey (32 bytes) and the timestamp (32 bytes,
///   big-endian).
/// - `signature` -- the aggregate BLS12-381 signature, as the 192 bytes of its uncompressed
///   coordinates (X.c1, X.c0, Y.c1, Y.c0, 48 bytes each), which is the `blsSignature` argument.
/// - `aggregate_pubkey` -- the aggregate of the signers' BLS12-381 keys, as the 96 bytes of its
///   uncompressed coordinates (X, Y); see `bls381_rewards_request`.
/// - `non_signer_indices` -- the contract IDs of the nodes that did not sign, which is the `ids`
///   argument.
///
/// Binary values are hex for a JSON request, and bytes for a bt-encoded one.
struct BLS381_EXIT_REQUEST : PUBLIC {
    static constexpr auto names() { return NAMES("bls381_exit_request"); }

    struct request_parameters {
        crypto::public_key pubkey;
        bool liquidate;
    } request;
};

/// RPC: service_node/bls_exit_liquidation_request
///
/// Sends a request out for all nodes to sign a BLS signature that the node with the requested bls
/// pubkey can exit. If `liquidate` is true then a liquidation request is generated instead. A
/// liquidation request will fail if the specified node is not in a valid state to be liquidated.
///
/// Inputs:
///
/// - `pubkey` -- the ed25519 pubkey to be exited/liquidated.  Either this or `bls_pubkey` must be
///   provided.
/// - `bls_pubkey` -- the BLS pubkey to be exited/liquidated.  Either this or `pubkey` must be
///   provided.
/// - `liquidate` -- Required: Sets the request into liquidation mode (true) or exit mode (false).
///   If false the request is perceived as a voluntary leave request rather than a liquidation
///   request.  A voluntary leave can be requested at any time, but offers no reward to the caller:
///   it is generally used by one of a node's contributors to finalize removal of the node.  A
///   liquidation has more restrictive conditions, but rewards the wallet submitting the liquidation
///   with a small penalty subtracted from the operator's stake.
///
/// Exactly one of `pubkey` and `bls_pubkey` must be specified.  If `pubkey` is given then it is the
/// service node main public key to look up, and must be a regular node that has left the network
/// normally.  If `bls_pubkey` is given then:
/// - if there is an associated main service node pubkey, that is the one to be exited/liquidated
///   and functions identically to passing that associated pubkey as `pubkey`.
/// - if there is no associated primary pubkey found, *and* `liquidate` is true, then a BLS
///   liquidation request will be performed for a oxend-missing BLS pubkey (to allow removing
///   contract nodes that failed to make it to oxend for some reason).
/// - otherwise, for exit (non-liquidation) mode, an error occurs: oxend-missing BLS keys can only
///   be removed through liquidation.
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `bls_pubkey` -- The bls pubkey of the node to exit/liquidate
/// - `signed_message` -- The message that has been signed by the network
/// - `signature` -- BLS signature of the message
/// - `signers_bls_pubkeys` -- array of bls pubkeys of the nodes that signed
struct BLS_EXIT_LIQUIDATION_REQUEST : PUBLIC {
    static constexpr auto names() { return NAMES("bls_exit_liquidation_request"); }

    struct request_parameters {
        std::variant<crypto::public_key, eth::bls_public_key> pubkey;
        bool liquidate;
    } request;
};

/// RPC: service_node/contract_registration
///
/// Obtains contract registration information (pubkeys and signatures) needed to register this
/// service node with the L2 service node smart contract.  This request only obtains the required
/// signatures, but does not affect the state of the current oxend, nor does it invalidate any
/// previously issued registration signatures.
///
/// Inputs:
///
/// - `operator_address` -- the operator's ethereum wallet
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `service_node_pubkey` -- This service node's primary Ed25519 public key, to be sent as the
///   `serviceNodeParams.serviceNodePubkey` registration contract member.
/// - `service_node_signature` -- This service node's signature of the primary and BLS public keys.
///   This is submitted to the contract (split in two) as `serviceNodeParams.serviceNodeSignature1`
///   and `.serviceNodeSignature2`.
/// - `bls_pubkey` -- The node's BLS public key, used for contract-validated signatures.  This is
///   passed to the contract as a pair of integer values in the `blsPubkey` argument.
/// - `bls_signature` -- A BLS "proof of possession" signature required for adding this SN to the
///   contract, signing the operator address and the two public keys (BLS and SN).  This is passed
///   to the contract as 4 integers, in the serviceNodeParams.sigs0 through .sigs3 parameters.
/// - `bls381_pubkey` -- The node's BLS12-381 public key, for registration with the updated rewards
///   contract, which takes it in place of `bls_pubkey`.  This is the affine coordinates X and Y of
///   the key's point, each a 48-byte big-endian integer, concatenated (96 bytes).
/// - `bls381_signature` -- A BLS12-381 "proof of possession" signature, for registration with the
///   updated rewards contract, which takes it in place of `bls_signature`.  It signs the
///   concatenation of the network's chain id (as a 32-byte big-endian integer), the rewards
///   contract address, `bls381_pubkey`, the operator address and the service node's Ed25519
///   pubkey, using the domain separation tag
///   `SessionSN-Registration-V01-BLS12381G2_XMD:SHA-256_SSWU_RO_`.  It is given as the affine
///   coordinates of the signature's point in the order of the standard uncompressed serialization,
///   X.c1, X.c0, Y.c1, Y.c0, each a 48-byte big-endian integer, concatenated (192 bytes).
/// - `service_node_signature_v2` -- This service node's Ed25519 signature of its Ed25519 pubkey
///   followed by `bls381_pubkey` (64 bytes), for registration with the updated rewards contract.
/// - `operator_address` -- The operator's ethereum wallet address.  The `bls_signature` and
///   `bls381_signature` returned by this request are only usable for a registration that has this
///   address listed as the operator.
struct CONTRACT_REGISTRATION : RPC_COMMAND {
    static constexpr auto names() { return NAMES("contract_registration"); }

    struct request_parameters {
        eth::address operator_address;
    } request;
};

/// RPC: blockchain/get_checkpoints
///
/// Query hardcoded/service node checkpoints stored for the blockchain. Omit all arguments to
/// retrieve the latest "count" checkpoints.
///
/// Inputs:
///
/// - `start_height` -- Optional: Get the first count checkpoints starting from this height.
///   Specify both start and end to get the checkpoints inbetween.
/// - `end_height` -- Optional: Get the first count checkpoints before end height. Specify both
///   start and end to get the checkpoints inbetween.
/// - `count` -- Optional: Number of checkpoints to query.
///
/// Outputs:
///
/// - `status` -- generic RPC error code; "OK" means the request was successful.
/// - `checkpoints` -- Array of requested checkpoints
///
/// Example input:
/// ```json
/// { "count": 2 }
/// ```
///
/// Example-JSON-Fetch
struct GET_CHECKPOINTS : PUBLIC {
    static constexpr auto names() { return NAMES("get_checkpoints"); }

    static constexpr uint32_t MAX_COUNT = 256;
    static constexpr uint32_t NUM_CHECKPOINTS_TO_QUERY_BY_DEFAULT = 60;
    struct request_parameters {
        std::optional<uint64_t> start_height;
        std::optional<uint64_t> end_height;
        std::optional<uint32_t> count;
    } request;
};

/// RPC: blockchain/get_service_nodes_state_changes
///
/// Query the number of service node state change transactions contained in a range of blocks.
///
/// Inputs:
///
/// - `start_height` -- The starting block's height.
/// - `end_height` -- The ending block's height.
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
/// - `total_deregister` -- the total number of service node deregistrations
/// - `total_ip_change_penalty` -- the total number of IP change penalties
/// - `total_decommission` -- the total number of service node decommissions
/// - `total_recommission` -- the total number of service node recommissions
/// - `total_unlock` -- the total number of service node unlock requests
/// - `start_height` -- the start height of the given statistics
/// - `end_height` -- the end height of the given statistics
///
/// Example input:
/// ```json
/// { "start_height": 1085000, "end_height": 1085191 }
/// ```
///
/// Example-JSON-Fetch
struct GET_SN_STATE_CHANGES : RPC_COMMAND {
    static constexpr auto names() { return NAMES("get_service_nodes_state_changes"); }

    struct request_parameters {
        uint64_t start_height;
        std::optional<uint64_t> end_height;
    } request;
};

/// RPC: service_node/l2_tracker_state
///
/// Queries the detailed current L2 tracker state of this service node.
///
/// Inputs:
/// - `include_purge_state` -- If provided and true, include the most recently purge state,
///   containing fetched contract pubkeys.  Note that this list is only updated about once/hour by
///   oxend and so can be somewhat out of date, and is usually less useful than the bls pubkeys
///   included in the get_service_node calls.  The primary purpose of this list is for the oxen
///   network to identify and self-correct service nodes that for some unknown reason are on the
///   oxend chain but not the L2 contract (such as could occur after a significant Oxen or L2
///   reorg).
///
/// Outputs:
///
/// - `status` -- RPC status code. "OK" is the success value.
/// - `chain_id` -- the configured chain_id of the L2 provider
/// - `rewards_contract` -- the rewards contract address being queried
/// - `latest_height` -- the latest L2 height retrieved
/// - `synced_height` -- the L2 height up to which L2 events have been processed.
/// - `registrations` -- recently observed L2 registration events
/// - `unlocks` -- recently observed L2 unlock events
/// - `exits` -- recently observed L2 exit events (both regular and liquidations)
/// - `req_changes` -- recently objected L2 staking requirement changes.  This is typically empty,
///   but in the event of a staking requirement change initated by the contract owner, this will
///   contain the details of that update.
/// - `purge_state` -- only included if requested.  Contains contract pubkeys of the most recent
///   purge list update.
/// - `reward_rate` -- the contract reward rate expressed as a per-block payout, calculated for
///   periodic recent L2 heights.  This is a list of values such as {"height": 12345600,
///   "block_reward": 22983257229} indicating the L2 reward pool payout rate at that height.
struct GET_L2_TRACKER_STATE : RPC_COMMAND {
    static constexpr auto names() { return NAMES("get_l2_tracker_state"); }

    struct request_parameters {
        bool include_purge_state;
    } request;
};

/// Dev-RPC: service_node/report_peer_status
///
/// Reports service node peer status (success/fail) from lokinet and storage server.
///
/// Inputs:
///
/// - `type` -- test type; currently supported are: "storage" and "lokinet" for storage server and
///   lokinet tests, respectively.
/// - `pubkey` -- service node pubkey
/// - `passed` -- whether node is passing the test
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
struct REPORT_PEER_STATUS : RPC_COMMAND {
    // TODO: remove the `report_peer_storage_server_status` once we require a storage server version
    // that stops using the old name.
    static constexpr auto names() {
        return NAMES("report_peer_status", "report_peer_storage_server_status");
    }

    struct request_parameters {
        std::string type;
        std::string pubkey;
        bool passed;
    } request;
};

/// Dev-RPC: daemon/test_trigger_p2p_resync
///
/// Deliberately undocumented; this RPC call is really only useful for testing purposes to reset
/// the resync idle timer (which normally fires every 60s) for the test suite.
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
struct TEST_TRIGGER_P2P_RESYNC : NO_ARGS {
    static constexpr auto names() { return NAMES("test_trigger_p2p_resync"); }
};

/// Dev-RPC: service_node/test_trigger_uptime_proof
///
/// Deliberately undocumented; this RPC call is really only useful for testing purposes to
/// force send an uptime proof. NOT available on mainnet
///
/// Inputs: none
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
struct TEST_TRIGGER_UPTIME_PROOF : NO_ARGS {
    static constexpr auto names() { return NAMES("test_trigger_uptime_proof"); }
};

/// RPC: ons/ons_owners_to_names
///
/// Get all the name mappings for the queried owner. The owner can be either a ed25519 public key
/// or Monero style public key; by default purchases are owned by the spend public key of the
/// purchasing wallet.
///
/// Inputs:
///
/// - `entries` -- List of owner's public keys to find all Oxen Name Service entries for.
/// - `include_expired` -- Optional: if provided and true, include entries in the results even if
///   they are expired
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
/// - `entries` -- List of ONS names. Each element is structured as follows:
///   - `request_index` -- (Deprecated) The index in request's `entries` array that was resolved
///     via Loki Name Service.
///   - `type` -- The category the Loki Name Service entry belongs to; currently 0 for Session, 1
///     for Wallet and 2 for Lokinet.
///   - `name_hash` -- The hash of the name that the owner purchased via Loki Name Service in
///     base64
///   - `owner` -- The backup public key specified by the owner that purchased the Loki Name
///     Service entry.
///   - `backup_owner` -- The backup public key specified by the owner that purchased the Loki
///     Name Service entry. Omitted if no backup owner.
///   - `encrypted_value` -- The encrypted value that the name maps to, in hex. This value is
///     encrypted using the name (not the hash) as the secret.
///   - `update_height` -- The last height that this Loki Name Service entry was updated on the
///     Blockchain.
///   - `expiration_height` -- For records that expire, this will be set to the expiration block
///     height.
///   - `txid` -- The txid of the mapping's most recent update or purchase.
struct ONS_OWNERS_TO_NAMES : PUBLIC {
    static constexpr auto names() { return NAMES("ons_owners_to_names", "lns_owners_to_names"); }

    static constexpr size_t MAX_REQUEST_ENTRIES = 256;
    struct request_parameters {
        std::vector<std::string> entries;
        bool include_expired;
    } request;

    struct response_entry {
        uint64_t request_index;
        ons::mapping_type type;
        std::string name_hash;
        std::string owner;
        std::optional<std::string> backup_owner;
        std::string encrypted_value;
        uint64_t update_height;
        std::optional<uint64_t> expiration_height;
        std::string txid;
    };
};
void to_json(nlohmann::json& j, const ONS_OWNERS_TO_NAMES::response_entry& r);

/// RPC: ons/ons_resolve
///
/// Performs a simple ONS lookup of a BLAKE2b-hashed name.  This RPC method is meant for simple,
/// single-value resolutions that do not care about registration details, etc.; if you need more
/// information use `ons_info` instead.
///
/// Inputs:
///
/// - `type` -- The ONS type (mandatory); currently support values are: `0` for Session, `1` for
///   wallet, and `2` for Lokinet.
/// - `name_hash` -- The 32-byte BLAKE2b hash of the name to look up, encoded as 64 hex digits or
///   44/43 base64 characters (with/without padding).  For bt-encoded requests this can also be
///   the raw 32 bytes.
///
/// Outputs:
///
/// - `encrypted_value` -- The encrypted ONS value, in hex.  Will be omitted from the response if
///   the given name_hash is not registered.
/// - `nonce` -- The nonce value used for encryption, in hex.  Will be omitted if the given name is
///   not registered.
///
/// Technical details: the returned value is encrypted using the name itself so that neither this
/// oxend responding to the RPC request nor any other blockchain observers can (easily) obtain the
/// name of registered addresses or the registration details.  Thus, from a client's point of
/// view, resolving an ONS record involves:
///
/// 1. Lower-case the name.
/// 2. Calculate the name hash as a null-key, 32-byte BLAKE2b hash of the lower-case name.
/// 3. Obtain the encrypted value and the nonce from this RPC call (or `ons_info`); when
///    using json encode the name hash using either hex or base64.
/// 4. Calculate the decryption key as a 32-byte BLAKE2b *keyed* hash of the name using the
///    (unkeyed) name hash calculated above (in step 2) as the hash key.
/// 5. Decrypt (and verify) using XChaCha20-Poly1305 (for example libsodium's
///    crypto_aead_xchacha20poly1305_ietf_decrypt) using the above decryption key and using the
///    first 24 bytes of the name hash as the public nonce.
///
/// Example input:
///
/// To look up the lokinet address for blocks.loki, we first need to get the name hash.  Using
/// Python, for example:
///
/// ```python
/// >>> import hashlib
/// >>> import base64
/// >>> name_hash = hashlib.blake2b(b'blocks.loki', digest_size=32).digest()
/// >>> base64.b64encode(name_hash)
/// b'IeynFEjyxigd0Lcmo5FWYaGp/uVXsa5grK8Jml0ai3o='
/// ```
///
/// Which then allows the RPC lookup:
///
/// ```json
/// { "type": 2, "name_hash": "IeynFEjyxigd0Lcmo5FWYaGp/uVXsa5grK8Jml0ai3o=" }
/// ```
///
/// Example output:
///
/// ```json
/// {
///   "encrypted_value":
///   "b52c088ae51171a9e2e44cc98c10006547e2981d4cbe196525c948fa2fa48a11e8712eccd0ba20e4b93fb3989361df8a",
///   "nonce": "6e3e80c7927108612475a0eeddf472af6177c9776d6943ed"
/// }
/// ```
///
/// To decrypt, again using Python for an example:
///
/// ```python
/// >>> import hashlib
/// >>> import base64
/// >>> import nacl.bindings
/// >>> import oxenc
/// >>> data =
/// bytes.fromhex("b52c088ae51171a9e2e44cc98c10006547e2981d4cbe196525c948fa2fa48a11e8712eccd0ba20e4b93fb3989361df8a")
/// >>> nonce = bytes.fromhex("6e3e80c7927108612475a0eeddf472af6177c9776d6943ed")
/// >>> name_hash = hashlib.blake2b(b'blocks.loki', digest_size=32).digest()
/// >>> key = hashlib.blake2b(b'blocks.loki', key=name_hash, digest_size=32).digest()
/// >>> val = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext=data, nonce=nonce,
/// aad=b'', key=key)
/// >>> oxenc.to_base32z(val) + ".loki"
/// 'kcpyawm9se7trdbzncimdi5t7st4p5mh9i1mg7gkpuubi4k4ku1y.loki'
/// ```
///
/// which is the full lokinet address of the blocks.loki.
///
/// Example input:
///
/// For a Session lookup you follow exactly the same steps as the above example, but using the
/// session ID instead of `blocks.loki`.  For example for the Session ONS `jagerman` you would get
/// the name_hash and then request:
///
/// ```json
/// { "type": 0, "name_hash": "yB7mbm2q1MaczqNZCYguH+71z5jooEMeXA0sncfni+g=" }
/// ```
///
/// Example output:
///
/// ```json
/// {
///   "encrypted_value":
///   "d9bca6752665f2254ec7522f98aa5f2dfb13c9fa1ad1e39cd3d7a89a0df04719e348da537bc310a53e3b59ca24639b9b42",
///   "nonce": "73e8243f3fadd471be36c6df3d62f863f9bb3a9d1cc696c0"
/// }
/// ```
///
/// Decryption here is exactly the same as the above example except for the last step:
///
/// ```python
/// >>> import hashlib
/// >>> import base64
/// >>> import nacl.bindings
/// >>> data =
/// bytes.fromhex("d9bca6752665f2254ec7522f98aa5f2dfb13c9fa1ad1e39cd3d7a89a0df04719e348da537bc310a53e3b59ca24639b9b42")
/// >>> nonce = bytes.fromhex("73e8243f3fadd471be36c6df3d62f863f9bb3a9d1cc696c0")
/// >>> name_hash = hashlib.blake2b(b'jagerman', digest_size=32).digest()
/// >>> key = hashlib.blake2b(b'jagerman', key=name_hash, digest_size=32).digest()
/// >>> val = nacl.bindings.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext=data, nonce=nonce,
/// aad=b'', key=key)
/// >>> '05' + val.hex()
/// '0505fb466d312e1666ad1c84c4ee55b7e034151c0e366a313d95d11436a5f36e1e75'
/// ```
///
/// which is jagerman's full Session ID.
struct ONS_RESOLVE : PUBLIC {
    static constexpr auto names() { return NAMES("ons_resolve", "lns_resolve"); }

    struct request_parameters {
        /// The ONS type (mandatory); currently supported values are: 0 = session, 1 = wallet, 2 =
        /// lokinet.
        int type = -1;
        std::string name_hash;
    } request;
};

/// RPC: ons/ons_info
///
/// Get the name mapping(s) for an Oxen Name Service entry, including metadata about the
/// registration.  Oxen currently supports mappings for Session, Wallet and Lokinet.  Any types with
/// a matching name hash are returned.
///
/// To simply resolve a record of a single type without metadata, see `ons_resolve` instead.
///
/// Inputs:
///
/// - `name_hash` -- A single hashed name to look up.  Either this or `name_hashes` must be
///   specified (but not both).  See ons_resolve for details on how to properly construct these
///   hashed name values.  The value(s) can be provided as either hex or base64.
/// - `name_hashes` -- An array of hashed names to look up multiple names at once.
/// - `type` -- Optional record type to restrict lookups, where 0 = session, 1 = wallet, 2 =
///   lokinet.  If omitted (or null) then all matching name_hash entries, regardless of type, will
///   be returned, otherwise only records of the given type are returned.
/// - `include_expired` -- Optional bool; if provided and true then expired records will be
///   included, otherwise they will not be.
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
/// - `result` -- Object of results, with one key per unique input name_hash.  The key is a
///   name_hash that was looked up (in the same hex or base64 encoding that was provided), and each
///   value is an array of match results (which will be empty if there was no match), returned as
///   objects containing keys:
///   - `type` -- the record type value (0 - session, 1 - wallet, 2 - lokinet)
///   - `owner` -- the record owner, which is usually an Oxen wallet address
///   - `backup_owner` -- a second owner; omitted if there is no backup owner.
///   - `encrypted_value` -- the encrypted ONS record.  (See `ons_resolve`)
///   - `expiration_height` -- if this record has an expiration, this is the height.  Omitted for
///     non-expiring records.
///   - `expired` -- true if this record is expired (i.e. we are past `expiration_height`), false
///     otherwise.  Omitted for non-expiring records.
///   - `update_height` -- the height at which this record was last modified, renewed, or created.
///   - `txid` -- the transaction id that last modified, renewed, or created this ONS record.
///
struct ONS_INFO : PUBLIC {
    static constexpr auto names() { return NAMES("ons_info"); }

    static constexpr size_t MAX_REQUEST_ENTRIES = 256;

    struct request_parameters {
        std::vector<std::string> name_hash;
        std::optional<uint16_t> type;
        bool include_expired = false;
    } request;
};

/// RPC: daemon/flush_cache
///
/// Clear TXs from the daemon cache, currently only the cache storing TX hashes that were
/// previously verified bad by the daemon.
///
/// Inputs:
///
/// - `bad_txs` -- Clear the cache storing TXs that failed verification.
/// - `bad_blocks` -- Clear the cache storing blocks that failed verfication.
///
/// Outputs:
///
/// - `status` -- Generic RPC error code. "OK" is the success value.
struct FLUSH_CACHE : RPC_COMMAND {
    static constexpr auto names() { return NAMES("flush_cache"); }
    struct request_parameter {
        bool bad_txs;
        bool bad_blocks;
    } request;
};

// List of all supported rpc command structs to allow compile-time enumeration of all supported
// RPC types.  Every type added above that has an RPC endpoint needs to be added here, and needs
// a core_rpc_server::invoke() overload that takes a <TYPE>::request and returns a
// <TYPE>::response.  The <TYPE>::request has to be unique (for overload resolution);
// <TYPE>::response does not.
using core_rpc_types = tools::type_list<
        BANNED,
        FLUSH_CACHE,
        FLUSH_TRANSACTION_POOL,
        GET_ACCRUED_REWARDS,
        GET_ACCRUED_BATCHED_EARNINGS,
        GET_ALTERNATE_CHAINS,
        GET_BANS,
        GET_FEE_ESTIMATE,
        GET_BLOCK,
        GET_BLOCK_COUNT,
        GET_BLOCK_HASH,
        GET_BLOCK_HEADERS_RANGE,
        GET_BLOCK_HEADER_BY_HASH,
        GET_BLOCK_HEADER_BY_HEIGHT,
        GET_CHECKPOINTS,
        GET_COINBASE_TX_SUM,
        GET_CONNECTIONS,
        GET_HEIGHT,
        GET_INFO,
        GET_LAST_BLOCK_HEADER,
        GET_L2_TRACKER_STATE,
        GET_LIMIT,
        GET_NET_STATS,
        GET_OUTPUTS,
        GET_OUTPUT_HISTOGRAM,
        GET_PEER_LIST,
        GET_PENDING_EVENTS,
        GET_QUORUM_STATE,
        GET_SERVICE_KEYS,
        GET_SERVICE_NODES,
        GET_ALL_UPTIME_PROOFS,
        GET_SERVICE_NODE_BLACKLISTED_KEY_IMAGES,
        BLS_REWARDS_REQUEST,
        BLS_EXIT_LIQUIDATION_LIST,
        BLS_EXIT_LIQUIDATION_REQUEST,
        BLS381_REWARDS_REQUEST,
        BLS381_EXIT_REQUEST,
        CONTRACT_REGISTRATION,
        GET_SERVICE_NODE_REGISTRATION_CMD,
        GET_SERVICE_NODE_REGISTRATION_CMD_RAW,
        GET_SERVICE_NODE_STATUS,
        GET_SERVICE_PRIVKEYS,
        GET_SN_STATE_CHANGES,
        GET_STAKING_REQUIREMENT,
        GET_TRANSACTIONS,
        GET_TRANSACTION_POOL,
        GET_TRANSACTION_POOL_HASHES,
        GET_TRANSACTION_POOL_STATS,
        GET_VERSION,
        HARD_FORK_INFO,
        IN_PEERS,
        IS_KEY_IMAGE_SPENT,
        LOKINET_PING,
        MINING_STATUS,
        ONS_OWNERS_TO_NAMES,
        ONS_RESOLVE,
        ONS_INFO,
        OUT_PEERS,
        POP_BLOCKS,
        REPORT_PEER_STATUS,
        SAVE_BC,
        SESSION_ROUTER_PING,
        SET_BANS,
        SET_LIMIT,
        SET_LOG_LEVEL,
        START_MINING,
        STOP_DAEMON,
        STOP_MINING,
        STORAGE_SERVER_PING,
        SUBMIT_TRANSACTION,
        SYNC_INFO,
        TEST_TRIGGER_P2P_RESYNC,
        TEST_TRIGGER_UPTIME_PROOF>;

using FIXME_old_rpc_types = tools::type_list<RELAY_TX, GET_OUTPUT_DISTRIBUTION>;

}  // namespace cryptonote::rpc
