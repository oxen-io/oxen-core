// Copyright (c)      2018, The Loki Project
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

#include "service_node_list.h"

#include <fmt/chrono.h>
#include <fmt/color.h>
#include <fmt/core.h>
#include <oxenc/endian.h>
#include <oxenc/hex.h>
#include <sodium.h>
#include <zstd.h>

#include <algorithm>
#include <bitset>
#include <boost/random/mersenne_twister.hpp>
#include <boost/random/seed_seq.hpp>
#include <chrono>
#include <limits>
#include <mutex>
#include <oxen/quic/format.hpp>
#include <ranges>
#include <stdexcept>
#include <tuple>
#include <type_traits>

#include "blockchain.h"
#include "blockchain_db/history.h"
#include "blockchain_db/sqlite/rewards_db.h"
#include "bls/bls381.h"
#include "bls/bls_crypto.h"
#include "bls381_registration.h"
#include "common/i18n.h"
#include "common/lock.h"
#include "common/random.h"
#include "common/systemd.h"
#include "common/threadpool.h"
#include "common/tracy_shim.h"
#include "common/util.h"
#include "crypto/crypto.h"
#include "crypto/eth.h"
#include "crypto/int-util.h"
#include "cryptonote_basic/cryptonote_basic.h"
#include "cryptonote_basic/cryptonote_format_utils.h"
#include "cryptonote_basic/hardfork.h"
#include "cryptonote_basic/tx_extra.h"
#include "cryptonote_basic/txtypes.h"
#include "cryptonote_config.h"
#include "cryptonote_core/service_node_voting.h"
#include "cryptonote_core/uptime_proof.h"
#include "cryptonote_tx_utils.h"
#include "ethereum_transactions.h"
#include "l2_tracker/events.h"
#include "network_config/mocknet.h"
#include "oxen/log.hpp"
#include "oxen_economy.h"
#include "pulse.h"
#include "ringct/rctSigs.h"
#include "ringct/rctTypes.h"
#include "serialization/deque.h"
#include "serialization/string.h"
#include "service_node_fixes.h"
#include "service_node_quorum_cop.h"
#include "service_node_rules.h"
#include "service_node_swarm.h"
#include "sesh_transition/sesh_transition.h"
#include "uptime_proof.h"

using cryptonote::hf;
namespace feature = cryptonote::feature;

namespace service_nodes {

// TODO: This is deprecated after HF20 w/ the new direct serialisation method
// Internal intermediate structure to store runtime quorum data in a format suitable for
// serialisation to binary.
struct quorum_for_serialization {
    uint8_t version;
    uint64_t height;
    quorum quorums[tools::enum_count<quorum_type>];

    template <class Archive>
    void serialize_object(Archive& ar) {
        field(ar, "version", version);
        field(ar, "height", height);
        field(ar, "obligations_quorum", quorums[static_cast<uint8_t>(quorum_type::obligations)]);
        field(ar,
              "checkpointing_quorum",
              quorums[static_cast<uint8_t>(quorum_type::checkpointing)]);
    }
};

template <typename Archive>
static void serialize_quorum_ptr_directly(
        Archive& ar, std::string_view key, std::shared_ptr<const quorum>& ptr) {
    if constexpr (Archive::is_deserializer) {
        quorum dummy = {};
        field(ar, key, dummy);
        if (dummy.validators.size())
            ptr = std::make_shared<quorum>(std::move(dummy));
    } else {
        if (ptr) {
            auto& item = const_cast<quorum&>(*ptr);
            field(ar, key, item);
        } else {
            quorum empty = {};
            field(ar, key, empty);
        }
    }
}

// Internal intermediate structure to store runtime quorum data in a format suitable for
// serialisation to binary
struct quorums_by_height {
    quorums_by_height() = default;
    quorums_by_height(uint64_t height, quorum_manager quorums) :
            height(height), quorums(std::move(quorums)) {}
    uint64_t height;
    quorum_manager quorums;

    template <class Archive>
    void serialize_value(Archive& ar) {
        uint32_t version = 0;
        field(ar, "version", version);
        field(ar, "height", height);
        field(ar, "quorums", quorums);
    }
};

// TODO: This is deprecated after HF20 w/ the new direct serialisation method
// Internal intermediate structure to store runtime SNL data in a format suitable for serialisation
// to binary
struct state_serialized {
    enum struct version_t : uint8_t {
        version_0,
        version_1_serialize_hash,
        version_2_l2_confirmations,
        version_3_l2_staking_req,
        version_4_recently_removed_nodes,
        count,
    };

    version_t version{version_t::version_4_recently_removed_nodes};
    uint64_t height;
    uint64_t staking_requirement;
    std::vector<service_node_pubkey_info> infos;
    std::vector<key_image_blacklist_entry> key_image_blacklist;
    quorum_for_serialization quorums;
    bool only_stored_quorums;
    crypto::hash block_hash;
    std::map<crypto::hash, service_node_list::unconfirmed_l2_tx> unconfirmed_l2_txes;
    std::vector<service_node_list::recently_removed_node> recently_removed_nodes;
    crypto::public_key block_leader;

    template <class Archive>
    void serialize_value(Archive& ar) {
        field_varint(ar, "version", version, [](auto v) { return v < version_t::count; });
        field_varint(ar, "height", height);
        field(ar, "infos", infos);
        field(ar, "key_image_blacklist", key_image_blacklist);
        field(ar, "quorums", quorums);
        field(ar, "only_stored_quorums", only_stored_quorums);

        if (version >= version_t::version_1_serialize_hash)
            field(ar, "block_hash", block_hash);

        if (version >= version_t::version_2_l2_confirmations) {
            field(ar, "unconfirmed_l2", unconfirmed_l2_txes);
            field(ar, "block_leader", block_leader);
        }

        if (version >= version_t::version_3_l2_staking_req)
            field_varint(ar, "staking_requirement", staking_requirement);

        if (version >= version_t::version_4_recently_removed_nodes)
            field(ar, "recently_removed_nodes", recently_removed_nodes);
    }
};

// TODO: This is deprecated after HF20 w/ the new direct serialisation method
// Internal intermediate structure to store runtime SNL data in a format suitable for serialisation
// to binary
struct data_for_serialization {
    enum struct version_t : uint8_t {
        version_0,
        version_1_create_recently_removed_nodes,
        version_2_regen_recently_removed_nodes_w_sn_info,
        version_3_eth_beneficiary,
        version_4_ensure_rescan_resets_sql_db,
        version_5_stagenet_devnet_regen_pulse_sorter,
        count,
    };

    version_t version{version_t::version_5_stagenet_devnet_regen_pulse_sorter};
    std::vector<quorum_for_serialization> quorum_states;
    std::vector<state_serialized> states;

    void clear() {
        quorum_states.clear();
        states.clear();
    }

    template <class Archive>
    void serialize_value(Archive& ar) {
        field_varint(ar, "version", version, [](auto v) { return v < version_t::count; });
        field(ar, "quorum_states", quorum_states);
        field(ar, "states", states);
    }
};

// Temporary data that the SNL maintains for various book-keeping tasks. This structure is
// zero-initialised on `service_node_list::reset` and can be repopulated from scratch.
struct service_node_list_transient_storage {
    // Store state_t's from MIN(2nd oldest checkpoint | height -
    // DEFAULT_SHORT_TERM_STATE_HISTORY) up to the block height
    service_node_list::state_set state_history;

    std::unordered_map<crypto::hash, service_node_list::state_t> alt_state;
};

// Archived states (a full state every HISTORY_ARCHIVE_INTERVAL blocks, plus the quorums of the
// blocks just before each one) are only needed for a rollback deeper than the recent history, so
// they live in the DB, one entry per height, and are only deserialized when one is needed.
static void archive_state(cryptonote::BlockchainDB& db, service_node_list::state_t& state);
static std::optional<service_node_list::state_t> parse_archived_state(
        std::string_view data, service_node_list* snl, uint64_t height);
static std::optional<service_node_list::state_t> load_archived_state(
        const cryptonote::BlockchainDB& db, service_node_list* snl, uint64_t height);
static std::optional<service_node_list::state_t> find_restorable_state(
        const cryptonote::BlockchainDB& db,
        service_node_list* snl,
        uint64_t min_height,
        uint64_t height,
        const std::function<bool(uint64_t)>& usable);
static bool has_restorable_state(
        const cryptonote::BlockchainDB& db,
        uint64_t min_height,
        uint64_t height,
        const std::function<bool(uint64_t)>& usable);

static auto logcat = log::Cat("service_nodes");

missing_quorum::missing_quorum(const crypto::hash& tx, uint64_t block, uint64_t quorum) :
        std::runtime_error{
                "State change {} in block {} references the quorum at height {}, which is not "
                "stored"_format(tx, block, quorum)},
        tx_hash{tx},
        block_height{block},
        quorum_height{quorum} {}

constexpr auto X25519_MAP_PRUNING_INTERVAL = 5min;

// A state change in a block can come from a quorum up to this many blocks back, and so replaying
// blocks from a stored state needs the quorums of that many heights before it.  (See the longer
// explanation in process_block.)
constexpr uint64_t PREDECESSOR_QUORUMS = VOTE_LIFETIME + VOTE_OR_TX_VERIFY_HEIGHT_BUFFER;

static uint64_t min_recent_height(cryptonote::network_type nettype, uint64_t height) {
    const uint64_t KEEP_WINDOW = cryptonote::get_config(nettype).HISTORY_RECENT_KEEP_WINDOW;

    // NOTE: Blink requires two quorums for a given height `h`, they are calculated as follos
    //  1. Round down `h` to the nearest multiple of `BLINK_QUORUM_INTERVAL`
    //  2. Calculate `blink_height` by subtracting `BLINK_QUORUM_LAG` from the rounded down `h`
    //  3. Generate the 2 quorum heights as `blink_height + BLINK_QUORUM_INTERVAL` and
    //     `blink_height + BLINK_QUORUM_INTERVAL`
    //
    // For example currently BLINK_QUORUM_INTERVAL is 5 and BLINK_QUORUM_INTERVAL is 35. Given the
    // height is 101:
    //
    //  blink_height => 101 - (101 % 5) - 35
    //               => 65
    //
    // This means at any given height we need at most ((BLINK_QUORUM_INTERVAL - 1) +
    // BLINK_QUORUM_LAG) quorums to support blink, or, the previous (4 + 35) heights worth of
    // quorums.
    assert(KEEP_WINDOW >= ((BLINK_QUORUM_INTERVAL - 1) + BLINK_QUORUM_LAG) &&
           "Insufficient quorums for blink TXs");

    // NOTE: The SNL uses state-change TXs to transition a node from
    // registered <=> decomission <=> deregistered. These state-change TXs are formed by collecting
    // votes from SNs. A SN can submit a vote for a quorum of up to at least VOTE_LIFETIME blocks
    // ago.
    //
    // This means at any given height we need at most VOTE_LIFETIME quorums to support the SN
    // network. There's an additional safety buffer VOTE_OR_TX_VERIFY_HEIGHT_BUFFER that is applied
    // for arbitrary reasons.
    //
    // There's a much more detailed breakdown on how these heights are calculated in `process_block`
    // where a snapshot of the SNL is taken.
    assert(KEEP_WINDOW >= (VOTE_LIFETIME + VOTE_OR_TX_VERIFY_HEIGHT_BUFFER) &&
           "Insufficient quorums for handling state change TXs");

    uint64_t result = (height < KEEP_WINDOW) ? 0 : height - KEEP_WINDOW;
    return result;
}

// The lowest height that a detach of up to HISTORY_RECENT_KEEP_WINDOW blocks may restore the SN
// list to from the in-memory history.  It restores to a height that the rewards can restore to as
// well, which (below their few in-memory heights) is the height of a rewards snapshot, taken every
// STATE_SNAPSHOT_INTERVAL blocks: at worst, the snapshot height at or below the start of the
// window.
//
// Below the window, the in-memory history keeps the state at this height, and the quorums (as
// only_loaded_quorums states) of the HISTORY_QUORUMS_KEEP_WINDOW heights below the top, which takes
// in the PREDECESSOR_QUORUMS heights before it that replaying the blocks after it needs.  With
// LMDB, where the recent states are only in memory and in the short-term blob, that is what keeps
// such a detach (at startup, from pop_blocks or for a reorg) from having to restore from the last
// archived state instead, and replay the up to HISTORY_ARCHIVE_INTERVAL blocks since.  With the
// states in the database, the stored snapshots come with their predecessor quorums, so there it
// only saves restoring a stored snapshot.
static uint64_t oldest_recent_restore_height(cryptonote::network_type nettype, uint64_t height) {
    const uint64_t keep_from = min_recent_height(nettype, height);
    return keep_from - keep_from % STATE_SNAPSHOT_INTERVAL;
}

// HISTORY_QUORUMS_KEEP_WINDOW rounds up the furthest back the quorums needed for that go: the start
// of the HISTORY_RECENT_KEEP_WINDOW window, the up to STATE_SNAPSHOT_INTERVAL - 1 heights further
// down to the snapshot height, and the PREDECESSOR_QUORUMS heights before that.
static_assert(std::ranges::all_of(cryptonote::ALL_NETWORKS, [](cryptonote::network_type nettype) {
    const auto& netconf = cryptonote::get_config(nettype);
    return netconf.HISTORY_QUORUMS_KEEP_WINDOW >=
           netconf.HISTORY_RECENT_KEEP_WINDOW + STATE_SNAPSHOT_INTERVAL - 1 + PREDECESSOR_QUORUMS;
}));

uint64_t oldest_retained_archive(const cryptonote::network_config& netconf, uint64_t height) {
    uint64_t oldest = height < netconf.HISTORY_ARCHIVE_KEEP_WINDOW
                            ? 0
                            : height - netconf.HISTORY_ARCHIVE_KEEP_WINDOW;
    return oldest - oldest % netconf.HISTORY_ARCHIVE_INTERVAL;
}

// Returns the lowest height whose archived state is retained once the chain reaches `height`: the
// oldest retained archive height, less the quorums before it that restoring it needs, or further
// back when the stored quorums of the last `quorum_history` heights are to be kept.
static uint64_t archive_cull_height(
        const cryptonote::network_config& netconf, uint64_t height, uint64_t quorum_history) {
    uint64_t cull_height = oldest_retained_archive(netconf, height);
    if (cull_height >= PREDECESSOR_QUORUMS)
        cull_height -= PREDECESSOR_QUORUMS;
    if (quorum_history)
        cull_height = std::min(cull_height, height > quorum_history ? height - quorum_history : 0);
    return cull_height;
}

// NOTE: In debug mode, check that the total locked SESH as stored in the SQL rewards DB matches
// the amount of locked SESH that is currently recorded on the SNL. We only verify if the SNL
// height matches the rewards DB height (e.g. the 2 are in sync).
//
// The values we are verifying are do not contribute to chain consensus, they are auxiliary values
// like the amount of locked SESH, the amount of timelocked SESH for analytics purposes hence gating
// these checks into debug builds.
static void verify_rewards_db_values(
        [[maybe_unused]] cryptonote::Blockchain& blockchain,
        [[maybe_unused]] const service_node_list::state_t& state) {
#if !defined(NDEBUG)
    cryptonote::RewardsDB& db = blockchain.rewards_db();
    if (blockchain.get_network_version() >= hf::hf21_eth && db.height == state.height) {
        struct pubkey_stake {
            crypto::ed25519_public_key pubkey;  // The SN pubkey
            uint64_t stake;                     // Amount staked for SN pubkey for the ETH address
        };

        struct stake_history {
            uint64_t total;                    // Total SESH the ETH address staked
            std::vector<pubkey_stake> stakes;  // Individual stakes that the ETH address contributed
        };

        // NOTE: Enumerate all the current SESH that an ETH address has locked up in the network
        std::unordered_map<eth::address, stake_history> eth_to_locked_stakes;

        // NOTE: Enumerate SNL
        for (const auto& [pk, sni] : state.service_nodes_infos) {
            for (const auto& contrib : sni->contributors) {
                assert(contrib.ethereum_address);
                auto& dest = eth_to_locked_stakes[contrib.ethereum_address];
                dest.total += contrib.amount;
                dest.stakes.push_back({crypto::ed25519_public_key{pk}, contrib.amount});
            }
        }

        // NOTE: Enumerate nodes in the recently removed list (considered locked until exited)
        for (const auto& it : state.recently_removed_nodes) {
            for (const auto& contrib : it.info.contributors) {
                assert(contrib.ethereum_address);
                auto& dest = eth_to_locked_stakes[contrib.ethereum_address];
                dest.total += contrib.amount;
                dest.stakes.push_back(
                        {crypto::ed25519_public_key{it.service_node_pubkey}, contrib.amount});
            }
        }

        // NOTE: Enumerate payments sitting in the timelocked queue (considered locked until
        // expired)
        for (const auto& [addr, payment] : db.get_delayed_payments()) {
            auto& dest = eth_to_locked_stakes[std::get<eth::address>(addr)];
            dest.total += payment.amount.to_coin();
        }

        // NOTE: Walk the locked stakes per ETH address and verify the numbers in the rewards DB
        for (const auto& [addr, history] : eth_to_locked_stakes) {
            cryptonote::RewardsDB::wallet_info wallet_info = db.get_accrued_rewards(addr);
            if (!wallet_info.found) {
                if (mocknet_is_mock_ethereum_address(addr))
                    continue;
                log::error(
                        logcat,
                        "Internal error: SN contributor ({}) was not recorded into the rewards DB",
                        addr);
                assert(wallet_info.found);
            }

            if (wallet_info.locked_stakes.to_coin() != history.total) {
                fmt::memory_buffer buffer;
                fmt::format_to(
                        std::back_inserter(buffer),
                        "Internal error: SN contributor ({}) in the SNL has {} staked SESH but the "
                        "rewards DB claims it has {} staked SESH",
                        addr,
                        cryptonote::print_money(history.total),
                        cryptonote::print_money(wallet_info.locked_stakes.to_coin()));

                for (size_t index = 0; index < history.stakes.size(); index++) {
                    const auto& stake = history.stakes[index];
                    fmt::format_to(
                            std::back_inserter(buffer),
                            "\n  {:02d} SN {} => {} SESH",
                            index,
                            stake.pubkey,
                            cryptonote::print_money(stake.stake));
                }

                log::error(logcat, "{}", fmt::to_string(buffer));
            }
        }
    }
#endif
}

service_node_list::service_node_list(cryptonote::Blockchain& blockchain) :
        blockchain(blockchain)  // Warning: don't touch `blockchain`, it gets initialized *after* us
        ,
        m_service_node_keys(nullptr),
        m_state{this} {}

// Force the destructor instantiation to be here, where `service_node_list_transient_storage` is
// visible. `service_node_list_transient_storage` uses the pimpl pattern to hide the decl.
service_node_list::~service_node_list() = default;

std::optional<std::string> own_bls381_key_mismatch(
        const service_node_keys& keys, const eth::bls381_public_key& recorded) {
    if (!recorded || recorded == keys.pub_bls381)
        return std::nullopt;
    return "BLS12-381 key mismatch: this service node's own BLS12-381 pubkey is {}, but the pubkey "
           "recorded for it from the rewards contract is {}.  The network will reject every uptime "
           "proof from this service node until the rewards contract owner reloads the correct "
           "key."_format(keys.pub_bls381, recorded);
}

// Logs the error for this service node's own BLS12-381 key differing from `recorded`, if it does.
static void log_own_bls381_key_mismatch(
        const service_node_keys* keys, const eth::bls381_public_key& recorded) {
    if (!keys)
        return;
    if (auto mismatch = own_bls381_key_mismatch(*keys, recorded))
        log::error(
                globallogcat, fg(fmt::terminal_color::red) | fmt::emphasis::bold, "{}", *mismatch);
}

void service_node_list::init() {
    std::lock_guard lock(m_sn_mutex);
    if (blockchain.get_network_version() < hf::hf9_service_nodes) {
        reset(true);
        return;
    }

    uint64_t current_height = blockchain.get_current_blockchain_height();
    bool loaded = load(current_height);
    if (!loaded || m_state.height > current_height)
        reset(true);

    if (mocknet_is_forking(m_state.height) || mocknet_has_forked(m_state.height)) {
        mocknet_inject_nodes(
                static_cast<uint8_t>(blockchain.nettype()),
                &m_state,
                static_cast<uint8_t>(blockchain.get_network_version()));

        if (m_state.quorums.pulse) {
            quorum copy = *m_state.quorums.pulse;
            mocknet_replace_quorum_with_mock_nodes(copy, m_state.height);
            m_state.quorums.pulse = std::make_shared<const quorum>(copy);
        }
    }

    verify_rewards_db_values(blockchain, m_state);

    if (m_service_node_keys)
        if (auto it = m_state.service_nodes_infos.find(m_service_node_keys->pub);
            it != m_state.service_nodes_infos.end())
            log_own_bls381_key_mismatch(m_service_node_keys, it->second->bls381_public_key);
}

template <std::predicate<const service_node_info&> UnaryPredicate>
static std::vector<service_nodes::pubkey_and_sninfo> sort_and_filter(
        const service_nodes_infos_t& sns_infos, UnaryPredicate p, bool reserve = true) {
    std::vector<pubkey_and_sninfo> result;
    if (reserve)
        result.reserve(sns_infos.size());
    for (const auto& key_info : sns_infos)
        if (p(*key_info.second))
            result.push_back(key_info);

    std::sort(
            result.begin(),
            result.end(),
            [](const pubkey_and_sninfo& a, const pubkey_and_sninfo& b) {
                return a.first < b.first;
            });
    return result;
}

size_t service_node_list::state_t::active_service_nodes_count() const {
    ZoneScoped;
    return std::count_if(
            service_nodes_infos.begin(), service_nodes_infos.end(), [](const auto& info) {
                return info.second->is_active();
            });
}

std::vector<pubkey_and_sninfo> service_node_list::state_t::active_service_nodes_infos() const {
    ZoneScoped;
    return sort_and_filter(
            service_nodes_infos,
            [](const service_node_info& info) { return info.is_active(); },
            /*reserve=*/true);
}

std::vector<pubkey_and_sninfo> service_node_list::state_t::decommissioned_service_nodes_infos()
        const {
    return sort_and_filter(
            service_nodes_infos,
            [](const service_node_info& info) {
                return info.is_decommissioned() && info.is_fully_funded();
            },
            /*reserve=*/false);
}

std::vector<pubkey_and_sninfo> service_node_list::state_t::payable_service_nodes_infos(
        uint64_t height, cryptonote::network_type nettype) const {
    return sort_and_filter(
            service_nodes_infos,
            [height, nettype](const service_node_info& info) {
                return info.is_payable(height, nettype);
            },
            /*reserve=*/true);
}

std::shared_ptr<const quorum> service_node_list::get_quorum(
        quorum_type type,
        uint64_t height,
        bool include_old,
        std::vector<std::shared_ptr<const quorum>>* alt_quorums) const {
    height = offset_testing_quorum_height(type, height);
    std::lock_guard lock(m_sn_mutex);
    quorum_manager const* quorums = nullptr;
    std::optional<state_t> archived;
    if (height == m_state.height)
        quorums = &m_state.quorums;
    else {
        auto it = m_transient->state_history.find(height);
        if (it != m_transient->state_history.end())
            quorums = &it->quorums;
        else if (archived = load_archived_state(blockchain.db(), m_state.sn_list, height); archived)
            quorums = &archived->quorums;
    }

    if (alt_quorums) {
        for (const auto& [hash, alt_state] : m_transient->alt_state) {
            if (alt_state.height == height) {
                std::shared_ptr<const quorum> alt_result = alt_state.quorums.get(type);
                if (alt_result)
                    alt_quorums->push_back(alt_result);
            }
        }
    }

    if (!quorums)
        return nullptr;

    std::shared_ptr<const quorum> result = quorums->get(type);
    return result;
}

static bool get_pubkey_from_quorum(
        quorum const& quorum, quorum_group group, size_t quorum_index, crypto::public_key& key) {
    std::vector<crypto::public_key> const* array = nullptr;
    if (group == quorum_group::validator)
        array = &quorum.validators;
    else if (group == quorum_group::worker)
        array = &quorum.workers;
    else {
        log::error(logcat, "Invalid quorum group specified");
        return false;
    }

    if (quorum_index >= array->size()) {
        log::error(
                logcat,
                "Quorum indexing out of bounds: {}, quorum_size: {}",
                quorum_index,
                array->size());
        return false;
    }

    key = (*array)[quorum_index];
    return true;
}

bool service_node_list::get_quorum_pubkey(
        quorum_type type,
        quorum_group group,
        uint64_t height,
        size_t quorum_index,
        crypto::public_key& key) const {
    std::shared_ptr<const quorum> quorum = get_quorum(type, height);
    if (!quorum) {
        log::info(logcat, "Quorum for height: {}, was not stored by the daemon", height);
        return false;
    }

    bool result = get_pubkey_from_quorum(*quorum, group, quorum_index, key);
    return result;
}

size_t service_node_list::get_service_node_count() const {
    std::lock_guard lock(m_sn_mutex);
    return m_state.service_nodes_infos.size();
}

std::vector<service_node_pubkey_info> service_node_list::get_service_node_list_state(
        const std::vector<crypto::public_key>& service_node_pubkeys) const {
    std::lock_guard lock(m_sn_mutex);
    std::vector<service_node_pubkey_info> result;

    if (service_node_pubkeys.empty()) {
        result.reserve(m_state.service_nodes_infos.size());

        for (const auto& info : m_state.service_nodes_infos)
            result.emplace_back(info);
    } else {
        result.reserve(service_node_pubkeys.size());
        for (const auto& it : service_node_pubkeys) {
            auto find_it = m_state.service_nodes_infos.find(it);
            if (find_it != m_state.service_nodes_infos.end())
                result.emplace_back(*find_it);
        }
    }

    return result;
}

void service_node_list::set_my_service_node_keys(const service_node_keys* keys) {
    std::lock_guard lock(m_sn_mutex);
    m_service_node_keys = keys;
}

void service_node_list::set_quorum_history_storage(uint64_t hist_size) {
    if (hist_size == 1)
        hist_size = std::numeric_limits<uint64_t>::max();
    m_store_quorum_history = hist_size;
}

bool service_node_list::is_service_node(
        const crypto::public_key& pubkey,
        const std::function<bool(const service_node_info&)>& check) const {
    std::lock_guard lock{m_sn_mutex};
    auto it = m_state.service_nodes_infos.find(pubkey);
    if (it == m_state.service_nodes_infos.end())
        return false;
    if (!check)
        return true;
    return check(*it->second);
}
bool service_node_list::is_active_service_node(const crypto::public_key& pubkey) const {
    return is_service_node(pubkey, [](const auto& sni) { return sni.is_active(); });
}
bool service_node_list::is_funded_service_node(const crypto::public_key& pubkey) const {
    return is_service_node(pubkey, [](const auto& sni) { return sni.is_fully_funded(); });
}

bool service_node_list::is_key_image_locked(
        crypto::key_image const& check_image,
        uint64_t* unlock_height,
        service_node_info::contribution_t* the_locked_contribution) const {
    for (const auto& pubkey_info : m_state.service_nodes_infos) {
        const service_node_info& info = *pubkey_info.second;
        for (const service_node_info::contributor_t& contributor : info.contributors) {
            for (const service_node_info::contribution_t& contribution :
                 contributor.locked_contributions) {
                if (check_image == contribution.key_image) {
                    if (the_locked_contribution)
                        *the_locked_contribution = contribution;
                    if (unlock_height)
                        *unlock_height = info.requested_unlock_height;
                    return true;
                }
            }
        }
    }
    return false;
}

std::optional<registration_details> reg_tx_extract_fields(const cryptonote::transaction& tx) {
    ZoneScoped;
    cryptonote::tx_extra_service_node_register registration;
    if (!get_field_from_tx_extra(tx.extra, registration))
        return std::nullopt;

    if (registration.public_spend_keys.size() != registration.public_view_keys.size() ||
        registration.amounts.size() != registration.public_spend_keys.size())
        return std::nullopt;

    registration_details reg{};
    if (!cryptonote::get_service_node_pubkey_from_tx_extra(tx.extra, reg.service_node_pubkey))
        return std::nullopt;

    reg.reserved.reserve(registration.public_spend_keys.size());
    for (size_t i = 0; i < registration.public_spend_keys.size(); i++) {
        auto& [addr, amount] = reg.reserved.emplace_back();
        addr.m_spend_public_key = registration.public_spend_keys[i];
        addr.m_view_public_key = registration.public_view_keys[i];
        amount = registration.amounts[i];
    }

    reg.hf = registration.hf_or_expiration;
    if (registration.hf_or_expiration <= 255)
        reg.uses_portions = false;
    else
        // Unix timestamp, so pre-HF19 and uses portions
        reg.uses_portions = true;

    reg.fee = registration.fee;
    reg.signature = registration.signature;

    return reg;
}

static std::string log_registration_details(
        cryptonote::network_type nettype, const registration_details& reg) {
    fmt::memory_buffer buffer{};
    fmt::format_to(
            std::back_inserter(buffer),
            "- SN Pubkey:       {}\n"
            "- Reserved(s):     {}\n",
            reg.service_node_pubkey,
            reg.reserved.size());

    for (size_t index = 0; index < reg.reserved.size(); index++) {
        const contribution& contrib = reg.reserved[index];
        std::string address = cryptonote::get_account_address_as_str(
                nettype, /*subaddress*/ false, contrib.first);
        fmt::format_to(
                std::back_inserter(buffer), "  - {:02} [{}, {}]\n", index, address, contrib.second);
    }

    fmt::format_to(
            std::back_inserter(buffer),
            "- Uses Portions:   {}\n"
            "- Signature:       {}\n"
            "- Contribution(s): {}\n",
            reg.uses_portions,
            reg.ed_signature,
            reg.eth_contributions.size());

    for (size_t index = 0; index < reg.eth_contributions.size(); index++) {
        const eth::event::Contributor& contrib = reg.eth_contributions[index];
        fmt::format_to(
                std::back_inserter(buffer),
                "  - {:02} [{}, {}, {}]\n",
                index,
                contrib.address,
                contrib.beneficiary,
                contrib.amount);
    }

    if (reg.bls381_pubkey)
        fmt::format_to(std::back_inserter(buffer), "- BLS381 Pubkey:   {}\n", reg.bls381_pubkey);
    else
        fmt::format_to(std::back_inserter(buffer), "- BLS Pubkey:      {}\n", reg.bls_pubkey);

    std::string result = fmt::to_string(buffer);
    return result;
}

static registration_details eth_reg_v2_details(
        hf hf_version, const eth::event::NewServiceNodeV2& registration) {
    registration_details reg{};
    reg.service_node_pubkey = registration.sn_pubkey;
    reg.bls_pubkey = registration.bls_pubkey;
    reg.eth_contributions.assign(
            registration.contributors.begin(), registration.contributors.end());
    reg.hf = static_cast<uint64_t>(hf_version);
    reg.uses_portions = false;
    reg.fee = registration.fee;
    reg.ed_signature = registration.ed_signature;
    return reg;
}

static registration_details eth_reg_v3_details(
        hf hf_version, const eth::event::NewServiceNodeV3& registration) {
    registration_details reg{};
    reg.service_node_pubkey = registration.sn_pubkey;
    reg.bls381_pubkey = registration.bls381_pubkey;
    reg.eth_contributions.assign(
            registration.contributors.begin(), registration.contributors.end());
    reg.hf = static_cast<uint64_t>(hf_version);
    reg.uses_portions = false;
    reg.fee = registration.fee;
    reg.ed_signature = registration.ed_signature;
    return reg;
}

static std::optional<registration_details> eth_reg_v2_tx_extract_fields(
        hf hf_version, const cryptonote::transaction& tx) {
    eth::event::NewServiceNodeV2 registration;
    if (!cryptonote::get_field_from_tx_extra(tx.extra, registration))
        return std::nullopt;
    return eth_reg_v2_details(hf_version, registration);
}

uint64_t offset_testing_quorum_height(quorum_type type, uint64_t height) {
    uint64_t result = height;
    if (type == quorum_type::checkpointing) {
        if (result < REORG_SAFETY_BUFFER_BLOCKS_POST_HF12)
            return 0;
        result -= REORG_SAFETY_BUFFER_BLOCKS_POST_HF12;
    }
    return result;
}

void validate_registration(
        hf hf_version,
        cryptonote::network_type nettype,
        uint64_t staking_requirement,
        uint64_t block_timestamp,
        const registration_details& reg) {
    ZoneScoped;
    if (hf_version == feature::ETH_TRANSITION)
        throw invalid_registration{
                "New registrations are disabled during OXEN->SESH transition period"};
    if (reg.uses_portions) {
        if (hf_version >= hf::hf19_reward_batching)
            throw invalid_registration{"Portion-based registrations are not permitted in HF19+"};
    } else {
        // If not using portions then the hf value must be >= 19 and equal to the current blockchain
        // hf:
        if (hf_version < hf::hf19_reward_batching || reg.hf != static_cast<uint8_t>(hf_version))
            throw invalid_registration{
                    "Wrong registration hardfork {}; you likely need to regenerate "
                    "the registration for compatibility with hardfork {}"_format(
                            reg.hf, static_cast<uint8_t>(hf_version))};
    }

    const size_t max_contributors = hf_version >= hf::hf19_reward_batching
                                          ? oxen::MAX_CONTRIBUTORS_HF19
                                          : oxen::MAX_CONTRIBUTORS_V1;

    std::vector<uint64_t> extracted_amounts;
    if (hf_version >= feature::ETH_BLS && nettype != cryptonote::network_type::FAKECHAIN) {
        if (reg.eth_contributions.empty())
            throw invalid_registration{"No operator contribution given"};
        if (!reg.reserved.empty())
            throw invalid_registration{"Operator contributions through oxen no longer an option"};
        if (reg.eth_contributions.size() > max_contributors)
            throw invalid_registration{"Too many contributors"};
        std::transform(
                reg.eth_contributions.begin(),
                reg.eth_contributions.end(),
                std::back_inserter(extracted_amounts),
                [](const eth::event::Contributor& item) { return item.amount; });
    } else {
        if (reg.reserved.empty())
            throw invalid_registration{"No operator contribution given"};
        if (reg.reserved.size() > max_contributors)
            throw invalid_registration{"Too many contributors"};
        std::transform(
                reg.reserved.begin(),
                reg.reserved.end(),
                std::back_inserter(extracted_amounts),
                [](const std::pair<cryptonote::account_public_address, uint64_t>& pair) {
                    return pair.second;
                });
    }

    bool valid_stakes, valid_fee;
    if (reg.uses_portions) {
        // HF18 or earlier registration
        valid_stakes = check_service_node_portions(hf_version, reg.reserved);
        valid_fee = reg.fee <= cryptonote::old::STAKING_PORTIONS;
    } else {
        valid_stakes =
                check_service_node_stakes(hf_version, staking_requirement, extracted_amounts);
        valid_fee = reg.fee <= cryptonote::STAKING_FEE_BASIS;
    }

    if (!valid_fee)
        throw invalid_registration{"Operator fee is too high ({} > {})"_format(
                reg.fee,
                reg.uses_portions ? cryptonote::old::STAKING_PORTIONS
                                  : cryptonote::STAKING_FEE_BASIS)};

    if (!valid_stakes)
        throw invalid_registration{"Invalid {}: {{{}}}"_format(
                reg.uses_portions ? "portions" : "amounts", fmt::join(extracted_amounts, ", "))};

    // If using portions then `.hf` is actually the registration expiry (HF19+ registrations do not
    // expire).
    if (reg.uses_portions && reg.hf < block_timestamp)
        throw invalid_registration{
                "Registration expired ({} < {})"_format(reg.hf, block_timestamp)};
}

static void append(std::vector<unsigned char>& buf, std::span<const unsigned char> val) {
    std::copy(val.begin(), val.end(), std::back_inserter(buf));
}

// For ETH_BLS+:
std::vector<unsigned char> get_eth_registration_message_for_signing(
        const registration_details& registration) {
    std::vector<unsigned char> buffer;
    size_t size = sizeof(crypto::ed25519_public_key) + sizeof(eth::bls_public_key);
    append(buffer, registration.service_node_pubkey);
    append(buffer, registration.bls_pubkey);
    assert(buffer.size() == size);
    return buffer;
}

// For pre-ETH_BLS:
crypto::hash get_registration_hash(const registration_details& registration) {
    std::vector<unsigned char> buffer;
    size_t size = sizeof(uint64_t) +  // fee
                  registration.reserved.size() * (sizeof(cryptonote::account_public_address) +
                                                  sizeof(uint64_t)) +  // addr+amount for each
                  sizeof(uint64_t);                                    // expiration timestamp
    buffer.reserve(size);
    append(buffer, tools::span_guts<unsigned char>(oxenc::host_to_little(registration.fee)));
    for (const auto& [addr, amount] : registration.reserved) {
        append(buffer, tools::span_guts<unsigned char>(addr));
        append(buffer, tools::span_guts<unsigned char>(oxenc::host_to_little(amount)));
    }
    append(buffer, tools::span_guts<unsigned char>(oxenc::host_to_little(registration.hf)));
    assert(buffer.size() == size);
    return crypto::cn_fast_hash(buffer.data(), buffer.size());
}

void validate_registration_signature(const registration_details& registration) {
    if (registration.uses_portions ||
        registration.hf < static_cast<uint64_t>(cryptonote::feature::ETH_BLS)) {
        if (!crypto::check_key(registration.service_node_pubkey))
            throw invalid_registration{"Service Node Key is not a valid public key ({})"_format(
                    registration.service_node_pubkey)};

        auto hash = get_registration_hash(registration);
        if (!crypto::check_signature(
                    hash, registration.service_node_pubkey, registration.signature))
            throw invalid_registration{
                    "Registration signature verification failed for pubkey/hash: {}/{}"_format(
                            registration.service_node_pubkey, hash)};
    } else if (registration.bls381_pubkey) {
        bls381_registration::ed25519_v2_message msg;
        try {
            msg = bls381_registration::make_ed25519_v2_message(
                    crypto::ed25519_public_key{registration.service_node_pubkey},
                    eth::bls381::uncompress(registration.bls381_pubkey));
        } catch (const std::invalid_argument& e) {
            throw invalid_registration{"Invalid BLS12-381 pubkey {} in registration: {}"_format(
                    registration.bls381_pubkey, e.what())};
        }
        if (crypto_sign_ed25519_verify_detached(
                    registration.ed_signature.data(),
                    msg.data(),
                    msg.size(),
                    registration.service_node_pubkey.data()) != 0) {
            throw invalid_registration{
                    "Registration signature verification failed for pubkey/bls381key: {}/{}"_format(
                            registration.service_node_pubkey, registration.bls381_pubkey)};
        }
    } else {  // feature::ETH_BLS:
        auto reg_msg = get_eth_registration_message_for_signing(registration);
        // Don't need a direct crypto::check_key here because libsodium verify already checks it
        if (crypto_sign_ed25519_verify_detached(
                    registration.ed_signature.data(),
                    reg_msg.data(),
                    reg_msg.size(),
                    registration.service_node_pubkey.data()) != 0) {
            throw invalid_registration{
                    "Registration signature verification failed for pubkey/blskey: {}/{}"_format(
                            registration.service_node_pubkey, registration.bls_pubkey)};
        }
    }
}

struct parsed_tx_contribution {
    cryptonote::account_public_address address;
    uint64_t transferred;
    crypto::secret_key tx_key{};
    std::vector<service_node_info::contribution_t> locked_contributions;
};

static uint64_t get_staking_output_contribution(
        const cryptonote::transaction& tx,
        int i,
        crypto::key_derivation const& derivation,
        hw::device& hwdev) {
    if (!std::holds_alternative<cryptonote::txout_to_key>(tx.vout[i].target)) {
        return 0;
    }

    rct::key mask;
    uint64_t money_transferred = 0;

    crypto::secret_key scalar1;
    hwdev.derivation_to_scalar(derivation, i, scalar1);
    try {
        switch (tx.rct_signatures.type) {
            case rct::RCTType::Simple:
            case rct::RCTType::Bulletproof:
            case rct::RCTType::Bulletproof2:
            case rct::RCTType::CLSAG:
                money_transferred = rct::decodeRctSimple(
                        tx.rct_signatures, rct::sk2rct(scalar1), i, mask, hwdev);
                break;
            case rct::RCTType::Full:
                money_transferred =
                        rct::decodeRct(tx.rct_signatures, rct::sk2rct(scalar1), i, mask, hwdev);
                break;
            default:
                log::warning(
                        logcat,
                        "{}: Unsupported rct type: {}",
                        __func__,
                        (int)tx.rct_signatures.type);
                return 0;
        }
    } catch (const std::exception& e) {
        log::warning(logcat, "Failed to decode input {}", i);
        return 0;
    }

    return money_transferred;
}

bool tx_get_staking_components(
        cryptonote::transaction_prefix const& tx,
        staking_components* contribution,
        crypto::hash const& txid) {
    ZoneScoped;
    staking_components contribution_unused_ = {};
    if (!contribution)
        contribution = &contribution_unused_;
    if (!cryptonote::get_service_node_pubkey_from_tx_extra(
                tx.extra, contribution->service_node_pubkey))
        return false;  // Is not a contribution TX don't need to check it.

    if (!cryptonote::get_service_node_contributor_from_tx_extra(tx.extra, contribution->address))
        return false;

    if (!cryptonote::get_tx_secret_key_from_tx_extra(tx.extra, contribution->tx_key)) {
        log::info(
                logcat,
                "TX: There was a service node contributor but no secret key in the tx extra for "
                "tx: {}",
                txid);
        return false;
    }

    return true;
}

bool tx_get_staking_components(
        cryptonote::transaction const& tx, staking_components* contribution) {
    ZoneScoped;
    bool result = tx_get_staking_components(tx, contribution, cryptonote::get_transaction_hash(tx));
    return result;
}

bool tx_get_staking_components_and_amounts(
        cryptonote::network_type nettype,
        hf hf_version,
        cryptonote::transaction const& tx,
        uint64_t block_height,
        staking_components* contribution) {
    ZoneScoped;

    TracyCZoneN(setup_dummy_staking_component, "Setup dummy staking component", true);
    staking_components contribution_unused_ = {};
    if (!contribution)
        contribution = &contribution_unused_;
    TracyCZoneEnd(setup_dummy_staking_component);

    if (!tx_get_staking_components(tx, contribution))
        return false;

    // A cryptonote transaction is constructed as follows
    // P = Hs(aR)G + B

    // P := Stealth Address
    // a := Receiver's secret view key
    // B := Receiver's public spend key
    // R := TX Public Key
    // G := Elliptic Curve

    // In Loki we pack into the tx extra information to reveal information about the TX
    // A := Public View Key (we pack contributor into tx extra, 'parsed_contribution.address')
    // r := TX Secret Key   (we pack secret key into tx extra,  'parsed_contribution.tx_key`)

    // Calulate 'Derivation := Hs(Ar)G'
    TracyCZoneN(calc_derivation, "Calc derivation Hs(Ar)G", true);
    crypto::key_derivation derivation;
    if (!crypto::generate_key_derivation(
                contribution->address.m_view_public_key, contribution->tx_key, derivation)) {
        log::info(
                logcat,
                "TX: Failed to generate key derivation on height: {} for tx: {}",
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }
    TracyCZoneEnd(calc_derivation);

    hw::device& hwdev = hw::get_device("default");
    contribution->transferred = 0;
    bool stake_decoded = true;
    if (hf_version >= hf::hf11_infinite_staking) {
        // In Infinite Staking, we lock the key image that would be generated if
        // you tried to send your stake and prevent it from being transacted on
        // the network whilst you are a Service Node. To do this, we calculate
        // the future key image that would be generated when they user tries to
        // spend the staked funds. A key image is derived from the ephemeral, one
        // time transaction private key, 'x' in the Cryptonote Whitepaper.

        // This is only possible to generate if they are the staking to themselves
        // as you need the recipients private keys to generate the key image that
        // would be generated, when they want to spend it in the future.

        TracyCZoneN(key_image_proofs_zone, "Get key image proofs", true);
        cryptonote::tx_extra_tx_key_image_proofs key_image_proofs;
        if (!get_field_from_tx_extra(tx.extra, key_image_proofs)) {
            log::info(
                    logcat,
                    "TX: Didn't have key image proofs in the tx_extra, rejected on height: {} for "
                    "tx: {}",
                    block_height,
                    cryptonote::get_transaction_hash(tx));
            stake_decoded = false;
        }
        TracyCZoneEnd(key_image_proofs_zone);

        for (size_t output_index = 0; stake_decoded && output_index < tx.vout.size();
             ++output_index) {
            uint64_t transferred =
                    get_staking_output_contribution(tx, output_index, derivation, hwdev);
            if (transferred == 0)
                continue;

            // So prove that the destination stealth address can be decoded using the
            // staker's packed address, which means that the recipient of the
            // contribution is themselves (and hence they have the necessary secrets
            // to generate the future key image).

            // i.e Verify the packed information is valid by computing the stealth
            // address P' (which should equal P if matching) using

            // 'Derivation := Hs(Ar)G' (we calculated earlier) instead of 'Hs(aR)G'
            // P' = Hs(Ar)G + B
            //    = Hs(aR)G + B
            //    = Derivation + B
            //    = P

            crypto::public_key ephemeral_pub_key;
            {
                TracyCZoneN(derive_public_key, "Derive ephemeral public key", true);
                // P' := Derivation + B
                if (!hwdev.derive_public_key(
                            derivation,
                            output_index,
                            contribution->address.m_spend_public_key,
                            ephemeral_pub_key)) {
                    log::info(
                            logcat,
                            "TX: Could not derive TX ephemeral key on height: {} for tx: {} for "
                            "output: {}",
                            block_height,
                            get_transaction_hash(tx),
                            output_index);
                    continue;
                }
                TracyCZoneEnd(derive_public_key);

                // Stealth address public key should match the public key referenced in the TX only
                // if valid information is given.
                const auto& out_to_key =
                        std::get<cryptonote::txout_to_key>(tx.vout[output_index].target);
                if (out_to_key.key != ephemeral_pub_key) {
                    log::info(
                            logcat,
                            "TX: Derived TX ephemeral key did not match tx stored key on height: "
                            "{} for tx: {} for output: {}",
                            block_height,
                            cryptonote::get_transaction_hash(tx),
                            output_index);
                    continue;
                }
            }

            // To prevent the staker locking any arbitrary key image, the provided
            // key image is included and verified in a ring signature which
            // guarantees that 'the staker proves that he knows such 'x' (one time
            // ephemeral secret key) and that (the future key image) P = xG'.
            // Consequently the key image is not falsified and actually the future
            // key image.

            // The signer can try falsify the key image, but the equation used to
            // construct the key image is re-derived by the verifier, false key
            // images will not match the re-derived key image.
            TracyCZoneN(check_key_image_proofs, "Check key image proofs", true);
            for (auto proof = key_image_proofs.proofs.begin();
                 proof != key_image_proofs.proofs.end();
                 proof++) {
                if (!crypto::check_key_image_signature(
                            proof->key_image, ephemeral_pub_key, proof->signature))
                    continue;

                contribution->locked_contributions.emplace_back(
                        service_node_info::contribution_t::version_t::v0,
                        ephemeral_pub_key,
                        proof->key_image,
                        transferred);
                contribution->transferred += transferred;
                key_image_proofs.proofs.erase(proof);
                break;
            }
            TracyCZoneEnd(check_key_image_proofs);
        }
    }

    if (hf_version < hf::hf11_infinite_staking) {
        ZoneScopedN("Check unlock time");
        // Pre Infinite Staking, we only need to prove the amount sent is
        // sufficient to become a contributor to the Service Node and that there
        // is sufficient lock time on the staking output.
        for (size_t i = 0; i < tx.vout.size(); i++) {
            bool has_correct_unlock_time = false;
            {
                uint64_t unlock_time = tx.unlock_time;
                if (tx.version >= cryptonote::txversion::v3_per_output_unlock_times)
                    unlock_time = tx.output_unlock_times[i];

                uint64_t min_height = block_height + staking_num_lock_blocks(nettype);
                has_correct_unlock_time =
                        unlock_time < cryptonote::MAX_BLOCK_NUMBER && unlock_time >= min_height;
            }

            if (has_correct_unlock_time) {
                contribution->transferred +=
                        get_staking_output_contribution(tx, i, derivation, hwdev);
                stake_decoded = true;
            }
        }
    }

    return stake_decoded;
}

/// Makes a copy of the given service_node_info and replaces the shared_ptr with a pointer to the
/// copy. Returns the non-const service_node_info (which is now held by the passed-in shared_ptr
/// lvalue ref).
static service_node_info& duplicate_info(std::shared_ptr<const service_node_info>& info_ptr) {
    ZoneScoped;
    auto new_ptr = std::make_shared<service_node_info>(*info_ptr);
    info_ptr = new_ptr;
    return *new_ptr;
}

bool service_node_list::state_t::process_state_change_tx(
        const cryptonote::BlockchainDB& db,
        state_set const& state_history,
        std::unordered_map<crypto::hash, state_t> const* alt_states,
        cryptonote::network_type nettype,
        const cryptonote::block& block,
        const cryptonote::transaction& tx,
        const service_node_keys* my_keys) {
    ZoneScoped;
    if (tx.type != cryptonote::txtype::state_change)
        return false;

    const auto hf_version = block.major_version;
    const uint64_t block_height = block.get_height();
    cryptonote::tx_extra_service_node_state_change state_change;
    if (!cryptonote::get_service_node_state_change_from_tx_extra(
                tx.extra, state_change, hf_version)) {
        log::error(
                logcat,
                "Transaction: {}, did not have valid state change data in tx extra rejecting "
                "malformed tx",
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    quorum_manager const* quorums = nullptr;
    std::optional<state_t> archived;
    if (auto it = state_history.find(state_change.block_height); it != state_history.end())
        quorums = &it->quorums;
    else if (archived = load_archived_state(db, sn_list, state_change.block_height); archived)
        quorums = &archived->quorums;
    else {
        // A state change from outside the heights that the block can include one from fails
        // verification (see verify_tx_state_change) whether or not its quorum is here, so only a
        // missing quorum from within them leaves the main chain's SN list without something it
        // needs.  An alt chain's state is only checked against, never built on (switching to the
        // alt chain replays its blocks through the main chain's), so carries on without it.
        const uint64_t quorum_height = state_change.block_height;
        if (!alt_states && quorum_height < block_height &&
            block_height < quorum_height + VOTE_LIFETIME)
            throw missing_quorum{cryptonote::get_transaction_hash(tx), block_height, quorum_height};
        log::error(
                logcat,
                "Transaction: {} in block {} {} references quorum height {} but that height is "
                "not stored!",
                cryptonote::get_transaction_hash(tx),
                block_height,
                cryptonote::get_block_hash(block),
                quorum_height);
        return false;
    }

    cryptonote::tx_verification_context tvc = {};
    if (!verify_tx_state_change(
                state_change, block_height, tvc, *quorums->obligations, hf_version)) {
        quorums = nullptr;
        if (alt_states) {
            for (const auto& [hash, alt_state] : *alt_states) {
                if (alt_state.height != state_change.block_height)
                    continue;

                quorums = &alt_state.quorums;
                if (!verify_tx_state_change(
                            state_change, block_height, tvc, *quorums->obligations, hf_version)) {
                    quorums = nullptr;
                    continue;
                }
            }
        }
    }

    if (!quorums) {
        log::error(
                logcat,
                "Could not get a quorum that could completely validate the votes from state change "
                "in tx: {}, skipping transaction",
                get_transaction_hash(tx));
        return false;
    }

    crypto::public_key key;
    if (!get_pubkey_from_quorum(
                *quorums->obligations,
                quorum_group::worker,
                state_change.service_node_index,
                key)) {
        log::error(
                logcat,
                "Retrieving the public key from state change in tx: {} failed",
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    auto iter = service_nodes_infos.find(key);
    if (iter == service_nodes_infos.end()) {
        log::debug(
                logcat,
                "Received state change tx for non-registered service node {} (perhaps a delayed "
                "tx?)",
                key);
        return false;
    }

    auto& info = duplicate_info(iter->second);
    bool is_me = my_keys && my_keys->pub == key;

    // Build a decomm/dereg quorum reason string list if this is a dereg/decom so that we can print
    // it in the log.  For "is_me" we put full strings, otherwise short codes.
    std::vector<std::string> reasons;
    if (state_change.state == new_state::deregister ||
        state_change.state == new_state::decommission) {
        auto* get_reasons = is_me ? cryptonote::readable_reasons : cryptonote::coded_reasons;
        reasons = get_reasons(state_change.reason_consensus_all);
        auto reasons_some =
                get_reasons(state_change.reason_consensus_any & ~state_change.reason_consensus_all);
        if (!reasons_some.empty()) {
            reasons.reserve(reasons.size() + reasons_some.size());
            for (const auto& r : reasons_some)
                reasons.push_back(r + (is_me ? " (non-unanimous)" : "*"));
        }
    }

    switch (state_change.state) {
        case new_state::deregister:
            if (is_me)
                log::warning(
                        globallogcat,
                        fg(fmt::terminal_color::red) | fmt::emphasis::bold,
                        "Deregistration for service node (yours): {}; quorum reasons:\n{}",
                        key,
                        fmt::join(reasons, ",\n"));
            else
                log::info(
                        logcat,
                        "Deregistration for service node: {}; quorum reasons: {{{}}}",
                        key,
                        fmt::join(reasons, ","));

            if (hf_version >= hf::hf11_infinite_staking) {
                auto& netconf = get_config(nettype);
                for (const auto& contributor : info.contributors) {
                    for (const auto& contribution : contributor.locked_contributions) {
                        key_image_blacklist.emplace_back();  // NOTE: Use default value for version
                                                             // in key_image_blacklist_entry
                        key_image_blacklist_entry& entry = key_image_blacklist.back();
                        entry.key_image = contribution.key_image;
                        entry.unlock_height =
                                block_height +
                                netconf.BLOCKS_IN(netconf.DEREGISTRATION_LOCK_DURATION);
                        entry.amount = contribution.amount;
                    }
                }
            }
            erase_info(iter, recently_removed_node::type_t::deregister);
            return true;

        case new_state::decommission:
            if (hf_version < hf::hf12_checkpointing) {
                log::error(logcat, "Invalid decommission transaction seen before network v12");
                return false;
            }

            if (info.is_decommissioned()) {
                log::debug(
                        logcat,
                        "Received decommission tx for already-decommissioned service node {}; "
                        "ignoring",
                        key);
                return false;
            }

            if (is_me)
                log::warning(
                        globallogcat,
                        fg(fmt::terminal_color::red) | fmt::emphasis::bold,
                        "Temporary decommission for service node (yours): {}; quorum reasons:\n{}",
                        key,
                        fmt::join(reasons, ",\n"));
            else
                log::info(
                        logcat,
                        "Temporary decommission for service node: {}; quorum reasons: {{{}}}",
                        key,
                        fmt::join(reasons, ","));

            info.active_since_height = -info.active_since_height;
            info.last_decommission_height = block_height;
            info.last_decommission_reason_consensus_all = state_change.reason_consensus_all;
            info.last_decommission_reason_consensus_any = state_change.reason_consensus_any;
            info.decommission_count++;

            if (hf_version >= hf::hf13_enforce_checkpoints) {
                // Assigning invalid swarm id effectively kicks the node off
                // its current swarm; it will be assigned a new swarm id when it
                // gets recommissioned. Prior to HF13 this step was incorrectly
                // skipped.
                info.swarm_id = UNASSIGNED_SWARM_ID;
            }

            if (sn_list && !sn_list->m_rescanning) {
                auto& proof = sn_list->proofs[key];
                proof.store(key, sn_list->blockchain);
            }
            return true;

        case new_state::recommission: {
            if (hf_version < hf::hf12_checkpointing) {
                log::error(logcat, "Invalid recommission transaction seen before network v12");
                return false;
            }

            if (!info.is_decommissioned()) {
                log::debug(
                        logcat,
                        "Received recommission tx for already-active service node {}; ignoring",
                        key);
                return false;
            }

            if (is_me)
                log::info(
                        globallogcat,
                        fg(fmt::terminal_color::green) | fmt::emphasis::bold,
                        "Recommission for service node (yours): {}",
                        key);
            else
                log::info(logcat, "Recommission for service node: {}", key);

            // To figure out how much credit the node gets at recommissioned we need to know how
            // much it had when it got decommissioned, and how long it's been decommisioned.
            int64_t credit_at_decomm = quorum_cop::calculate_decommission_credit(
                    nettype, info, info.last_decommission_height);
            int64_t decomm_blocks = block_height - info.last_decommission_height;

            info.active_since_height = block_height;
            info.recommission_credit = RECOMMISSION_CREDIT(credit_at_decomm, decomm_blocks);
            // Move the SN at the back of the list as if it had just registered (or just won)
            info.last_reward_block_height = block_height;
            info.last_reward_transaction_index = std::numeric_limits<uint32_t>::max();

            // NOTE: Only the quorum deciding on this node agrees that the service
            // node has a recent uptime atleast for it to be recommissioned not
            // necessarily the entire network. Ensure the entire network agrees
            // simultaneously they are online if we are recommissioning by resetting
            // the failure conditions.  We set only the effective but not *actual*
            // timestamp so that we delay obligations checks but don't prevent the
            // next actual proof from being sent/relayed.
            if (sn_list) {
                auto& proof = sn_list->proofs[key];
                proof.effective_timestamp = block.timestamp;
                proof.checkpoint_participation.reset();
                proof.pulse_participation.reset();
                proof.timestamp_participation.reset();
                proof.timesync_status.reset();
            }
            return true;
        }
        case new_state::ip_change_penalty:
            if (hf_version < hf::hf12_checkpointing) {
                log::error(logcat, "Invalid ip_change_penalty transaction seen before network v12");
                return false;
            }

            if (info.is_decommissioned()) {
                log::debug(
                        logcat,
                        "Received reset position tx for service node {} but it is already "
                        "decommissioned; ignoring",
                        key);
                return false;
            }

            if (is_me)
                log::warning(
                        globallogcat,
                        fg(fmt::terminal_color::red),
                        "Reward position reset for service node (yours): {}",
                        key);
            else
                log::info(logcat, "Reward position reset for service node: {}", key);

            // Move the SN at the back of the list as if it had just registered (or just won)
            info.last_reward_block_height = block_height;
            info.last_reward_transaction_index = std::numeric_limits<uint32_t>::max();
            info.last_ip_change_height = block_height;
            return true;

        default:
            // dev bug!
            log::error(
                    logcat,
                    "BUG: Service node state change tx has unknown state {}",
                    static_cast<uint16_t>(state_change.state));
            return false;
    }
}

bool service_node_list::state_t::process_key_image_unlock_tx(
        cryptonote::network_type nettype,
        cryptonote::hf hf_version,
        uint64_t block_height,
        const cryptonote::transaction& tx) {
    ZoneScoped;
    if (hf_version >= feature::ETH_BLS) {
        log::warning(
                logcat,
                "Invalid OXEN unlock tx ({} @ {}): SN unlocks must come from ethereum",
                cryptonote::get_transaction_hash(tx),
                block_height);
        return false;
    }

    crypto::public_key snode_key;
    if (!cryptonote::get_service_node_pubkey_from_tx_extra(tx.extra, snode_key))
        return false;

    auto it = service_nodes_infos.find(snode_key);
    if (it == service_nodes_infos.end())
        return false;

    const service_node_info& node_info = *it->second;
    if (node_info.requested_unlock_height) {
        log::info(
                logcat,
                "Unlock TX: Node already requested an unlock at height: {} rejected on height: {} "
                "for tx: {}",
                node_info.requested_unlock_height,
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    cryptonote::tx_extra_tx_key_image_unlock unlock;
    if (!cryptonote::get_field_from_tx_extra(tx.extra, unlock)) {
        log::info(
                logcat,
                "Unlock TX: Didn't have key image unlock in the tx_extra, rejected on height: {} "
                "for tx: {}",
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    auto& netconf = get_config(nettype);
    uint64_t unlock_height = block_height + netconf.BLOCKS_IN(netconf.UNLOCK_DURATION);
    for (const auto& contributor : node_info.contributors) {
        auto cit = std::find_if(
                contributor.locked_contributions.begin(),
                contributor.locked_contributions.end(),
                [&unlock](const service_node_info::contribution_t& contribution) {
                    return unlock.key_image == contribution.key_image;
                });
        if (cit != contributor.locked_contributions.end()) {
            if (hf_version == hf::hf19_reward_batching) {
                uint64_t small_contributor_unlock_blocks =
                        netconf.BLOCKS_IN(SMALL_CONTRIBUTOR_UNLOCK_TIMER);
                // NB: this 3749 value is wrong (it should have been < 3749000000000), but it made
                // it into the HF19 release before the problem was noticed.  In HF20 (eth transition
                // fork) we don't apply the limit at all, and in HF21 we don't get here at all (the
                // smart contract handles the small contributor delay).
                if (cit->amount < 3749 && (block_height - node_info.registration_height) <
                                                  small_contributor_unlock_blocks) {
                    log::info(
                            logcat,
                            "Unlock TX: small contributor trying to unlock node before {} blocks "
                            "have passed, rejected on height: {} for tx: {}",
                            small_contributor_unlock_blocks,
                            block_height,
                            get_transaction_hash(tx));
                    return false;
                }
            }
            // NOTE(oxen): This should be checked in blockchain check_tx_inputs already
            if (crypto::check_signature(
                        service_nodes::generate_request_stake_unlock_hash(unlock.nonce),
                        cit->key_image_pub_key,
                        unlock.signature)) {
                duplicate_info(it->second).requested_unlock_height = unlock_height;
                return true;
            } else {
                log::info(
                        logcat,
                        "Unlock TX: Couldn't verify key image unlock in the tx_extra, rejected on "
                        "height: {} for tx: {}",
                        block_height,
                        get_transaction_hash(tx));
                return false;
            }
        }
    }

    return false;
}

//------------------------------------------------------------------
// TODO oxen remove this whole function after HF20 has occurred (this only gets used for mempool
// selection, but not concensus, to keep an early unlock from getting put into a block).
bool service_node_list::state_t::is_premature_unlock(
        cryptonote::network_type nettype,
        cryptonote::hf hf_version,
        uint64_t block_height,
        const cryptonote::transaction& tx) const {
    ZoneScoped;
    if (hf_version != hf::hf19_reward_batching)
        return false;
    crypto::public_key snode_key;
    if (!cryptonote::get_service_node_pubkey_from_tx_extra(tx.extra, snode_key))
        return false;

    auto it = service_nodes_infos.find(snode_key);
    if (it == service_nodes_infos.end())
        return false;

    const service_node_info& node_info = *it->second;

    cryptonote::tx_extra_tx_key_image_unlock unlock;
    if (!cryptonote::get_field_from_tx_extra(tx.extra, unlock))
        return false;

    uint64_t small_contributor_unlock_blocks =
            get_config(nettype).BLOCKS_IN(SMALL_CONTRIBUTOR_UNLOCK_TIMER);
    uint64_t small_contributor_amount_threshold = mul128_div64(
            get_staking_requirement(nettype),
            service_nodes::SMALL_CONTRIBUTOR_THRESHOLD::num,
            service_nodes::SMALL_CONTRIBUTOR_THRESHOLD::den);
    for (const auto& contributor : node_info.contributors) {
        auto cit = std::find_if(
                contributor.locked_contributions.begin(),
                contributor.locked_contributions.end(),
                [&unlock](const service_node_info::contribution_t& contribution) {
                    return unlock.key_image == contribution.key_image;
                });
        if (cit != contributor.locked_contributions.end())
            return cit->amount < small_contributor_amount_threshold &&
                   (block_height - node_info.registration_height) < small_contributor_unlock_blocks;
    }
    return false;
}

bool is_registration_tx(
        cryptonote::network_type nettype,
        hf hf_version,
        const cryptonote::transaction& tx,
        uint64_t block_timestamp,
        uint64_t block_height,
        uint32_t index,
        uint64_t staking_requirement,
        crypto::public_key& key,
        service_node_info& info) {
    ZoneScoped;
    auto maybe_reg = reg_tx_extract_fields(tx);
    if (!maybe_reg)
        return false;
    auto& reg = *maybe_reg;

    if (hf_version >= feature::ETH_TRANSITION) {
        log::warning(
                logcat,
                "Invalid registration ({} @ {}): direct OXEN registrations/stakes are no longer "
                "permitted in HF{}+",
                cryptonote::get_transaction_hash(tx),
                block_height,
                (int)hf_version);
        return false;
    }

    try {
        validate_registration(hf_version, nettype, staking_requirement, block_timestamp, reg);
        validate_registration_signature(reg);
    } catch (const invalid_registration& e) {
        log::info(
                logcat,
                "Invalid registration ({} @ {}): {}",
                cryptonote::get_transaction_hash(tx),
                block_height,
                e.what());
        return false;
    }

    // check the operator contribution exists

    staking_components stake = {};
    if (!tx_get_staking_components_and_amounts(nettype, hf_version, tx, block_height, &stake)) {
        log::info(
                logcat,
                "Register TX: Had service node registration fields, but could not decode "
                "contribution on height: {} for tx: {}",
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    if (hf_version >= hf::hf16_pulse) {
        // In HF16 we start enforcing three things that were always done but weren't actually
        // enforced:
        // 1. the staked amount in the tx must be a single output.
        if (stake.locked_contributions.size() != 1) {
            log::info(
                    logcat,
                    "Register TX invalid: multi-output registration transactions are not permitted "
                    "as of HF16");
            return false;
        }

        // 2. the staked amount must be from the operator.  (Previously there was a weird edge case
        // where you could manually construct a registration tx that stakes for someone *other* than
        // the operator).
        if (stake.address != reg.reserved[0].first) {
            log::info(logcat, "Register TX invalid: registration stake is not from the operator");
            return false;
        }

        // 3. The operator must be staking at least his reserved amount in the registration details.
        // (We check this later, after we calculate reserved atomic currency amounts).  In the
        // pre-HF16 code below it only had to satisfy >= 25% even if the reserved operator stake was
        // higher.
    } else  // Pre-HF16
    {
        const uint64_t min_transfer =
                get_min_node_contribution(hf_version, staking_requirement, 0, 0);
        if (stake.transferred < min_transfer) {
            log::info(
                    logcat,
                    "Register TX: Contribution transferred: {} didn't meet the minimum transfer "
                    "requirement: {} on height: {} for tx: {}",
                    stake.transferred,
                    min_transfer,
                    block_height,
                    cryptonote::get_transaction_hash(tx));
            return false;
        }

        size_t total_num_of_addr = reg.reserved.size();
        if (std::find_if(reg.reserved.begin(), reg.reserved.end(), [&](auto& addr_amt) {
                return addr_amt.first == stake.address;
            }) == reg.reserved.end())
            total_num_of_addr++;

        // Don't need this check for HF16+ because the number of reserved spots is already checked
        // in the registration details, and we disallow a non-operator registration.
        if (total_num_of_addr > oxen::MAX_CONTRIBUTORS_V1) {
            log::info(
                    logcat,
                    "Register TX: Number of participants: {} exceeded the max number of "
                    "contributions: {} on height: {} for tx: {}",
                    total_num_of_addr,
                    oxen::MAX_CONTRIBUTORS_V1,
                    block_height,
                    cryptonote::get_transaction_hash(tx));
            return false;
        }
    }

    // don't actually process this contribution now, do it when we fall through later.

    key = reg.service_node_pubkey;

    info.recommission_credit = get_config(nettype).BLOCKS_IN(DECOMMISSION_INITIAL_CREDIT);
    info.staking_requirement = staking_requirement;
    info.operator_address = reg.reserved[0].first;

    if (reg.uses_portions)
        info.portions_for_operator = reg.fee;
    else
        info.portions_for_operator = mul128_div64(
                reg.fee, cryptonote::old::STAKING_PORTIONS, cryptonote::STAKING_FEE_BASIS);

    info.registration_height = block_height;
    info.registration_hf_version = hf_version;
    info.last_reward_block_height = block_height;
    info.last_reward_transaction_index = index;
    info.swarm_id = UNASSIGNED_SWARM_ID;
    info.last_ip_change_height = block_height;

    for (auto it = reg.reserved.begin(); it != reg.reserved.end(); ++it) {
        auto& [addr, amount] = *it;
        for (auto it2 = std::next(it); it2 != reg.reserved.end(); ++it2) {
            if (it2->first == addr) {
                log::info(
                        logcat,
                        "Invalid registration: duplicate reserved address in registration (tx {})",
                        cryptonote::get_transaction_hash(tx));
                return false;
            }
        }

        auto& contributor = info.contributors.emplace_back();
        if (reg.uses_portions)
            contributor.reserved = mul128_div64(
                    amount, info.staking_requirement, cryptonote::old::STAKING_PORTIONS);
        else
            contributor.reserved = amount;

        contributor.address = addr;
        info.total_reserved += contributor.reserved;
    }

    // In HF16 we require that the amount staked in the registration tx be at least the amount
    // reserved for the operator.  Before HF16 it only had to be >= 25%, even if the operator
    // reserved amount was higher (though wallets would never actually do this).
    if (hf_version >= hf::hf16_pulse && stake.transferred < info.contributors[0].reserved) {
        log::info(logcat, "Register TX rejected: TX does not have sufficient operator stake");
        return false;
    }

    return true;
}

static std::pair<crypto::public_key, std::shared_ptr<service_node_info>>
validate_ethereum_registration(
        const registration_details& reg,
        cryptonote::network_type nettype,
        hf hf_version,
        uint64_t block_height,
        uint32_t index,
        uint64_t staking_requirement) {
    ZoneScoped;
    validate_registration(
            hf_version, nettype, staking_requirement, 0 /*block_timestamp not used in HF19+*/, reg);
    validate_registration_signature(reg);

    auto result = std::make_pair(reg.service_node_pubkey, std::make_shared<service_node_info>());
    auto& info = *result.second;
    info.recommission_credit = get_config(nettype).BLOCKS_IN(DECOMMISSION_INITIAL_CREDIT);
    info.staking_requirement = staking_requirement;
    info.operator_ethereum_address = reg.eth_contributions[0].address;
    info.bls_public_key = reg.bls_pubkey;
    info.bls381_public_key = reg.bls381_pubkey;
    assert(!reg.uses_portions);
    info.portions_for_operator =
            mul128_div64(reg.fee, cryptonote::old::STAKING_PORTIONS, cryptonote::STAKING_FEE_BASIS);
    info.registration_height = block_height;
    info.registration_hf_version = hf_version;
    info.active_since_height = block_height;
    info.last_reward_block_height = block_height;
    info.last_reward_transaction_index = index;
    info.swarm_id = UNASSIGNED_SWARM_ID;
    info.last_ip_change_height = block_height;

    for (auto it = reg.eth_contributions.begin(); it != reg.eth_contributions.end(); ++it) {
        for (auto it2 = std::next(it); it2 != reg.eth_contributions.end(); ++it2)
            if (it2->address == it->address)
                throw std::runtime_error(
                        "Invalid registration: Duplicate reserved address in registration for "
                        "SN {}:\n{}"_format(
                                reg.service_node_pubkey, log_registration_details(nettype, reg)));

        auto& contributor = info.contributors.emplace_back();
        contributor.reserved = it->amount;
        contributor.amount = it->amount;

        contributor.ethereum_address = it->address;
        contributor.ethereum_beneficiary = it->beneficiary;

        info.total_reserved += contributor.reserved;
        info.total_contributed += contributor.reserved;
    }

    return result;
}

bool service_node_list::state_t::process_registration_tx(
        cryptonote::network_type nettype,
        const cryptonote::block& block,
        const cryptonote::transaction& tx,
        uint32_t index,
        const service_node_keys* my_keys) {
    ZoneScoped;
    const auto hf_version = block.major_version;
    uint64_t const block_timestamp = block.timestamp;
    uint64_t const block_height = block.get_height();

    crypto::public_key key;
    auto info_ptr = std::make_shared<service_node_info>();
    service_node_info& info = *info_ptr;

    if (!is_registration_tx(
                nettype,
                hf_version,
                tx,
                block_timestamp,
                block_height,
                index,
                get_staking_requirement(nettype),
                key,
                info))
        return false;

    if (hf_version >= hf::hf11_infinite_staking) {
        // NOTE(oxen): Grace period is not used anymore with infinite staking. So, if someone
        // somehow reregisters, we just ignore it
        const auto iter = service_nodes_infos.find(key);
        if (iter != service_nodes_infos.end())
            return false;

        // Explicitly reset any stored proof to 0, and store it just in case this is a
        // re-registration: we want to wipe out any data from the previous registration.
        if (sn_list && !sn_list->m_rescanning) {
            auto& proof = sn_list->proofs[key];
            proof = {};
            proof.store(key, sn_list->blockchain);
        }

        if (my_keys && my_keys->pub == key)
            log::info(
                    globallogcat,
                    fg(fmt::terminal_color::green) | fmt::emphasis::bold,
                    "Service node registered (yours): {} on height: {}",
                    key,
                    block_height);
        else
            log::info(logcat, "New service node registered: {} on height: {}", key, block_height);
    } else {
        // NOTE: A node doesn't expire until registration_height + lock blocks excess now which acts
        // as the grace period So it is possible to find the node still in our list.
        bool registered_during_grace_period = false;
        const auto iter = service_nodes_infos.find(key);
        if (iter != service_nodes_infos.end()) {
            if (hf_version >= hf::hf10_bulletproofs) {
                service_node_info const& old_info = *iter->second;
                uint64_t expiry_height =
                        old_info.registration_height + staking_num_lock_blocks(nettype);
                if (block_height < expiry_height)
                    return false;

                // NOTE: Node preserves its position in list if it reregisters during grace period.
                registered_during_grace_period = true;
                info.last_reward_block_height = old_info.last_reward_block_height;
                info.last_reward_transaction_index = old_info.last_reward_transaction_index;
            } else {
                return false;
            }
        }

        if (my_keys && my_keys->pub == key) {
            log::info(
                    globallogcat,
                    fg(fmt::terminal_color::green) | fmt::emphasis::bold,
                    "Service node {}registered (yours): {} at block height: {}",
                    registered_during_grace_period ? "re-" : "",
                    key,
                    block_height);
        } else {
            log::info(
                    logcat,
                    "New service node registered: {} at block height: {}",
                    key,
                    block_height);
        }
    }

    insert_info(key, std::move(info_ptr));
    return true;
}

// Helper primarily used for log messages to extract info about an incoming, unconfirmed eth state
// change
enum struct EmitTextDescription {
    No,
    Yes,
};

static std::tuple<crypto::public_key, std::string, uint64_t> eth_tx_info(
        hf hf_version,
        const service_node_list& snl,
        const cryptonote::transaction& tx,
        EmitTextDescription emit_text) {
    ZoneScoped;
    auto result = std::make_tuple(crypto::null<crypto::public_key>, "unknown"s, uint64_t{0});
    auto& [pk, type, val] = result;

    fmt::memory_buffer desc_buf;
    if (tx.type == cryptonote::txtype::ethereum_new_service_node_v2) {
        std::optional<registration_details> reg = eth_reg_v2_tx_extract_fields(hf_version, tx);
        if (reg)
            pk = reg->service_node_pubkey;

        if (emit_text == EmitTextDescription::Yes) {
            fmt::format_to(std::back_inserter(desc_buf), "registration");
            if (reg) {
                fmt::format_to(
                        std::back_inserter(desc_buf), " (key: {}, bls: {})", pk, reg->bls_pubkey);
                for (size_t index = 0; index < reg->eth_contributions.size(); index++) {
                    const auto& item = reg->eth_contributions[index];
                    fmt::format_to(
                            std::back_inserter(desc_buf),
                            "\n  {:02d} {}: {}",
                            index,
                            item.address,
                            cryptonote::print_money(item.amount));
                }
            }
        }
    } else if (tx.type == cryptonote::txtype::ethereum_service_node_exit_request) {
        eth::event::ServiceNodeExitRequest event;
        bool exists = cryptonote::get_field_from_tx_extra(tx.extra, event);
        if (exists)
            pk = snl.find_public_key(event.bls_pubkey);

        if (emit_text == EmitTextDescription::Yes) {
            fmt::format_to(std::back_inserter(desc_buf), "unlock");
            if (exists) {
                fmt::format_to(std::back_inserter(desc_buf), " (bls: {}", event.bls_pubkey);
                if (pk)
                    fmt::format_to(std::back_inserter(desc_buf), ", key: {}", pk);
                fmt::format_to(std::back_inserter(desc_buf), ")", pk);
            }
        }
    } else if (tx.type == cryptonote::txtype::ethereum_service_node_exit) {
        eth::event::ServiceNodeExit exit;
        eth::address op = {};
        bool exists = cryptonote::get_field_from_tx_extra(tx.extra, exit);
        if (exists) {
            if (pk = snl.find_public_key(exit.bls_pubkey); pk) {
                snl.if_recently_removed_node(pk, [&](const auto& node) {
                    if (node.info.contributors.size())
                        op = node.info.contributors.front().ethereum_address;
                });
            }
        }

        if (emit_text == EmitTextDescription::Yes) {
            fmt::format_to(std::back_inserter(desc_buf), "exit");
            if (exists) {
                fmt::format_to(
                        std::back_inserter(desc_buf),
                        " (op: {}; key: {}; returned: {})",
                        op,
                        pk,
                        exit.returned_amount);
                snl.if_recently_removed_node(pk, [&](const auto& node) {
                    for (size_t index = 0; index < node.info.contributors.size(); index++) {
                        const auto& item = node.info.contributors[index];
                        fmt::format_to(
                                std::back_inserter(desc_buf),
                                "\n  {:02d} {}: {}",
                                index,
                                item.ethereum_address,
                                cryptonote::print_money(item.amount));
                    }
                });
            }
        }
    } else if (tx.type == cryptonote::txtype::ethereum_staking_requirement_updated) {
        eth::event::StakingRequirementUpdated req;
        if (cryptonote::get_field_from_tx_extra(tx.extra, req))
            val = req.staking_requirement;
        if (emit_text == EmitTextDescription::Yes)
            fmt::format_to(std::back_inserter(desc_buf), "staking requirement");
    } else if (tx.type == cryptonote::txtype::ethereum_purge_missing_service_node) {
        eth::event::ServiceNodePurge event;
        bool exists = cryptonote::get_field_from_tx_extra(tx.extra, event);
        if (exists)
            pk = snl.find_public_key(event.bls_pubkey);

        if (emit_text == EmitTextDescription::Yes) {
            fmt::format_to(std::back_inserter(desc_buf), "sn purge");
            if (exists) {
                fmt::format_to(std::back_inserter(desc_buf), " (bls: {}", event.bls_pubkey);
                if (pk)
                    fmt::format_to(std::back_inserter(desc_buf), ", key: {}", pk);
            }
            fmt::format_to(std::back_inserter(desc_buf), ")");

            snl.if_service_node(pk, [&](const service_node_info& info) {
                for (size_t index = 0; index < info.contributors.size(); index++) {
                    const auto& item = info.contributors[index];
                    fmt::format_to(
                            std::back_inserter(desc_buf),
                            "\n  {:02d} {}: {}",
                            index,
                            item.ethereum_address,
                            cryptonote::print_money(item.amount));
                }
            });
        }
    } else {
        // The events of the rewards contract's switch to BLS12-381 keys, and those that follow it,
        // name the node by its pubkey and describe themselves.
        std::visit(
                [&]<typename Event>(const Event& e) {
                    if constexpr (!std::is_same_v<Event, std::monostate>) {
                        if constexpr (requires { e.sn_pubkey; })
                            pk = e.sn_pubkey;
                        if constexpr (std::is_same_v<
                                              Event,
                                              eth::event::StakingRequirementUpdatedV2>)
                            val = e.staking_requirement;
                        if (emit_text == EmitTextDescription::Yes)
                            fmt::format_to(std::back_inserter(desc_buf), "{}", e);
                    }
                },
                eth::extract_event(tx));
    }

    if (emit_text == EmitTextDescription::Yes)
        type = fmt::to_string(desc_buf);
    return result;
}

void service_node_list::state_t::process_new_ethereum_tx(
        const cryptonote::block& block,
        const cryptonote::transaction& tx,
        const service_node_keys* my_keys) {
    ZoneScoped;
    const auto hf_version = block.major_version;
    uint64_t const block_height = block.get_height();
    auto tx_hash = get_transaction_hash(tx);
    if (!sn_list->blockchain.db().tx_exists(tx_hash))
        throw std::logic_error{
                "Internal error: incoming eth tx {} not found in blockchain db"_format(tx_hash)};

    EmitTextDescription emit_text = oxen::log::get_level(logcat) <= oxen::log::Level::info
                                          ? EmitTextDescription::Yes
                                          : EmitTextDescription::No;
    auto [snpk, type, val] = eth_tx_info(hf_version, *sn_list, tx, emit_text);
    if (my_keys && my_keys->pub == snpk)
        log::info(
                globallogcat,
                fg(fmt::terminal_color::green),
                "New service node tx ({}) from ethereum: {} (THIS NODE) @ height: {}"
                "; awaiting confirmations; {}",
                cryptonote::get_transaction_hash(tx),
                snpk,
                block_height,
                type);
    else if (
            tx.type == cryptonote::txtype::ethereum_staking_requirement_updated ||
            tx.type == cryptonote::txtype::ethereum_staking_requirement_updated_v2)
        log::info(
                globallogcat,
                "Service node staking requirement tx ({}) from ethereum changing to {} SESH"
                " @ height: {}; awaiting confirmations",
                cryptonote::get_transaction_hash(tx),
                cryptonote::print_money(val),
                block_height);
    else
        log::info(
                logcat,
                "New tx ({}) from ethereum{} @ height: {}"
                "; awaiting confirmations; {}",
                cryptonote::get_transaction_hash(tx),
                snpk ? ": {}"_format(snpk) : "",
                block_height,
                type);

    if (auto [it, ins] = unconfirmed_l2_txes.emplace(
                std::piecewise_construct,
                std::forward_as_tuple(tx_hash),
                std::forward_as_tuple(block_height, block.pulse));
        !ins)
        throw std::logic_error{"Internal error: incoming eth tx was processed multiple times!"};
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::NewServiceNodeV2& new_sn, const confirm_metadata& confirm) {
    ZoneScoped;
    if (bls381_active) {
        log::warning(
                logcat,
                "BN254 service node registration from ethereum for {} ignored: the rewards "
                "contract has switched to BLS12-381 keys, and the node would have none",
                new_sn.sn_pubkey);
        return {};
    }
    if (std::any_of(service_nodes_infos.begin(), service_nodes_infos.end(), [&](const auto& p) {
            return p.second->bls_public_key == new_sn.bls_pubkey;
        })) {
        log::warning(
                logcat,
                "Duplicate BLS pubkey ({}) in confirmed service node registration for {}; "
                "registration ignored",
                new_sn.bls_pubkey,
                new_sn.sn_pubkey);
        return {};
    }
    return confirm_registration(eth_reg_v2_details(confirm.hf_version, new_sn), confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::NewServiceNodeV3& new_sn, const confirm_metadata& confirm) {
    ZoneScoped;
    if (!bls381_active) {
        log::warning(
                logcat,
                "BLS12-381 service node registration from ethereum for {} ignored: the switch of "
                "the rewards contract to BLS12-381 keys has not been confirmed",
                new_sn.sn_pubkey);
        return {};
    }
    if (std::any_of(service_nodes_infos.begin(), service_nodes_infos.end(), [&](const auto& p) {
            return p.second->bls381_public_key == new_sn.bls381_pubkey;
        })) {
        log::warning(
                logcat,
                "Duplicate BLS12-381 pubkey ({}) in confirmed service node registration for {}; "
                "registration ignored",
                new_sn.bls381_pubkey,
                new_sn.sn_pubkey);
        return {};
    }
    return confirm_registration(eth_reg_v3_details(confirm.hf_version, new_sn), confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::confirm_registration(
        const registration_details& reg, const confirm_metadata& confirm) {
    confirm_result result = {};
    if (service_nodes_infos.count(reg.service_node_pubkey)) {
        log::warning(
                logcat,
                "Duplicate service node registration from ethereum for {} ignored",
                reg.service_node_pubkey);
        return result;
    }

    try {
        auto [key, service_node_info] = validate_ethereum_registration(
                reg,
                confirm.nettype,
                confirm.hf_version,
                confirm.confirmed_height,
                confirm.vote_index,
                get_staking_requirement(confirm.nettype));
        if (sn_list && !sn_list->m_rescanning) {
            auto& proof = sn_list->proofs[key];
            proof = {};
            proof.store(key, sn_list->blockchain);
        }
        if (confirm.my_keys && confirm.my_keys->pub == key)
            log::info(
                    globallogcat,
                    fg(fmt::terminal_color::green),
                    "Confirmed service node registration from ethereum: {} (THIS NODE) @ height: "
                    "{}",
                    key,
                    confirm.confirmed_height);
        else
            log::info(
                    logcat,
                    "Confirmed service node registration from ethereum: {} on height: {}",
                    key,
                    confirm.confirmed_height);
        if (confirm.my_keys && confirm.my_keys->pub == key)
            log_own_bls381_key_mismatch(confirm.my_keys, service_node_info->bls381_public_key);
        insert_info(key, std::move(service_node_info));
        result.success = true;
        result.need_swarm_update = true;
    } catch (const std::exception& e) {
        log::error(logcat, "Failed to register node from ethereum transaction: {}", e.what());
    }
    return result;
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::ServiceNodeExitRequest& remreq, const confirm_metadata& confirm) {
    ZoneScoped;
    crypto::public_key snode_pk = find_public_key(remreq.bls_pubkey);
    if (!snode_pk) {
        log::info(
                logcat,
                "Ignoring L2 exit request for unregistered BLS pubkey {} @ {}[{}]",
                remreq.bls_pubkey,
                confirm.confirmed_height,
                confirm.vote_index);
        return {};
    }
    return confirm_exit_request(snode_pk, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::ServiceNodeExitRequestV2& remreq, const confirm_metadata& confirm) {
    ZoneScoped;
    return confirm_exit_request(remreq.sn_pubkey, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::confirm_exit_request(
        const crypto::public_key& snode_pk, const confirm_metadata& confirm) {
    confirm_result result = {};
    auto it = service_nodes_infos.find(snode_pk);
    if (it == service_nodes_infos.end()) {
        log::info(
                logcat,
                "Ignoring L2 exit request for {} @ {}[{}]: it is not a registered service node",
                snode_pk,
                confirm.confirmed_height,
                confirm.vote_index);
        return result;
    }

    const auto& node_info = *it->second;
    if (node_info.requested_unlock_height) {
        log::info(
                logcat,
                "Duplicate unlock L2 event @ {}[{}]: Node {} is already unlocking at height {}",
                confirm.confirmed_height,
                confirm.vote_index,
                snode_pk,
                node_info.requested_unlock_height);
        return result;
    }

    auto& netconf = get_config(confirm.nettype);
    const uint64_t unlock_height = height + netconf.BLOCKS_IN(netconf.UNLOCK_DURATION);
    if (confirm.my_keys && confirm.my_keys->pub == snode_pk)
        log::info(
                globallogcat,
                fg(fmt::terminal_color::yellow),
                "Service node exit initiated for {} (THIS NODE) @ {}[{}]; exit height: {}",
                snode_pk,
                confirm.confirmed_height,
                confirm.vote_index,
                unlock_height);
    else
        log::info(
                logcat,
                "Service node exit initiated for {} @ {}[{}]; exit height: {}",
                snode_pk,
                confirm.confirmed_height,
                confirm.vote_index,
                unlock_height);

    duplicate_info(it->second).requested_unlock_height = unlock_height;
    result.success = true;
    return result;  // NOTE: This doesn't affect swarms
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::ServiceNodeExit& exit, const confirm_metadata& confirm) {
    ZoneScoped;
    // NOTE: Retrieve node from the staging area
    auto node = recently_removed_nodes.end();
    if (exit.bls_pubkey)
        node = std::find_if(
                recently_removed_nodes.begin(),
                recently_removed_nodes.end(),
                [&exit](const auto& item) { return item.info.bls_public_key == exit.bls_pubkey; });

    if (node == recently_removed_nodes.end()) {
        log::warning(
                logcat,
                "ETH exit event for BLS pubkey {}: Node has already been removed or did not exist, "
                "skipping",
                exit.bls_pubkey);
        return {};
    } else if (oxen::log::get_level(logcat) <= oxen::log::Level::trace) {
        oxen::log::trace(
                logcat,
                "ETH exit event for BLS\nRecently Removed Entry\n{}\nExit\n{}",
                serialization::dump_json(*node, 2),
                serialization::dump_json(const_cast<eth::event::ServiceNodeExit&>(exit), 2));
    }
    return confirm_exit(node, exit.returned_amount, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::ServiceNodeExitV2& exit, const confirm_metadata& confirm) {
    ZoneScoped;
    auto node = std::find_if(
            recently_removed_nodes.begin(),
            recently_removed_nodes.end(),
            [&exit](const auto& item) { return item.service_node_pubkey == exit.sn_pubkey; });

    if (node == recently_removed_nodes.end()) {
        log::warning(
                logcat,
                "ETH exit event for {}: Node has already been removed or did not exist, skipping",
                exit.sn_pubkey);
        return {};
    } else if (oxen::log::get_level(logcat) <= oxen::log::Level::trace) {
        oxen::log::trace(
                logcat,
                "ETH exit event\nRecently Removed Entry\n{}\nExit\n{}",
                serialization::dump_json(*node, 2),
                serialization::dump_json(const_cast<eth::event::ServiceNodeExitV2&>(exit), 2));
    }
    return confirm_exit(node, exit.returned_amount, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::confirm_exit(
        std::vector<recently_removed_node>::iterator node,
        uint64_t requested_return,
        const confirm_metadata& confirm) {
    confirm_result result = {};

    // NOTE: Check that the amount to be refunded is well-formed
    if (requested_return > node->info.staking_requirement) {
        log::warning(
                logcat,
                "ETH exit event for SN {} is requesting to return more funds ({}) than it staked "
                "({}). Fixing up value",
                node->service_node_pubkey,
                requested_return,
                node->info.staking_requirement);
        // NOTE: Value is fixed up below in `returned_amount`
    }

    uint64_t const returned_amount = std::min(node->info.staking_requirement, requested_return);
    uint64_t const slash_amount = node->info.staking_requirement - returned_amount;

    // NOTE: Check if they're allowed to be slashed
    if (slash_amount > 0 && height < node->liquidation_height) {
        log::warning(
                logcat,
                "ETH exit event for SN {} has a slash amount ({}) for stake {} but the node cannot "
                "be liquidated at height {} (liquidation height {}), skipping",
                node->service_node_pubkey,
                slash_amount,
                node->info.staking_requirement,
                height,
                node->liquidation_height);
        return result;
    }

    // NOTE: Calculate how many blocks from now the funds are still to be locked for, if this node
    // did not leave voluntarily.
    uint64_t block_delay = 0;
    if (node->type != recently_removed_node::type_t::voluntary_exit) {
        // NOTE: Calculate the height at which funds are unlocked
        auto& netconf = get_config(confirm.nettype);
        uint64_t dereg_height = node->height;
        uint64_t dereg_penalty = netconf.BLOCKS_IN(netconf.DEREGISTRATION_LOCK_DURATION);
        uint64_t funds_unlocked_at_height = dereg_height + dereg_penalty;

        // NOTE: Calculate how long in blocks from now the funds still need to be locked
        if (height <= funds_unlocked_at_height)
            block_delay = funds_unlocked_at_height - height;
    }

    // NOTE: Enumerate the contributors to refund to
    for (size_t index = 0; index < node->info.contributors.size(); index++) {
        const auto& contributor = node->info.contributors[index];
        // TODO: Once merge code is in this can be re-evaluated. Right now in the localdev tests
        // we don't have migration code so we're putting in bad data into the DB. The DB checks if
        // the payment has an eth address defined, if it does it stores the delayed payment as an
        // eth address otherwise it uses the cryptonote address.
        //
        // This leads us to storing a cryptonote address in the delayed payments which causes the
        // network to stall as code tries to deserialise that address into an eth address and fails.
        if (contributor.ethereum_address) {
            auto& item = result.exit_stakes.emplace_back();
            item.sn = crypto::ed25519_public_key{node->service_node_pubkey};
            item.addr = contributor.ethereum_address;
            item.amount = cryptonote::reward_money::from_coin(contributor.amount);
            item.block_height = confirm.height;
            item.tx_index = confirm.tx_index;
            item.contributor_index = index;
        }
    }

    if (result.exit_stakes.empty()) {
        auto hf21_height = hard_fork_begins(confirm.nettype, hf::hf21_eth);
        if (!hf21_height || node->info.registration_height >= *hf21_height) {
            log::warning(
                    logcat,
                    "ETH exit event for SN {} has 0 contributors detected, null data encountered, "
                    "skipping",
                    node->service_node_pubkey);
            return result;
        } else {
            log::debug(
                    logcat,
                    "ETH exit event for SN {} has 0 contributors detected, but it's an HF21 "
                    "zombie so this is expected.",
                    node->service_node_pubkey);
        }
    } else {
        // NOTE: Apply the slash penalty to the operator
        if (slash_amount > result.exit_stakes[0].amount.to_coin()) {
            log::error(
                    logcat,
                    "ETH exit of SN {} rejected: returned amount {} is less than the operator "
                    "contribution {}, skipping",
                    node->service_node_pubkey,
                    slash_amount,
                    result.exit_stakes[0].amount);
            return {};
        }

        result.exit_stakes[0].liquidation = cryptonote::reward_money::from_coin(slash_amount);
        result.payout_height = height + std::max<uint64_t>(block_delay, 1);

        std::string exit_label = "";
        if (slash_amount)
            exit_label = "liquidation ({})"_format(
                    cryptonote::format_money(slash_amount, cryptonote::strip_zeros::no));
        else
            exit_label = "exit";

        if (confirm.my_keys && confirm.my_keys->pub == node->service_node_pubkey)
            log::info(
                    globallogcat,
                    fg(fmt::terminal_color::yellow),
                    "Service node exit confirmed for {} (THIS NODE) @ height {}; type: {}",
                    node->service_node_pubkey,
                    height,
                    exit_label);
        else
            log::debug(
                    logcat,
                    "Service node exit confirmed for {} @ height {}; type: {}",
                    node->service_node_pubkey,
                    height,
                    exit_label);
    }

    x25519_map.erase(snpk_to_xpk(node->service_node_pubkey));
    if (node->info.bls_public_key)
        bls_map.erase(node->info.bls_public_key);

    // NOTE: Remove the node from the staging area (successfully liquidated/exited)
    recently_removed_nodes.erase(node);

    // A exit event does not trigger a swarm update because the node is not in the SNL, it's in a
    // staging area where they're awaiting to get removed (e.g. at this point they've already exited
    // the list and the swarm has already reconfigured).
    result.success = true;
    return result;
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::StakingRequirementUpdated& req_change, const confirm_metadata& confirm) {
    ZoneScoped;
    return confirm_staking_requirement(req_change.staking_requirement, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::StakingRequirementUpdatedV2& req_change,
        const confirm_metadata& confirm) {
    ZoneScoped;
    return confirm_staking_requirement(req_change.staking_requirement, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::confirm_staking_requirement(
        uint64_t requirement, const confirm_metadata& confirm) {
    confirm_result result = {};
    auto old_staking_requirement = get_staking_requirement(confirm.nettype);
    staking_requirement = requirement;
    auto new_staking_requirement = get_staking_requirement(confirm.nettype);

    if (old_staking_requirement != new_staking_requirement) {
        log::info(
                globallogcat,
                fg(fmt::terminal_color::yellow),
                "Service node staking requirement changed from {} to {} @ height {}",
                cryptonote::print_money(old_staking_requirement),
                cryptonote::print_money(new_staking_requirement),
                height);
    } else {
        log::info(
                logcat,
                fg(fmt::terminal_color::yellow),
                "Confirmed a non-changing staking requirement transaction ({}) @ height {}",
                cryptonote::print_money(new_staking_requirement),
                height);
    }

    result.success = true;
    return result;  // This doesn't affect swarm composition
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::ServiceNodePurge& purge, const confirm_metadata& confirm) {
    ZoneScoped;
    auto pk = find_public_key(purge.bls_pubkey);
    if (!pk) {
        log::info(
                logcat,
                "Ignoring L2 SN purge for unregistered BLS pubkey {} @ {}[{}]",
                purge.bls_pubkey,
                confirm.confirmed_height,
                confirm.vote_index);
        return {};
    }
    return confirm_purge(pk, purge.l2_height, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::ServiceNodePurgeV2& purge, const confirm_metadata& confirm) {
    ZoneScoped;
    return confirm_purge(purge.sn_pubkey, purge.l2_height, confirm);
}

service_node_list::state_t::confirm_result service_node_list::state_t::confirm_purge(
        const crypto::public_key& pk, uint64_t l2_height, const confirm_metadata& confirm) {
    confirm_result result = {};
    auto it = service_nodes_infos.find(pk);
    if (it == service_nodes_infos.end()) {
        log::info(
                logcat,
                "Ignoring L2 SN purge for {} @ {}[{}]: it is not a registered service node",
                pk,
                confirm.confirmed_height,
                confirm.vote_index);
        return result;
    }

    bool is_me = confirm.my_keys && confirm.my_keys->pub == pk;
    if (is_me)
        log::warning(
                globallogcat,
                fg(fmt::terminal_color::red) | fmt::emphasis::bold,
                "Forced purge of service node (yours): {}: SN is missing from L2 reward contract @ "
                "{}[{}], L2 height {}",
                pk,
                confirm.confirmed_height,
                confirm.vote_index,
                l2_height);
    else
        log::info(
                logcat,
                "Forced purge of service node: {}: SN is missing from L2 reward contract @ {}[{}], "
                "L2 height {}",
                pk,
                confirm.confirmed_height,
                confirm.vote_index,
                l2_height);

    for (size_t contrib_index = 0; contrib_index < it->second->contributors.size();
         contrib_index++) {
        const auto& contributor = it->second->contributors[contrib_index];
        eth_stake& stake = result.exit_stakes.emplace_back();
        stake.sn = crypto::ed25519_public_key{it->first};
        stake.addr = contributor.ethereum_address;
        stake.amount = cryptonote::reward_money::from_coin(contributor.amount);
        stake.block_height = confirm.height;
        stake.tx_index = confirm.tx_index;
        stake.contributor_index = contrib_index;
    }
    erase_info(it, recently_removed_node::type_t::purged);

    result.success = true;
    result.need_swarm_update = true;  // NOTE: Removing a SN affects swarms
    return result;
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::BLS381PubkeysLoaded& loaded, const confirm_metadata& confirm) {
    ZoneScoped;
    size_t recorded = 0;
    for (const auto& [snpk, bls381_pubkey] : loaded.pubkeys) {
        if (auto it = service_nodes_infos.find(snpk); it != service_nodes_infos.end()) {
            duplicate_info(it->second).bls381_public_key = bls381_pubkey;
            recorded++;
            if (confirm.my_keys && confirm.my_keys->pub == snpk)
                log_own_bls381_key_mismatch(confirm.my_keys, bls381_pubkey);
        } else if (auto node = std::find_if(
                           recently_removed_nodes.begin(),
                           recently_removed_nodes.end(),
                           [&snpk](const auto& n) { return n.service_node_pubkey == snpk; });
                   node != recently_removed_nodes.end()) {
            node->info.bls381_public_key = bls381_pubkey;
            recorded++;
        } else {
            log::debug(
                    logcat,
                    "Ignoring the BLS12-381 pubkey loaded for {}: it is not a registered or "
                    "recently removed service node",
                    snpk);
        }
    }
    log::info(
            logcat,
            "Recorded {} of {} BLS12-381 pubkeys loaded into the rewards contract @ {}[{}]",
            recorded,
            loaded.pubkeys.size(),
            confirm.confirmed_height,
            confirm.vote_index);

    confirm_result result = {};
    result.success = true;
    return result;
}

service_node_list::state_t::confirm_result service_node_list::state_t::process_confirmed_event(
        const eth::event::BLS381Activated& activation, const confirm_metadata& confirm) {
    ZoneScoped;
    if (!all_registered_have_bls381_key())
        throw std::runtime_error{
                "Block {} is invalid: it confirms the switch of the rewards contract to BLS12-381 "
                "keys (from L2 height {}) while a registered service node has no BLS12-381 "
                "pubkey"_format(confirm.confirmed_height, activation.l2_height)};

    confirm_result result = {};
    result.success = true;
    if (bls381_active) {
        log::info(
                logcat,
                "Confirmed a repeated BLS12-381 activation (L2 height {}) @ {}[{}]; it was already "
                "active",
                activation.l2_height,
                confirm.confirmed_height,
                confirm.vote_index);
        return result;
    }

    bls381_active = true;
    log::info(
            globallogcat,
            fg(fmt::terminal_color::green) | fmt::emphasis::bold,
            "The rewards contract's switch to BLS12-381 keys was confirmed @ height {}, with {} "
            "nodes in the contract",
            confirm.confirmed_height,
            activation.total_nodes);
    return result;
}

bool service_node_list::state_t::all_registered_have_bls381_key() const {
    return std::all_of(service_nodes_infos.begin(), service_nodes_infos.end(), [](const auto& p) {
        return static_cast<bool>(p.second->bls381_public_key);
    });
}

bool service_node_list::state_t::process_contribution_tx(
        cryptonote::network_type nettype,
        const cryptonote::block& block,
        const cryptonote::transaction& tx,
        uint32_t index) {
    ZoneScoped;
    uint64_t const block_height = block.get_height();
    const auto hf_version = block.major_version;

    if (hf_version >= feature::ETH_BLS) {
        log::warning(
                logcat,
                "Invalid contribution ({} @ {}): OXEN contributions are no longer "
                "permitted in HF{}+",
                cryptonote::get_transaction_hash(tx),
                block_height,
                (int)feature::ETH_BLS);
        return false;
    }

    staking_components stake = {};
    if (!tx_get_staking_components_and_amounts(nettype, hf_version, tx, block_height, &stake)) {
        if (stake.service_node_pubkey)
            log::info(
                    logcat,
                    "TX: Could not decode contribution for service node: {} on height: {} for tx: "
                    "{}",
                    stake.service_node_pubkey,
                    block_height,
                    cryptonote::get_transaction_hash(tx));
        return false;
    }

    auto iter = service_nodes_infos.find(stake.service_node_pubkey);
    if (iter == service_nodes_infos.end()) {
        log::info(
                logcat,
                "TX: Contribution received for service node: {}, but could not be found in the "
                "service node list on height: {} for tx: {}\n This could mean that the service "
                "node was deregistered before the contribution was processed.",
                stake.service_node_pubkey,
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    const service_node_info& curinfo = *iter->second;
    if (curinfo.is_fully_funded()) {
        log::info(
                logcat,
                "TX: Service node: {} is already fully funded, but contribution received on "
                "height: {} for tx: {}",
                stake.service_node_pubkey,
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    if (!cryptonote::get_tx_secret_key_from_tx_extra(tx.extra, stake.tx_key)) {
        log::info(
                logcat,
                "TX: Failed to get tx secret key from contribution received on height: {} for tx: "
                "{}",
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    auto& contributors = curinfo.contributors;
    const size_t existing_contributions = curinfo.total_num_locked_contributions();
    size_t other_reservations = 0;  // Number of spots that must be left open, *not* counting this
                                    // contributor (if they have a reserved spot)
    bool new_contributor = true;
    size_t contributor_position = 0;
    uint64_t contr_unfilled_reserved = 0;
    for (size_t i = 0; i < contributors.size(); i++) {
        const auto& c = contributors[i];
        if (c.address == stake.address) {
            contributor_position = i;
            new_contributor = false;
            if (c.amount < c.reserved)
                contr_unfilled_reserved = c.reserved - c.amount;
        } else if (c.amount < c.reserved)
            other_reservations++;
    }

    if (hf_version >= hf::hf16_pulse && stake.locked_contributions.size() != 1) {
        // Nothing has ever created stake txes with multiple stake outputs, but we start enforcing
        // that in HF16.
        log::info(logcat, "Ignoring staking tx: multi-output stakes are not permitted as of HF16");
        return false;
    }

    // Check node contributor counts
    {
        bool too_many_contributions = false;
        if (hf_version >= hf::hf19_reward_batching)
            // As of HF19 we allow up to 10 stakes total
            too_many_contributions =
                    existing_contributions + other_reservations + 1 > oxen::MAX_CONTRIBUTORS_HF19;
        else if (hf_version >= hf::hf16_pulse)
            // Before HF16 we didn't properly take into account unfilled reservation spots
            too_many_contributions =
                    existing_contributions + other_reservations + 1 > oxen::MAX_CONTRIBUTORS_V1;
        else if (hf_version >= hf::hf11_infinite_staking)
            // As of HF11 we allow up to 4 stakes total (except for the loophole closed above)
            too_many_contributions = existing_contributions + stake.locked_contributions.size() >
                                     oxen::MAX_CONTRIBUTORS_V1;
        else
            // Before HF11 we allowed up to 4 contributors, but each can contribute multiple times
            too_many_contributions =
                    new_contributor && contributors.size() >= oxen::MAX_CONTRIBUTORS_V1;

        if (too_many_contributions) {
            log::info(
                    logcat,
                    "TX: Already hit the max number of contributions: {} for contributor: {} on "
                    "height: {} for tx: {}",
                    (hf_version >= hf::hf19_reward_batching ? oxen::MAX_CONTRIBUTORS_HF19
                                                            : oxen::MAX_CONTRIBUTORS_V1),
                    cryptonote::get_account_address_as_str(nettype, false, stake.address),
                    block_height,
                    cryptonote::get_transaction_hash(tx));
            return false;
        }
    }

    // Check that the contribution is large enough
    uint64_t min_contribution;
    if (!new_contributor &&
        hf_version < hf::hf11_infinite_staking) {  // Follow-up contributions from an existing
                                                   // contributor could be any size before HF11
        min_contribution = 1;
    } else if (hf_version < hf::hf16_pulse) {
        // The implementation before HF16 was a bit broken w.r.t. properly handling reserved amounts
        min_contribution = get_min_node_contribution(
                hf_version,
                curinfo.staking_requirement,
                curinfo.total_reserved,
                existing_contributions);
    } else  // HF16+:
    {
        if (contr_unfilled_reserved > 0)
            // We've got a reserved spot: require that it be filled in one go.  (Reservation
            // contribution rules are already enforced in the registration).
            min_contribution = contr_unfilled_reserved;
        else
            min_contribution = get_min_node_contribution(
                    hf_version,
                    curinfo.staking_requirement,
                    curinfo.total_reserved,
                    existing_contributions + other_reservations);
    }

    if (stake.transferred < min_contribution) {
        log::info(
                logcat,
                "TX: Amount {} did not meet min {} for service node: {} on height: {} for tx: {}",
                stake.transferred,
                min_contribution,
                stake.service_node_pubkey,
                block_height,
                cryptonote::get_transaction_hash(tx));
        return false;
    }

    // Check that the contribution isn't too large.  Subtract contr_unfilled_reserved because we
    // want to calculate this using only the total reserved amounts of *other* contributors but not
    // our own.
    if (auto max = get_max_node_contribution(
                hf_version,
                curinfo.staking_requirement,
                curinfo.total_reserved - contr_unfilled_reserved);
        stake.transferred > max) {
        log::info(
                logcat,
                "TX: Amount {} is too large (max {}).  This is probably a result of competing "
                "stakes.",
                stake.transferred,
                max);
        return false;
    }

    //
    // Successfully Validated
    //

    auto& info = duplicate_info(iter->second);
    if (new_contributor) {
        contributor_position = info.contributors.size();
        info.contributors.emplace_back().address = stake.address;
    }
    service_node_info::contributor_t& contributor = info.contributors[contributor_position];

    // In this action, we cannot
    // increase total_reserved so much that it is >= staking_requirement
    uint64_t can_increase_reserved_by = info.staking_requirement - info.total_reserved;
    uint64_t max_amount = contributor.reserved + can_increase_reserved_by;
    stake.transferred = std::min(max_amount - contributor.amount, stake.transferred);

    contributor.amount += stake.transferred;
    info.total_contributed += stake.transferred;

    if (contributor.amount > contributor.reserved) {
        info.total_reserved += contributor.amount - contributor.reserved;
        contributor.reserved = contributor.amount;
    }

    info.last_reward_block_height = block_height;
    info.last_reward_transaction_index = index;

    if (hf_version >= hf::hf11_infinite_staking)
        for (const auto& contribution : stake.locked_contributions)
            contributor.locked_contributions.push_back(contribution);

    log::info(
            logcat,
            "Contribution of {} received for service node {}",
            stake.transferred,
            stake.service_node_pubkey);
    if (info.is_fully_funded()) {
        info.active_since_height = block_height;
        return true;
    }
    return false;
}

static std::string dump_pulse_block_data(
        cryptonote::block const& block, service_nodes::quorum const* quorum) {
    std::bitset<8 * sizeof(block.pulse.validator_bitset)> const validator_bitset =
            block.pulse.validator_bitset;
    std::string s =
            "Block({}): {}\nLeader: {}\nRound: {:d}\nValidator Bitset: {}\nSignatures:"_format(
                    block.get_height(),
                    cryptonote::get_block_hash(block),
                    !quorum                   ? "(invalid quorum)"
                    : quorum->workers.empty() ? "(invalid leader)"
                                              : tools::hex_guts(quorum->workers[0]),
                    block.pulse.round,
                    validator_bitset.to_string());
    auto append = std::back_inserter(s);
    if (block.signatures.empty())
        fmt::format_to(append, " (none)");
    for (const auto& sig : block.signatures) {
        fmt::format_to(
                append,
                "\n  [{:d}] validator: {}",
                sig.voter_index,
                !quorum ? "(invalid quorum)"
                : sig.voter_index >= quorum->validators.size()
                        ? "(invalid quorum index)"
                        : "{}: {}"_format(quorum->validators[sig.voter_index], sig.signature));
    }
    return s;
}

static bool check_pulse_timestamps(cryptonote::network_type nettype, uint64_t height) {
    // TODO(doyle): Core tests don't generate proper timestamps for detecting
    // timeout yet. So we don't do a timeout check and assume all blocks
    // incoming from Pulse are valid if they have the correct signatures
    // (despite timestamp being potentially wrong).
    //
    // NOTE: In mocknet we submit blocks with a quorum that we own the keys to.
    // Since we might fork at a historical point in the chain, whilst we can
    // manufacture an acceptable timestamp in the past that is indicative of
    // the time the block was expected, this would mean that all subsequent
    // blocks would need to be generated to catch up the chain to a reasonable
    // timestamp.
    //
    // Instead of doing that, we just allow an arbitrary timestamp to be
    // committed.
    if (nettype == cryptonote::network_type::FAKECHAIN || mocknet_is_forking(height) ||
        mocknet_has_forked(height))
        return false;
    return true;
}

static bool verify_block_components(
        cryptonote::network_type nettype,
        cryptonote::block const& block,
        bool miner_block,
        bool alt_block,
        bool log_errors,
        pulse::timings& timings,
        size_t active_nodes,
        std::shared_ptr<const quorum> pulse_quorum,
        std::vector<std::shared_ptr<const quorum>>& alt_pulse_quorums,
        bool check_signatures) {
    ZoneScoped;
    std::string_view block_type = alt_block ? "alt block"sv : "block"sv;
    uint64_t height = block.get_height();
    crypto::hash hash = cryptonote::get_block_hash(block);

    if (miner_block) {

        if (block.has_pulse()) {
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Pulse {} received but only miner blocks are permitted\n{}",
                        block_type,
                        dump_pulse_block_data(block, pulse_quorum.get()));
            return false;
        }

        if (block.pulse.round != 0) {
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Miner {} given but unexpectedly set round {} on height {}",
                        block_type,
                        block.pulse.round,
                        height);
            return false;
        }

        if (block.pulse.validator_bitset != 0) {
            std::bitset<8 * sizeof(block.pulse.validator_bitset)> const bitset =
                    block.pulse.validator_bitset;
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Miner {} block given but unexpectedly set validator bitset {} on height "
                        "{}",
                        block_type,
                        bitset.to_string(),
                        height);
            return false;
        }

        if (block.signatures.size()) {
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Miner {} block given but unexpectedly has {} signatures on height {}",
                        block_type,
                        block.signatures.size(),
                        height);
            return false;
        }

        return true;
    } else {
        if (!block.has_pulse()) {
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Miner {} received but only pulse blocks are permitted\n{}",
                        block_type,
                        dump_pulse_block_data(block, pulse_quorum.get()));
            return false;
        }

        if (check_pulse_timestamps(nettype, block.get_height())) {
            auto round_timeout = get_config(nettype).PULSE_ROUND_TIMEOUT;
            auto round_begin_timestamp = timings.r0_timestamp + (block.pulse.round * round_timeout);
            auto round_end_timestamp = round_begin_timestamp + round_timeout;

            uint64_t begin_time = tools::to_seconds(round_begin_timestamp.time_since_epoch());
            uint64_t end_time = tools::to_seconds(round_end_timestamp.time_since_epoch());
            if (!(block.timestamp >= begin_time && block.timestamp <= end_time)) {
                std::string time = tools::get_human_readable_timestamp(block.timestamp);
                std::string begin = tools::get_human_readable_timestamp(begin_time);
                std::string end = tools::get_human_readable_timestamp(end_time);
                if (log_errors)
                    log::warning(
                            globallogcat,
                            "Pulse {} with round {} specifies timestamp {} is not within an "
                            "acceptable range of time [{}, {}]",
                            block_type,
                            +block.pulse.round,
                            time,
                            begin,
                            end);
                return false;
            }
        }

        if (block.nonce != 0) {
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Pulse {} specified a nonce when quorum block generation is available, "
                        "nonce: {}",
                        block_type,
                        block.nonce);
            return false;
        }

        bool quorum_verified = false;
        if (alt_block) {
            // NOTE: Check main pulse quorum. It might not necessarily exist because
            // the alt-block's chain could be in any arbitrary state.
            bool failed_quorum_verify = true;
            if (pulse_quorum) {
                log::info(
                        logcat,
                        "Verifying alt-block {}:{} against main chain quorum",
                        height,
                        hash);
                failed_quorum_verify = !service_nodes::verify_pulse_signatures(
                        *pulse_quorum,
                        block.major_version,
                        height,
                        hash,
                        block.signatures,
                        block,
                        active_nodes);
            }

            // NOTE: Check alt pulse quorums
            if (failed_quorum_verify) {
                log::info(
                        logcat,
                        "Verifying alt-block {}:{} against alt chain quorum(s)",
                        height,
                        hash);
                for (auto const& alt_quorum : alt_pulse_quorums) {
                    if (service_nodes::verify_pulse_signatures(
                                *alt_quorum,
                                block.major_version,
                                height,
                                hash,
                                block.signatures,
                                block,
                                active_nodes)) {
                        failed_quorum_verify = false;
                        break;
                    }
                }
            }

            quorum_verified = !failed_quorum_verify;
        } else {
            // NOTE: We only accept insufficient node for Pulse if we're on an alt
            // block (that chain would be in any arbitrary state, we could be
            // completely isolated from the correct network for example).
            bool insufficient_nodes_for_pulse = pulse_quorum == nullptr;
            if (insufficient_nodes_for_pulse) {
                if (log_errors)
                    log::warning(
                            globallogcat,
                            "Pulse {} specified but no quorum available {}",
                            block_type,
                            dump_pulse_block_data(block, pulse_quorum.get()));
                return false;
            }

            quorum_verified = service_nodes::verify_pulse_signatures(
                    *pulse_quorum,
                    block.major_version,
                    block.get_height(),
                    cryptonote::get_block_hash(block),
                    block.signatures,
                    block,
                    active_nodes,
                    check_signatures);
        }

        if (quorum_verified) {
            // NOTE: These invariants are already checked in verify_quorum_signatures
            if (alt_block)
                log::info(logcat, "Alt-block {}:{} verified successfully", height, hash);
#ifndef NDEBUG
            auto num_validators =
                    service_nodes::PULSE_QUORUM_NUM_VALIDATORS(block.major_version, active_nodes);
            auto num_sigs = service_nodes::PULSE_BLOCK_REQUIRED_SIGNATURES(
                    block.major_version, num_validators);
#endif
            assert(block.pulse.validator_bitset != 0);
            assert(block.pulse.validator_bitset < (1 << num_validators));
            assert(block.signatures.size() == num_sigs);
        } else {
            if (log_errors)
                log::warning(
                        globallogcat,
                        "Pulse {} failed quorum verification\n{}",
                        block_type,
                        dump_pulse_block_data(block, pulse_quorum.get()));
        }

        return quorum_verified;
    }
}

static bool find_block_in_db(
        cryptonote::BlockchainDB const& db, crypto::hash const& hash, cryptonote::block& block) {
    try {
        block = db.get_block(hash);
    } catch (std::exception const& e) {
        // ignore not found block, try alt db
        log::info(logcat, "Block {} not found in main DB, searching alt DB", hash);
        cryptonote::alt_block_data_t alt_data;
        std::string blob;
        if (!db.get_alt_block(hash, &alt_data, &blob, nullptr)) {
            log::error(logcat, "Failed to find block {}", hash);
            return false;
        }

        if (!cryptonote::parse_and_validate_block_from_blob(blob, block, nullptr)) {
            log::error(logcat, "Failed to parse alt block blob at {}:{}", alt_data.height, hash);
            return false;
        }
    }

    return true;
}

void service_node_list::verify_block(
        const cryptonote::block& block,
        bool alt_block,
        cryptonote::checkpoint_t const* checkpoint,
        size_t active_node_count,
        bool hash_listed) const {
    ZoneScoped;
    if (block.major_version < hf::hf9_service_nodes)
        return;

    std::string_view block_type = alt_block ? "alt block"sv : "block"sv;

    if (hash_listed && block.has_pulse())
        log::debug(
                logcat,
                "Block {} is in the compiled-in block hash list: not checking its pulse signatures",
                block.get_height());

    //
    // NOTE: Verify the checkpoint given on this height that locks in a block in the past.
    //
    if (block.major_version >= hf::hf13_enforce_checkpoints && checkpoint) {
        std::vector<std::shared_ptr<const service_nodes::quorum>> alt_quorums;
        std::shared_ptr<const quorum> quorum = get_quorum(
                quorum_type::checkpointing,
                checkpoint->height,
                false,
                alt_block ? &alt_quorums : nullptr);

        if (!quorum) {
            fmt::memory_buffer buffer;
            fmt::format_to(
                    std::back_inserter(buffer),
                    "Failed to get checkpoint quorum for {} {} (blk height: {}, quorum: "
                    "{}",
                    block_type,
                    cryptonote::get_block_hash(block),
                    offset_testing_quorum_height(quorum_type::checkpointing, checkpoint->height),
                    checkpoint->height);

            const auto archive_range =
                    blockchain.db().get_service_node_archive_range().value_or(std::pair{0, 0});
            uint64_t min_archive = archive_range.first;
            uint64_t max_archive = archive_range.second;

            uint64_t min_history = m_transient->state_history.size()
                                         ? m_transient->state_history.begin()->height
                                         : 0;
            uint64_t max_history = m_transient->state_history.size()
                                         ? m_transient->state_history.rbegin()->height
                                         : 0;

            fmt::format_to(
                    std::back_inserter(buffer),
                    ", history: [{}, {}], archive: [{}, {}])",
                    min_history,
                    max_history,
                    min_archive,
                    max_archive);

            throw std::runtime_error{fmt::to_string(buffer)};
        }

        bool failed_checkpoint_verify =
                !service_nodes::verify_checkpoint(block.major_version, *checkpoint, *quorum);
        if (alt_block && failed_checkpoint_verify) {
            for (std::shared_ptr<const service_nodes::quorum> alt_quorum : alt_quorums) {
                if (service_nodes::verify_checkpoint(
                            block.major_version, *checkpoint, *alt_quorum)) {
                    failed_checkpoint_verify = false;
                    break;
                }
            }
        }

        if (failed_checkpoint_verify)
            throw std::runtime_error{"Service node checkpoint failed verification for {} {}"_format(
                    block_type, cryptonote::get_block_hash(block))};
    }

    //
    // NOTE: Get Pulse Block Timing Information
    //
    pulse::timings timings = {};
    uint64_t height = block.get_height();
    if (block.major_version >= hf::hf16_pulse) {
        ZoneScopedN("Get pulse block timing info");
        uint64_t prev_timestamp = 0;
        if (alt_block) {
            cryptonote::block prev_block;
            if (!find_block_in_db(blockchain.db(), block.prev_id, prev_block))
                throw std::runtime_error{
                        "Alt block {} references previous block {} not available in DB."_format(
                                cryptonote::get_block_hash(block), block.prev_id)};

            prev_timestamp = prev_block.timestamp;
        } else {
            uint64_t prev_height = height - 1;
            prev_timestamp = blockchain.db().get_block_timestamp(prev_height);
        }

        if (auto t = pulse::get_round_timings(blockchain, height, prev_timestamp))
            timings = std::move(*t);
        else
            throw std::runtime_error{
                    "Failed to query the block data for Pulse timings to validate incoming {} at height {}"_format(
                            block_type, height)};
    }

    //
    // NOTE: Load Pulse Quorums
    //
    std::shared_ptr<const quorum> pulse_quorum;
    std::vector<std::shared_ptr<const quorum>> alt_pulse_quorums;
    bool pulse_hf = block.major_version >= hf::hf16_pulse;

    if (pulse_hf) {
        pulse_quorum = get_quorum(
                quorum_type::pulse,
                height,
                false /*include historical quorums*/,
                alt_block ? &alt_pulse_quorums : nullptr);
    }

    if (check_pulse_timestamps(blockchain.nettype(), block.get_height())) {
        if (pulse::time_point(std::chrono::seconds(block.timestamp)) >=
            timings.miner_fallback_timestamp)
            pulse_quorum = nullptr;
    }

    //
    // NOTE: Verify Block
    //
    bool result = false;
    if (alt_block) {
        // NOTE: Verify as a pulse block first if possible, then as a miner block.
        // This alt block could belong to a chain that is in an arbitrary state.
        if (pulse_hf)
            result = verify_block_components(
                    blockchain.nettype(),
                    block,
                    false /*miner_block*/,
                    true /*alt_block*/,
                    false /*log_errors*/,
                    timings,
                    active_node_count,
                    pulse_quorum,
                    alt_pulse_quorums,
                    true /*check_signatures*/);

        if (!result)
            result = verify_block_components(
                    blockchain.nettype(),
                    block,
                    true /*miner_block*/,
                    true /*alt_block*/,
                    false /*log_errors*/,
                    timings,
                    active_node_count,
                    pulse_quorum,
                    alt_pulse_quorums,
                    true /*check_signatures*/);
    } else {
        // NOTE: No pulse quorums are generated when the network has insufficient nodes to generate
        // quorums
        //       Or, block specifies time after all the rounds have timed out
        bool miner_block = !pulse_hf || !pulse_quorum;

        result = verify_block_components(
                blockchain.nettype(),
                block,
                miner_block,
                false /*alt_block*/,
                true /*log_errors*/,
                timings,
                active_node_count,
                pulse_quorum,
                alt_pulse_quorums,
                !hash_listed);
    }

    if (!result)
        throw std::runtime_error{
                "Failed to verify block components for incoming {} at height {}"_format(
                        block_type, height)};
}

void service_node_list::block_add(
        const cryptonote::block& block,
        const std::vector<cryptonote::transaction>& txs,
        cryptonote::checkpoint_t const* checkpoint,
        const std::optional<rescan_context>& rescan,
        bool hash_listed) {
    ZoneScoped;
    block_add_result result = {};

    if (auto* sql_db = blockchain.maybe_rewards_db())
        sql_db->discard_pending();

    if (block.major_version < hf::hf9_service_nodes) {
        m_state.height = block.get_height();
    } else {
        // NOTE: Verify that the heights are currently consistent between the SNL and SQL DB
        if (m_state.height != blockchain.rewards_db().height) {
            throw std::runtime_error(
                    "SNL out of sync with SQL DB, block cannot be added to SQL (SNL height @ {}; "
                    "SQL @ "
                    "{})"_format(m_state.height, blockchain.rewards_db().height));
        }

        std::lock_guard lock(m_sn_mutex);
        auto active_sn_count = active_service_nodes_count();
        result = process_block(block, txs);
        if (!rescan || !rescan->skip_verify)
            verify_block(block, false /*alt_block*/, checkpoint, active_sn_count, hash_listed);
        if (block.has_pulse()) {
            // NOTE: Only record participation if its a block we recently received.
            // Otherwise processing blocks in retrospect/re-loading on restart seeds
            // in old-data.
            uint64_t const block_height = block.get_height();
            bool newest_block = blockchain.get_current_blockchain_height() == (block_height + 1);
            auto now = pulse::clock::now().time_since_epoch();
            const auto target_block_time = get_config(blockchain.nettype()).TARGET_BLOCK_TIME;
            auto earliest_time = std::chrono::seconds(block.timestamp) - target_block_time;
            auto latest_time = std::chrono::seconds(block.timestamp) + target_block_time;
            const size_t num_validators =
                    PULSE_QUORUM_NUM_VALIDATORS(block.major_version, active_sn_count);

            if (newest_block && (now >= earliest_time && now <= latest_time)) {
                std::shared_ptr<const quorum> quorum =
                        get_quorum(quorum_type::pulse, block_height, false, nullptr);
                if (!quorum)
                    throw std::runtime_error{"Unexpected Pulse error: quorum was not generated"};
                if (quorum->validators.empty())
                    throw std::runtime_error{"Unexpected Pulse error: quorum was empty"};
                for (size_t validator_index = 0; validator_index < num_validators;
                     validator_index++) {
                    pulse::bitset_t bit = 1 << validator_index;
                    bool participated = block.pulse.validator_bitset & bit;
                    record_pulse_participation(
                            quorum->validators[validator_index],
                            block_height,
                            block.pulse.round,
                            participated);
                }
            }
        }
    }

    // NOTE: Add block to SQL in lock-step with SNL
    if (auto* sql_db = blockchain.maybe_rewards_db())
        sql_db->add_block(block, m_state, result, rescan, blockchain.rewards_write_tx());

    if (mocknet_is_forking(m_state.height)) {
        mocknet_inject_nodes(
                static_cast<uint8_t>(blockchain.nettype()),
                &m_state,
                static_cast<uint8_t>(block.major_version));
    }

    if (block.major_version >= hf::hf9_service_nodes && states_in_db() &&
        m_state.height % STATE_SNAPSHOT_INTERVAL == 0)
        store_state_snapshot();
}

static boost::random::mt19937_64 quorum_rng(
        hf hf_version, crypto::hash const& hash, quorum_type type) {
    ZoneScoped;
    boost::random::mt19937_64 result;
    if (hf_version >= hf::hf16_pulse) {
        std::array<uint32_t, (sizeof(hash) / sizeof(uint32_t)) + 1> src = {
                static_cast<uint32_t>(type)};
        std::memcpy(&src[1], &hash, sizeof(hash));
        for (uint32_t& val : src)
            oxenc::little_to_host_inplace(val);
        boost::random::seed_seq sequence(src.begin(), src.end());
        result.seed(sequence);
    } else {
        uint64_t seed = 0;
        std::memcpy(&seed, hash.data(), sizeof(seed));
        oxenc::little_to_host_inplace(seed);
        seed += static_cast<uint64_t>(type);
        result.seed(seed);
    }

    return result;
}

static std::vector<size_t> generate_shuffled_service_node_index_list(
        hf hf_version,
        size_t list_size,
        crypto::hash const& block_hash,
        quorum_type type,
        size_t sublist_size = 0,
        size_t sublist_up_to = 0) {
    ZoneScoped;
    std::vector<size_t> result(list_size);
    std::iota(result.begin(), result.end(), 0);
    auto rng = quorum_rng(hf_version, block_hash, type);

    //       Shuffle 2
    //       |=================================|
    //       |                                 |
    // Shuffle 1                               |
    // |==============|                        |
    // |     |        |                        |
    // |sublist_size  |                        |
    // |     |    sublist_up_to                |
    // 0     N        Y                        Z
    // [.......................................]

    // If we have a list [0,Z) but we need a shuffled sublist of the first N values that only
    // includes values from [0,Y) then we do this using two shuffles: first of the [0,Y) sublist,
    // then of the [N,Z) sublist (which is already partially shuffled, but that doesn't matter).  We
    // reuse the same seed for both partial shuffles, but again, that isn't an issue.
    if ((0 < sublist_size && sublist_size < list_size) &&
        (0 < sublist_up_to && sublist_up_to < list_size)) {
        assert(sublist_size <=
               sublist_up_to);  // Can't select N random items from M items when M < N
        auto rng_copy = rng;
        tools::shuffle_portable(result.begin(), result.begin() + sublist_up_to, rng);
        tools::shuffle_portable(result.begin() + sublist_size, result.end(), rng_copy);
    } else {
        tools::shuffle_portable(result.begin(), result.end(), rng);
    }
    return result;
}

template <typename It>
static std::vector<crypto::hash> make_pulse_entropy_from_blocks(
        It begin, It end, uint8_t pulse_round) {
    std::vector<crypto::hash> result;
    result.reserve(std::distance(begin, end));

    for (auto it = begin; it != end; it++) {
        cryptonote::block const& block = *it;
        crypto::hash hash = {};
        if (block.has_pulse()) {
            std::array<uint8_t, 1 + sizeof(block.pulse.random_value)> src = {pulse_round};
            std::copy(
                    std::begin(block.pulse.random_value.data),
                    std::end(block.pulse.random_value.data),
                    src.begin() + 1);
            crypto::cn_fast_hash(src.data(), src.size(), hash);
        } else {
            crypto::hash block_hash = cryptonote::get_block_hash(block);
            std::array<uint8_t, 1 + sizeof(hash)> src = {pulse_round};
            std::copy(std::begin(block_hash), std::end(block_hash), src.begin() + 1);
            crypto::cn_fast_hash(src.data(), src.size(), hash);
        }

        assert(hash);
        result.push_back(hash);
    }

    return result;
}

std::vector<crypto::hash> get_pulse_entropy_for_next_block(
        cryptonote::BlockchainDB const& db,
        cryptonote::hf hf,
        cryptonote::block const& top_block,
        uint8_t pulse_round,
        size_t active_snodes) {
    ZoneScoped;

    // PULSE_QUORUM_ENTROPY_MIN_LAG defines the most recent block we are willing to use for pulse
    // entropy.  From there, we walk backwards over the previous blocks to have N distinct entropy
    // values, where N is our pulse quorum size.
    //
    // (In previous releases with always-12 quorum size, the lag was defined by the *starting*
    // point, but at HF23 that changes so that our *last* entropy block remains the same, and we
    // just walk backwards more or less depending on our needed quorum size; and so HF22 and earlier
    // quorum entropy remains unchanged for the pre-HF23 12 member quorums).

    uint64_t const next_height = top_block.get_height() + 1;
    const uint64_t end_height = next_height - PULSE_QUORUM_ENTROPY_MIN_LAG;
    const auto quorum_size = PULSE_QUORUM_SIZE(hf, active_snodes);
    const uint64_t start_height = end_height - quorum_size + 1;
    if (start_height > next_height || start_height == 0) {
        // Overflow
        log::error(
                logcat,
                "Insufficient blocks for pulse at height {}: "
                "we need at least {} previous blocks for pulse entropy",
                next_height,
                quorum_size + PULSE_QUORUM_ENTROPY_MIN_LAG + 1);
        return {};
    }

    std::vector<cryptonote::block> blocks;
    blocks.reserve(quorum_size);

    // NOTE: Walk backwards from the given block by hash rather than retrieving by height because
    // this function needs to be able to work for altchain blocks as well as mainchain blocks.
    crypto::hash prev_hash = top_block.prev_id;
    for (uint64_t prev_height = next_height - 1; prev_height >= start_height; prev_height--) {
        cryptonote::block tmp_block;
        auto& block = prev_height <= end_height ? blocks.emplace_back() : tmp_block;
        if (!find_block_in_db(db, prev_hash, block)) {
            log::error(
                    logcat,
                    "Failed to get quorum entropy for Pulse, block at {}{}",
                    prev_height,
                    prev_hash);
            return {};
        }
        prev_hash = block.prev_id;
    }

    return make_pulse_entropy_from_blocks(blocks.rbegin(), blocks.rend(), pulse_round);
}

std::vector<crypto::hash> get_pulse_entropy_for_next_block(
        cryptonote::BlockchainDB const& db,
        cryptonote::hf hf,
        crypto::hash const& top_hash,
        uint8_t pulse_round,
        size_t active_nodes) {
    ZoneScoped;
    cryptonote::block top_block;
    if (!find_block_in_db(db, top_hash, top_block)) {
        log::error(
                logcat, "Failed to get quorum entropy for Pulse, next block parent {}", top_hash);
        return {};
    }

    return get_pulse_entropy_for_next_block(db, hf, top_block, pulse_round, active_nodes);
}

std::vector<crypto::hash> get_pulse_entropy_for_next_block(
        const cryptonote::Blockchain& bc, uint8_t pulse_round) {
    auto top = bc.db().get_top_block();
    return get_pulse_entropy_for_next_block(
            bc.db(),
            bc.get_network_version(top.get_height() + 1),
            top,
            pulse_round,
            bc.service_node_list.active_service_nodes_count());
}

static bool pulse_candidates_sorter(const pubkey_and_sninfo& a, const pubkey_and_sninfo& b) {
    if (a.second->pulse_sorter == b.second->pulse_sorter)
        return a.first < b.first;
    return a.second->pulse_sorter < b.second->pulse_sorter;
}

// Generate the pulse quorum directly from a list of pulse candidates. The list of pulse candidates
// for a block height is defined as the state of the SNL before the block is processed including:
//
//   - all active nodes
//   - excludes the block leader if the pulse round is > 0
static service_nodes::quorum generate_pulse_quorum_with_candidates(
        cryptonote::network_type nettype,
        const crypto::public_key& block_leader,
        hf hf_version,
        size_t active_snode_list_size,
        std::vector<pubkey_and_sninfo>& pulse_candidates,
        std::span<const crypto::hash> pulse_entropy,
        uint8_t pulse_round,
        uint64_t block_height) {
    service_nodes::quorum result = {};
    const size_t MIN_NODE_COUNT = service_nodes::PULSE_MIN_ACTIVE_NODES(
            hf_version, get_config(nettype).PULSE_NETWORK_MINIMUM);
    if (active_snode_list_size < MIN_NODE_COUNT) {
        log::debug(
                logcat,
                "There are {} nodes available and active on the network to generate a quorum but "
                "{} nodes are required",
                active_snode_list_size,
                MIN_NODE_COUNT);
        return result;
    }

    if (pulse_entropy.size() != PULSE_QUORUM_SIZE(hf_version, active_snode_list_size)) {
        log::debug(logcat, "Blockchain has insufficient blocks to generate Pulse data");
        return result;
    }

    crypto::public_key block_producer;
    if (pulse_round == 0) {
        block_producer = block_leader;
    } else {
        auto rng = quorum_rng(hf_version, pulse_entropy[0], quorum_type::pulse);
        size_t producer_index = tools::uniform_distribution_portable(rng, pulse_candidates.size());
        block_producer = pulse_candidates[producer_index].first;
        pulse_candidates.erase(pulse_candidates.begin() + producer_index);
    }

    // NOTE: Order the candidates so the first half nodes in the list is the validators for this
    // round.
    // - Divide the list in half, select validators from the first half of the list.
    // - Swap the chosen validator into the moving first half of the list.
    TracyCZoneN(pick_pulse_candidates, "Pick pulse quorum members", true);
    auto running_it = pulse_candidates.begin();
    size_t const partition_index = (pulse_candidates.size() - 1) / 2;

    const size_t num_validators = pulse_entropy.size() - 1;

    if (partition_index == 0) {
        running_it += num_validators;
    } else {
        for (const auto& entropy : pulse_entropy | std::views::drop(1)) {
            auto rng = quorum_rng(hf_version, entropy, quorum_type::pulse);
            size_t validators_available = std::distance(running_it, pulse_candidates.end());
            size_t swap_index = tools::uniform_distribution_portable(
                    rng, std::min(partition_index, validators_available));
            std::swap(*running_it, *(running_it + swap_index));
            running_it++;
        }
    }
    TracyCZoneEnd(pick_pulse_candidates);

    result.workers.push_back(block_producer);
    result.validators.reserve(num_validators);
    for (auto it = pulse_candidates.begin(); it != running_it; it++)
        result.validators.push_back(it->first);

    if (mocknet_has_forked(block_height)) {
        mocknet_replace_quorum_with_mock_nodes(result, block_height);
    }
    return result;
}

// Generate the pulse quorum given the active service node list. This function will generate a
// secondary list from the active SN list that is then suitable for passing into
// `generate_pulse_quorum_with_candidates`
service_nodes::quorum generate_pulse_quorum(
        cryptonote::network_type nettype,
        crypto::public_key const& block_leader,
        hf hf_version,
        std::vector<pubkey_and_sninfo> const& active_snode_list,
        std::vector<crypto::hash> const& pulse_entropy,
        uint8_t pulse_round,
        uint64_t block_height) {
    ZoneScoped;
    TracyCZoneN(gen_pulse_candidates, "Generate pulse candidates", true);
    std::vector<pubkey_and_sninfo> pulse_candidates;
    pulse_candidates.reserve(active_snode_list.size());
    for (auto& node : active_snode_list) {
        if (node.first != block_leader || pulse_round > 0)
            pulse_candidates.push_back(node);
    }
    TracyCZoneEnd(gen_pulse_candidates);

    // NOTE: Sort ascending in height i.e. sort preferring the longest time since the validator was
    // in a Pulse quorum.
    TracyCZoneN(sort_pulse_candidates, "Sort pulse candidates", true);
    std::sort(pulse_candidates.begin(), pulse_candidates.end(), pulse_candidates_sorter);
    TracyCZoneEnd(sort_pulse_candidates);

    service_nodes::quorum result = generate_pulse_quorum_with_candidates(
            nettype,
            block_leader,
            hf_version,
            active_snode_list.size(),
            pulse_candidates,
            pulse_entropy,
            pulse_round,
            block_height);

    if (mocknet_has_forked(block_height)) {
        mocknet_replace_quorum_with_mock_nodes(result, block_height);
    }
    return result;
}

static void generate_other_quorums(
        service_node_list::state_t& state,
        std::span<const service_node_pubkey_info> active_snode_list,
        std::span<const crypto::public_key> decomm_snode_list,
        cryptonote::network_type nettype,
        hf hf_version) {
    ZoneScoped;
    assert(state.block_hash);

    // The two quorums here have different selection criteria: the entire checkpoint quorum and the
    // state change *validators* want only active service nodes, but the state change *workers*
    // (i.e. the nodes to be tested) also include decommissioned service nodes.  (Prior to v12 there
    // are no decommissioned nodes, so this distinction is irrelevant for network concensus).
    quorum_type const max_quorum_type = max_quorum_type_for_hf(hf_version);
    for (int type_int = 0; type_int <= (int)max_quorum_type; type_int++) {
        auto type = static_cast<quorum_type>(type_int);
        auto quorum = std::make_shared<service_nodes::quorum>();
        std::vector<size_t> pub_keys_indexes;

        size_t num_validators = 0;
        size_t num_workers = 0;
        switch (type) {
            case quorum_type::obligations: {
                size_t total_nodes = active_snode_list.size() + decomm_snode_list.size();
                num_validators = std::min(active_snode_list.size(), STATE_CHANGE_QUORUM_SIZE);
                pub_keys_indexes = generate_shuffled_service_node_index_list(
                        hf_version,
                        total_nodes,
                        state.block_hash,
                        type,
                        num_validators,
                        active_snode_list.size());
                state.quorums.obligations = quorum;
                size_t num_remaining_nodes = total_nodes - num_validators;
                num_workers = std::min(
                        num_remaining_nodes,
                        std::max(
                                STATE_CHANGE_MIN_NODES_TO_TEST,
                                num_remaining_nodes / STATE_CHANGE_NTH_OF_THE_NETWORK_TO_TEST));
            } break;

            case quorum_type::checkpointing: {
                // Checkpoint quorums only exist every CHECKPOINT_INTERVAL blocks, but the height
                // that gets used to generate the quorum (i.e. the `height` variable here) is
                // actually `H - REORG_SAFETY_BUFFER_BLOCKS_POST_HF12`, where H is divisible by
                // CHECKPOINT_INTERVAL, but REORG_SAFETY_BUFFER_BLOCKS_POST_HF12 is not (it equals
                // 11).  Hence the addition here to "undo" the lag before checking to see if we're
                // on an interval multiple:
                if ((state.height + REORG_SAFETY_BUFFER_BLOCKS_POST_HF12) % CHECKPOINT_INTERVAL !=
                    0)
                    continue;  // Not on an interval multiple: no checkpointing quorum is defined.

                size_t total_nodes = active_snode_list.size();

                // TODO(oxen): Soft fork, remove when testnet gets reset
                if (nettype == cryptonote::network_type::TESTNET && state.height < 85357)
                    total_nodes = active_snode_list.size() + decomm_snode_list.size();

                if (total_nodes >= CHECKPOINT_QUORUM_SIZE) {
                    pub_keys_indexes = generate_shuffled_service_node_index_list(
                            hf_version, total_nodes, state.block_hash, type);
                    num_validators = std::min(pub_keys_indexes.size(), CHECKPOINT_QUORUM_SIZE);
                }
                state.quorums.checkpointing = quorum;
            } break;

            case quorum_type::blink: {
                if (state.height % BLINK_QUORUM_INTERVAL != 0)
                    continue;

                // Further filter the active SN list for the blink quorum to only include SNs that
                // are not scheduled to finish unlocking between the quorum height and a few blocks
                // after the associated blink height.
                pub_keys_indexes.reserve(active_snode_list.size());
                uint64_t const active_until = state.height + BLINK_EXPIRY_BUFFER;
                for (size_t index = 0; index < active_snode_list.size(); index++) {
                    service_node_pubkey_info const& entry = active_snode_list[index];
                    uint64_t requested_unlock_height = entry.info->requested_unlock_height;
                    if (!requested_unlock_height || requested_unlock_height > active_until)
                        pub_keys_indexes.push_back(index);
                }

                if (pub_keys_indexes.size() >= BLINK_MIN_VOTES) {
                    auto rng = quorum_rng(hf_version, state.block_hash, type);
                    tools::shuffle_portable(pub_keys_indexes.begin(), pub_keys_indexes.end(), rng);
                    num_validators =
                            std::min<size_t>(pub_keys_indexes.size(), BLINK_SUBQUORUM_SIZE);
                }
                // Otherwise leave empty to signal that there aren't enough SNs to form a usable
                // quorum (to distinguish it from an invalid height, which gets left as a nullptr)
                state.quorums.blink = quorum;

            } break;

            // NOTE: NOP. Pulse quorums are generated pre-Service Node List changes for the block
            case quorum_type::pulse: continue;
            default:
                log::error(logcat, "Unhandled quorum type enum with value: {}", type_int);
                continue;
        }

        quorum->validators.reserve(num_validators);
        quorum->workers.reserve(num_workers);

        size_t i = 0;
        for (; i < num_validators; i++) {
            quorum->validators.push_back(active_snode_list[pub_keys_indexes[i]].pubkey);
        }

        for (; i < num_validators + num_workers; i++) {
            size_t j = pub_keys_indexes[i];
            if (j < active_snode_list.size())
                quorum->workers.push_back(active_snode_list[j].pubkey);
            else
                quorum->workers.push_back(decomm_snode_list[j - active_snode_list.size()]);
        }
    }
}

static std::unordered_map<crypto::public_key, crypto::x25519_public_key> snpk_xpk_cache;
static std::mutex snpk_mut;

// Converts an Ed25519 public key to an x25519 pubkey.  Only intended for use with hf >=
// feature::SN_PK_IS_ED25519 (because before that we don't have a guarantee that a
// crypto::public_key is actually the correct Ed25519 pubkeys that we want to convert to get the
// X25519 pubkey).
crypto::x25519_public_key snpk_to_xpk(const crypto::public_key& snpk, bool already_locked) {
    std::unique_lock lock{snpk_mut, std::defer_lock};
    if (!already_locked)
        lock.lock();
    auto& xpk = snpk_xpk_cache[snpk];
    if (!xpk) {
        if (0 != crypto_sign_ed25519_pk_to_curve25519(xpk.data(), snpk.data()))
            throw std::runtime_error{
                    "Unable to convert SN Ed25519 pubkey {} to X25519 pubkey"_format(snpk)};
    }
    return xpk;
}

static std::vector<crypto::public_key> get_expired_nodes_for_hf9(
        cryptonote::BlockchainDB const& db,
        cryptonote::network_type nettype,
        hf hf_version,
        uint64_t block_height) {
    std::vector<crypto::public_key> result;
    uint64_t const lock_blocks = staking_num_lock_blocks(nettype);
    if (block_height <= lock_blocks)
        return result;

    const uint64_t expired_nodes_block_height = block_height - lock_blocks;
    cryptonote::block block = {};
    try {
        block = db.get_block_from_height(expired_nodes_block_height);
    } catch (std::exception const& e) {
        log::error(
                logcat, "Failed to get historical block to find expired nodes in v9: {}", e.what());
        return result;
    }

    if (block.major_version < hf::hf9_service_nodes)
        return result;

    for (crypto::hash const& hash : block.tx_hashes) {
        cryptonote::transaction tx;
        if (!db.get_tx(hash, tx)) {
            log::error(logcat, "Failed to get historical tx to find expired service nodes in v9");
            continue;
        }

        uint32_t index = 0;
        crypto::public_key key;
        service_node_info info = {};
        if (is_registration_tx(
                    nettype,
                    hf::hf9_service_nodes,
                    tx,
                    block.timestamp,
                    expired_nodes_block_height,
                    index,
                    get_default_staking_requirement(nettype, expired_nodes_block_height),
                    key,
                    info))
            result.push_back(key);
        index++;
    }

    return result;
}

static bool is_expired_node_hf10_onwards(
        cryptonote::network_type nettype,
        hf hf_version,
        uint64_t block_height,
        const service_node_pubkey_info& sn) {
    if (hf_version < hf::hf10_bulletproofs)
        return false;

    const crypto::public_key& snode_key = sn.pubkey;
    const service_node_info& info = *sn.info;
    if (info.registration_hf_version >= hf::hf11_infinite_staking) {
        if (info.requested_unlock_height && block_height > info.requested_unlock_height)
            return true;
    } else {  // Version 10 Bulletproofs
        /// Note: this code exhibits a subtle unintended behaviour: a snode that
        /// registered in hardfork 9 and was scheduled for deregistration in hardfork 10
        /// will have its life is slightly prolonged by the "grace period", although it
        /// might look like we use the registration height to determine the expiry height.
        uint64_t const lock_blocks = staking_num_lock_blocks(nettype);
        uint64_t node_expiry_height = info.registration_height + lock_blocks +
                                      cryptonote::old::STAKING_REQUIREMENT_LOCK_BLOCKS_EXCESS;
        if (block_height > node_expiry_height)
            return true;
    }
    return false;
}

static void apply_fixups(
        cryptonote::network_type nettype,
        cryptonote::RewardsDB* sql_db,
        service_node_list::state_t& state,
        const cryptonote::block& block) {
    if (block.major_version == cryptonote::hf::hf22_eth_fixup &&
        block.get_height() ==
                cryptonote::hard_fork_begins(nettype, cryptonote::hf::hf22_eth_fixup)) {

        assert(sql_db);

        sql_db->convert_hf22();

        const auto [fixups, pubkeys_to_remove] = get_hf22_fixups(nettype);

        for (const auto& key : pubkeys_to_remove) {
            auto it = std::find_if(
                    state.recently_removed_nodes.begin(),
                    state.recently_removed_nodes.end(),
                    [&key](const service_node_list::recently_removed_node& entry) {
                        return entry.service_node_pubkey == key;
                    });
            if (it == state.recently_removed_nodes.end())
                log::error(logcat, "Did not find expected key '{}' in recently_removed_nodes", key);
            else
                state.recently_removed_nodes.erase(it);
        }

        // Credit the denied exits, purges and registrations
        struct BeforeAndAfter {
            cryptonote::reward_money before;
            cryptonote::reward_money after;
        };
        // Ordered map so that the final bookkeeping list prints the same everywhere.
        std::map<eth::address, BeforeAndAfter> book_keeping;

        cryptonote::block_payments payments = {};
        block_add_result block_add = {};
        uint64_t total_credited_sesh = 0;
        for (const auto& entry : fixups) {
            // Denied registrations and purges need to add to the lifetime total lock stakes which
            // we can do by accumulating these into the block_add result for correct book-keeping
            if (entry.type == HF22Fix::Reg || entry.type == HF22Fix::Purge) {
                eth_stake stake = {
                        .sn = entry.sn_pubkey,
                        .addr = entry.addr,
                        .amount = cryptonote::reward_money::from_coin(entry.amount),
                        .liquidation = cryptonote::reward_money{},
                        .block_height = static_cast<uint32_t>(entry.block),
                        .tx_index = static_cast<uint32_t>(entry.tx_index),
                        .contributor_index = static_cast<uint32_t>(entry.contributor_index),
                };
                block_add.locked_stakes.push_back(stake);
            }

            // Exits, purges and registration will be recorded as block payments which correctly
            // update the amount that address is due as well as update the total lifetime
            // unlocked stakes count
            payments[entry.addr].amount += cryptonote::reward_money::from_coin(entry.amount);
            total_credited_sesh += entry.amount;
            // Override the hard fork version for get_accrued_rewards before we're still in the
            // middle of updating rewards, etc., and so the block number hasn't been updated yet,
            // and so get_accrued_rewards's default behaviour of applying the current hf based on
            // the current db height will apply the wrong hf rules for db amount calculations.
            book_keeping[entry.addr].before =
                    sql_db->pending_accrued_rewards(entry.addr, block.major_version).amount;
        }

        // Submit and credit the address to fixup
        fmt::memory_buffer buffer;
        fmt::format_to(
                std::back_inserter(buffer),
                "Fixup applied at HF {} blk {} crediting {} SESH to {} ETH addresses:",
                static_cast<uint8_t>(block.major_version),
                block.get_height(),
                cryptonote::print_money(total_credited_sesh),
                payments.size());

        try {
            sql_db->submit_stakes_metadata(block_add);
            sql_db->add_sn_rewards(block.major_version, payments, false /*rewards_payment*/);
        } catch (const std::exception& e) {
            log::error(logcat, "Failed to submit fixup batch data: {}", e.what());
            throw;
        }

        for (const auto& entry : fixups)
            book_keeping[entry.addr].after =
                    sql_db->pending_accrued_rewards(entry.addr, block.major_version).amount;

        size_t book_index = 0;
        for (const auto& [addr, amounts] : book_keeping)
            fmt::format_to(
                    std::back_inserter(buffer),
                    "\n  {:2d} {}: {:<16} => {:<16} (+{})",
                    book_index++,
                    addr,
                    amounts.before,
                    amounts.after,
                    amounts.after - amounts.before);

        log::info(globallogcat, "{}", fmt::to_string(buffer));
    }
}

void service_node_list::state_t::process_l2_votes(
        const cryptonote::block& block,
        cryptonote::network_type nettype,
        const service_node_keys* my_keys,
        const std::function<mined_l2_tx(const crypto::hash& txhash, uint64_t mined_height)>&
                find_mined_tx,
        block_add_result& result,
        bool& need_swarm_update) {
    const auto hf_version = block.major_version;
    if (block.l2_votes.size() != unconfirmed_l2_txes.size())
        throw std::runtime_error{"Block L2 votes {} != pending L2 state change count {}"_format(
                block.l2_votes.size(), unconfirmed_l2_txes.size())};

    // The pending events that this block's votes finalize, in the order of unconfirmed_l2_txes.
    struct finalized_event {
        std::map<crypto::hash, unconfirmed_l2_tx>::iterator unconf_it;
        uint32_t vote_index;
        bool accepted;
        cryptonote::transaction tx;
        eth::event::StateChangeVariant event;
        uint16_t tx_index;
    };
    std::vector<finalized_event> finalized;

    const uint32_t vote_weight =
            unconfirmed_l2_tx::FULL_SCORE / (block.has_pulse() ? 1 + block.pulse.round : 1);
    auto unconf_it = unconfirmed_l2_txes.begin();
    for (uint32_t i = 0; i < block.l2_votes.size(); i++, ++unconf_it) {
        bool vote = block.l2_votes[i];
        auto& txhash = unconf_it->first;
        auto& unconf = unconf_it->second;
        (vote ? unconf.confirmations : unconf.denials) += vote_weight;
        std::optional<bool> done = unconf.confirmed(height);
        if (!done)
            continue;

        log::debug(
                logcat,
                "State change tx {} finalized; received {}/{} confirm/deny votes in {} blocks",
                txhash,
                unconf.confirmations,
                unconf.denials,
                height - unconf.height_added);

        auto mined = find_mined_tx(txhash, unconf.height_added);
        std::string fail;
        auto event = eth::extract_event(mined.tx, &fail);
        if (std::holds_alternative<std::monostate>(event))
            throw std::runtime_error{
                    "Internal error: did not find state change tx data in blockchain database: {}"_format(
                            fail)};

        finalized.push_back(finalized_event{
                .unconf_it = unconf_it,
                .vote_index = i,
                .accepted = *done,
                .tx = std::move(mined.tx),
                .event = std::move(event),
                .tx_index = static_cast<uint16_t>(mined.tx_index)});
    }

    // A BLS12-381 activation is applied before the other events that this block finalizes.  A
    // validator only votes for an activation when every registered node already has a BLS12-381
    // key, so a node without one can only appear in the very block whose votes confirm the
    // activation, from a BN254 registration confirmed in the same block; applied after the
    // activation, such a registration is ignored, rather than making the block invalid.  The other
    // events keep their order.
    std::stable_partition(finalized.begin(), finalized.end(), [](const finalized_event& f) {
        return std::holds_alternative<eth::event::BLS381Activated>(f.event);
    });

    for (auto& [it, vote_index, accepted, tx, event, tx_index] : finalized) {
        const auto& txhash = it->first;
        const auto& unconf = it->second;

        // NOTE: Handle event
        confirm_result conf_result = {};
        if (accepted) {
            conf_result = std::visit(
                    [&](const auto& e) -> confirm_result {
                        confirm_metadata confirm = {
                                .nettype = nettype,
                                .hf_version = hf_version,
                                .height = unconf.height_added,
                                .confirmed_height = height,
                                .vote_index = vote_index,
                                .tx_index = tx_index,
                                .my_keys = my_keys,
                        };
                        return process_confirmed_event(e, confirm);
                    },
                    event);
        }

        // NOTE: Log confirmation result
        log::Level log_level = accepted ? log::Level::info : log::Level::warn;
        EmitTextDescription emit_desc = sn_list && oxen::log::get_level(logcat) <= log_level
                                              ? EmitTextDescription::Yes
                                              : EmitTextDescription::No;
        if (emit_desc == EmitTextDescription::Yes) {
            std::string desc = std::get<1>(eth_tx_info(hf_version, *sn_list, tx, emit_desc));
            log::log(
                    logcat,
                    log_level,
                    "Blk {}/{} state change tx {} {}: {}",
                    unconf.height_added,
                    tx_index,
                    txhash,
                    accepted ? "confirmed by votes"
                             : "denied by {}"_format(unconf.is_denied() ? "votes" : "expiry"),
                    desc);
        }

        // NOTE: Collect stakes metadata
        // TODO: We only care about successfully confirmed events. This means that we will not
        // correctly count ETH-related transactions that were mined in to the chain but failed
        // validation/confirmations.
        //
        // This currently leaves a hole in terms of "losing" visiblity of locked/unlocked SESH
        // through the collected stake metadata here.
        if (conf_result.success) {
            std::visit(
                    [&]<typename Event>(const Event& e) {
                        if constexpr (
                                std::is_same_v<Event, eth::event::NewServiceNodeV2> ||
                                std::is_same_v<Event, eth::event::NewServiceNodeV3>) {
                            for (size_t it_index = 0; it_index < e.contributors.size();
                                 it_index++) {
                                const eth::event::Contributor& c = e.contributors[it_index];
                                result.locked_stakes.push_back(eth_stake{
                                        .sn = crypto::ed25519_public_key{e.sn_pubkey},
                                        .addr = c.address,
                                        .amount = cryptonote::reward_money::from_coin(c.amount),
                                        .liquidation = cryptonote::reward_money{},
                                        .block_height = static_cast<uint32_t>(unconf.height_added),
                                        .tx_index = static_cast<uint32_t>(tx_index),
                                        .contributor_index = static_cast<uint32_t>(it_index),
                                });
                            }
                        } else if constexpr (
                                std::is_same_v<Event, eth::event::ServiceNodePurge> ||
                                std::is_same_v<Event, eth::event::ServiceNodePurgeV2>) {
                            result.purged_stakes.insert(
                                    result.purged_stakes.end(),
                                    conf_result.exit_stakes.begin(),
                                    conf_result.exit_stakes.end());
                        } else if constexpr (
                                std::is_same_v<Event, eth::event::ServiceNodeExit> ||
                                std::is_same_v<Event, eth::event::ServiceNodeExitV2>) {
                            for (const auto& stake : conf_result.exit_stakes)
                                result.exited_stakes.push_back({stake, conf_result.payout_height});
                        }
                    },
                    event);
        }

        need_swarm_update += conf_result.need_swarm_update;
    }

    for (auto& f : finalized)
        unconfirmed_l2_txes.erase(f.unconf_it);
}

block_add_result service_node_list::state_t::update_from_block(
        cryptonote::BlockchainDB const& db,
        cryptonote::RewardsDB* rewards_db_ptr,
        cryptonote::network_type nettype,
        state_set const& state_history,
        std::unordered_map<crypto::hash, state_t> const* alt_states,
        const cryptonote::block& block,
        const std::vector<cryptonote::transaction>& txs,
        const service_node_keys* my_keys,
        const pulse_entropy_feeder* pulse_entropy_feed) {
    ZoneScoped;
    log::trace(
            logcat,
            "Updating state_t{} from block for height {}",
            sn_list ? "" : " (without sn_list yet)",
            height + 1);
    bool need_swarm_update = false;
    assert(block.get_height() == height + 1);
    quorums = {};
    auto hf_version = block.major_version;

    apply_fixups(nettype, rewards_db_ptr, *this, block);

    // NOTE: In the update step there are multiple pieces of information we want
    // to extract from the SN list. Instead of the various steps independently
    // walking the list, we walk the list once at the top and feed it in.
    struct pre_block_precomputed_data {
        std::vector<pubkey_and_sninfo> pulse_candidates;
        std::vector<crypto::public_key> expired_nodes;
        crypto::public_key block_leader;
        size_t payable_node_count;
        size_t active_snode_size;
    } pre_block_precomputed = {};

    {
        ZoneScopedN("Pre-block precompute SNL data");
        pre_block_precomputed.pulse_candidates.reserve(service_nodes_infos.size());

        // NOTE: Block leader setup
        service_node_pubkey_info block_leader_info = {};
        auto oldest_waiting = std::make_tuple(
                std::numeric_limits<uint64_t>::max(),
                std::numeric_limits<uint32_t>::max(),
                crypto::null<crypto::public_key>);

        if (hf_version == hf::hf9_service_nodes)
            pre_block_precomputed.expired_nodes =
                    get_expired_nodes_for_hf9(db, nettype, block.major_version, block.get_height());

        // NOTE: Walk the list
        for (auto it : service_nodes_infos) {
            const crypto::public_key& key = it.first;
            const service_node_info* info = it.second.get();

            if (hf_version >= hf::hf10_bulletproofs) {
                if (is_expired_node_hf10_onwards(
                            nettype, hf_version, block.get_height(), service_node_pubkey_info(it)))
                    pre_block_precomputed.expired_nodes.push_back(key);
            }

            if (!info->is_active())
                continue;

            pre_block_precomputed.active_snode_size++;
            if (hf_version >= hf::hf19_reward_batching) {
                if (info->is_payable(block.get_height(), nettype))
                    pre_block_precomputed.payable_node_count++;
            }

            // NOTE: Find the block leader
            auto waiting_since = std::make_tuple(
                    info->last_reward_block_height, info->last_reward_transaction_index, key);
            if (waiting_since < oldest_waiting) {
                oldest_waiting = waiting_since;
                block_leader_info = service_node_pubkey_info(it);
            }

            // NOTE: Build the candidate list
            if (hf_version >= hf::hf16_pulse)
                pre_block_precomputed.pulse_candidates.push_back(it);
        }

        // NOTE: Assign the block leader
        if (block_leader_info.info) {
            next_block_leader_cache =
                    service_node_payout_portions(block_leader_info.pubkey, *block_leader_info.info);
            pre_block_precomputed.block_leader = block_leader_info.pubkey;
        } else {
            next_block_leader_cache = service_nodes::null_payout;
        }

        // NOTE: Generate pulse candidates
        if (hf_version >= hf::hf16_pulse) {
            ZoneScopedN("Finalize pulse candidates");
            std::sort(
                    pre_block_precomputed.pulse_candidates.begin(),
                    pre_block_precomputed.pulse_candidates.end(),
                    pulse_candidates_sorter);

            // NOTE: Remove the block leader if we're in round 0. In all other
            // rounds everyone's a candidate for participating in Pulse
            if (block.pulse.round == 0) {
                for (auto it = pre_block_precomputed.pulse_candidates.begin();
                     it != pre_block_precomputed.pulse_candidates.end();
                     it++) {
                    if (it->first == block_leader_info.pubkey) {
                        pre_block_precomputed.pulse_candidates.erase(it);
                        break;
                    }
                }
            }
        }

        if (mocknet_has_forked(height + 1)) {
            crypto::public_key pkey = mocknet_get_deterministic_block_leader();
            next_block_leader_cache =
                    service_node_payout_portions(pkey, *service_nodes_infos.at(pkey));
            pre_block_precomputed.block_leader = pkey;
        }
    }

    //
    // Generate Pulse Quorum and winner before we make any changes to the state because changing the
    // height, processing state changes, and so on can affect the block leader and pulse quorums.
    //
    TracyCZoneN(get_winner_and_gen_pulse_quorum, "Get winner and generate pulse quorum", true);
    crypto::public_key winner_pubkey = get_next_block_leader().key;
    if (hf_version >= hf::hf16_pulse) {
        auto pulse_q_size = PULSE_QUORUM_SIZE(hf_version, pre_block_precomputed.active_snode_size);
        std::vector<crypto::hash> pulse_entropy_storage;
        std::span<const crypto::hash> pulse_entropy;
        if (pulse_entropy_feed && block.pulse.round == 0) {
            pulse_entropy = pulse_entropy_feed->get_round0_entropy(pulse_q_size);
            // NOTE: In debug mode, test that the entropy window is correct
#if !defined(NDEBUG)
            for (static bool once = true; once; once = false) {
                pulse_entropy_storage = get_pulse_entropy_for_next_block(
                        db,
                        hf_version,
                        block_hash,
                        block.pulse.round,
                        pre_block_precomputed.active_snode_size);
                for (size_t index = 0; index < pulse_entropy.size(); index++) {
                    assert(pulse_entropy[index] == pulse_entropy_storage[index]);
                }
            }
#endif
        } else {
            pulse_entropy_storage = get_pulse_entropy_for_next_block(
                    db,
                    hf_version,
                    block_hash,
                    block.pulse.round,
                    pre_block_precomputed.active_snode_size);
            pulse_entropy = pulse_entropy_storage;
        }

        quorum pulse_quorum = generate_pulse_quorum_with_candidates(
                nettype,
                winner_pubkey,
                hf_version,
                pre_block_precomputed.active_snode_size,
                pre_block_precomputed.pulse_candidates,
                pulse_entropy,
                block.pulse.round,
                block.get_height());

        if (verify_pulse_quorum_sizes(
                    pulse_quorum, hf_version, pre_block_precomputed.active_snode_size)) {
            // NOTE: Send candidate to the back of the list
            for (size_t quorum_index = 0; quorum_index < pulse_quorum.validators.size();
                 quorum_index++) {
                crypto::public_key const& key = pulse_quorum.validators[quorum_index];
                service_node_info& new_info = duplicate_info(service_nodes_infos[key]);
                new_info.pulse_sorter.last_height_validating_in_quorum = height + 1;
                new_info.pulse_sorter.quorum_index = quorum_index;
            }

            TracyCZoneN(alloc_quorum, "Shared pointer alloc quorum", true);
            quorums.pulse = std::make_shared<service_nodes::quorum>(std::move(pulse_quorum));
            TracyCZoneEnd(alloc_quorum);
        }
    }
    TracyCZoneEnd(get_winner_and_gen_pulse_quorum);

    ++height;
    block_hash = cryptonote::get_block_hash(block);

    // Remove incomplete oxen registrations at hf20, as oxen contributions are no
    // longer allowed at this point.  Contributions to these nodes will be unlocked.
    TracyCZoneN(remove_incomplete_oxen_regs_at_hf20, "Remove incomplete Oxen regs at HF20", true);
    auto hf20_height = hard_fork_begins(nettype, hf::hf20_eth_transition);
    if (hf20_height && height == *hf20_height) {
        auto info_iter = service_nodes_infos.begin();
        while (info_iter != service_nodes_infos.end()) {
            if (!info_iter->second->is_fully_funded()) {
                log::info(
                        globallogcat,
                        fg(fmt::terminal_color::yellow) | fmt::emphasis::bold,
                        "Removing partially funded node: {} at hf20 (staked: {}, required: {})",
                        info_iter->first,
                        info_iter->second->total_contributed,
                        info_iter->second->staking_requirement);
                // NOTE: will not be added to recently_removed_nodes, but this argument is required
                info_iter = erase_info(info_iter, recently_removed_node::type_t::deregister);
                continue;
            }
            info_iter++;
        }
    }
    TracyCZoneEnd(remove_incomplete_oxen_regs_at_hf20);

    // On first block of hf21, do hf21 transition.
    // TODO: chaingen doesn't have a RewardsDB so it can't test this correctly.
    block_add_result result = {};
    auto hf21_height = hard_fork_begins(nettype, hf::hf21_eth);
    if (hf21_height && height == *hf21_height && rewards_db_ptr) {
        auto print_sns = [&]() {
            log::debug(logcat, "Printing service node list:\n\n");
            for (const auto& info : service_nodes_infos) {
                std::string op_addr;
                std::string op_addr_eth;
                std::vector<std::string> contributors;
                for (const auto& c : info.second->contributors) {
                    auto a = cryptonote::get_account_address_as_str(nettype, 0, c.address);
                    contributors.emplace_back(fmt::format(
                            "{} eth ({}) bene ({}): {}",
                            a,
                            c.ethereum_address,
                            c.ethereum_beneficiary,
                            c.amount));
                }
                op_addr = cryptonote::get_account_address_as_str(
                        nettype, 0, info.second->operator_address);
                op_addr += fmt::format(" eth({})", info.second->operator_ethereum_address);

                auto f = fmt::format("\noperator: {}\ncontributors:[", op_addr);
                for (const auto& c : contributors) {
                    f += "\n\t";
                    f += c;
                }
                f += "\n]";
                f += fmt::format("\ntotal_contributed: {}", info.second->total_contributed);
                f += fmt::format("\nstaking_requirement: {}", info.second->staking_requirement);
                f += fmt::format("\ned_pubkey: {}", info.first);
                f += fmt::format("\nbls_pubkey: {}", info.second->bls_public_key);
                log::debug(logcat, "{}", f);
            }
            log::debug(logcat, "\n\nFinished printing service node list.");
        };

        log::debug(
                logcat,
                "Beginning hf21 transition, height = {}, nettype = {}",
                height,
                (uint8_t)nettype);
        print_sns();
        oxen::sesh::transition_context context =
                oxen::sesh::get_transition_context(nettype, height);
        oxen::sesh::transition(
                context, *this, *rewards_db_ptr, nettype, result, block.tx_hashes.size());
        print_sns();
    }

    //
    // Remove expired blacklisted key images
    // Starting at hf21, blacklist represents permanent stakes converted to SESH
    // and do not get removed.
    //
    TracyCZoneN(expire_blacklisted_key_images, "Expire blacklisted key images", true);
    if (hf_version >= hf::hf11_infinite_staking && hf_version < hf::hf21_eth) {
        for (auto entry = key_image_blacklist.begin(); entry != key_image_blacklist.end();) {
            if (height >= entry->unlock_height)
                entry = key_image_blacklist.erase(entry);
            else
                entry++;
        }
    }
    TracyCZoneEnd(expire_blacklisted_key_images);

    //
    // Expire Nodes
    //
    TracyCZoneN(expire_nodes, "Expire nodes", true);
    for (const crypto::public_key& pubkey : pre_block_precomputed.expired_nodes) {
        auto i = service_nodes_infos.find(pubkey);
        if (i == service_nodes_infos.end())
            continue;
        if (my_keys && my_keys->pub == pubkey)
            log::info(
                    globallogcat,
                    fg(fmt::terminal_color::green),
                    "Service node expired (yours): {} at block height: {}",
                    pubkey,
                    height);
        else
            log::info(logcat, "Service node expired: {} at block height: {}", pubkey, height);

        need_swarm_update += i->second->is_active();
        erase_info(i, recently_removed_node::type_t::voluntary_exit);
    }
    TracyCZoneEnd(expire_nodes);

    //
    // Advance the list to the next candidate for a reward
    //
    TracyCZoneN(
            advance_list_to_next_reward_candidate, "Advance list to next reward candidate", true);
    if (auto it = service_nodes_infos.find(winner_pubkey); it != service_nodes_infos.end()) {
        // set the winner as though it was re-registering at transaction index=UINT32_MAX for
        // this block
        auto& info = duplicate_info(it->second);
        info.last_reward_block_height = height;
        info.last_reward_transaction_index = UINT32_MAX;
    }
    TracyCZoneEnd(advance_list_to_next_reward_candidate);

    // Process any votes to pending eth state changes (this has to be done before we process
    // transactions, because that might add new unconfirmed txes and make the vote index no longer
    // match up).
    if (hf_version >= feature::ETH_BLS) {
        ZoneScopedN("Process pending ETH state changes");
        // Basic block validation (long before this) is responsible for ensuring this:
        assert(block.tx_eth_count <= block.tx_hashes.size());

        process_l2_votes(
                block,
                nettype,
                my_keys,
                [&](const crypto::hash& txhash, uint64_t mined_height) {
                    mined_l2_tx mined{sn_list->blockchain.db().get_tx(txhash), 0};
                    cryptonote::block mined_block = db.get_block_from_height(mined_height, nullptr);
                    for (size_t index = 0; index < mined_block.tx_hashes.size(); index++)
                        if (mined_block.tx_hashes[index] == txhash) {
                            mined.tx_index = index;
                            return mined;
                        }
                    throw std::runtime_error(
                            "TX {} was confirmed from block {} but the TX hash does not exist "
                            "in the DB, block {} cannot be added due to missing data"_format(
                                    txhash, mined_height, height));
                },
                result,
                need_swarm_update);
    }

    //
    // If our x25519/bls maps are empty then try populating it (which only does something if we're
    // into the unified-pubkey-and-ed-pubkey hardfork).  In normal operation, this only happens once
    // (for the first post-unified-keys hard fork state block).
    //
    // NOTE: We initialise the XPK map _first_ before processing transactions because if there's a
    // registration in the block, then that'll seed the XPK map and make the `empty` check fail
    // hence failing to migrate over all the keys.
    //
    TracyCZoneN(init_alt_pk_maps, "Init alt. public key maps", true);
    if (x25519_map.empty() && bls_map.empty())
        initialize_alt_pk_maps();
    TracyCZoneEnd(init_alt_pk_maps);

    //
    // Process TXs in the Block
    //
    TracyCZoneN(process_txs_in_block, "Process block TXs", true);
    cryptonote::txtype max_tx_type = cryptonote::transaction::get_max_type_for_hf(hf_version);
    cryptonote::txtype staking_tx_type = (max_tx_type < cryptonote::txtype::stake)
                                               ? cryptonote::txtype::standard
                                               : cryptonote::txtype::stake;
    for (uint32_t index = 0; index < txs.size(); ++index) {
        using cryptonote::txtype;
        const auto& tx = txs[index];
        switch (tx.type) {
            case txtype::standard:
            case txtype::stake:
                if (tx.type == staking_tx_type) {
                    log::debug(logcat, "Processing registration/stake tx");
                    process_registration_tx(nettype, block, tx, index, my_keys);
                    need_swarm_update += process_contribution_tx(nettype, block, tx, index);
                }
                break;
            case txtype::state_change:
                log::debug(logcat, "Processing state change tx");
                need_swarm_update += process_state_change_tx(
                        db, state_history, alt_states, nettype, block, tx, my_keys);
                break;
            case txtype::key_image_unlock:
                log::debug(logcat, "Processing key image unlock tx");
                process_key_image_unlock_tx(nettype, hf_version, height, tx);
                break;
            case txtype::ethereum_new_service_node_v2:
            case txtype::ethereum_service_node_exit:
            case txtype::ethereum_service_node_exit_request:
            case txtype::ethereum_staking_requirement_updated:
            case txtype::ethereum_purge_missing_service_node:
            case txtype::ethereum_new_service_node_v3:
            case txtype::ethereum_service_node_exit_request_v2:
            case txtype::ethereum_service_node_exit_v2:
            case txtype::ethereum_staking_requirement_updated_v2:
            case txtype::ethereum_purge_missing_service_node_v2:
            case txtype::ethereum_bls381_pubkeys_loaded:
            case txtype::ethereum_bls381_activated:
                log::debug(logcat, "Processing new (unconfirmed) eth tx");
                process_new_ethereum_tx(block, tx, my_keys);
                break;
            case txtype::oxen_name_system:
            case txtype::_count: break;
        }
    }
    TracyCZoneEnd(process_txs_in_block);

    // NOTE: Calculate both lists in one loop
    result.payable_nodes_hf19_onwards.reserve(pre_block_precomputed.payable_node_count);

    std::vector<service_node_pubkey_info> post_block_active_snode_list = {};
    std::vector<crypto::public_key> post_block_decomm_snode_list = {};
    {
        ZoneScopedN("Post-block calc active/decomm SN list");
        post_block_active_snode_list.reserve(service_nodes_infos.size());
        for (auto it : service_nodes_infos) {
            const service_node_info* info = it.second.get();
            if (info->is_active())
                post_block_active_snode_list.emplace_back(it);

            if (hf_version >= hf::hf12_checkpointing) {
                if (info->is_decommissioned() && info->is_fully_funded())
                    post_block_decomm_snode_list.push_back(it.first);
            }

            if (hf_version >= hf::hf19_reward_batching) {
                if (info->is_payable(block.get_height(), nettype))
                    result.payable_nodes_hf19_onwards.push_back(it.first);
            }
        }
        std::sort(
                post_block_active_snode_list.begin(),
                post_block_active_snode_list.end(),
                [](const service_node_pubkey_info& lhs, const service_node_pubkey_info& rhs) {
                    return lhs.pubkey < rhs.pubkey;
                });
        std::sort(post_block_decomm_snode_list.begin(), post_block_decomm_snode_list.end());
    }

    if (need_swarm_update) {
        ZoneScopedN("Swarm update");
        crypto::hash const block_hash = cryptonote::get_block_hash(block);
        uint64_t seed = 0;
        std::memcpy(&seed, block_hash.data(), sizeof(seed));

        /// Gather existing swarms from infos
        swarm_snode_map_t existing_swarms;
        for (const auto& key_info : post_block_active_snode_list) {
            existing_swarms[key_info.info->swarm_id].push_back(key_info.pubkey);
        }

        calc_swarm_changes(existing_swarms, seed);

        /// Apply changes
        for (const auto& [swarm_id, snodes] : existing_swarms) {
            for (const auto& snode : snodes) {
                auto& sn_info_ptr = service_nodes_infos.at(snode);
                if (sn_info_ptr->swarm_id == swarm_id)
                    continue;  /// nothing changed for this snode
                duplicate_info(sn_info_ptr).swarm_id = swarm_id;
            }
        }
    }

    generate_other_quorums(
            *this, post_block_active_snode_list, post_block_decomm_snode_list, nettype, hf_version);
    next_block_leader_cache.reset();
    log::debug(
            logcat,
            "Updated state from block {}; block_leader was {}, now {}",
            height,
            block_leader,
            winner_pubkey);
    block_leader = std::move(winner_pubkey);

    return result;
}

bool pulse_entropy_feeder::add_block(
        const cryptonote::BlockchainDB& db, const cryptonote::block& block) {
    if (block.major_version < hf::hf16_pulse)
        return false;

    if (cryptonote::get_block_hash(block) == last_hash)  // Already added
        return true;

    if (block.prev_id != last_hash) {
        // We were called with something that *didn't* continue from the last block we added, which
        // likely means a reorg or we are starting from scratch, so recalculate the full window.
        // (This isn't hugely expensive, and such reorgs are rare, so it probably isn't worth trying
        // to pop results off to save a few block fetches in such cases.)

        cryptonote::block it;
        it.prev_id = cryptonote::get_block_hash(block);

        data_offset = 0;
        for (auto& entropy : data | std::views::take(ENTROPY_NEEDED) | std::views::reverse) {
            if (!find_block_in_db(db, it.prev_id, it)) {
                last_hash = crypto::null<crypto::hash>;
                return false;
            }
            entropy = make_pulse_entropy_from_blocks(&it, &it + 1, 0)[0];
        }

    } else {
        // NOTE: The previous seed is mostly usable, so we just need to add one to the end and shift
        // our data offset up by one so that, effectively, we shift our valid entropy window to drop
        // the oldest off the beginning and append the newest on the end.

        if (data_offset + ENTROPY_NEEDED < data.size())
            data_offset++;
        else {
            // Our current data_offset puts our entropy values at the very end of data, so we need
            // to shift it back to the beginning (and drop off the first value) so that we have a
            // spot to append the new block's entropy into.
            static_assert(
                    (ENTROPY_NEEDED - 1) * 2 <= std::tuple_size_v<decltype(data)>,
                    "non-overlapping data is safe to memcpy");
            std::memcpy(
                    data.data(),
                    data.data() + data_offset + 1,
                    (ENTROPY_NEEDED - 1) * sizeof(decltype(data)::value_type));
            data_offset = 0;
        }

        // NOTE: Add the block to the end of the window
        data[data_offset + ENTROPY_NEEDED - 1] =
                make_pulse_entropy_from_blocks(&block, &block + 1, 0)[0];
    }

    last_hash = cryptonote::get_block_hash(block);

    return true;
}

std::span<const crypto::hash> pulse_entropy_feeder::get_round0_entropy(size_t quorum_size) const {
    assert(quorum_size <= PULSE_QUORUM_MAX_SIZE);
    if (!last_hash)
        return {};
    return std::span{data.data() + data_offset, PULSE_QUORUM_MAX_SIZE}.last(quorum_size);
}

block_add_result service_node_list::process_block(
        const cryptonote::block& block, const std::vector<cryptonote::transaction>& txs) {
    ZoneScoped;
    block_add_result result = {};
    auto hf_version = block.major_version;
    if (hf_version < hf::hf9_service_nodes)
        return result;

    // NOTE: Store the state into the recent history
    TracyCZoneN(store_state_into_recent, "Store recent state history", true);
    {
        // NOTE: The copy kept in history leaves out the x25519/BLS lookup maps, which only the
        // current state needs (and which get rebuilt if a historical state ever becomes current).
        auto x25519_map = std::exchange(m_state.x25519_map, {});
        auto bls_map = std::exchange(m_state.bls_map, {});
        m_transient->state_history.insert(m_transient->state_history.end(), m_state);
        m_state.x25519_map = std::move(x25519_map);
        m_state.bls_map = std::move(bls_map);
    }
    TracyCZoneEnd(store_state_into_recent);

    // NOTE: Store the state into the archive if necessary (which a node keeping a limited history
    // doesn't keep: it couldn't replay the blocks from an archived state outside that history)
    const auto& netconf = get_config(blockchain.nettype());
    if (!blockchain.db().history()) {
        ZoneScopedN("Store state into archive");
        // NOTE: To verify the validity of the SNL at a given height, you need the previous N blocks
        // worth of quorum data.
        //
        // This 'N' is the oldest vote (for a state change TX) permitted at a given height. That is
        // set to VOTE_LIFETIME which is currently 60 blocks + an additional safety buffer.
        //
        //   For example when we store the SNL state at height 10k, then you need the
        //   <obligations/participation...> quorums from blocks [9940, 10_000] in order to validate
        //   that the SNL at 10k is correct.
        //
        //   If we had a state change TX that was signed by a quorum from block 9940 _and_
        //   this state change was mined into block 10k, then, in order to validate the block
        //   we need to have the SN public keys that participated in the quorum at block 9940 to
        //   validate the state change TX's signature which authorises the action.
        //
        //   If we however received a state change TX from a quorum in block 9939, the protocol
        //   rejects this TX from a block and the mempool because it's older than the permitted
        //   VOTE_LIFETIME.
        //
        // Hence if we store the SNL at a block into the archive we need to also keep all the
        // quorums preceeding the archive up to atleast the VOTE LIFETIME to be able to validate the
        // SNL.

        // NOTE: Calc the next closest archive height
        const uint64_t ARCHIVE_INTERVAL = netconf.HISTORY_ARCHIVE_INTERVAL;
        const uint64_t round_up_height = m_state.height + (ARCHIVE_INTERVAL - 1);
        const uint64_t archive_height = round_up_height - (round_up_height % ARCHIVE_INTERVAL);

        // NOTE: Calc range of heights to store quorum for
        const uint64_t keep_quorum_min = archive_height - PREDECESSOR_QUORUMS;
        const uint64_t keep_quorum_max = archive_height - 1;

        // NOTE: Store the current SNL state into our archived storage if we are eligible.  With a
        // quorum history requested (--store-quorum-history), the quorums of every height are
        // stored, to be looked up from the database on demand (see get_quorum).
        const bool full = m_state.height == archive_height;
        const bool quorums_only =
                !full &&
                ((m_state.height >= keep_quorum_min && m_state.height <= keep_quorum_max) ||
                 m_store_quorum_history);
        const bool store = full || quorums_only;

        // NOTE: During a rescan, don't bother archiving states that will have been culled by the
        // time the rescan reaches the top of the chain.
        if (store && m_state.height >= archive_cull_height(
                                               netconf,
                                               blockchain.get_current_blockchain_height() - 1,
                                               m_store_quorum_history)) {
            cryptonote::db_wtxn_guard txn_guard{blockchain.db()};
            if (quorums_only) {
                auto copy = state_t(this);
                copy.only_loaded_quorums = true;
                copy.quorums = m_state.quorums;
                copy.height = m_state.height;
                archive_state(blockchain.db(), copy);
            } else {
                archive_state(blockchain.db(), m_state);
            }
        }
    }

    // NOTE: Cull recent history.  Most uses of the historical states (verifying state changes,
    // get_quorum for the quorum cop, blink and checkpoints) only need their quorums; the full
    // states are only needed:
    // - as the states a detach may restore to, which are only ever those the rewards can restore
    //   to as well: the snapshot heights (see oldest_recent_restore_height), and their few most
    //   recent heights (kept as far as the alt block parents are, or else a detach to them
    //   restores the snapshot height below instead);
    // - as the parent states of alt blocks, which can't fork off below the immutable checkpoint;
    // - for the state just added (get_block_producer, for the rewards of the next block).
    // The other states are each a copy of the service node info map and of the recently removed
    // nodes (some 0.66 MB, serialized, on mainnet), so they are kept as just their quorums.  With
    // no immutable checkpoint yet (early in the chain, or before checkpointing) the full states
    // are those of the HISTORY_RECENT_KEEP_WINDOW window, which also bounds them if checkpointing
    // stalls; while replaying blocks below it, the immutable checkpoint (of the top of the chain)
    // is above the state just added, which is kept regardless.
    const uint64_t cull_recent_height = min_recent_height(blockchain.nettype(), m_state.height);
    {
        ZoneScopedN("Cull recent history");
        state_set& set = m_transient->state_history;
        const uint64_t restore_from =
                oldest_recent_restore_height(blockchain.nettype(), m_state.height);
        const uint64_t keep_full_from = std::max(
                cull_recent_height, std::min(blockchain.get_immutable_height(), m_state.height));
        const uint64_t quorums_window = netconf.HISTORY_QUORUMS_KEEP_WINDOW;
        const uint64_t keep_quorums_from =
                m_state.height > quorums_window ? m_state.height - quorums_window : 0;
        while (set.size() && set.begin()->height < keep_quorums_from)
            set.erase(set.begin());
        for (auto it = set.begin(); it != set.end() && it->height < keep_full_from;) {
            if (it->only_loaded_quorums ||
                (it->height >= restore_from && it->height % STATE_SNAPSHOT_INTERVAL == 0)) {
                ++it;
                continue;
            }
            auto node = set.extract(it++);
            state_t& state = node.value();
            state_t quorums_only{this};
            quorums_only.only_loaded_quorums = true;
            quorums_only.height = state.height;
            quorums_only.block_hash = state.block_hash;
            quorums_only.quorums = std::move(state.quorums);
            state = std::move(quorums_only);
            set.insert(it, std::move(node));
        }
    }

    // NOTE: Cull archive history.  The cull height only advances once per archive interval, so we
    // only touch the DB at the block where it does rather than opening a write txn on every block.
    if (uint64_t cull_height = archive_cull_height(netconf, m_state.height, m_store_quorum_history);
        m_state.height > 0 &&
        cull_height != archive_cull_height(netconf, m_state.height - 1, m_store_quorum_history)) {
        ZoneScopedN("Cull archive history");
        cryptonote::db_wtxn_guard txn_guard{blockchain.db()};
        blockchain.db().delete_service_node_archives(0, cull_height);
    }

    // NOTE: Cull alt-chain state history
    {
        ZoneScopedN("Cull alt-chain state history");
        std::unordered_map<crypto::hash, state_t>& map = m_transient->alt_state;
        while (map.size() && map.begin()->second.height < cull_recent_height)
            map.erase(map.begin());
    }

    auto pulse_quorum_size = PULSE_QUORUM_SIZE(block.major_version, active_service_nodes_count());
    pulse_entropy_feed.add_block(blockchain.db(), block);

    result = m_state.update_from_block(
            blockchain.db(),
            blockchain.maybe_rewards_db(),
            blockchain.nettype(),
            m_transient->state_history,
            nullptr,
            block,
            txs,
            m_service_node_keys,
            &pulse_entropy_feed);

    return result;
}

void service_node_list::blockchain_detached(uint64_t height) {
    ZoneScoped;
    std::lock_guard lock(m_sn_mutex);

    // NOTE: A SNL detach aims to detach to the requested 'height'. For
    // blockchain validity we currently must lock-step the adding of blocks on
    // the SNL and the rewards because the state of these systems at 'height' is
    // dependent on the state of both systems at 'height-1': the rewards of a block
    // are computed from the SN list state it produces, and the rewards can only
    // be given blocks through the SN list's block_add.
    //
    // Thus the SNL must detach to exactly the same height as the rewards. We
    // take the newest height, no higher than the target, that the SN list can
    // restore to (its current state, its in-memory history, or a stored full
    // state with the quorums before it) and that the rewards can restore to
    // (see RewardsDB::can_restore: their in-memory heights, a stored snapshot, or
    // anything before HF19).  The rewards keep snapshots at the heights the SN
    // list stores states at (every STATE_SNAPSHOT_INTERVAL blocks, and at archive
    // heights), so a common height is normally close to the target; the replay
    // then carries both forward from it together. If there's no common height to
    // detach to, both reset, which invokes a full rescan of the blockchain.
    //
    // These 2 systems can go out of sync, though generally only in exceptional
    // cases, for example:
    //
    //  If a block was successfully added to the SNL but an exception was
    //  thrown when trying to add to the SQL DB (maybe a logic bug, DB is
    //  corrupted or DB is not in a writable state).
    //
    //  The daemon is terminated in the middle of updating the SNL or SQL DB.
    //
    //  The SQL DB was deleted or SNL was reset.
    //
    // On startup and on blockchain reorg the SNL and SQL are checked to be in
    // sync by calling the detach hooks to the latest height known by LMDB.
    // If a system goes out of sync during the runtime of the daemon, a restart
    // _should_ rejig the system back into sync.

    const uint64_t target_height = height ? height - 1 : 0;
    auto* rewards = blockchain.maybe_rewards_db();

    // NOTE: Early exit if we are already detached to the desired height
    if (m_state.height == target_height && (!rewards || rewards->height == target_height))
        return;

    std::string_view detach_label;
    bool restored = false;

    // NOTE: The current state, if it isn't above the target
    if (m_state.height <= target_height && can_restore_to(m_state.height)) {
        restored = true;
        detach_label = " (current state)";
    }

    // NOTE: The in-memory history
    if (!restored) {
        state_set& set = m_transient->state_history;
        for (auto it = set.rbegin(); it != set.rend(); it++) {
            if (it->only_loaded_quorums || it->height > target_height ||
                !can_restore_to(it->height))
                continue;
            auto fwd = std::prev(it.base());
            m_state = std::move(*fwd);
            set.erase(std::next(fwd), set.end());
            m_state.initialize_alt_pk_maps();
            cleanup_zombies_from_state();
            restored = true;
            detach_label = " (from recent history)";
            break;
        }
    }

    // NOTE: The states stored in the DB: those written every STATE_SNAPSHOT_INTERVAL blocks (see
    // store_state_snapshot) and the archived ones.
    if (!restored && load_restorable_state(target_height)) {
        restored = true;
        detach_label = " (from stored state)";
    }

    if (restored) {
        // NOTE: Archived states above the new height belong to the detached blocks.
        cryptonote::db_wtxn_guard txn_guard{blockchain.db()};
        blockchain.db().delete_service_node_archives(
                m_state.height + 1, std::numeric_limits<uint64_t>::max());
    } else if (before_hf9(target_height)) {
        // Before HF9 there is nothing to restore: the SN list (and the rewards) are just empty at
        // the target height, with nothing to replay.
        m_transient->state_history.clear();
        reset(true);
        m_state.height = target_height;
        detach_label = " (before HF9)";
    } else if (!can_rescan()) {
        // Starting over would mean replaying blocks from HF9, which aren't kept.  (Blockchain
        // refuses rewinds that would get here: see can_detach_to.)
        log::error(
                globallogcat,
                "Unable to rewind the service node list to height {}: that is further back than "
                "the history this node keeps.  Re-bootstrap the node from a snapshot.",
                target_height);
        throw std::runtime_error{
                "service node list rewind to {} is beyond the kept history"_format(target_height)};
    } else {
        // NOTE: No height that both can restore to: start over.  (This also resets the rewards.)
        m_transient->state_history.clear();
        reset(true);
        detach_label = " (via reset)";
    }

    log::debug(
            logcat,
            "Detach request for SNL @ {}, looking for a state @ {}. SNL detached to {}{}",
            height,
            target_height,
            m_state.height,
            detach_label);

    if (rewards)
        rewards->blockchain_detached(m_state.height, blockchain.rewards_write_tx());
}

bool service_node_list::before_hf9(uint64_t height) const {
    auto hf9 = hard_fork_begins(blockchain.nettype(), hf::hf9_service_nodes);
    return !hf9 || height < *hf9;
}

bool service_node_list::can_rescan() const {
    return blockchain.db().history_window_start() <=
           hard_fork_begins(blockchain.nettype(), hf::hf9_service_nodes).value_or(1);
}

uint64_t service_node_list::min_restore_height(bool stored) const {
    // By the history setting, not by what has been dropped so far: the blocks (and stored states)
    // below that may be dropped at any moment.  A stored state also needs the stored quorums of the
    // heights before it.
    const uint64_t history_start = blockchain.db().history_window_start();
    return history_start && stored ? history_start + PREDECESSOR_QUORUMS : history_start;
}

bool service_node_list::can_restore_to(uint64_t height) const {
    auto* rewards = blockchain.maybe_rewards_db();
    return height >= min_restore_height(false) && (!rewards || rewards->can_restore(height));
}

bool service_node_list::load_restorable_state(uint64_t height) {
    auto stored = find_restorable_state(
            blockchain.db(), this, min_restore_height(true), height, [this](uint64_t h) {
                return can_restore_to(h);
            });
    if (!stored)
        return false;
    // The in-memory history holds nothing from at or after it.
    m_transient->state_history.erase(
            m_transient->state_history.lower_bound(stored->height),
            m_transient->state_history.end());
    m_state = std::move(*stored);
    m_state.initialize_alt_pk_maps();
    cleanup_zombies_from_state();
    return true;
}

std::optional<uint64_t> service_node_list::restore_stored_state(uint64_t height) {
    ZoneScoped;
    std::lock_guard lock(m_sn_mutex);
    const uint64_t prev_height = m_state.height;
    if (!load_restorable_state(height))
        return std::nullopt;

    // As with a detach, the replay from here writes the archived states above it afresh; what is
    // there now was derived from the in-memory history that is being abandoned.
    {
        cryptonote::db_wtxn_guard txn_guard{blockchain.db()};
        blockchain.db().delete_service_node_archives(
                m_state.height + 1, std::numeric_limits<uint64_t>::max());
    }
    log::debug(
            logcat,
            "SNL restored from {} to {} (from stored state, looking at or below {})",
            prev_height,
            m_state.height,
            height);
    if (auto* rewards = blockchain.maybe_rewards_db())
        rewards->blockchain_detached(m_state.height, blockchain.rewards_write_tx());
    return m_state.height;
}

bool service_node_list::can_detach_to(uint64_t height) const {
    const uint64_t target_height = height ? height - 1 : 0;
    if (can_rescan() || before_hf9(target_height))
        return true;
    std::lock_guard lock(m_sn_mutex);

    // The same places blockchain_detached looks in
    if (m_state.height <= target_height && can_restore_to(m_state.height))
        return true;
    for (const auto& state : m_transient->state_history)
        if (!state.only_loaded_quorums && state.height <= target_height &&
            can_restore_to(state.height))
            return true;
    return has_restorable_state(
            blockchain.db(), min_restore_height(true), target_height, [this](uint64_t h) {
                return can_restore_to(h);
            });
}

service_nodes::payout service_node_list::state_t::get_next_block_leader() const {
    ZoneScoped;

    // TODO: This function should calculate all the metadata we need for the
    // next update. It should merge the walk of the SN list at the start of
    // `update_from_block` and compute that data upfront and also cache it as we
    // do for the block leader.
    //
    // It's confusing to have multiple places where we overwrite the
    // `next_block_leader_cache` that we should just fold them into one.
    //
    // Right now this branch to calculate the next leader will execute when
    // you receive a block via P2P, to validate the block it will call the
    // function to verify the miner TX.
    //
    // We want to minimise the number of times we have to walk the entire SNL
    // and calculate everything we need from it in one walk to give the CPU less
    // work and improve syncing/rescanning speed.
    if (!next_block_leader_cache) {
        crypto::public_key key{};
        service_node_info const* info = nullptr;
        auto oldest_waiting = std::make_tuple(
                std::numeric_limits<uint64_t>::max(),
                std::numeric_limits<uint32_t>::max(),
                crypto::null<crypto::public_key>);
        for (const auto& info_it : service_nodes_infos) {
            const auto& sninfo = *info_it.second;
            if (sninfo.is_active()) {
                auto waiting_since = std::make_tuple(
                        sninfo.last_reward_block_height,
                        sninfo.last_reward_transaction_index,
                        info_it.first);
                if (waiting_since < oldest_waiting) {
                    oldest_waiting = waiting_since;
                    info = &sninfo;
                }
            }
        }
        key = std::get<2>(oldest_waiting);
        next_block_leader_cache =
                key ? service_node_payout_portions(key, *info) : service_nodes::null_payout;
    }

    if (mocknet_has_forked(height + 1)) {
        crypto::public_key pkey = mocknet_get_deterministic_block_leader();
        next_block_leader_cache = service_node_payout_portions(pkey, *service_nodes_infos.at(pkey));
    }

    return *next_block_leader_cache;
}

crypto::public_key service_node_list::state_t::get_block_leader(const cryptonote::block* b) const {
    if (!sn_list)
        return crypto::null<crypto::public_key>;

    if (block_leader ||
        is_hard_fork_at_least(sn_list->blockchain.nettype(), hf::hf20_eth_transition, height))
        return block_leader;

    // HF19 or earlier, so we can retrieve the winner from the block's miner_tx.  (We *might*
    // already have it, above, if we synced the older blocks with a newer Oxen version that stored
    // it).

    std::optional<cryptonote::block> block;
    if (!b) {
        auto& bc = sn_list->blockchain;
        if (!find_block_in_db(bc.db(), block_hash, block.emplace())) {
            assert(!"Internal error: state_t::get_block_leader() block doesn't exist");
            return crypto::null<crypto::public_key>;
        }
        b = &*block;
    }
    assert(b->get_height() == height);
    assert(b->miner_tx);  // Should be always present in HF20 and earlier

    return cryptonote::get_service_node_winner_from_tx_extra(b->miner_tx->extra);
}

std::optional<quorum> service_node_list::state_t::get_next_pulse_quorum(
        hf hf_version,
        uint8_t round,
        const cryptonote::BlockchainDB& db,
        cryptonote::network_type nettype) const {
    std::optional<quorum> result;

    auto winner_pubkey = get_next_block_leader().key;
    auto active_snodes = active_service_nodes_infos();
    result = generate_pulse_quorum(
            nettype,
            winner_pubkey,
            hf_version,
            active_snodes,
            get_pulse_entropy_for_next_block(
                    db, hf_version, block_hash, round, active_snodes.size()),
            round,
            height + 1);
    if (!verify_pulse_quorum_sizes(*result, hf_version, active_snodes.size()))
        result.reset();
    return result;
}

std::optional<quorum> service_node_list::state_t::get_pulse_quorum() const {
    if (!sn_list)
        return std::nullopt;
    cryptonote::block block;
    auto& bc = sn_list->blockchain;
    if (!find_block_in_db(bc.db(), block_hash, block)) {
        assert(!"Internal error: state_t::get_pulse_quorum() block doesn't exist");
        return std::nullopt;
    }
    if (!block.has_pulse())
        return std::nullopt;

    auto prev_state = sn_list->m_transient->state_history.find(height - 1);
    if (prev_state == sn_list->m_transient->state_history.end() ||
        prev_state->only_loaded_quorums) {
        log::error(logcat, "Unable to retrieve state_t history for {}", height - 1);
        return std::nullopt;
    }

    auto active_snodes = prev_state->active_service_nodes_infos();
    auto quorum = generate_pulse_quorum(
            bc.nettype(),
            get_block_leader(&block),
            block.major_version,
            active_snodes,
            get_pulse_entropy_for_next_block(
                    bc.db(),
                    bc.get_network_version(block.get_height()),
                    block.prev_id,
                    block.pulse.round,
                    active_snodes.size()),
            block.pulse.round,
            block.get_height());
    if (!verify_pulse_quorum_sizes(quorum, block.major_version, active_snodes.size()))
        return std::nullopt;
    return quorum;
}

crypto::public_key service_node_list::state_t::get_block_producer() const {
    auto quorum = get_pulse_quorum();
    if (quorum)
        return quorum->workers[0];
    return crypto::null<crypto::public_key>;
}

template <typename T>
static constexpr bool within_one(T a, T b) {
    return (a > b ? a - b : b - a) <= T{1};
}

// NOTE: Verify queued service node coinbase or pulse block producer rewards
static void verify_coinbase_tx_output(
        cryptonote::transaction const& miner_tx,
        uint64_t height,
        size_t output_index,
        cryptonote::account_public_address const& receiver,
        uint64_t reward) {
    if (output_index >= miner_tx.vout.size())
        throw std::out_of_range{
                "Output Index: {}, indexes out of bounds in vout array with size: {}"_format(
                        output_index, miner_tx.vout.size())};

    cryptonote::tx_out const& output = miner_tx.vout[output_index];

    // Because FP math is involved in reward calculations (and compounded by CPUs, compilers,
    // expression contraction, and RandomX fiddling with the rounding modes) we can end up with a
    // 1 ULP difference in the reward calculations.
    if (!within_one(output.amount, reward))
        throw std::runtime_error{
                "Service node reward amount incorrect. Should be {}, is: {}"_format(
                        cryptonote::print_money(reward), cryptonote::print_money(output.amount))};

    if (!std::holds_alternative<cryptonote::txout_to_key>(output.target))
        throw std::runtime_error{"Service node output target type should be txout_to_key"};

    // NOTE: Loki uses the governance key in the one-time ephemeral key
    // derivation for both Pulse Block Producer/Queued Service Node Winner rewards
    crypto::key_derivation derivation{};
    crypto::public_key out_eph_public_key{};
    cryptonote::keypair gov_key = cryptonote::get_deterministic_keypair_from_height(height);

    if (!crypto::generate_key_derivation(receiver.m_view_public_key, gov_key.sec, derivation))
        throw std::runtime_error{"Failed to generate key derivation"};
    if (!crypto::derive_public_key(
                derivation, output_index, receiver.m_spend_public_key, out_eph_public_key))
        throw std::runtime_error{"Failed derive public key"};

    if (std::get<cryptonote::txout_to_key>(output.target).key != out_eph_public_key)
        throw std::runtime_error{
                "Invalid service node reward at output: {}, output key, specifies wrong key"_format(
                        output_index)};
}

void service_node_list::validate_miner_tx(const cryptonote::miner_tx_info& info) const {
    ZoneScoped;
    const auto& block = info.block;
    const auto& reward_parts = info.reward_parts;
    const auto& batched_sn_payments = info.batched_sn_payments;
    const auto hf_version = block.major_version;
    if (hf_version < hf::hf9_service_nodes)
        return;

    std::lock_guard lock(m_sn_mutex);
    uint64_t const height = block.get_height();

    // Get the expected *block* leader, i.e. the leader of the block's pulse round 0, but *not*
    // necessarily the pulse leader (if this is a backup round).  If they differ then the block
    // leader gets the SN reward, while the round leader gets any tx fees.
    const auto block_leader = m_state.get_next_block_leader();

    // NOTE: Basic queued service node list winner checks

    if (block.major_version >= feature::ETH_TRANSITION) {
        if (tools::view_guts(block.sn_winner_tail) !=
            tools::view_guts(block_leader.key)
                    .substr(block_leader.key.size() - block.sn_winner_tail.size()))
            throw std::runtime_error{
                    "Service node reward winner is incorrect!  Expected …{}, block {} has winner {}"_format(
                            block.sn_winner_tail, height, block_leader.key)};
    }

    if (block.major_version >= feature::ETH_BLS) {
        assert(!block.miner_tx);  // shouldn't have passed basic block validation with a
                                  // miner_tx
    } else {
        assert(block.miner_tx);
        auto actual_winner =
                cryptonote::get_service_node_winner_from_tx_extra(block.miner_tx->extra);

        if (block_leader.key != actual_winner)
            throw std::runtime_error{
                    "Service node reward winner is incorrect! Expected {}, block {} hf{} has {}"_format(
                            block_leader.key,
                            height,
                            static_cast<size_t>(block.major_version),
                            actual_winner)};
    }

    // NOTE(oxen): Service node reward distribution is calculated from the
    // original amount, i.e. 50% of the original base reward goes to service
    // nodes not 50% of the reward after removing the governance component (the
    // adjusted base reward post hardfork 10).

    enum struct verify_mode {
        miner,
        pulse_block_leader_is_producer,
        pulse_different_block_producer,
        batched_sn_rewards,
        arbitrum_rewards,
    };

    verify_mode mode = verify_mode::miner;
    crypto::public_key block_producer_key = {};

    //
    // NOTE: Setup pulse components
    //
    if (block.has_pulse()) {
        auto active_snodes = m_state.active_service_nodes_infos();
        std::vector<crypto::hash> entropy = get_pulse_entropy_for_next_block(
                blockchain.db(),
                hf_version,
                block.prev_id,
                block.pulse.round,
                active_snodes.size());
        quorum pulse_quorum = generate_pulse_quorum(
                blockchain.nettype(),
                block_leader.key,
                hf_version,
                active_snodes,
                entropy,
                block.pulse.round,
                block.get_height());
        if (!verify_pulse_quorum_sizes(pulse_quorum, hf_version, active_snodes.size()))
            throw std::runtime_error{
                    "Pulse block received but Pulse has insufficient nodes for quorum, block hash {}, height {}"_format(
                            cryptonote::get_block_hash(block), height)};

        // NOTE: Determine if block leader/producer are different or the same.
        block_producer_key = pulse_quorum.workers[0];
        mode = (block_producer_key == block_leader.key)
                     ? verify_mode::pulse_block_leader_is_producer
                     : verify_mode::pulse_different_block_producer;

        if (block.pulse.round == 0 && (mode == verify_mode::pulse_different_block_producer))
            throw std::runtime_error{
                    "The block producer in pulse round 0 should be the same node as the block leader: {}, actual producer: {}"_format(
                            block_leader.key, block_producer_key)};
    }

    //
    // NOTE: Update the method we should use to verify the block if required
    //
    if (block.major_version >= feature::ETH_BLS) {
        mode = verify_mode::arbitrum_rewards;
    } else if (block.major_version >= hf::hf19_reward_batching) {
        mode = verify_mode::batched_sn_rewards;
    }

    // NOTE: Verify miner tx vout composition
    //
    // Miner Block, pre-HF16:
    // 1       | Miner
    // Up To 4 | Queued Service Node
    // Up To 1 | Governance, only included in blocks divisible by 5040 (= weekly)
    //
    // Pulse Block, pre-HF19:
    // 0       | No Miner - mining can still happen as a fallback, but the miner earns nothing
    // Up to 4 | Block Producer, if different from the Queued Service Node (i.e. backup rounds)
    // Up To 4 | Queued Service Node
    // Up To 1 | Governance, only included in blocks divisible by 5040 (= weekly)
    //
    // Oxen Batching (HF19-20):
    // 0+ | 1 for each recipient with a reward balance >= 1 OXEN who is due a payment in this block
    //      (each wallet has an offset determined by the wallet address, and is paid out twice a
    //      week on blocks with % 2520 == that offset).  Governance rewards are added to the batch
    //      db and pay out exactly the same way as regular service node rewards (i.e. no special
    //      governance outputs).  There is still always a miner_tx, but it frequently has no outputs
    //      when there is no address due a batched amount payout at that height.
    //
    // Arbitrum (HF21+):
    // NULL | Blocks never have miner_txes at all.  Rewards are still accumulated in the batching
    //        DB, but they now represent SESH values and are redeemed by getting a signed reward
    //        balance to submit to the smart contract (and then pay out from there).
    //
    // NOTE: See cryptonote_tx_utils.cpp construct_miner_tx(...) for payment details.

    std::shared_ptr<const service_node_info> block_producer = nullptr;
    size_t expected_vouts_size = 0;
    bool expected_miner_tx = true;
    switch (mode) {
        case verify_mode::arbitrum_rewards:
            expected_vouts_size = 0;
            expected_miner_tx = false;
            break;

        case verify_mode::batched_sn_rewards:
            expected_vouts_size = batched_sn_payments.size();
            break;

        case verify_mode::pulse_block_leader_is_producer: [[fallthrough]];
        case verify_mode::pulse_different_block_producer:
            if (auto info_it = m_state.service_nodes_infos.find(block_producer_key);
                info_it != m_state.service_nodes_infos.end()) {
                block_producer = info_it->second;
                expected_vouts_size = mode == verify_mode::pulse_different_block_producer &&
                                                      reward_parts.miner_fee > 0
                                            ? block_producer->contributors.size()
                                            : 0;
            } else {
                throw std::runtime_error{
                        "The pulse block producer for round {:d} is not current a Service Node: {}"_format(
                                block.pulse.round, block_producer_key)};
            }
            break;

        case verify_mode::miner:
            // In HF >= 16 the miner fee can be zero, in which case we don't include the miner vout:
            if (reward_parts.base_miner + reward_parts.miner_fee > 0)
                expected_vouts_size++;
            break;
    }

    // NOTE: Prior to batch rewards, expect the governance output and payout to service node leader
    if (mode < verify_mode::batched_sn_rewards) {
        expected_vouts_size += block_leader.payouts.size();
        bool has_governance_output =
                cryptonote::height_has_governance_output(blockchain.nettype(), hf_version, height);
        if (has_governance_output)
            expected_vouts_size++;
    }

    assert(expected_miner_tx || expected_vouts_size == 0);

    if (expected_miner_tx != block.miner_tx.has_value())
        throw std::runtime_error{"Expected block {} a miner tx, but the block {} one"_format(
                expected_miner_tx ? "with" : "without", block.miner_tx ? "has" : "doesn't have")};

    if (block.miner_tx && block.miner_tx->vout.size() != expected_vouts_size)
        throw std::runtime_error{
                "Expected {} block, the miner TX specifies a different amount of outputs vs the expected: {}, miner tx outputs: {}"_format(
                        mode == verify_mode::miner                            ? "miner"sv
                        : mode == verify_mode::batched_sn_rewards             ? "batch reward"sv
                        : mode == verify_mode::pulse_block_leader_is_producer ? "pulse"sv
                        : mode == verify_mode::pulse_different_block_producer ? "pulse alt round"sv
                        : mode == verify_mode::batched_sn_rewards ? "batched sn rewards"sv
                        : mode == verify_mode::arbitrum_rewards   ? "artbitrum rewards"sv
                                                                  : "INTERNAL UNKNOWN ERROR",
                        expected_vouts_size,
                        block.miner_tx->vout.size())};

    if (hf_version >= hf::hf16_pulse && reward_parts.base_miner != 0)
        throw std::runtime_error{
                "Miner reward is incorrect expected 0 reward, block specified {}"_format(
                        cryptonote::print_money(reward_parts.base_miner))};

    // NOTE: Verify Coinbase Amounts
    switch (mode) {
        case verify_mode::miner: {
            size_t vout_index = 0 + (reward_parts.base_miner + reward_parts.miner_fee > 0);

            // We don't verify the miner reward amount because it is already implied by the overall
            // sum of outputs check and because when there are truncation errors on other outputs
            // the miner reward ends up with the difference (and so actual miner output amount can
            // be a few atoms larger than base_miner+miner_fee).

            std::vector<uint64_t> split_rewards = cryptonote::distribute_reward_by_portions(
                    block_leader.payouts,
                    reward_parts.service_node_total,
                    hf_version >= hf::hf16_pulse /*distribute_remainder*/);

            for (size_t i = 0; i < block_leader.payouts.size(); i++) {
                const auto& payout = block_leader.payouts[i];
                if (split_rewards[i]) {
                    verify_coinbase_tx_output(
                            *block.miner_tx, height, vout_index, payout.address, split_rewards[i]);
                    vout_index++;
                }
            }
        } break;

        case verify_mode::pulse_block_leader_is_producer: {
            uint64_t total_reward = reward_parts.service_node_total + reward_parts.miner_fee;
            std::vector<uint64_t> split_rewards = cryptonote::distribute_reward_by_portions(
                    block_leader.payouts, total_reward, true /*distribute_remainder*/);
            assert(total_reward > 0);

            size_t vout_index = 0;
            for (size_t i = 0; i < block_leader.payouts.size(); i++) {
                const auto& payout = block_leader.payouts[i];
                if (split_rewards[i]) {
                    verify_coinbase_tx_output(
                            *block.miner_tx, height, vout_index, payout.address, split_rewards[i]);
                    vout_index++;
                }
            }
        } break;

        case verify_mode::pulse_different_block_producer: {
            size_t vout_index = 0;
            {
                payout block_producer_payouts =
                        service_node_payout_portions(block_producer_key, *block_producer);
                std::vector<uint64_t> split_rewards = cryptonote::distribute_reward_by_portions(
                        block_producer_payouts.payouts,
                        reward_parts.miner_fee,
                        true /*distribute_remainder*/);
                for (size_t i = 0; i < block_producer_payouts.payouts.size(); i++) {
                    const auto& payout = block_producer_payouts.payouts[i];
                    if (split_rewards[i]) {
                        verify_coinbase_tx_output(
                                *block.miner_tx,
                                height,
                                vout_index,
                                payout.address,
                                split_rewards[i]);
                        vout_index++;
                    }
                }
            }

            std::vector<uint64_t> split_rewards = cryptonote::distribute_reward_by_portions(
                    block_leader.payouts,
                    reward_parts.service_node_total,
                    true /*distribute_remainder*/);
            for (size_t i = 0; i < block_leader.payouts.size(); i++) {
                const auto& payout = block_leader.payouts[i];
                if (split_rewards[i]) {
                    verify_coinbase_tx_output(
                            *block.miner_tx, height, vout_index, payout.address, split_rewards[i]);
                    vout_index++;
                }
            }
        } break;

        case verify_mode::batched_sn_rewards: {
            cryptonote::reward_money total_payout_in_our_db{};
            for (const auto& pmt : batched_sn_payments)
                total_payout_in_our_db += pmt.amount;

            uint64_t total_payout_in_vouts = 0;
            const auto deterministic_keypair =
                    cryptonote::get_deterministic_keypair_from_height(height);
            for (size_t vout_index = 0; vout_index < block.miner_tx->vout.size(); vout_index++) {
                const auto& vout = block.miner_tx->vout[vout_index];
                const auto& batch_payment = batched_sn_payments[vout_index];

                if (!std::holds_alternative<cryptonote::txout_to_key>(vout.target))
                    throw std::runtime_error{
                            "Service node output target type should be txout_to_key"};

                constexpr uint64_t max_amount =
                        std::numeric_limits<uint64_t>::max() / cryptonote::BATCH_REWARD_FACTOR;
                if (vout.amount > max_amount)
                    throw std::runtime_error{
                            "Batched reward payout invalid: exceeds maximum possible payout size"};

                auto paid_amount = cryptonote::reward_money::from_coin(vout.amount);
                total_payout_in_vouts += paid_amount.to_coin();
                if (paid_amount != batch_payment.amount)
                    throw std::runtime_error{
                            "Batched reward payout incorrect: expected {}, not {}"_format(
                                    batch_payment.amount, paid_amount)};

                crypto::public_key out_eph_public_key{};
                if (!cryptonote::get_deterministic_output_key(
                            batch_payment.address,
                            deterministic_keypair,
                            vout_index,
                            out_eph_public_key))
                    throw std::runtime_error{"Failed to generate output one-time public key"};

                const auto& out_to_key = std::get<cryptonote::txout_to_key>(vout.target);
                if (tools::view_guts(out_to_key) != tools::view_guts(out_eph_public_key))
                    throw std::runtime_error{
                            "Output Ephermeral Public Key does not match (payment to wrong "
                            "recipient)"};
            }
            if (total_payout_in_vouts != total_payout_in_our_db.to_coin())
                throw std::runtime_error{
                        "Total service node reward amount incorrect: expected {}, not {}"_format(
                                total_payout_in_our_db.to_coin(), total_payout_in_vouts)};
        } break;

        case verify_mode::arbitrum_rewards: {
            // NOTE: No OXEN rewards are distributed
        } break;
    }
}

void service_node_list::alt_block_add(const cryptonote::block_add_info& info) {
    ZoneScoped;
    // NOTE: The premise is to search the main list and the alternative list for
    // the parent of the block we just received, generate the new Service Node
    // state with this alt-block and verify that the block passes all
    // the necessary checks.

    // On success, this function returns true, signifying the block is valid to
    // store into the alt-chain until it gathers enough blocks to cause
    // a reorganization (more checkpoints/PoW than the main chain).

    auto& block = info.block;
    if (block.major_version < hf::hf9_service_nodes)
        return;

    uint64_t block_height = block.get_height();
    state_t const* starting_state = nullptr;
    crypto::hash const block_hash = get_block_hash(block);

    auto it = m_transient->alt_state.find(block_hash);
    if (it != m_transient->alt_state.end())
        return;  // NOTE: Already processed alt-state for this block

    // NOTE: Check if alt block forks off some historical state on the canonical chain
    if (!starting_state) {
        auto it = m_transient->state_history.find(block_height - 1);
        if (it != m_transient->state_history.end() && !it->only_loaded_quorums)
            if (block.prev_id == it->block_hash)
                starting_state = &(*it);
    }

    // NOTE: Check if alt block forks off some historical alt state on an alt chain
    if (!starting_state) {
        auto it = m_transient->alt_state.find(block.prev_id);
        if (it != m_transient->alt_state.end())
            starting_state = &it->second;
    }

    if (!starting_state)
        throw std::runtime_error{
                "Received alt block but couldn't find parent state in historical state"};

    if (starting_state->block_hash != block.prev_id)
        throw std::runtime_error{
                "Unexpected state_t's hash: {}, does not match the block prev hash: {}"_format(
                        starting_state->block_hash, block.prev_id)};

    // NOTE: Generate the next Service Node list state from this Alt block.
    state_t alt_state = *starting_state;
    auto alt_sn_count = alt_state.active_service_nodes_count();
    alt_state.update_from_block(
            blockchain.db(),
            blockchain.maybe_rewards_db(),
            blockchain.nettype(),
            m_transient->state_history,
            &m_transient->alt_state,
            block,
            info.txs,
            m_service_node_keys,
            nullptr);
    // The rewards changes it made (an HF21 transition's or HF22 fixups') belong to a block that
    // isn't being added.  (If it threw instead, the next block_add discards them.)
    if (auto* sql_db = blockchain.maybe_rewards_db())
        sql_db->discard_pending();
    auto alt_it = m_transient->alt_state.find(block_hash);
    if (alt_it != m_transient->alt_state.end())
        alt_it->second = std::move(alt_state);
    else
        m_transient->alt_state.emplace(block_hash, std::move(alt_state));

    verify_block(block, true /*alt_block*/, info.checkpoint, alt_sn_count);
}

//////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////
// Serialise the hash table of SNs to the archive `ar`
template <typename Archive>
static void serialize_service_node_infos_directly(
        Archive& ar, std::string_view key, service_nodes_infos_t& sn_infos) {
    ZoneScoped;
    if constexpr (Archive::is_serializer)
        ar.tag(key);

    size_t count = sn_infos.size();
    auto array = ar.begin_array(count);
    if (Archive::is_serializer) {
        // Serialize in sorted order because it makes the resulting data considerably more
        // compressible when multiple states in a serialization have data in the same order
        std::vector<const service_nodes_infos_t::value_type*> sni;
        sni.reserve(sn_infos.size());
        for (const auto& i : sn_infos)
            sni.push_back(&i);
        std::sort(sni.begin(), sni.end(), [](const auto* a, const auto* b) {
            return a->first < b->first;
        });
        for (const auto& it : sni) {
            auto o = ar.begin_object();
            field(ar, "pubkey", const_cast<crypto::public_key&>(it->first));
            field(ar, "info", const_cast<service_node_info&>(*it->second));
        }
    } else {
        for (size_t index = 0; index < count; index++) {
            crypto::public_key key = {};
            service_node_info info = {};
            auto o = ar.begin_object();
            field(ar, "pubkey", key);
            field(ar, "info", info);
            sn_infos[key] = std::make_shared<service_node_info>(std::move(info));
        }
    }
}

// Serialize the list of blobs and quorums into a blob suitable for the DB and
// vice versa for deserialising.
template <typename Archive>
static std::string serialize_db_blob(
        Archive& ar, std::vector<std::string>& blob_list, std::deque<quorums_by_height>* quorums) {
    uint32_t version = 0;
    field(ar, "version", version);
    field(ar, "data", blob_list);
    if (quorums)
        field(ar, "quorum_states", *quorums);

    std::string result;
    if constexpr (Archive::is_serializer)
        result = ar.str();
    return result;
}

// NOTE: Private version only exposed in impl file as we don't use this outside of this file and
// only for one niche usecase at the moment, resetting the stagenet.
enum state_version {
    state_version_v0,
    state_version_v1_track_stakes,
    state_version_v2_bls381_active,
};

// Serialise the service node state into the archive `ar`. If a serializer is passed in the function
// produces the binary string and returns it. If it's deserializing the `state` object is populated
// and an empty string is returned.
template <typename Archive>
static std::string serialize_snl_directly(Archive& ar, service_node_list::state_t& state) {
    ZoneScoped;
    uint32_t version = state_version_v2_bls381_active;
    field_varint(ar, "version", version);
    field_varint(ar, "height", state.height);
    // NOTE: Serialization code struggles with the SN info stored behind a const
    // shared_ptr. We can be explicit and serialise it ourselves.
    serialize_service_node_infos_directly(ar, "infos", state.service_nodes_infos);
    field(ar, "key_image_blacklist", state.key_image_blacklist);
    field(ar, "quorums", state.quorums);
    field(ar, "only_stored_quorums", state.only_loaded_quorums);
    field(ar, "block_hash", state.block_hash);
    field(ar, "unconfirmed_l2", state.unconfirmed_l2_txes);
    field(ar, "block_leader", state.block_leader);
    field_varint(ar, "staking_requirement", state.staking_requirement);
    field(ar, "recently_removed_nodes", state.recently_removed_nodes);
    if (version >= state_version_v2_bls381_active)
        field(ar, "bls381_active", state.bls381_active);

    // NOTE: A deserialized state doesn't get its x25519/BLS lookup maps: only the current state
    // needs them, so they are only built for a state that becomes the current one.
    if constexpr (Archive::is_deserializer)
        state.version = version;

    std::string result;
    if constexpr (!Archive::is_deserializer)
        result = ar.str();
    return result;
}

std::string serialize_state(service_node_list::state_t& state) {
    serialization::binary_string_archiver ar;
    return serialize_snl_directly(ar, state);
}

void deserialize_state(std::string_view data, service_node_list::state_t& state) {
    serialization::binary_string_unarchiver ar{data};
    serialize_snl_directly(ar, state);
}

namespace {
    struct zstd_decomp_freer {
        void operator()(ZSTD_DStream* z) const { ZSTD_freeDStream(z); }
    };

    using zstd_decomp_ptr = std::unique_ptr<ZSTD_DStream, zstd_decomp_freer>;

    std::string zstd_compress(std::string_view data, int level, std::string_view prefix = {}) {
        std::string compressed;
        compressed.resize(ZSTD_compressBound(data.size()) + prefix.size());
        auto size = ZSTD_compress(
                compressed.data() + prefix.size(),
                compressed.size() - prefix.size(),
                data.data(),
                data.size(),
                level);
        if (ZSTD_isError(size))
            throw std::runtime_error{"Compression failed: {}"_format(ZSTD_getErrorName(size))};

        compressed.resize(prefix.size() + size);
        std::copy(prefix.begin(), prefix.end(), compressed.begin());
        return compressed;
    }

    std::optional<std::string> zstd_decompress(std::string_view data) {
        zstd_decomp_ptr z_decompressor{ZSTD_createDStream()};
        auto* zds = z_decompressor.get();

        ZSTD_initDStream(zds);
        ZSTD_inBuffer input{.src = data.data(), .size = data.size(), .pos = 0};
        std::array<char, 4096> out_buf;
        ZSTD_outBuffer output{.dst = out_buf.data(), .size = out_buf.size(), .pos = 0};

        uint64_t decompressed_size = ZSTD_getFrameContentSize(data.data(), data.size());
        if (decompressed_size == ZSTD_CONTENTSIZE_UNKNOWN ||
            decompressed_size == ZSTD_CONTENTSIZE_ERROR)
            return std::nullopt;

        std::string decompressed;
        decompressed.reserve(decompressed_size);

        size_t ret;
        do {
            output.pos = 0;
            if (ret = ZSTD_decompressStream(zds, &output, &input); ZSTD_isError(ret))
                return std::nullopt;
            decompressed.append(out_buf.data(), output.pos);
        } while (ret > 0 || input.pos < input.size);

        return decompressed;
    }

    // Magic byte we prepend to distinguish between compressed data and uncompressed data in earlier
    // releases.  (All stored data begins with a version value that never gets this high and so
    // can't false-trigger the magic byte detection).
    constexpr auto MAGIC_COMPRESSED_BLOB_PREFIX = "\x7f"sv;

    // In mainnet testing there are big gains until 5, but above that gains are very small:
    constexpr int ARCHIVE_STATE_COMPRESS_LEVEL = 5;
    // The short term state is significantly more compressible (since most states in it are nearly
    // identical) and has decent compression improvements up until 10 or so.
    constexpr int SHORT_TERM_STATE_COMPRESS_LEVEL = 10;

}  // namespace

static void archive_state(cryptonote::BlockchainDB& db, service_node_list::state_t& state) {
    serialization::binary_string_archiver ba;
    auto serialized = serialize_snl_directly(ba, state);
    // Quorum-only states are almost entirely service node pubkeys, which don't compress at all.
    db.put_service_node_archive(
            state.height,
            state.only_loaded_quorums ? serialized
                                      : zstd_compress(serialized, ARCHIVE_STATE_COMPRESS_LEVEL),
            state.only_loaded_quorums);
}

static std::optional<service_node_list::state_t> parse_archived_state(
        std::string_view data, service_node_list* snl, uint64_t height) {
    // A serialized state begins with its (small) version varint, so it can't be mistaken for the
    // start of a zstd frame.
    std::optional<std::string> inflated;
    if (data.size() >= 4 && oxenc::load_little_to_host<uint32_t>(data.data()) == ZSTD_MAGICNUMBER) {
        inflated = zstd_decompress(data);
        if (!inflated) {
            log::warning(logcat, "Failed to decompress archived SN state at height {}", height);
            return std::nullopt;
        }
        data = *inflated;
    }

    service_node_list::state_t state{snl};
    try {
        serialization::binary_string_unarchiver ar{data};
        serialize_snl_directly(ar, state);
    } catch (const std::exception& e) {
        log::warning(
                logcat,
                "Failed to deserialize archived SN state at height {}: {}",
                height,
                e.what());
        return std::nullopt;
    }
    return state;
}

static std::optional<service_node_list::state_t> load_archived_state(
        const cryptonote::BlockchainDB& db, service_node_list* snl, uint64_t height) {
    if (auto blob = db.get_service_node_archive(height))
        return parse_archived_state(*blob, snl, height);
    return std::nullopt;
}

// Whether the archive keeps the stored state at `height`: the full state at each archive
// interval, and the quorums of the heights before one.
static bool archive_keeps(const cryptonote::network_config& netconf, uint64_t height) {
    const uint64_t offset = height % netconf.HISTORY_ARCHIVE_INTERVAL;
    return offset == 0 || offset >= netconf.HISTORY_ARCHIVE_INTERVAL - PREDECESSOR_QUORUMS;
}

// Deletes the stored states with heights in [begin, end), other than those the archive keeps.
static void delete_unarchived_states(
        cryptonote::BlockchainDB& db,
        const cryptonote::network_config& netconf,
        uint64_t begin,
        uint64_t end) {
    const uint64_t interval = netconf.HISTORY_ARCHIVE_INTERVAL;
    while (begin < end) {
        if (archive_keeps(netconf, begin)) {
            ++begin;
            continue;
        }
        const uint64_t next_kept = begin - begin % interval + interval - PREDECESSOR_QUORUMS;
        const uint64_t stop = std::min(end, next_kept);
        db.delete_service_node_archives(begin, stop);
        begin = stop;
    }
}

// Whether the quorums of the heights before a stored full state are stored too, which replaying
// blocks from that state needs.
static bool has_predecessor_quorums(const cryptonote::BlockchainDB& db, uint64_t height) {
    for (uint64_t h = height > PREDECESSOR_QUORUMS ? height - PREDECESSOR_QUORUMS : 0; h < height;
         h++)
        if (!db.get_service_node_archive(h))
            return false;
    return true;
}

// Whether there is a stored full state in [min_height, height] that find_restorable_state would
// restore (without parsing it).
static bool has_restorable_state(
        const cryptonote::BlockchainDB& db,
        uint64_t min_height,
        uint64_t height,
        const std::function<bool(uint64_t)>& usable) {
    for (auto found = db.get_newest_full_service_node_archive(height);
         found && found->first >= min_height;
         found = found->first ? db.get_newest_full_service_node_archive(found->first - 1)
                              : std::nullopt)
        if (usable(found->first) && has_predecessor_quorums(db, found->first))
            return true;
    return false;
}

// The newest stored full state in [min_height, height] that can be restored (see
// has_predecessor_quorums), and that `usable` accepts the height of, if any.
static std::optional<service_node_list::state_t> find_restorable_state(
        const cryptonote::BlockchainDB& db,
        service_node_list* snl,
        uint64_t min_height,
        uint64_t height,
        const std::function<bool(uint64_t)>& usable) {
    for (auto found = db.get_newest_full_service_node_archive(height);
         found && found->first >= min_height;
         found = found->first ? db.get_newest_full_service_node_archive(found->first - 1)
                              : std::nullopt) {
        if (!usable(found->first) || !has_predecessor_quorums(db, found->first))
            continue;
        if (auto state = parse_archived_state(found->second, snl, found->first))
            return state;
    }
    return std::nullopt;
}

bool service_node_list::states_in_db() const {
    return blockchain.db().sqlite_database() != nullptr;
}

uint64_t service_node_list::kept_history_window() const {
    return cryptonote::history_window(
            blockchain.nettype(),
            blockchain.db().history(),
            blockchain.get_current_blockchain_height());
}

void service_node_list::store_state_snapshot() {
    ZoneScoped;
    std::lock_guard lock{m_sn_mutex};
    auto& db = blockchain.db();
    const auto& netconf = get_config(blockchain.nettype());
    const uint64_t height = m_state.height;
    assert(height % STATE_SNAPSHOT_INTERVAL == 0);

    // Kept: the full states of the last two snapshots, which can be restored from, each with the
    // quorums of the heights before it; and the quorums --store-quorum-history asks for.  (The
    // full state of the snapshot before those is still inside the window, but some of the quorums
    // before it aren't, so it isn't restorable; its own quorums are needed by the one after it.)
    // A node keeping a limited history keeps every snapshot within that history instead, so that a
    // rewind to anywhere in it can be restored to, as it has no archive to fall back on.
    constexpr uint64_t keep_window = STATE_SNAPSHOT_INTERVAL + PREDECESSOR_QUORUMS;
    const uint64_t history_window = kept_history_window();
    const uint64_t keep_quorums_window =
            history_window ? history_window : std::max(keep_window, m_store_quorum_history);

    // A rescan doesn't write snapshots that it would delete again before reaching the top of the
    // chain.  (It still deletes what drops out of the window, so nothing gets left behind.)
    const uint64_t below_top = blockchain.get_current_blockchain_height() - 1 - height;
    if (below_top < STATE_SNAPSHOT_INTERVAL ||
        below_top - STATE_SNAPSHOT_INTERVAL <= keep_quorums_window) {
        archive_state(db, m_state);
        for (uint64_t h = height > PREDECESSOR_QUORUMS ? height - PREDECESSOR_QUORUMS : 0;
             h < height;
             h++) {
            // The previous snapshot (or the archive) stored some of these already.
            if (db.get_service_node_archive(h))
                continue;
            auto it = m_transient->state_history.find(h);
            if (it == m_transient->state_history.end())
                continue;
            state_t quorums{this};
            quorums.only_loaded_quorums = true;
            quorums.quorums = it->quorums;
            quorums.height = h;
            archive_state(db, quorums);
        }
    }

    // The snapshot's full state that is now leaving the window: when its quorums are still to be
    // kept for the quorum history, it becomes just those.
    if (!history_window && height >= 3 * STATE_SNAPSHOT_INTERVAL) {
        const uint64_t leaving = height - 3 * STATE_SNAPSHOT_INTERVAL;
        if (height - leaving <= keep_quorums_window && !archive_keeps(netconf, leaving)) {
            if (auto stored = load_archived_state(db, this, leaving);
                stored && !stored->only_loaded_quorums) {
                state_t quorums{this};
                quorums.only_loaded_quorums = true;
                quorums.quorums = std::move(stored->quorums);
                quorums.height = leaving;
                archive_state(db, quorums);
            }
        }
    }

    if (height > keep_quorums_window) {
        const uint64_t end = height - keep_quorums_window;
        delete_unarchived_states(
                db,
                netconf,
                end > STATE_SNAPSHOT_INTERVAL ? end - STATE_SNAPSHOT_INTERVAL : 0,
                end);
    }
}

bool service_node_list::store(uint64_t state_height) {
    ZoneScoped;
    if (!blockchain.has_db())
        return false;  // Haven't been initialized yet

    // The states are rows of the blockchain database instead, written by store_state_snapshot
    // inside the transactions of the blocks they're for: there's nothing more to store, and no
    // blob to write.
    if (states_in_db())
        return true;

    auto hf_version = blockchain.get_network_version();
    if (hf_version < hf::hf9_service_nodes)
        return true;

    // NOTE: Convert the runtime SNL data into a format suitable for serialization into the DB
    // NOTE: Must lock blockchain to prevent other threads from opening a batch whilst we have a
    // db_wtxn_guard open which breaks LMDB.
    // TODO: db_wtxn_guard looks like it could be replaced with an RAII class that does
    // batch_start and batch_stop, consider repurposing LockedTXN and or merging them all into one.
    auto locks = tools::unique_locks(m_sn_mutex, blockchain);

    std::vector<std::string> history_blob_list;
    history_blob_list.resize(m_transient->state_history.size() + 1 /*curr*/);

    tools::threadpool& tpool = tools::threadpool::getInstance();
    tools::threadpool::waiter tpool_waiter = {};

    // NOTE: Serialize recent SNL state(s)
    {
        size_t history_index = 0;
        for (auto& it : m_transient->state_history) {
            std::string& dest = history_blob_list[history_index++];
            tpool.submit(&tpool_waiter, [&dest, &it]() {
                serialization::binary_string_archiver ba;
                dest = serialize_snl_directly(ba, const_cast<state_t&>(it));
            });
        }

        // NOTE: Serialize current state into the recent store
        std::string& curr = history_blob_list[history_index++];
        tpool.submit(&tpool_waiter, [&curr, this]() {
            serialization::binary_string_archiver ba;
            curr = serialize_snl_directly(ba, m_state);
        });
    }

    while (!tpool_waiter.wait_for(10s)) {
        log::debug(logcat, "SNL store, waiting on serialization");
        if (state_height)
            tools::systemd_extend_timeout(
                    120s, "Storing the service node list state at height {}"_format(state_height));
    }

    // NOTE: Store blobs to DB
    {
        ZoneScopedN("Store blobs to DB");
        auto& db = blockchain.db();
        cryptonote::db_wtxn_guard txn_guard{db};

        {
            TracyCZoneN(serialize_step, "Serialize and compress history array of blobs", true);
            serialization::binary_string_archiver ar;
            // The blob format has a list of stored quorums; those are archive rows instead (see
            // process_block), so it is written empty.
            std::deque<quorums_by_height> no_quorums;
            auto db_blob = zstd_compress(
                    serialize_db_blob(ar, history_blob_list, &no_quorums),
                    SHORT_TERM_STATE_COMPRESS_LEVEL,
                    MAGIC_COMPRESSED_BLOB_PREFIX);

            TracyCZoneEnd(serialize_step);
            db.set_service_node_data(db_blob, /*long_term = */ false);
            log::debug(logcat, "SNL store, finished storing short term state");
        }
    }

    return true;
}

uptime_proof::Proof service_node_list::generate_uptime_proof(
        hf hardfork,
        const oxen::quic::ipv4& public_ip,
        uint16_t storage_https_port,
        uint16_t storage_omq_port,
        std::array<uint16_t, 3> ss_version,
        uint16_t quorumnet_port,
        std::array<uint16_t, 3> sr_version,
        std::array<uint16_t, 3> lokinet_version) const {
    const auto& keys = *m_service_node_keys;
    return uptime_proof::Proof{
            hardfork,
            bls381_active(),
            blockchain.nettype(),
            public_ip,
            storage_https_port,
            storage_omq_port,
            ss_version,
            quorumnet_port,
            blockchain.l2_tracker().get_l2_heights().synced,
            sr_version,
            lokinet_version,
            keys};
}

template <typename T>
static bool update_val(T& val, const T& to) {
    if (val != to) {
        val = to;
        return true;
    }
    return false;
}

proof_info::proof_info() : proof(std::make_unique<uptime_proof::Proof>()) {}

void proof_info::store(const crypto::public_key& pubkey, cryptonote::Blockchain& blockchain) {
    if (!proof)
        proof = std::make_unique<uptime_proof::Proof>();
    std::unique_lock lock{blockchain};
    auto& db = blockchain.db();
    db.set_service_node_proof(pubkey, *this);
}

std::pair<bool, bool> proof_info::update(
        uint64_t ts,
        std::unique_ptr<uptime_proof::Proof> new_proof,
        const crypto::x25519_public_key& pk_x2) {
    bool update_db = false;
    bool contact_changed = !proof || proof->contact_info_changed(*new_proof);
    if (!proof || *proof != *new_proof) {
        update_db = true;
        proof = std::move(new_proof);
    }
    update_db |= update_val(timestamp, ts);
    effective_timestamp = timestamp;
    pubkey_x25519 = pk_x2;

    // Track an IP change (so that the obligations quorum can penalize for IP changes)
    // We only keep the two most recent because all we really care about is whether it had more than
    // one
    //
    // If we already know about the IP, update its timestamp:
    auto now = std::time(nullptr);
    if (public_ips[0].first != oxen::quic::ipv4{} && public_ips[0].first == proof->public_ip)
        public_ips[0].second = now;
    else if (public_ips[1].first != oxen::quic::ipv4{} && public_ips[1].first == proof->public_ip)
        public_ips[1].second = now;
    // Otherwise replace whichever IP has the older timestamp
    else if (public_ips[0].second > public_ips[1].second)
        public_ips[1] = {proof->public_ip, now};
    else
        public_ips[0] = {proof->public_ip, now};

    return {update_db, contact_changed};
}

void proof_info::update_pubkey(const crypto::ed25519_public_key& pk) {
    if (pk == proof->pubkey_ed25519)
        return;
    if (pk && 0 == crypto_sign_ed25519_pk_to_curve25519(pubkey_x25519.data(), pk.data())) {
        proof->pubkey_ed25519 = pk;
    } else {
        log::warning(
                logcat,
                "Failed to derive x25519 pubkey from ed25519 pubkey {}",
                proof->pubkey_ed25519);
        pubkey_x25519.zero();
        proof->pubkey_ed25519.zero();
    }
}

bool service_node_list::state_t::should_keep_info(
        const crypto::public_key& pubkey, std::chrono::nanoseconds proof_age) const {
    if (proof_age < INFO_PRUNING_LAG || service_nodes_infos.count(pubkey))
        return true;

    for (const auto& recently_removed : recently_removed_nodes)
        if (recently_removed.service_node_pubkey == pubkey)
            return true;

    return false;
}

std::optional<std::string> proof_key_mismatch(
        const uptime_proof::Proof& proof,
        const service_node_info& info,
        hf hf_version,
        bool bls381_active) {
    // Through HF22 we were not actually enforcing that the BLS pubkey in the proof matched the SN's
    // pubkey, and so a node using a different bls pubkey would still have its proofs accepted, but
    // would send invalid BLS signatures for the contract.  Starting at HF23 such proofs are
    // rejected, until proofs stop carrying the BN254 key.
    if (!bls381_active && hf_version > hf::hf22_eth_fixup &&
        proof.pubkey_bls != info.bls_public_key)
        return "BLS pubkey does not match registration pubkey";

    // A node whose BLS12-381 key is in the rewards contract must sign with that key, or its
    // signatures would not count in the contract.  Before the key is recorded, any key is accepted.
    if (info.bls381_public_key && proof.pubkey_bls381 != info.bls381_public_key)
        return "BLS12-381 pubkey {} does not match the recorded pubkey {}"_format(
                proof.pubkey_bls381, info.bls381_public_key);

    return std::nullopt;
}

bool service_node_list::handle_uptime_proof(
        std::unique_ptr<uptime_proof::Proof> proof,
        bool& my_uptime_proof_confirmation,
        crypto::x25519_public_key& x25519_pkey) {
    auto vers = get_network_version_revision(
            blockchain.nettype(), blockchain.get_current_blockchain_height() - 1);
    auto& netconf = get_config(blockchain.nettype());
    auto now = std::chrono::system_clock::now();
    // Once the rewards contract has switched to BLS12-381 keys, proofs no longer carry the BN254
    // key and its proof of possession (see uptime_proof::Proof), so neither is checked.
    const bool bls381 = bls381_active();

    if (!proof->pubkey_ed25519) {
        log::debug(logcat, "Rejecting uptime proof: ed25519 pubkey missing from proof");
        return false;
    }

    // Validate proof version, timestamp range,
    auto time_deviation = now - std::chrono::system_clock::from_time_t(proof->timestamp);
    if (time_deviation > netconf.UPTIME_PROOF_TOLERANCE ||
        time_deviation < -netconf.UPTIME_PROOF_TOLERANCE) {
        log::debug(
                logcat,
                "Rejecting uptime proof from {}: timestamp is too far from now",
                proof->pubkey_ed25519);
        return false;
    }

    using component =
            std::tuple<std::string_view, bool, std::array<uint16_t, 3>, std::array<uint16_t, 3>>;
    for (auto const& min : MIN_UPTIME_PROOF_VERSIONS(blockchain.nettype())) {
        if (vers < min.hardfork_revision)
            continue;

        for (const auto& [name, have_component, ver, min_ver] : {
                     // clang-format off
                     component{"oxend", true, proof->version, min.oxend},
                     component{"lokinet", netconf.HAVE_LOKINET, proof->lokinet_version, min.lokinet},
                     component{"storage server", netconf.HAVE_STORAGE_SERVER, proof->storage_server_version, min.storage_server},
                     component{"session router", netconf.HAVE_SESSION_ROUTER, proof->session_router_version, min.session_router},
                     // clang-format on
             }) {
            if (have_component && ver < min_ver) {
                log::debug(
                        logcat,
                        "Rejecting uptime proof from {}: {} v{}+ is required for v{}.{}+ "
                        "network proofs; proof contains v{}",
                        proof->pubkey_ed25519,
                        name,
                        tools::join(".", min_ver),
                        static_cast<int>(vers.first),
                        vers.second,
                        tools::join(".", ver));
                return false;
            }
        }
    }

    if (!debug_allow_local_ips && !proof->public_ip.is_public()) {
        log::debug(
                logcat,
                "Rejecting uptime proof from {}: public_ip is not actually public",
                proof->pubkey_ed25519);
        return false;
    }

    crypto::x25519_public_key derived_x25519_pubkey{};
    if (0 != crypto_sign_ed25519_pk_to_curve25519(
                     derived_x25519_pubkey.data(), proof->pubkey_ed25519.data()) ||
        !derived_x25519_pubkey) {
        log::debug(
                logcat,
                "Rejecting uptime proof from {}: invalid ed25519 pubkey included in proof "
                "(x25519 derivation failed)",
                proof->pubkey_ed25519);
        return false;
    }

    // BLS pubkey and verification: these only get sent during the HF20 transition; for HF21+ the
    // data will be stored in the SN registration data itself. BLS verification is reenabled from
    // HF22 onwards to detect nodes with mismatching BLS keys from their initial registration.
    if (!bls381 &&
        (vers.first == feature::ETH_TRANSITION || vers.first >= cryptonote::hf::hf22_eth_fixup)) {
        // BLS pubkey and signature verification
        if (!proof->pubkey_bls || !proof->pop_bls) {
            log::debug(
                    logcat,
                    "Rejecting uptime proof from {}: missing BLS pubkey/pop",
                    proof->pubkey_ed25519);
            return false;
        }

        auto pop = tools::concat_guts<uint8_t>(proof->pubkey_bls, proof->pubkey_ed25519);
        if (!eth::verify(
                    blockchain.nettype(),
                    proof->pop_bls,
                    proof->pubkey_bls,
                    pop,
                    &crypto::null<eth::address>)) {
            log::debug(
                    logcat,
                    "Rejecting uptime proof from {}: BLS proof of possession verification "
                    "failed",
                    proof->pubkey_ed25519);
            return false;
        }
    }

    if (proof->qnet_port == 0) {
        log::debug(
                logcat,
                "Rejecting uptime proof from {}: invalid quorumnet port in uptime proof",
                proof->pubkey_ed25519);
        return false;
    }

    // TODO: I think we still want to accept proofs for nodes in the recently_removed_nodes list
    // so that those nodes can still participate in BLS aggregation because those nodes are still in
    // the smart contract (and hence still have their BLS key contributing to the master
    // aggregate public key in the contract).
    //
    // By keeping the proofs around, we will get their IP address and port kept up to date
    // such that they partake in aggregating a signature to remove themselves from the list. This
    // isn't a problem with just 1 node that exits, but if there were a mass exit of 30% of the
    // network this may cause problems if they don't participate in the BLS aggregation step.
    auto locks = tools::unique_locks(blockchain, m_sn_mutex, m_x25519_map_mutex);
    auto pubkey = proof->pubkey();
    auto it = m_state.service_nodes_infos.find(pubkey);
    if (it == m_state.service_nodes_infos.end()) {
        log::debug(
                logcat,
                "Rejecting uptime proof from {}: no such service node is currently registered",
                proof->pubkey_ed25519);
        return false;
    }

    auto& iproof = proofs[pubkey];

    if (now <= std::chrono::system_clock::from_time_t(iproof.timestamp) +
                       std::chrono::seconds{netconf.UPTIME_PROOF_FREQUENCY} / 2) {

        // NOTE: In the local devnet we rapidly advance past multiple hard-forks to reach the
        // ETH_TRANSITION hardfork. At this hard-fork the BLS keys are transmitted around the
        // network with a proof-of-possession ensuring that each node that will participate in the
        // new network will be added to the new network under their new moniker.
        //
        // The local-devnet reaches the transition stage very quickly (<1min) and has a need to
        // re-submit uptime proofs upon entering the transition hardfork. This time-gate blocks the
        // uptime proofs from propagating and causes the devnet to migrate the Ethereum w/ no BLS
        // keys populated.
        //
        // This causes all BLS requests like rewards claim to fail. Having this check here
        // overides that and ensures that in the devnet, when we arrive at the hardfork we're
        // permitted to submit the proof with the keys.
        //
        // Note that prior to this branch here, the key has been validated to be non-null and that
        // the node has the secret key. This code will only permit an 'early' proof if the
        // receipient has not received the BLS key for the sender yet.
        bool reject_proof = true;
        if (netconf.NETWORK_TYPE == cryptonote::network_type::LOCALDEV)
            reject_proof = it->second->bls_public_key && proof->qnet_port;

        if (reject_proof) {
            log::debug(
                    logcat,
                    "Rejecting uptime proof from {}: already received one uptime proof for this "
                    "node recently",
                    proof->pubkey_ed25519);
            return false;
        }
    }

    if (auto mismatch = proof_key_mismatch(*proof, *it->second, vers.first, bls381)) {
        log::debug(logcat, "Rejecting uptime proof from {}: {}", proof->pubkey_ed25519, *mismatch);
        return false;
    }

    if (m_service_node_keys && proof->pubkey_ed25519 == m_service_node_keys->pub_ed25519) {
        my_uptime_proof_confirmation = true;
        log::info(
                globallogcat,
                fg(fmt::terminal_color::green),
                "Received uptime-proof confirmation back from network for Service Node (yours): {}",
                proof->pubkey_ed25519);
    } else {
        my_uptime_proof_confirmation = false;
        log::debug(logcat, "Accepted uptime proof from {}", proof->pubkey_ed25519);
    }

    auto [updated, contact_changed] = iproof.update(
            std::chrono::system_clock::to_time_t(now), std::move(proof), derived_x25519_pubkey);
    if (updated)
        iproof.store(pubkey, blockchain);

    if (contact_changed && snode_addr_change_notifier)
        snode_addr_change_notifier(*iproof.proof, derived_x25519_pubkey);

    return true;
}

void service_node_list::cleanup_proofs() {
    log::debug(logcat, "Cleaning up expired SN proofs");
    auto locks = tools::unique_locks(m_sn_mutex, blockchain);
    auto now = std::chrono::system_clock::now();
    auto& db = blockchain.db();
    cryptonote::db_wtxn_guard guard{db};
    for (auto it = proofs.begin(); it != proofs.end();) {
        auto& pubkey = it->first;
        auto& proof = it->second;

        if (!m_state.should_keep_info(
                    pubkey, now - std::chrono::system_clock::from_time_t(proof.timestamp))) {
            db.remove_service_node_proof(pubkey);
            it = proofs.erase(it);
        } else
            ++it;
    }
}

crypto::public_key service_node_list::find_public_key(
        const crypto::x25519_public_key& x25519) const {
    if (cryptonote::is_hard_fork_at_least(
                blockchain.nettype(),
                feature::SN_PK_IS_ED25519,
                blockchain.get_current_blockchain_height())) {
        std::lock_guard lock{m_sn_mutex};
        if (auto it = m_state.x25519_map.find(x25519); it != m_state.x25519_map.end())
            return it->second;

    } else {
        // TODO: this can be dropped post-HF21
        std::shared_lock lock{m_x25519_map_mutex};
        if (auto it = x25519_to_pub.find(x25519); it != x25519_to_pub.end())
            return it->second.first;
    }
    return crypto::null<crypto::public_key>;
}

crypto::public_key service_node_list::state_t::find_public_key(
        const eth::bls_public_key& bls_pubkey) const {
    if (!bls_pubkey)
        return crypto::null<crypto::public_key>;
    if (auto it = bls_map.find(bls_pubkey); it != bls_map.end())
        return it->second;
    return crypto::null<crypto::public_key>;
}

crypto::public_key service_node_list::find_public_key(const eth::bls_public_key& bls_pubkey) const {
    std::lock_guard lock{m_sn_mutex};
    return m_state.find_public_key(bls_pubkey);
}

crypto::public_key service_node_list::find_public_key_registered(
        const eth::bls_public_key& bls_pubkey) const {
    std::lock_guard lock{m_sn_mutex};
    auto pk = m_state.find_public_key(bls_pubkey);
    if (pk && !m_state.service_nodes_infos.count(pk))
        pk = crypto::null<crypto::public_key>;
    return pk;
}

crypto::public_key service_node_list::get_random_pubkey() {
    std::lock_guard lock{m_sn_mutex};
    if (auto it = tools::select_randomly(
                m_state.service_nodes_infos.begin(), m_state.service_nodes_infos.end());
        it != m_state.service_nodes_infos.end()) {
        return it->first;
    }
    return crypto::null<crypto::public_key>;
}

// Deprecated: can be remove after HF21
void service_node_list::initialize_x25519_map() {
    auto locks = tools::unique_locks(m_sn_mutex, m_x25519_map_mutex);

    auto now = std::time(nullptr);
    for (const auto& pk_info : m_state.service_nodes_infos) {
        auto it = proofs.find(pk_info.first);
        if (it == proofs.end())
            continue;
        if (const auto& x2_pk = it->second.pubkey_x25519)
            x25519_to_pub.emplace(x2_pk, std::make_pair(pk_info.first, now));
    }
}

std::string service_node_list::remote_lookup(std::string_view xpk) {
    if (xpk.size() != sizeof(crypto::x25519_public_key))
        return "";
    auto x25519_pub = tools::make_from_guts<crypto::x25519_public_key>(xpk);

    auto pubkey = find_public_key(x25519_pub);
    if (!pubkey) {
        log::debug(
                logcat,
                "no connection available: could not find primary pubkey from x25519 pubkey {}",
                x25519_pub);
        return "";
    }

    bool found = false;
    oxen::quic::ipv4 ip{};
    uint16_t port = 0;
    for_each_service_node_info_and_proof(&pubkey, &pubkey + 1, [&](auto&, auto&, auto& proof) {
        found = true;
        ip = proof.proof->public_ip;
        port = proof.proof->qnet_port;
    });

    if (!found) {
        log::debug(logcat, "no connection available: primary pubkey {} is not registered", pubkey);
        return "";
    }
    if (ip == oxen::quic::ipv4{} || !port) {
        log::debug(
                logcat,
                "no connection available: service node {} has no associated ip and/or port",
                pubkey);
        return "";
    }

    return "tcp://{}:{}"_format(ip, port);
}

void service_node_list::record_checkpoint_participation(
        crypto::public_key const& pubkey, uint64_t height, bool participated) {
    std::lock_guard lock(m_sn_mutex);
    if (m_state.service_nodes_infos.count(pubkey))
        proofs[pubkey].checkpoint_participation.add({height, participated});
}

void service_node_list::record_pulse_participation(
        crypto::public_key const& pubkey, uint64_t height, uint8_t round, bool participated) {
    std::lock_guard lock(m_sn_mutex);
    if (m_state.service_nodes_infos.count(pubkey))
        proofs[pubkey].pulse_participation.add({height, round, participated});
}

void service_node_list::record_timestamp_participation(
        crypto::public_key const& pubkey, bool participated) {
    std::lock_guard lock(m_sn_mutex);
    if (m_state.service_nodes_infos.count(pubkey))
        proofs[pubkey].timestamp_participation.add({participated});
}

void service_node_list::record_timesync_status(crypto::public_key const& pubkey, bool synced) {
    std::lock_guard lock(m_sn_mutex);
    if (m_state.service_nodes_infos.count(pubkey))
        proofs[pubkey].timesync_status.add({synced});
}

std::vector<bool> service_node_list::l2_pending_state_votes() const {
    std::lock_guard lock{m_sn_mutex};
    std::vector<bool> votes;
    auto& l2_tracker = blockchain.l2_tracker();
    votes.reserve(m_state.unconfirmed_l2_txes.size());
    for (auto& [txid, confirm_info] : m_state.unconfirmed_l2_txes) {
        votes.push_back(std::visit(
                [&l2_tracker, &txid]<typename T>(const T& evt) -> bool {
                    if constexpr (std::is_same_v<T, std::monostate>)
                        throw std::runtime_error{
                                "Internal error: did not find required state data for pending unconfirmed tx {}"_format(
                                        txid)};
                    else
                        return l2_tracker.get_vote_for(evt);
                },
                eth::extract_event(blockchain.db().get_tx(txid))));
    }
    return votes;
}

uint64_t service_node_list::get_staking_requirement() const {
    std::lock_guard lock{m_sn_mutex};
    return m_state.get_staking_requirement(blockchain.nettype());
}

uint64_t service_node_list::state_t::get_staking_requirement(
        cryptonote::network_type nettype) const {
    if (get_network_version(nettype, height) >= feature::ETH_BLS && staking_requirement > 0)
        // Contract-overridden staking requirement:
        return staking_requirement;

    return get_default_staking_requirement(nettype, height);
}

std::optional<bool> proof_info::reachable_stats::reachable(
        const std::chrono::steady_clock::time_point& now) const {
    if (last_reachable >= last_unreachable)
        return true;
    if (last_unreachable > now - cryptonote::REACHABLE_MAX_FAILURE_VALIDITY)
        return false;
    // Last result was a failure, but it was a while ago, so we don't know for sure that it isn't
    // reachable now:
    return std::nullopt;
}

bool proof_info::reachable_stats::unreachable_for(
        std::chrono::seconds threshold, const std::chrono::steady_clock::time_point& now) const {
    if (auto maybe_reachable = reachable(now);
        !maybe_reachable /*stale*/ || *maybe_reachable /*good*/)
        return false;
    if (first_unreachable > now - threshold)
        return false;  // Unreachable, but for less than the grace time
    return true;
}

bool service_node_list::set_peer_reachable(
        const crypto::public_key& pubkey,
        std::string_view service,
        proof_info::reachable_stats& reach,
        bool reachable) {

    // (See .h for overview description)

    std::lock_guard lock{m_sn_mutex};

    if (!m_state.service_nodes_infos.count(pubkey)) {
        log::debug(
                logcat,
                "Dropping {} reachable report: {} is not a registered SN pubkey",
                service,
                pubkey);
        return false;
    }

    log::debug(
            logcat,
            "Received {} {} report for SN {}",
            service,
            reachable ? "reachable" : "UNREACHABLE",
            pubkey);

    const auto now = std::chrono::steady_clock::now();

    if (reachable) {
        reach.last_reachable = now;
        reach.first_unreachable = NEVER;
    } else {
        reach.last_unreachable = now;
        if (reach.first_unreachable == NEVER)
            reach.first_unreachable = now;
    }

    return true;
}

bool service_node_list::set_storage_server_peer_reachable(
        const crypto::public_key& pubkey, bool reachable) {
    return set_peer_reachable(pubkey, "storage server", proofs[pubkey].ss_reachable, reachable);
}

bool service_node_list::set_lokinet_peer_reachable(
        const crypto::public_key& pubkey, bool reachable) {
    return set_peer_reachable(pubkey, "lokinet", proofs[pubkey].lokinet_reachable, reachable);
}

bool service_node_list::set_session_router_peer_reachable(
        const crypto::public_key& pubkey, bool reachable) {
    return set_peer_reachable(pubkey, "session router", proofs[pubkey].sr_reachable, reachable);
}

static quorum_manager quorum_for_serialization_to_quorum_manager(
        quorum_for_serialization const& source) {
    quorum_manager result = {};
    result.obligations = std::make_shared<quorum>(
            source.quorums[static_cast<uint8_t>(quorum_type::obligations)]);

    // Don't load any checkpoints that shouldn't exist (see the comment in generate_quorums as to
    // why the `+BUFFER` term is here).
    if ((source.height + REORG_SAFETY_BUFFER_BLOCKS_POST_HF12) % CHECKPOINT_INTERVAL == 0)
        result.checkpointing = std::make_shared<quorum>(
                source.quorums[static_cast<uint8_t>(quorum_type::checkpointing)]);

    return result;
}

service_node_list::state_t::state_t(service_node_list& snl, state_serialized&& state) :
        block_hash{state.block_hash},
        only_loaded_quorums{state.only_stored_quorums},
        key_image_blacklist{std::move(state.key_image_blacklist)},
        height{state.height},
        block_leader{std::move(state.block_leader)},
        unconfirmed_l2_txes{std::move(state.unconfirmed_l2_txes)},
        recently_removed_nodes{std::move(state.recently_removed_nodes)},
        staking_requirement{state.staking_requirement},
        sn_list{&snl} {
    ZoneScoped;
    if (state.version == state_serialized::version_t::version_0)
        block_hash = sn_list->blockchain.get_block_id_by_height(height);

    for (auto& pubkey_info : state.infos) {
        ZoneScopedN("Load SN into SNL");
        using version_t = service_node_info::version_t;
        auto& info = const_cast<service_node_info&>(*pubkey_info.info);
        if (info.version < version_t::v1_add_registration_hf_version) {
            info.version = version_t::v1_add_registration_hf_version;
            info.registration_hf_version =
                    sn_list->blockchain.get_network_version(pubkey_info.info->registration_height);
        }
        if (info.version < version_t::v4_noproofs) {
            // Nothing to do here (the missing data will be generated in the new proofs db via
            // uptime proofs).
            info.version = version_t::v4_noproofs;
        }
        if (info.version < version_t::v5_pulse_recomm_credit) {
            // If it's an old record then assume it's from before oxen 8, in which case there were
            // only two valid values here: initial for a node that has never been recommissioned, or
            // 0 for a recommission.

            if (info.decommission_count <= info.is_decommissioned())
                // Has never been decommissioned (or is currently in the first decommission), so add
                // initial starting credit
                info.recommission_credit = get_config(sn_list->blockchain.nettype())
                                                   .BLOCKS_IN(DECOMMISSION_INITIAL_CREDIT);
            else
                info.recommission_credit = 0;

            info.pulse_sorter.last_height_validating_in_quorum = info.last_reward_block_height;
            info.version = version_t::v5_pulse_recomm_credit;
        }
        if (info.version < version_t::v6_reassign_sort_keys) {
            info.pulse_sorter = {};
            info.version = version_t::v6_reassign_sort_keys;
        }
        if (info.version < version_t::v7_decommission_reason) {
            // Nothing to do here (leave consensus reasons as 0s)
            info.version = version_t::v7_decommission_reason;
        }

        if (info.version < version_t::v8_ethereum_address) {
            // Nothing to do here
            info.version = version_t::v8_ethereum_address;
        }
        if (info.version < version_t::v9_bls381_pubkey) {
            // Nothing to do here: the BLS12-381 key stays null until it is loaded.
            info.version = version_t::v9_bls381_pubkey;
        }
        // Make sure we handled any future state version upgrades:
        assert(info.version == tools::enum_top<decltype(info.version)>);
        service_nodes_infos.emplace(std::move(pubkey_info.pubkey), std::move(pubkey_info.info));
    }

    quorums = quorum_for_serialization_to_quorum_manager(state.quorums);
}

void service_node_list::state_t::initialize_alt_pk_maps() {
    // Compute the x25519 -> pubkey mappings for this state for post-merged-pubkey hardforks.
    // (Before that the primary and Ed keys might differ, and we need the Ed key to get the correct
    // X key, which only happens once we get a proof).
    ZoneScoped;
    assert(x25519_map.empty());
    if (!sn_list ||
        !cryptonote::is_hard_fork_at_least(sn_list->blockchain.nettype(), feature::ETH_BLS, height))
        return;

    std::lock_guard lock{snpk_mut};
    for (const auto& [snpk, info] : service_nodes_infos) {
        x25519_map.emplace(snpk_to_xpk(snpk, true), snpk);
        if (info->bls_public_key)
            bls_map.emplace(info->bls_public_key, snpk);
    }

    for (const auto& it : recently_removed_nodes) {
        x25519_map.emplace(snpk_to_xpk(it.service_node_pubkey, true), it.service_node_pubkey);
        if (it.info.bls_public_key)
            bls_map.emplace(it.info.bls_public_key, it.service_node_pubkey);
    }
}

void service_node_list::state_t::insert_info(
        const crypto::public_key& pubkey, std::shared_ptr<service_node_info>&& info_ptr) {
    auto& info = service_nodes_infos[pubkey];
    info = std::move(info_ptr);

    if (sn_list && cryptonote::is_hard_fork_at_least(
                           sn_list->blockchain.nettype(), feature::SN_PK_IS_ED25519, height)) {
        x25519_map[snpk_to_xpk(pubkey)] = pubkey;
        if (info->bls_public_key)
            bls_map[info->bls_public_key] = pubkey;
    }
}

service_nodes_infos_t::iterator service_node_list::state_t::erase_info(
        const service_nodes_infos_t::iterator& it, recently_removed_node::type_t exit_type) {
    ZoneScoped;
    const auto& snpk = it->first;

    cryptonote::network_type nettype =
            sn_list ? sn_list->blockchain.nettype() : cryptonote::network_type::FAKECHAIN;

    if (cryptonote::is_hard_fork_at_least(nettype, feature::ETH_BLS, height)) {

        if (exit_type == recently_removed_node::type_t::purged ||
            (!it->second->bls_public_key && !it->second->bls381_public_key)) {
            // If purging then the node gets hard deleted so we remove its map entries now.  If we
            // go into the two-step process, below, then it happens later, in step 2.
            //
            // If the node has neither a BN254 nor a BLS12-381 public key, it is to be purged
            // regardless of 'removed node type' as we have no reason to keep it and no proper way
            // to remove it later.
            x25519_map.erase(snpk_to_xpk(snpk));
            if (it->second->bls_public_key)
                bls_map.erase(it->second->bls_public_key);
        } else {
            // This is step 1 of removal: we move the SN details from the registered SN list to
            // recently removed nodes.  Step 2 happens later once the corresponding ServiceNodeExit
            // comes in.

            oxen::quic::ipv4 public_ip{};
            uint16_t qnet_port = 0;
            std::array<uint16_t, 3> version = {};
            if (sn_list) {
                auto proof_it = sn_list->proofs.find(snpk);
                if (proof_it != sn_list->proofs.end()) {
                    const std::unique_ptr<uptime_proof::Proof>& proof = proof_it->second.proof;
                    if (proof) {
                        version = proof->version;
                        public_ip = proof->public_ip;
                        qnet_port = proof->qnet_port;
                    }
                }
            }

            const auto& netconf = get_config(nettype);
            const auto exit_buffer = exit_type == recently_removed_node::type_t::voluntary_exit
                                           ? netconf.ETH_EXIT_BUFFER
                                           : netconf.ETH_DEREG_BUFFER;

            recently_removed_nodes.emplace_back(recently_removed_node{
                    .height = height,
                    .liquidation_height = height + exit_buffer,
                    .type = exit_type,
                    .public_ip = public_ip,
                    .qnet_port = qnet_port,
                    .version = version,
                    .service_node_pubkey = snpk,
                    .info = *it->second});
        }
    }

    return service_nodes_infos.erase(it);
}

struct try_load_blobs_result {
    bool success;
    uint64_t archive_max_height = 0;

    uint64_t recent_max_height = 0;
    uint64_t recent_min_height = 0;
    uint64_t bytes_loaded = 0;
};

// The stored recent states each hold a full copy of every node's info, whereas in memory each state
// shares the infos that are unchanged from the state before it.  Restores that sharing for a state
// just loaded, given the state loaded before it.
static void share_unchanged_infos(
        service_node_list::state_t& state, const service_node_list::state_t& prev) {
    for (auto& [pubkey, info] : state.service_nodes_infos)
        if (auto it = prev.service_nodes_infos.find(pubkey);
            it != prev.service_nodes_infos.end() && *it->second == *info)
            info = it->second;
}

static try_load_blobs_result try_load_as_old_style_blobs(
        uint64_t current_height,
        service_node_list* snl,
        service_node_list_transient_storage* m_transient,
        service_node_list::state_set& legacy_archive,
        cryptonote::Blockchain& blockchain,
        service_node_list::state_t& m_state) {
    auto& db = blockchain.db();
    cryptonote::db_rtxn_guard txn_guard{db};

    try_load_blobs_result result = {};
    std::string blob;

    // NOTE: Deserialize long term state history (optional, if it doesn't exist- this node can't
    // roll-back but this is not considered fatal. It will have to recompute the rollback by jumping
    // back and processing blocks forward).
    if (db.get_service_node_data(blob, true /*long_term*/)) {
        ZoneScopedN("Load long term SNL blob");
        result.bytes_loaded += blob.size();
        try {
            data_for_serialization data_in = {};
            serialization::parse_binary(blob, data_in);
            for (state_serialized& entry : data_in.states) {
                result.archive_max_height = std::max(result.archive_max_height, entry.height);
                legacy_archive.emplace_hint(legacy_archive.end(), *snl, std::move(entry));
            }
        } catch (const std::exception&) {
        }
    }

    // NOTE: Deserialize short term state history
    if (!db.get_service_node_data(blob, false))
        return result;

    result.bytes_loaded += blob.size();
    data_for_serialization data_in = {};
    try {
        serialization::parse_binary(blob, data_in);
    } catch (const std::exception& e) {
        log::info(
                logcat,
                "Old style SNL blob was not detected ({}), parsing as new style blobs",
                e.what());
        return result;
    }

    // NOTE: Temporary code for HF21 on Stagenet.v3. The pulse sort key of nodes
    // we incorrectly assigning the wrong height (we neeeded 'height + 1' not
    // 'height') which means eventually the pulse sort keys go out of sync.
    //
    // By returning false here the DB will fail to load, the SQL DB will be
    // reset as well and the sort keys will be recalculated to their correct
    // value.
    if ((blockchain.nettype() == cryptonote::network_type::STAGENET ||
         blockchain.nettype() == cryptonote::network_type::DEVNET) &&
        data_in.version <
                data_for_serialization::version_t::version_5_stagenet_devnet_regen_pulse_sorter) {
        return result;
    }

    if (data_in.states.empty())
        return result;

    assert(data_in.states.size());
    if (data_in.states.size()) {
        ZoneScopedN("Deserialize SNL states");
        if (data_in.states.back().only_stored_quorums) {
            log::warning(logcat, "Unexpected last serialized state only has quorums loaded");
            return result;
        }

        // NOTE: Prior to SNL v4 on all networks, we had a bug in the recent serialisation code
        // that only serialised recent SNL states with their quorums. In this case, the data is
        // bunk and we need to rescan the data from the last archive.
        if (data_in.version <
            data_for_serialization::version_t::version_4_ensure_rescan_resets_sql_db) {
            // NOTE: Construct key to retrieve the last SNL state in the archive
            auto last_state_key = service_node_list::state_t(snl);
            last_state_key.height = result.archive_max_height;

            // NOTE: Assign last archive to state
            m_state = *legacy_archive.find(last_state_key);
            result.recent_min_height = m_state.height;
            result.recent_max_height = m_state.height;
        } else {
            result.recent_min_height = std::numeric_limits<uint64_t>::max();
            const size_t last_index = data_in.states.size() - 1;
            const service_node_list::state_t* prev = nullptr;
            for (size_t i = 0; i < data_in.states.size(); i++) {
                state_serialized& entry = data_in.states[i];

                // NOTE: Our SNL state store from the 'keep recent window' should not have this flag
                // set which marks that only quorums were serialised instead of the entire state
                // otherwise we have a serialisation bug.
                assert(!entry.only_stored_quorums);
                if (!entry.block_hash)
                    entry.block_hash = blockchain.get_block_id_by_height(entry.height);

                result.recent_min_height = std::min(result.recent_min_height, entry.height);
                result.recent_max_height = std::max(result.recent_max_height, entry.height);

                service_node_list::state_t state{*snl, std::move(entry)};
                if (prev)
                    share_unchanged_infos(state, *prev);

                if (i == last_index) {
                    m_state = std::move(state);
                } else {
                    prev = &*m_transient->state_history.emplace_hint(
                            m_transient->state_history.end(), std::move(state));
                }
            }
        }
    }

    result.success = true;
    return result;
}

static try_load_blobs_result try_load_as_new_style_blobs(
        uint64_t current_height,
        service_node_list* snl,
        service_node_list_transient_storage* m_transient,
        service_node_list::state_set& legacy_archive,
        cryptonote::Blockchain& blockchain,
        service_node_list::state_t& m_state) {
    try_load_blobs_result result = {};
    std::string db_blob;

    // NOTE: This person's node has migrated to the new version with the
    // new serialisation code which completely dumps the old
    // data_for_serialization which was silly and required copying all the
    // structures into a special purpose data structure which then got
    // serialised again into binary.
    //
    // Instead the new serialisation method works directly with the service
    // node list state objects by walking through it directly and writing
    // the fields to binary. This saves the wasteful compute work required
    // to marshall the massive SNL state into an intermediate format which
    // is then marshalled to binary, then memcopied into LMDB.
    //
    // Now it just marshalls the massive SNL state to binary, compresses it,
    // then copies the binary to LMDB. Each state is stored as a separate blob,
    // this is intentional to eliminate the dependency chain we had with
    // serialising the blobs as a singular binary stream where you can't jump
    // ahead unless you know how much bytes the previous SNL state occupied.
    // Instead storing SNL blobs as independent binary streams allows us to run
    // the de/serialising step with multiple threads.
    //
    // Serialising is compute and memory unfriendly. There are many RAII
    // structures to compute and the work of processing through these structures
    // can be pipelined using threads.
    //
    // TODO: We could even make the store to the DB multithreaded by passing
    // the RESERVE flag to LMDB which gives us back a pointer that we can
    // divvy across all threads to write the serialised binary into the DB.
    //
    // This is not implemented because serialising is not as _bad_ as it was
    // before where it stalled the entire pipeline for a couple of seconds
    // as we approach pulse blocks and the amount of data that's getting
    // written grows larger.
    //
    // Ultimately a better way to improve this would be to store deltas as
    // the number of changes between blocks is not large typically.
    //
    // However that change is quite a lot more destructive and requires
    // fundamentally changing a lot of how the SNL interops with historical
    // data and so forth.
    //
    // Storing deltas would most likely eliminate the pipeline stalls
    // entirely removing the need to multithread as well as also getting rid
    // of the intermediate formats as this change has also done.

    auto get_and_decompress_state = [&blockchain, &db_blob](bool long_term) -> bool {
        bool found = blockchain.db().get_service_node_data(db_blob, long_term);

        if (found && db_blob.starts_with(MAGIC_COMPRESSED_BLOB_PREFIX)) {
            size_t orig_size = db_blob.size();
            std::string_view compressed{db_blob};
            compressed.remove_prefix(MAGIC_COMPRESSED_BLOB_PREFIX.size());
            if (auto inflated = zstd_decompress(compressed))
                db_blob = std::move(*inflated);
            else {
                db_blob.clear();
                log::warning(
                        logcat,
                        "Failed to decompress {} state data",
                        long_term ? "archive" : "recent");
                found = false;
            }
        }
        return found;
    };

    if (get_and_decompress_state(true /*long_term*/)) {
        serialization::binary_string_unarchiver ar{db_blob};
        std::vector<std::string> sn_blob_list;
        serialize_db_blob(ar, sn_blob_list, nullptr);

        std::mutex mutex;
        for (size_t sn_blob_index = 0; sn_blob_index < sn_blob_list.size(); sn_blob_index++) {
            const auto& sn_blob = sn_blob_list[sn_blob_index];
            serialization::binary_string_unarchiver sn_blob_ar{sn_blob};
            service_node_list::state_t state(snl);
            serialize_snl_directly(sn_blob_ar, state);  // TODO: Multi-thread this step

            auto lock = std::unique_lock{mutex};
            legacy_archive.emplace_hint(legacy_archive.end(), std::move(state));
        }
    }
    result.bytes_loaded += db_blob.size();

    if (!get_and_decompress_state(false /*long_term*/))
        return result;

    serialization::binary_string_unarchiver ar{db_blob};
    std::vector<std::string> sn_blob_list;
    // The blob format has a list of stored quorums, which has to be read to get past it; the
    // archive rows are what is used (see process_block).
    std::deque<quorums_by_height> unused_quorums;
    serialize_db_blob(ar, sn_blob_list, &unused_quorums);

    std::mutex mutex;
    const service_node_list::state_t* prev = nullptr;
    for (size_t sn_blob_index = 0; sn_blob_index < sn_blob_list.size(); sn_blob_index++) {
        const auto& sn_blob = sn_blob_list[sn_blob_index];
        serialization::binary_string_unarchiver sn_blob_ar{sn_blob};
        service_node_list::state_t state(snl);
        serialize_snl_directly(sn_blob_ar, state);  // TODO: Multi-thread this step
        if (prev)
            share_unchanged_infos(state, *prev);

        result.recent_min_height = std::min(result.recent_min_height, state.height);
        result.recent_max_height = std::max(result.recent_max_height, state.height);

        auto lock = std::unique_lock{mutex};
        if (sn_blob_index == sn_blob_list.size() - 1) {
            m_state = std::move(state);
        } else {
            prev = &*m_transient->state_history.emplace_hint(
                    m_transient->state_history.end(), std::move(state));
        }
    }

    result.bytes_loaded += db_blob.size();
    result.success = true;
    return result;
}

// Loads the SN list from the states stored in the blockchain database (see store_state_snapshot):
// m_state from the newest restorable one at or below the top of the chain.
static try_load_blobs_result try_load_from_db_states(
        uint64_t current_height,
        service_node_list* snl,
        service_node_list_transient_storage* m_transient,
        cryptonote::Blockchain& blockchain,
        service_node_list::state_t& m_state) {
    try_load_blobs_result result = {};
    if (current_height == 0)
        return result;
    auto& db = blockchain.db();
    cryptonote::db_rtxn_guard txn_guard{db};

    auto state =
            find_restorable_state(db, snl, 0, current_height - 1, [](uint64_t) { return true; });
    if (!state)
        return result;
    m_state = std::move(*state);
    result.recent_min_height = result.recent_max_height = m_state.height;

    result.success = true;
    return result;
}

bool service_node_list::load(const uint64_t current_height) {
    ZoneScoped;
    log::info(logcat, "service_node_list::load()");
    reset(false);
    if (!blockchain.has_db()) {
        return false;
    }

    auto& db = blockchain.db();
    try_load_blobs_result load_result = {};
    state_set legacy_archive;
    if (states_in_db()) {
        try {
            load_result = try_load_from_db_states(
                    current_height, this, m_transient.get(), blockchain, m_state);
        } catch (const std::exception& e) {
            log::warning(logcat, "Failed to load the stored SN list states: {}", e.what());
        }
        if (!load_result.success)
            return false;
    } else {
        try {
            load_result = try_load_as_new_style_blobs(
                    current_height, this, m_transient.get(), legacy_archive, blockchain, m_state);
        } catch (std::exception&) {
            // NOTE: Try as old style blob then
        }
    }

    if (!load_result.success) {
        *m_transient = {};
        legacy_archive.clear();

        // TODO: All the old code has been encapsulated to this function. After
        // everyone migrates to HF20, everyone's blobs will have been updated. We
        // can then just delete this entire function and promote the else branch
        // below to the default code path to run.
        load_result = try_load_as_old_style_blobs(
                current_height, this, m_transient.get(), legacy_archive, blockchain, m_state);
    }

    if (!load_result.success)
        return false;

    m_state.initialize_alt_pk_maps();

    // NOTE: Older versions kept the entire archive in memory and stored it as a single DB blob
    // that was rewritten whenever anything was added to it.  Move it into per-height entries,
    // dropping any states that are already too old to keep, and remove the blob.
    if (std::string legacy_blob; db.get_service_node_data(legacy_blob, true /*long_term*/)) {
        cryptonote::db_wtxn_guard txn_guard{db};
        const uint64_t cull_height = archive_cull_height(
                get_config(blockchain.nettype()), m_state.height, m_store_quorum_history);
        while (!legacy_archive.empty()) {
            auto node = legacy_archive.extract(legacy_archive.begin());
            if (node.value().height >= cull_height)
                archive_state(db, node.value());
        }
        db.delete_service_node_data(true /*long_term*/);
        log::info(globallogcat, "Moved archived SN states out of the legacy archive blob");
    }
    legacy_archive.clear();

    // NOTE: In stagenet reset the DB if they have v0. v1 starts tracking the locked/unlocked stakes
    // in the SQL DB which means they need to rescan the blockchain starting from the HF21 block and
    // accumulate the locked and unlocked stakes from the transactions that the chain has witnessed
    // and confirmed.
    if (blockchain.nettype() == cryptonote::network_type::STAGENET &&
        m_state.version == state_version_v0)
        return false;

    // NOTE: Load uptime proof data
    proofs = db.get_all_service_node_proofs();
    if (m_service_node_keys) {
        // Reset our own proof timestamp to zero so that we aggressively try to resend proofs on
        // startup (in case we are restarting because the last proof that we think went out didn't
        // actually make it to the network).
        auto& mine = proofs[m_service_node_keys->pub];
        mine.timestamp = mine.effective_timestamp = 0;
    }

    if (!cryptonote::is_hard_fork_at_least(
                blockchain.nettype(), feature::SN_PK_IS_ED25519, current_height))
        initialize_x25519_map();
    // else the x25519 map is part of state_t

    cleanup_zombies_from_state();

    // Only the ends of the archive are reported: with a quorum history stored there is an archived
    // state for every block, and anything that visits them all takes a long time.
    const auto archive_range = db.get_service_node_archive_range();
    log::info(
            globallogcat,
            "{} nodes, {} recent states [blks {}-{}] loaded ({}), archived states [blks {}-{}] @ "
            "height: {}",
            m_state.service_nodes_infos.size(),
            m_transient->state_history.size(),
            load_result.recent_min_height,
            load_result.recent_max_height,
            tools::get_human_readable_bytes(load_result.bytes_loaded),
            archive_range ? archive_range->first : 0,
            archive_range ? archive_range->second : 0,
            m_state.height);
    return true;
}

void service_node_list::cleanup_zombies_from_state() {
    auto hf21_height = hard_fork_begins(blockchain.nettype(), hf::hf21_eth);
    if (hf21_height) {
        for (auto node = m_state.recently_removed_nodes.begin();
             node != m_state.recently_removed_nodes.end();) {
            if (node->info.contributors.empty()) {
                if (node->info.registration_height >= *hf21_height) {
                    log::warning(
                            logcat,
                            "SNL load, recently removed node for BLS pubkey {}: SN {} has 0 "
                            "contributors detected, but has registration height after HF21; this "
                            "should not be possible!",
                            node->info.bls_public_key,
                            node->service_node_pubkey);
                }

                // if node in recently removed but also active, was a zombie that got re-registered
                // before zombie exit removal from that list was fixed, keep its key mappings since
                // it's registered now
                if (m_state.service_nodes_infos.find(node->service_node_pubkey) ==
                    m_state.service_nodes_infos.end()) {
                    // NOTE: Remove the x25519/bls lookup entries:
                    m_state.x25519_map.erase(snpk_to_xpk(node->service_node_pubkey));
                    m_state.bls_map.erase(node->info.bls_public_key);
                }

                m_state.recently_removed_nodes.erase(node);
            } else
                node++;
        }
    }
}

void service_node_list::reset(bool delete_db_entry) {
    ZoneScoped;
    m_transient = std::make_unique<service_node_list_transient_storage>();
    m_state = state_t{this};
    m_state.height = hard_fork_begins(blockchain.nettype(), hf::hf9_service_nodes).value_or(1) - 1;

    if (blockchain.has_db() && delete_db_entry) {
        cryptonote::db_wtxn_guard txn_guard{blockchain.db()};
        blockchain.db().clear_service_node_data();

        // NOTE: Rescanning the SNL has side-effects on the SQL DB in particular, if we encounter
        // any ETH exits, a 'delayed_payment' row is added to the DB. If we _don't_ reset the SQL DB
        // then we double up on exit payments to be handed to them.
        blockchain.rewards_db().reset_database(m_state.height, blockchain.rewards_write_tx());
    }
}

size_t service_node_info::total_num_locked_contributions() const {
    size_t result = 0;
    for (service_node_info::contributor_t const& contributor : this->contributors)
        result += contributor.locked_contributions.size();
    return result;
}

// Handles the deprecated, pre-HF19 registration parsing where values are portions rather than
// amounts.
// TODO: this can be deleted immediately after HF19, because this code is only used to process new
// registration commands (and after the HF, all registration commands are HF19+ registrations with
// raw amounts rather than portions).
void convert_registration_portions_hf18(
        registration_details& result,
        const std::vector<std::string>& args,
        uint64_t staking_requirement,
        std::vector<std::pair<cryptonote::address_parse_info, uint64_t>>& addr_to_portions,
        hf hf_version) {
    //
    // FIXME(doyle): FIXME(oxen) !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
    // This is temporary code to redistribute the insufficient portion dust
    // amounts between contributors. It should be removed in HF12.
    //
    std::array<uint64_t, oxen::MAX_CONTRIBUTORS_V1> excess_portions;
    std::array<uint64_t, oxen::MAX_CONTRIBUTORS_V1> min_contributions;
    {
        // NOTE: Calculate excess portions from each contributor
        uint64_t oxen_reserved = 0;
        for (size_t index = 0; index < addr_to_portions.size(); ++index) {
            const auto& [addr, portion] = addr_to_portions[index];
            uint64_t min_contribution_portions =
                    service_nodes::get_min_node_contribution_in_portions(
                            hf_version, staking_requirement, oxen_reserved, index);
            uint64_t oxen_amount = service_nodes::portions_to_amount(staking_requirement, portion);
            oxen_reserved += oxen_amount;

            uint64_t excess = 0;
            if (portion > min_contribution_portions)
                excess = portion - min_contribution_portions;

            min_contributions[index] = min_contribution_portions;
            excess_portions[index] = excess;
        }
    }

    uint64_t portions_left = cryptonote::old::STAKING_PORTIONS;
    uint64_t total_reserved = 0;
    for (size_t i = 0; i < addr_to_portions.size(); ++i) {
        auto& [addr, portion] = addr_to_portions[i];
        uint64_t min_portions = get_min_node_contribution_in_portions(
                hf_version, staking_requirement, total_reserved, i);

        uint64_t portions_to_steal = 0;
        if (portion < min_portions) {
            // NOTE: Steal dust portions from other contributor if we fall below
            // the minimum by a dust amount.
            uint64_t needed = min_portions - portion;
            const uint64_t FUDGE_FACTOR = 10;
            const uint64_t DUST_UNIT = cryptonote::old::STAKING_PORTIONS / staking_requirement;
            const uint64_t DUST = DUST_UNIT * FUDGE_FACTOR;
            if (needed > DUST)
                continue;

            for (size_t sub_index = 0; sub_index < addr_to_portions.size(); sub_index++) {
                if (i == sub_index)
                    continue;
                uint64_t& contributor_excess = excess_portions[sub_index];
                if (contributor_excess > 0) {
                    portions_to_steal = std::min(needed, contributor_excess);
                    portion += portions_to_steal;
                    contributor_excess -= portions_to_steal;
                    needed -= portions_to_steal;
                    addr_to_portions[sub_index].second -= portions_to_steal;

                    if (needed == 0)
                        break;
                }
            }

            // NOTE: Operator is sending in the minimum amount and it falls below
            // the minimum by dust, just increase the portions so it passes
            if (needed > 0 && addr_to_portions.size() < oxen::MAX_CONTRIBUTORS_V1)
                portion += needed;
        }

        if (portion < min_portions || portion - portions_to_steal > portions_left)
            throw invalid_registration{
                    tr("Invalid amount for contributor: ") + args[i] +
                    tr(", with portion amount: ") + args[i + 1] +
                    tr(". The contributors must each have at least 25%, except for the last "
                       "contributor which may have the remaining amount")};

        if (min_portions == UINT64_MAX)
            throw invalid_registration{
                    tr("Too many contributors specified, you can only split a node with up to: ") +
                    std::to_string(oxen::MAX_CONTRIBUTORS_V1) + tr(" people.")};

        portions_left -= portion;
        portions_left += portions_to_steal;
        result.reserved.emplace_back(addr.address, portion);
        total_reserved += service_nodes::portions_to_amount(portion, staking_requirement);
    }
}

registration_details convert_registration_args(
        cryptonote::network_type nettype,
        cryptonote::hf hf_version,
        const std::vector<std::string>& args,
        uint64_t staking_requirement) {
    registration_details result{};
    if (args.size() % 2 == 0 || args.size() < 3)
        throw invalid_registration{
                tr("Usage: <fee-basis-points> <address> <amount> [<address> <amount> [...]]]")};

    const size_t max_contributors = hf_version >= hf::hf19_reward_batching
                                          ? oxen::MAX_CONTRIBUTORS_HF19
                                          : oxen::MAX_CONTRIBUTORS_V1;
    if (args.size() > 1 + 2 * max_contributors)
        throw invalid_registration{
                tr("Exceeds the maximum number of contributors") + " ("s +
                std::to_string(max_contributors) + ")"};

    const uint64_t max_fee = hf_version >= hf::hf19_reward_batching
                                   ? cryptonote::STAKING_FEE_BASIS
                                   : cryptonote::old::STAKING_PORTIONS;
    if (!tools::parse_int(args[0], result.fee) || result.fee > max_fee)
        throw invalid_registration{
                tr("Invalid operator fee: ") + args[0] + tr(". Must be between 0 and ") +
                std::to_string(max_fee)};

    std::vector<std::pair<cryptonote::address_parse_info, uint64_t>> addr_to_amounts;
    constexpr size_t OPERATOR_ARG_INDEX = 1;
    for (size_t i = OPERATOR_ARG_INDEX, num_contributions = 0; i < args.size();
         i += 2, ++num_contributions) {
        auto& [info, portion] = addr_to_amounts.emplace_back();
        if (!cryptonote::get_account_address_from_str(info, nettype, args[i]))
            throw invalid_registration{tr("Failed to parse address: ") + args[i]};

        if (info.has_payment_id)
            throw invalid_registration{tr("Can't use a payment id for staking tx")};

        if (info.is_subaddress)
            throw invalid_registration{tr("Can't use a subaddress for staking tx")};

        if (!tools::parse_int(args[i + 1], portion))
            throw invalid_registration{
                    tr("Invalid amount for contributor: ") + args[i] +
                    tr(", with portion amount that could not be converted to a number: ") +
                    args[i + 1]};
    }

    uint64_t now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    if (hf_version < hf::hf19_reward_batching) {
        result.uses_portions = true;
        result.hf = now;
        convert_registration_portions_hf18(
                result, args, staking_requirement, addr_to_amounts, hf_version);
    } else {
        result.uses_portions = false;
        result.hf = static_cast<uint8_t>(hf_version);
        // For HF19+ we just stick in the registration amounts as-is, then validate the registration
        // to make sure it looks good.
        for (const auto& [addr, amount] : addr_to_amounts)
            result.reserved.emplace_back(addr.address, amount);
    }

    // Will throw if something is invalid:
    validate_registration(hf_version, nettype, staking_requirement, now, result);

    return result;
}

bool make_registration_cmd(
        cryptonote::network_type nettype,
        hf hf_version,
        uint64_t staking_requirement,
        const std::vector<std::string>& args,
        const service_node_keys& keys,
        std::string& cmd,
        bool make_friendly) {

    registration_details reg;
    try {
        reg = convert_registration_args(nettype, hf_version, args, staking_requirement);
    } catch (const invalid_registration& e) {
        log::error(logcat, "{}{}", tr("Could not parse registration arguments: "), e.what());
        return false;
    }

    reg.service_node_pubkey = keys.pub;

    if (reg.uses_portions)
        reg.hf = time(nullptr) +
                 tools::to_seconds(cryptonote::old::STAKING_AUTHORIZATION_EXPIRATION_WINDOW);

    auto hash = get_registration_hash(reg);

    reg.signature = crypto::generate_signature(hash, keys.pub, keys.key);

    cmd.clear();
    if (make_friendly)
        fmt::format_to(
                std::back_inserter(cmd),
                "{} ({}):\n\n",
                tr("Run this command in the operator's wallet"),
                cryptonote::get_account_address_as_str(nettype, false, reg.reserved[0].first));

    fmt::format_to(
            std::back_inserter(cmd),
            "register_service_node {} {} {:x} {:x}",
            tools::join(" ", args),
            reg.hf,
            reg.service_node_pubkey,
            reg.signature);

    return true;
}

bool service_node_info::can_be_voted_on(uint64_t height) const {
    // If the SN expired and was reregistered since the height we'll be voting on it prematurely
    if (!is_fully_funded()) {
        log::debug(logcat, "SN vote at height {} invalid: not fully funded", height);
        return false;
    } else if (height <= registration_height) {
        log::debug(
                logcat,
                "SN vote at height {} invalid: height <= reg height ({})",
                height,
                registration_height);
        return false;
    } else if (is_decommissioned() && height <= last_decommission_height) {
        log::debug(
                logcat,
                "SN vote at height {} invalid: height <= last decomm height ({})",
                height,
                last_decommission_height);
        return false;
    } else if (is_active()) {
        assert(active_since_height >= 0);  // should be satisfied whenever is_active() is true
        if (height <= static_cast<uint64_t>(active_since_height)) {
            log::debug(
                    logcat,
                    "SN vote at height {} invalid: height <= active-since height ({})",
                    height,
                    active_since_height);
            return false;
        }
    }

    log::trace(logcat, "SN vote at height {} is valid.", height);
    return true;
}

bool service_node_info::can_transition_to_state(
        cryptonote::network_type nettype,
        hf hf_version,
        uint64_t height,
        new_state proposed_state) const {
    if (hf_version >= hf::hf13_enforce_checkpoints) {
        if (!can_be_voted_on(height)) {
            log::debug(
                    logcat, "SN state transition invalid: {} is not a valid vote height", height);
            return false;
        }

        if (proposed_state == new_state::deregister) {
            if (height <= registration_height) {
                log::debug(
                        logcat,
                        "SN deregister invalid: vote height ({}) <= registration_height ({})",
                        height,
                        registration_height);
                return false;
            }
        } else if (proposed_state == new_state::ip_change_penalty) {
            if (height <= last_ip_change_height) {
                log::debug(
                        logcat,
                        "SN ip change penality invalid: vote height ({}) <= last_ip_change_height "
                        "({})",
                        height,
                        last_ip_change_height);
                return false;
            }
        }
    } else {  // pre-HF13
        if (proposed_state == new_state::deregister) {
            if (height < registration_height) {
                log::debug(
                        logcat,
                        "SN deregister invalid: vote height ({}) < registration_height ({})",
                        height,
                        registration_height);
                return false;
            }
        }
    }

    // Before HF23, we didn't have any blockchain-level restriction on deregs: rather the obligation
    // quorum members decided independently which was the appropriate state to switch to.  Starting
    // at HF23 we enforce dereg restrictions at the chain level so that a rogue obligation quorum
    // does not have the theoretical ability to deregister nodes from the network that still have
    // sufficient decomm credit to become or remain decommissioned.
    if (proposed_state == new_state::deregister && hf_version >= feature::CONCENSUS_DEREG_CHECK) {
        auto credit = quorum_cop::calculate_decommission_credit(nettype, *this, height);
        auto min_credit =
                is_decommissioned() ? 1 : get_config(nettype).BLOCKS_IN(DECOMMISSION_MINIMUM);
        if (credit >= min_credit) {
            log::debug(
                    logcat, "SN deregister vote invalid: node has {} blocks decomm credit", credit);
            return false;
        }
    }

    if (is_decommissioned()) {
        if (proposed_state == new_state::decommission) {
            log::debug(logcat, "SN decommission invalid: already decommissioned");
            return false;
        } else if (proposed_state == new_state::ip_change_penalty) {
            log::debug(logcat, "SN ip change penalty invalid: currently decommissioned");
            return false;
        }
        return true;  // recomm or dereg
    } else if (proposed_state == new_state::recommission) {
        log::debug(logcat, "SN recommission invalid: not decommissioned");
        return false;
    }

    log::trace(logcat, "SN state change is valid");
    return true;
}

payout service_node_payout_portions(const crypto::public_key& key, const service_node_info& info) {
    service_nodes::payout result = {};
    result.key = key;

    // FIXME: this function shouldn't be called on "zombie" post-eth-bls nodes,
    //        but early return here if it is
    if (info.staking_requirement == 0)
        return result;

    // Add contributors and their portions to winners.
    result.payouts.reserve(info.contributors.size());
    const uint64_t portions_after_fee =
            cryptonote::old::STAKING_PORTIONS - info.portions_for_operator;
    for (const auto& contributor : info.contributors) {
        uint64_t portion =
                mul128_div64(contributor.amount, portions_after_fee, info.staking_requirement);

        if (contributor.address == info.operator_address)
            portion += info.portions_for_operator;
        result.payouts.push_back({contributor.address, portion});
    }

    return result;
}

}  // namespace service_nodes
