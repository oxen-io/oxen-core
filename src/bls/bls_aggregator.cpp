#include "bls_aggregator.h"

#include <blockchain_db/sqlite/rewards_db.h>
#include <common/bigint.h>
#include <common/guts.h>
#include <common/string_util.h>
#include <common/tracy_shim.h>
#include <crypto/crypto.h>
#include <cryptonote_core/cryptonote_core.h>
#include <l2_tracker/contracts.h>
#include <logging/oxen_logger.h>
#include <oxenc/bt_producer.h>
#include <oxenmq/oxenmq.h>

#include <chrono>
#include <memory>
#include <oxen/quic/format.hpp>

#include "bls_crypto.h"
#include "crypto/eth.h"

namespace eth {

namespace {
    auto logcat = oxen::log::Cat("bls_aggregator");
    constexpr std::string_view OMQ_REWARDS_ENDPOINT = "get_rewards";
    constexpr std::string_view OMQ_LIQUIDATE_ENDPOINT = "get_liquidation";
    constexpr std::string_view OMQ_EXIT_ENDPOINT = "get_exit";

    // When a service node receives a request to sign an exit request for a BLS node, this value
    // determines the age cutoff for what we are willing to sign.
    constexpr auto BLS_EXIT_REQUEST_MAX_AGE = 3min;

    // The per-request timeout of the requests to nodes for signatures.
    constexpr auto NODE_REQUEST_TIMEOUT = 5s;

    template <bls_scheme S>
    std::string endpoint(std::string_view name) {
        return "{}.{}"_format(S::omq_category, name);
    }

    template <bls_scheme S>
    std::string exit_endpoint(bls_exit_type type) {
        return endpoint<S>(
                type == bls_exit_type::liquidate ? OMQ_LIQUIDATE_ENDPOINT : OMQ_EXIT_ENDPOINT);
    }

    // The network of service nodes that oxend asks for signatures, through OxenMQ.
    class core_signer_network : public signer_network {
        cryptonote::core& core;

      public:
        explicit core_signer_network(cryptonote::core& core) : core{core} {}

        std::vector<service_nodes::service_node_address> reachable_nodes() override {
            std::vector<service_nodes::service_node_address> nodes;
            core.service_node_list.for_each_reachable_service_node_address(
                    [&nodes](service_nodes::service_node_address&& addr) {
                        nodes.push_back(std::move(addr));
                    },
                    core.get_nettype());
            return nodes;
        }

        void request(
                const service_nodes::service_node_address& node,
                const std::string& endpoint,
                const std::string& body,
                std::function<void(bool success, std::vector<std::string> data)> reply) override {
            // A recently removed node can only be reached by connecting to it directly, which is
            // not implemented: oxend only has connections to the registered nodes.
            if (!core.service_node_list.is_funded_service_node(node.sn_pubkey)) {
                reply(false, {"Non-active node connections unimplemented"s});
                return;
            }
            log::debug(logcat, "Initiating {} request to {}", endpoint, node.sn_pubkey);
            core.omq().request(
                    tools::view_guts(node.x_pubkey),
                    endpoint,
                    [reply = std::move(reply)](bool success, std::vector<std::string> data) {
                        reply(success, std::move(data));
                    },
                    body,
                    oxenmq::send_option::request_timeout{NODE_REQUEST_TIMEOUT});
        }
    };

    struct exit_request {
        bool good = false;
        std::chrono::seconds timestamp;
    };

    // Reads the subject and timestamp of an exit or liquidation signature request, replying with
    // an error (and returning good=false) if the request is bad or too old.
    template <bls_scheme S>
    exit_request extract_exit_request(oxenmq::Message& m, typename S::exit_subject& subject) {
        exit_request result{};
        if (m.data.size() != 1) {
            m.send_reply(
                    "400",
                    "Bad request: BLS exit command should have one data part; received {}"_format(
                            m.data.size()));
            return result;
        }

        try {
            oxenc::bt_dict_consumer d{m.data[0]};
            subject = tools::make_from_guts<typename S::exit_subject>(
                    d.require<std::string_view>(S::exit_subject_field));
            result.timestamp = std::chrono::seconds{d.require<uint64_t>("timestamp")};
        } catch (const std::exception& e) {
            m.send_reply(
                    "400",
                    "Bad request: BLS exit command specified bad pubkey or timestamp: {}"_format(
                            e.what()));
            return result;
        }

        // NOTE: Check if the request is too old. If it's too old we will reject it
        auto unix_now = std::chrono::system_clock::now().time_since_epoch();
        auto time_since_initial_request = result.timestamp > unix_now ? result.timestamp - unix_now
                                                                      : unix_now - result.timestamp;
        if (time_since_initial_request > BLS_EXIT_REQUEST_MAX_AGE) {
            m.send_reply(
                    "400",
                    "Bad request: BLS exit was too old ({}) to sign"_format(
                            tools::friendly_duration(time_since_initial_request)));
            return result;
        }

        result.good = true;
        return result;
    }

    template <bls_scheme S>
    void log_aggregation_result(
            std::string_view agg_type,
            const aggregate_signed<S>& result,
            size_t asked,
            std::chrono::steady_clock::time_point started) {
        oxen::log::debug(
                logcat,
                "{} {} aggregation result ({} signatures of {} nodes asked) in {:.2f}s:"
                "\n    ‣ signed msg: {:02x}"
                "\n    ‣ agg pubkey: {}"
                "\n    ‣  signature: {}",
                S::name,
                agg_type,
                result.signatures.size(),
                asked,
                std::chrono::duration<float>{std::chrono::steady_clock::now() - started}.count(),
                fmt::join(result.message, ""),
                result.aggregate_pubkey,
                result.signature);
    }

    // Returns true if the result is to be kept in the cache: if few enough nodes did not sign for
    // the contract to accept it.
    bool cacheable(size_t signers, size_t asked) {
        return asked - signers <= contract::rewards_bls_non_signer_threshold(asked);
    }
}  // namespace

std::vector<uint8_t> bn254_scheme::reward_message(
        cryptonote::network_type nettype, const address& recipient, uint64_t amount) {
    // We sign H(H(rewardTag || chainid || contract) || recipientAddress || recipientAmount), where
    // recipientAmount is a 32-byte big endian integer value.
    auto msg = tools::concat_guts<uint8_t>(
            build_tag_hash(tag::REWARD, nettype), recipient, tools::encode_integer_be<32>(amount));
    return {msg.begin(), msg.end()};
}

std::vector<uint8_t> bn254_scheme::exit_message(
        cryptonote::network_type nettype,
        bls_exit_type type,
        const exit_subject& subject,
        uint64_t timestamp) {
    auto tag =
            build_tag_hash(type == bls_exit_type::liquidate ? tag::LIQUIDATE : tag::EXIT, nettype);
    auto msg = tools::concat_guts<uint8_t>(tag, subject, tools::encode_integer_be<32>(timestamp));
    return {msg.begin(), msg.end()};
}

bls_aggregator::bls_aggregator(cryptonote::core& _core) :
        core{_core}, network{std::make_unique<core_signer_network>(_core)} {
    if (!core.service_node())
        return;

    // NOTE: Register endpoints contactable by OMQ for BLS aggregation
    auto& omq = core.omq();
    auto add_category = [this, &omq]<bls_scheme S>(S) {
        omq.add_category(std::string(S::omq_category), oxenmq::Access{oxenmq::AuthLevel::none})
                .add_request_command(
                        std::string(OMQ_REWARDS_ENDPOINT), [this](auto& m) { get_rewards<S>(m); })
                .add_request_command(
                        std::string(OMQ_EXIT_ENDPOINT),
                        [this](auto& m) { get_exit<S>(m, bls_exit_type::normal); })
                .add_request_command(std::string(OMQ_LIQUIDATE_ENDPOINT), [this](auto& m) {
                    get_exit<S>(m, bls_exit_type::liquidate);
                });
    };
    add_category(bn254_scheme{});
    add_category(bls381_scheme{});

    // NOTE: Add timers to cull the cached responses that have gone stale peroidically
    omq.add_timer(
            [this] {
                expire_caches<bn254_scheme>();
                expire_caches<bls381_scheme>();
            },
            5min);
}

bls_aggregator::~bls_aggregator() = default;

template <bls_scheme S>
void bls_aggregator::expire_caches() {
    auto& c = caches<S>();
    {
        // NOTE: Handle overflow if you're on some fresh network that has hardly any blocks (e.g.
        // localdev).
        uint64_t top_height = core.blockchain.get_current_blockchain_height() - 1;
        uint64_t cutoff = top_height - cryptonote::REWARDS_HISTORY;
        if (cutoff < top_height) {
            std::lock_guard lock{c.rewards_mutex};
            std::erase_if(c.rewards, [&cutoff](const auto& item) {
                return item.second->height < cutoff;
            });
        }
    }
    {
        const uint64_t cutoff = std::chrono::duration_cast<std::chrono::seconds>(
                                        std::chrono::system_clock::now().time_since_epoch() -
                                        contract::REWARDS_EXIT_SIGNATURE_EXPIRY)
                                        .count();
        std::lock_guard lock{c.exits_mutex};
        std::erase_if(
                c.exits, [&cutoff](const auto& item) { return item.second->timestamp < cutoff; });
    }
}

bls_registration_response bls_aggregator::registration(
        const address& operator_addr, const crypto::public_key& sn_pubkey) const {

    auto& blspk = core.get_service_keys().pub_bls;
    return bls_registration_response{
            .bls_pubkey = blspk,
            .proof_of_possession = eth::proof_of_possession(
                    core.get_nettype(),
                    operator_addr,
                    sn_pubkey,
                    core.get_service_keys().key_bls,
                    &blspk),
            .addr = operator_addr,
            .sn_pubkey = sn_pubkey,
            .ed_signature = crypto::null<crypto::ed25519_signature>};
}

// Replies with an error and returns true if this node should not sign in scheme S: BN254
// signatures are of no use once the rewards contract has switched to BLS12-381.
template <bls_scheme S>
static bool refuse_scheme(const cryptonote::core& core, oxenmq::Message& m) {
    if constexpr (std::same_as<S, bn254_scheme>) {
        if (core.service_node_list.bls381_active()) {
            m.send_reply(
                    "403",
                    "Forbidden: BN254 signatures are no longer used: the rewards contract has "
                    "switched to BLS12-381");
            return true;
        }
    }
    return false;
}

template <bls_scheme S>
void bls_aggregator::get_rewards(oxenmq::Message& m) const {
    oxen::log::trace(logcat, "Received omq {} rewards signature request", S::name);
    if (refuse_scheme<S>(core, m))
        return;

    if (m.data.size() != 1) {
        m.send_reply(
                "400",
                "Bad request: BLS rewards signature request should have one data part; received {}"_format(
                        m.data.size()));
        return;
    }

    eth::address eth_addr;
    uint64_t height;
    try {
        oxenc::bt_dict_consumer d{m.data[0]};
        eth_addr = tools::make_from_guts<eth::address>(d.require<std::string_view>("address"));
        height = d.require<uint64_t>("height");
    } catch (const std::exception& e) {
        m.send_reply(
                "400",
                "Bad request: BLS rewards signature request had address or height: {}"_format(
                        e.what()));
        return;
    }

    auto maybe_wallet_info = core.blockchain.rewards_db().get_accrued_rewards(eth_addr, height);
    if (!maybe_wallet_info) {
        m.send_reply("410", "Balances for height {} are not available"_format(height));
        return;
    }

    m.send_reply(
            "200",
            sign_reward_reply<S>(
                    core.get_service_keys(),
                    core.get_nettype(),
                    eth_addr,
                    maybe_wallet_info->amount.to_coin(),
                    height));
}

template <bls_scheme S>
void bls_aggregator::get_exit(oxenmq::Message& m, bls_exit_type type) const {
    oxen::log::trace(logcat, "Received omq {} {} signature request", S::name, type);
    if (refuse_scheme<S>(core, m))
        return;

    typename S::exit_subject subject;
    exit_request request = extract_exit_request<S>(m, subject);
    if (!request.good)
        return;

    bool removable = type == bls_exit_type::liquidate
                           ? core.blockchain.is_node_liquidatable(subject)
                           : core.blockchain.is_node_removable(subject);
    if (!removable) {
        m.send_reply("403", "Forbidden: {} is not currently {}."_format(subject, type));
        return;
    }

    m.send_reply(
            "200",
            sign_exit_reply<S>(
                    core.get_service_keys(),
                    core.get_nettype(),
                    type,
                    subject,
                    request.timestamp.count()));
}

template <bls_scheme S>
void bls_aggregator::request_rewards(
        const address& addr,
        uint64_t height,
        std::function<void(std::shared_ptr<const rewards_response<S>>)> callback) {
    ZoneScoped;
    auto maybe_wallet_info = core.blockchain.rewards_db().get_accrued_rewards(addr, height);
    if (!maybe_wallet_info)
        throw std::invalid_argument(fmt::format(
                "Aggregating a rewards request for '{}' at height {} is invalid because "
                "reward data is not available for that height. Request rejected.",
                addr,
                height));
    const uint64_t amount = maybe_wallet_info->amount.to_coin();

    oxen::log::trace(
            logcat,
            "Initiating {} rewards request of {} SESH for {} at height {}",
            S::name,
            amount,
            addr,
            height);

    if (!addr)
        throw std::invalid_argument(
                "Aggregating a rewards request for the zero address for {} SESH at height {} is "
                "invalid. Request rejected"_format(amount, height));

    if (amount == 0)
        throw std::invalid_argument(
                "Aggregating a rewards request for '{}' for 0 SESH at height {} is invalid because "
                "no rewards are available. Request rejected."_format(addr, height));

    // NOTE: Serve the response from our cache if it's a repeated request
    auto& cache = caches<S>();
    {
        std::lock_guard lock{cache.rewards_mutex};
        if (auto it = cache.rewards.find(addr); it != cache.rewards.end()) {
            auto cached = it->second;
            if (cached->height == height && cached->amount == amount) {
                log::trace(
                        logcat,
                        "Serving rewards request from cache for address {} at height {} with "
                        "rewards {} amount",
                        addr,
                        height,
                        amount);
                callback(cached);
                return;
            }
        }
    }

    auto result = std::make_shared<rewards_response<S>>();
    result->addr = addr;
    result->amount = amount;
    result->height = height;
    result->message = S::reward_message(core.get_nettype(), addr, amount);

    oxenc::bt_dict_producer d;
    d.append("address", tools::view_guts(addr));
    d.append("height", height);

    request_signatures<rewards_response<S>>(
            *network,
            endpoint<S>(OMQ_REWARDS_ENDPOINT),
            std::move(d).str(),
            std::move(result),
            S::reward_domain(core.get_nettype()),
            parse_reward_reply<S>,
            [this, callback = std::move(callback), started = std::chrono::steady_clock::now()](
                    std::shared_ptr<rewards_response<S>> result, size_t asked) {
                log_aggregation_result<S>("rewards", *result, asked, started);
                callback(result);
                if (cacheable(result->signatures.size(), asked)) {
                    auto& cache = caches<S>();
                    std::lock_guard lock{cache.rewards_mutex};
                    cache.rewards[result->addr] = std::move(result);
                }
            });
}

template <bls_scheme S>
void bls_aggregator::request_exit(
        const typename S::exit_subject& subject,
        bls_exit_type type,
        std::string_view describe,
        std::function<void(std::shared_ptr<const exit_response<S>>)> callback) {
    ZoneScoped;
    // NOTE: Serve the response from our cache if it's a repeated request
    auto& cache = caches<S>();
    {
        std::lock_guard lock{cache.exits_mutex};
        if (auto it = cache.exits.find(subject); it != cache.exits.end()) {
            const auto& response = *it->second;
            auto now = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch());
            auto cache_ts = std::chrono::seconds(response.timestamp);
            if (response.type == type && now >= cache_ts &&
                now - cache_ts <= contract::REWARDS_EXIT_SIGNATURE_EXPIRY) {
                log::debug(
                        logcat,
                        "Serving {} response from cache for {} (cached {})\n{}",
                        type,
                        describe,
                        tools::get_human_readable_timespan(now - cache_ts),
                        response);
                callback(it->second);
                return;
            }
        }
    }

    bool removable = type == bls_exit_type::liquidate
                           ? core.blockchain.is_node_liquidatable(subject)
                           : core.blockchain.is_node_removable(subject);
    if (!removable)
        throw std::invalid_argument(
                "{} request for {} at height {} is invalid: node is not currently eligible to be "
                "removed. Request rejected"_format(
                        type, describe, core.blockchain.get_current_blockchain_height()));

    auto result = std::make_shared<exit_response<S>>();
    result->subject = subject;
    result->type = type;
    result->timestamp = std::chrono::duration_cast<std::chrono::seconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    result->message = S::exit_message(core.get_nettype(), type, subject, result->timestamp);

    oxenc::bt_dict_producer d;
    d.append(S::exit_subject_field, tools::view_guts(subject));
    d.append("timestamp", result->timestamp);

    request_signatures<exit_response<S>>(
            *network,
            exit_endpoint<S>(type),
            std::move(d).str(),
            std::move(result),
            S::exit_domain(core.get_nettype(), type),
            parse_exit_reply<S>,
            [this, callback = std::move(callback), started = std::chrono::steady_clock::now()](
                    std::shared_ptr<exit_response<S>> result, size_t asked) {
                log_aggregation_result<S>(
                        result->type == bls_exit_type::liquidate ? "liquidation" : "exit",
                        *result,
                        asked,
                        started);
                callback(result);
                if (cacheable(result->signatures.size(), asked)) {
                    auto& cache = caches<S>();
                    std::lock_guard lock{cache.exits_mutex};
                    cache.exits[result->subject] = std::move(result);
                }
            });
}

// Throws if the rewards contract has switched to BLS12-381, after which it does not accept the
// BN254 signatures that the BN254 requests produce.
static void require_bn254(const cryptonote::core& core) {
    if (core.service_node_list.bls381_active())
        throw std::invalid_argument{
                "BN254 signatures are no longer used: the rewards contract has switched to "
                "BLS12-381; use the BLS12-381 request instead"};
}

void bls_aggregator::rewards_request(
        const address& addr,
        uint64_t height,
        std::function<void(std::shared_ptr<const bls_rewards_response>)> callback) {
    require_bn254(core);
    request_rewards<bn254_scheme>(addr, height, std::move(callback));
}

void bls_aggregator::exit_liquidation_request(
        const std::variant<crypto::public_key, eth::bls_public_key>& pubkey,
        bls_exit_type type,
        std::function<void(std::shared_ptr<const bls_exit_liquidation_response>)> callback) {
    require_bn254(core);
    const auto* sn_pubkey = std::get_if<crypto::public_key>(&pubkey);
    const auto* bls_pubkey = std::get_if<eth::bls_public_key>(&pubkey);

    if (sn_pubkey)
        oxen::log::debug(logcat, "Initiating {} request for SN {}", type, *sn_pubkey);
    else
        oxen::log::debug(logcat, "Initiating {} request for BLS pubkey {}", type, *bls_pubkey);

    // NOTE: Lookup the BLS pubkey associated with the Ed25519 pubkey.
    std::optional<eth::bls_public_key> maybe_bls_pubkey{};
    core.service_node_list.for_each_recently_removed_node([&](const auto& node) {
        if (sn_pubkey ? node.service_node_pubkey == *sn_pubkey
                      : node.info.bls_public_key == *bls_pubkey) {
            maybe_bls_pubkey = node.info.bls_public_key;
            return true;
        }
        return false;
    });

    auto format_pk = [&] {
        return sn_pubkey ? bls_pubkey ? "SN {} (BLS {})"_format(*sn_pubkey, *bls_pubkey)
                                      : "SN {}"_format(*sn_pubkey)
                         : "SN with BLS pubkey {}"_format(*bls_pubkey);
    };

    if (maybe_bls_pubkey)
        bls_pubkey = &*maybe_bls_pubkey;
    else if (!bls_pubkey || type == bls_exit_type::normal)
        // Either a normal exit or a liquidate by SN pubkey, and we did not find the requested
        // pubkey
        throw std::invalid_argument(
                "{} request for {} at height {} is invalid, node is not in the list of recently"
                " exited nodes. Request rejected"_format(
                        type, format_pk(), core.blockchain.get_current_blockchain_height()));

    // NOTE: Validate the arguments
    if (!*bls_pubkey) {
        throw std::invalid_argument(
                "{} request for SN {} w/ the zero BLS pkey at height {} is invalid. Request "
                "rejected"_format(
                        type, format_pk(), core.blockchain.get_current_blockchain_height()));
    }

    request_exit<bn254_scheme>(*bls_pubkey, type, format_pk(), std::move(callback));
}

void bls_aggregator::bls381_rewards_request(
        const address& addr,
        uint64_t height,
        std::function<void(std::shared_ptr<const bls381_rewards_response>)> callback) {
    request_rewards<bls381_scheme>(addr, height, std::move(callback));
}

void bls_aggregator::bls381_exit_request(
        const crypto::public_key& sn_pubkey,
        bls_exit_type type,
        std::function<void(std::shared_ptr<const bls381_exit_response>)> callback) {
    oxen::log::debug(logcat, "Initiating BLS12-381 {} request for SN {}", type, sn_pubkey);
    request_exit<bls381_scheme>(sn_pubkey, type, "SN {}"_format(sn_pubkey), std::move(callback));
}

}  // namespace eth
