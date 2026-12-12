#pragma once

#include <common/formattable.h>
#include <crypto/crypto.h>
#include <cryptonote_core/service_node_list.h>
#include <fmt/ranges.h>
#include <logging/oxen_logger.h>
#include <oxenc/bt_producer.h>
#include <oxenc/bt_serialize.h>
#include <oxenc/hex.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "bls/bls381.h"
#include "bls/bls381_signing.h"
#include "bls/bls_crypto.h"
#include "crypto/eth.h"

namespace oxenmq {
class Message;
}

namespace eth {

enum class bls_exit_type {
    normal,
    liquidate,
};

constexpr std::string_view to_string(bls_exit_type type) {
    switch (type) {
        case bls_exit_type::normal: return "Exit";
        case bls_exit_type::liquidate: return "Liquidation";
    }
    return "bls_exit_type_label_ERROR";
}

// A signature scheme of the rewards contract, as the aggregator's parameter: the types of its keys
// and signatures, how the messages are built, signed and verified, which nodes are asked to sign,
// and how a signer is matched with an entry of the contract's node list.  The aggregation itself
// (asking the nodes, aggregating and verifying their signatures, matching them with the contract)
// is the same for each scheme.

// The BN254 scheme, which the rewards contract uses until it switches to BLS12-381.
struct bn254_scheme {
    using pubkey = bls_public_key;
    using signature = bls_signature;
    using pubkey_aggregator = eth::pubkey_aggregator;
    using signature_aggregator = eth::signature_aggregator;
    // An exit or liquidation names the node by its BN254 key.
    using exit_subject = bls_public_key;
    // The contract's BN254 node list has only the keys, so a signer is matched by its key.
    using match_id = bls_public_key;
    // What verifying a signature needs besides the key, the signature and the message.
    struct domain {
        cryptonote::network_type nettype;
    };

    static constexpr std::string_view name = "BN254";
    // The OxenMQ category of the requests to nodes.
    static constexpr std::string_view omq_category = "bls";
    // The field of an exit or liquidation request, and of its reply, that holds the subject.
    static constexpr std::string_view exit_subject_field = "bls_pubkey";

    static domain reward_domain(cryptonote::network_type nettype) { return {nettype}; }
    static domain exit_domain(cryptonote::network_type nettype, bls_exit_type) { return {nettype}; }
    static std::vector<uint8_t> reward_message(
            cryptonote::network_type nettype, const address& recipient, uint64_t amount);
    static std::vector<uint8_t> exit_message(
            cryptonote::network_type nettype,
            bls_exit_type type,
            const exit_subject& subject,
            uint64_t timestamp);
    static signature sign(
            const domain& d,
            const service_nodes::service_node_keys& keys,
            std::span<const uint8_t> msg) {
        return eth::sign(d.nettype, keys.key_bls, msg);
    }
    static bool verify(
            const domain& d, const signature& sig, const pubkey& pk, std::span<const uint8_t> msg) {
        return eth::verify(d.nettype, sig, pk, msg);
    }
    static bool asked(const service_nodes::service_node_address& node) {
        return static_cast<bool>(node.bls_pubkey);
    }
    static const pubkey& node_pubkey(const service_nodes::service_node_address& node) {
        return node.bls_pubkey;
    }
    static match_id signer_match_id(const crypto::public_key&, const pubkey& pk) { return pk; }
};

// The BLS12-381 scheme, which the rewards contract uses once it has switched.
struct bls381_scheme {
    using pubkey = bls381_public_key;
    using signature = bls381_signature;
    using pubkey_aggregator = bls381::pubkey_aggregator;
    using signature_aggregator = bls381::signature_aggregator;
    // An exit or liquidation names the node by its (Ed25519) service node pubkey.
    using exit_subject = crypto::public_key;
    // A signer counts for a contract entry only if it is the node with the entry's Ed25519 pubkey
    // (and its key is the entry's key: see match_contract).
    using match_id = crypto::public_key;
    struct domain {
        std::string_view dst;
    };

    static constexpr std::string_view name = "BLS12-381";
    static constexpr std::string_view omq_category = "bls381";
    static constexpr std::string_view exit_subject_field = "pubkey";

    static domain reward_domain(cryptonote::network_type) { return {bls381_signing::REWARD_DST}; }
    static domain exit_domain(cryptonote::network_type, bls_exit_type type) {
        return {type == bls_exit_type::liquidate ? bls381_signing::LIQUIDATE_DST
                                                 : bls381_signing::EXIT_DST};
    }
    static std::vector<uint8_t> reward_message(
            cryptonote::network_type nettype, const address& recipient, uint64_t amount) {
        auto msg = bls381_signing::reward_message(nettype, recipient, amount);
        return {msg.begin(), msg.end()};
    }
    static std::vector<uint8_t> exit_message(
            cryptonote::network_type nettype,
            bls_exit_type,
            const exit_subject& subject,
            uint64_t timestamp) {
        auto msg = bls381_signing::removal_message(
                nettype, crypto::ed25519_public_key{subject}, timestamp);
        return {msg.begin(), msg.end()};
    }
    static signature sign(
            const domain& d,
            const service_nodes::service_node_keys& keys,
            std::span<const uint8_t> msg) {
        return bls381::sign(keys.key_bls381, msg, d.dst);
    }
    static bool verify(
            const domain& d, const signature& sig, const pubkey& pk, std::span<const uint8_t> msg) {
        return bls381::verify(sig, pk, msg, d.dst);
    }
    // Only registered nodes with a key recorded from the contract are asked, and their signatures
    // are verified under that key.
    static bool asked(const service_nodes::service_node_address& node) {
        return node.registered && node.bls381_pubkey;
    }
    static const pubkey& node_pubkey(const service_nodes::service_node_address& node) {
        return node.bls381_pubkey;
    }
    static match_id signer_match_id(const crypto::public_key& sn_pubkey, const pubkey&) {
        return sn_pubkey;
    }
};

template <typename S>
concept bls_scheme = std::same_as<S, bn254_scheme> || std::same_as<S, bls381_scheme>;

// A message signed by service nodes, with their signatures and the aggregate of them.
template <bls_scheme S>
struct aggregate_signed {
    using scheme = S;

    // The message that the nodes signed.
    std::vector<uint8_t> message;

    struct signer {
        // The key under which the signature was verified.
        typename S::pubkey pubkey;
        typename S::signature signature;
    };
    // The signatures in `signature`, keyed by the pubkey of the service node that made each.
    std::unordered_map<crypto::public_key, signer> signatures;

    // The aggregate of the keys in `signatures`, and of the signatures; null if there are none.
    typename S::pubkey aggregate_pubkey{};
    typename S::signature signature{};
};

template <bls_scheme S>
struct rewards_response : aggregate_signed<S> {
    address addr;
    uint64_t amount;
    uint64_t height;

    std::string to_string() const {
        return "{} rewards response: address {}, amount {}, height {}, agg_pubkey {}, signature "
               "{}, message {}"_format(
                       S::name,
                       addr,
                       amount,
                       height,
                       this->aggregate_pubkey,
                       this->signature,
                       oxenc::to_hex(this->message.begin(), this->message.end()));
    }
};

template <bls_scheme S>
struct exit_response : aggregate_signed<S> {
    bls_exit_type type;
    // The node to remove.
    typename S::exit_subject subject;
    uint64_t timestamp;

    std::string to_string() const {
        return "{} {} response: node {}, timestamp {}, agg_pubkey {}, signature {}, message {}"_format(
                S::name,
                type == bls_exit_type::liquidate ? "liquidation" : "exit",
                subject,
                timestamp,
                this->aggregate_pubkey,
                this->signature,
                oxenc::to_hex(this->message.begin(), this->message.end()));
    }
};

using bls_rewards_response = rewards_response<bn254_scheme>;
using bls_exit_liquidation_response = exit_response<bn254_scheme>;
using bls381_rewards_response = rewards_response<bls381_scheme>;
using bls381_exit_response = exit_response<bls381_scheme>;

struct bls_registration_response {
    bls_public_key bls_pubkey;
    bls_signature proof_of_possession;
    address addr;
    crypto::public_key sn_pubkey;
    crypto::ed25519_signature ed_signature;
};

// The service nodes that the aggregator asks to sign, and how it asks them.  In oxend this is the
// network itself, reached through OxenMQ; a test replaces it with a mock.
class signer_network {
  public:
    virtual ~signer_network() = default;

    // Returns the reachable service nodes, registered and recently removed, that could be asked.
    virtual std::vector<service_nodes::service_node_address> reachable_nodes() = 0;

    // Sends a request for `endpoint`, with the body `body`, to `node`, and calls `reply` once, with
    // the reply or the failure, from any thread (including this one, before returning).
    virtual void request(
            const service_nodes::service_node_address& node,
            const std::string& endpoint,
            const std::string& body,
            std::function<void(bool success, std::vector<std::string> data)> reply) = 0;
};

// The nodes that recently gave a bad signature in scheme S, which are not asked again until
// TIMEOUT has passed.
template <bls_scheme S>
struct bad_signers {
    static constexpr auto TIMEOUT = std::chrono::minutes{5};

    static void add(const crypto::public_key& sn_pubkey) {
        std::lock_guard lock{mutex};
        recent[sn_pubkey] = std::chrono::steady_clock::now();
    }

    static bool contains(const crypto::public_key& sn_pubkey) {
        std::lock_guard lock{mutex};
        auto it = recent.find(sn_pubkey);
        if (it == recent.end())
            return false;
        if (it->second < std::chrono::steady_clock::now() - TIMEOUT) {
            recent.erase(it);
            return false;
        }
        return true;
    }

    static void clear() {
        std::lock_guard lock{mutex};
        recent.clear();
    }

  private:
    inline static std::mutex mutex;
    inline static std::unordered_map<crypto::public_key, std::chrono::steady_clock::time_point>
            recent;
};

// Returns a node's reply to a reward signature request: the request's address, amount and height,
// and its signature of `S::reward_message` of them.
template <bls_scheme S>
std::string sign_reward_reply(
        const service_nodes::service_node_keys& keys,
        cryptonote::network_type nettype,
        const address& addr,
        uint64_t amount,
        uint64_t height) {
    auto sig = S::sign(S::reward_domain(nettype), keys, S::reward_message(nettype, addr, amount));
    oxenc::bt_dict_producer d;
    d.append("address", tools::view_guts(addr));
    d.append("amount", amount);
    d.append("height", height);
    d.append("signature", tools::view_guts(sig));
    return std::move(d).str();
}

// Returns a node's reply to an exit or liquidation signature request: the request's subject and
// its signature of `S::exit_message` of it and `timestamp`.
template <bls_scheme S>
std::string sign_exit_reply(
        const service_nodes::service_node_keys& keys,
        cryptonote::network_type nettype,
        bls_exit_type type,
        const typename S::exit_subject& subject,
        uint64_t timestamp) {
    auto sig =
            S::sign(S::exit_domain(nettype, type),
                    keys,
                    S::exit_message(nettype, type, subject, timestamp));
    oxenc::bt_dict_producer d;
    d.append("remove", tools::view_guts(subject));
    d.append("signature", tools::view_guts(sig));
    return std::move(d).str();
}

// Returns the signature in a node's reply to `request`, a reward signature request, after checking
// that the reply is for that request.  Throws std::runtime_error saying what is wrong otherwise.
template <bls_scheme S>
typename S::signature parse_reward_reply(
        const rewards_response<S>& request, std::string_view body) {
    oxenc::bt_dict_consumer d{body};
    auto addr = tools::make_from_guts<address>(d.require<std::string_view>("address"));
    auto amount = d.require<uint64_t>("amount");
    auto height = d.require<uint64_t>("height");
    auto sig =
            tools::make_from_guts<typename S::signature>(d.require<std::string_view>("signature"));
    if (addr != request.addr)
        throw std::runtime_error{
                "Response ETH address {} does not match the request address {}"_format(
                        addr, request.addr)};
    if (amount != request.amount || height != request.height)
        throw std::runtime_error{"Balance/height mismatch: expected {}/{}, got {}/{}"_format(
                request.amount, request.height, amount, height)};
    return sig;
}

// Returns the signature in a node's reply to `request`, an exit or liquidation signature request,
// after checking that the reply is for that request.  Throws std::runtime_error saying what is
// wrong otherwise.
template <bls_scheme S>
typename S::signature parse_exit_reply(const exit_response<S>& request, std::string_view body) {
    oxenc::bt_dict_consumer d{body};
    auto subject =
            tools::make_from_guts<typename S::exit_subject>(d.require<std::string_view>("remove"));
    auto sig =
            tools::make_from_guts<typename S::signature>(d.require<std::string_view>("signature"));
    if (subject != request.subject)
        throw std::runtime_error{"Response node {} does not match the request node {}"_format(
                subject, request.subject)};
    return sig;
}

// Asks every reachable node of `network` that scheme S asks (S::asked), other than recent bad
// signers, to sign: sends each the request for `endpoint` with body `body`, gets the signature from
// its reply with `parse`, and aggregates the signatures and the keys they are verified under into
// `result`, whose `message` must already be set.  Once every node has replied or failed, verifies
// the aggregate; if it does not verify, verifies each signature, dropping those that fail from the
// aggregate and remembering their nodes as bad signers.  Then calls `done` with the result and the
// number of nodes asked.  Returns immediately; `done` may be called from any thread.
template <typename Response, typename S = typename Response::scheme>
void request_signatures(
        signer_network& network,
        const std::string& endpoint,
        const std::string& body,
        std::shared_ptr<Response> result,
        typename S::domain domain,
        std::function<typename S::signature(const Response&, std::string_view)> parse,
        std::function<void(std::shared_ptr<Response>, size_t asked)> done);

// A node list entry of the rewards contract: its contract ID, and what identifies it and its key.
template <bls_scheme S>
struct contract_node {
    uint64_t id;
    typename S::match_id match;
    typename S::pubkey pubkey;
};

// An aggregate signature that the contract can verify, and the IDs of the contract nodes that it
// does not include.
template <bls_scheme S>
struct contract_signature {
    typename S::signature signature;
    // The aggregate of the keys of the signatures in `signature`, which equals the aggregate of all
    // the contract's keys less those of `non_signer_ids`.
    typename S::pubkey aggregate_pubkey;
    std::vector<uint64_t> non_signer_ids;
};

// Matches the signatures of `signed_` with the contract's node list `contract`.  An entry counts as
// signed if there is a signature from the node that it identifies (S::signer_match_id) and the key
// that signature was verified under is the entry's key; the ID of every other entry is a
// non-signer, in contract order.  A signature that no entry counts (from a node that is not in the
// contract, or whose key is not the contract's) is removed from the aggregate.  Throws
// std::runtime_error if no signature is left.
template <bls_scheme S>
contract_signature<S> match_contract(
        const aggregate_signed<S>& signed_, std::span<const contract_node<S>> contract);

class bls_aggregator {
  public:
    explicit bls_aggregator(cryptonote::core& core);
    ~bls_aggregator();

    // Request the service node network to sign the requested amount of `rewards` for the given
    // Ethereum `address` if by consensus they agree that the amount is valid. Once all requests
    // finish, this node (the aggregator) will aggregate the signatures into the response and pass
    // it to `callback`.
    //
    // This function is asychronous: it returns immediately, calling `callback` once the final
    // aggregate response is available.
    //
    // This function throws an `invalid_argument` exception if `address` is zero, the `rewards`
    // amount is `0`, reward data is not available at `height`, or the rewards contract has switched
    // to BLS12-381 (in which case BN254 signatures are of no use).
    void rewards_request(
            const address& addr,
            uint64_t height,
            std::function<void(std::shared_ptr<const bls_rewards_response>)> callback);

    // Request the service node network to sign a request to remove the node specified by `pubkey`
    // (either SN pubkey or BLS pubkey) from the network. The nature of this exit is set by `type`.
    // This node (the aggregator) will aggregate the signatures into the response, and call
    // `callback` with it once available.
    //
    // For normal (non-liqudiation) exits, the pubkey must exist in the recently removed nodes list.
    // For liquidations via bls pubkey, this is not required (that is: liquidations can be issued
    // for BLS pubkeys that oxend does not know about, to be able to remove bad registrations that
    // oxend doesn't accept for whatever reason from the contract side).
    //
    // This function is asychronous: it returns immediately, later calling `callback` once the
    // final aggregate response is available.  Throws `invalid_argument` if the request is invalid,
    // or if the rewards contract has switched to BLS12-381.
    void exit_liquidation_request(
            const std::variant<crypto::public_key, eth::bls_public_key>& pubkey,
            bls_exit_type type,
            std::function<void(std::shared_ptr<const bls_exit_liquidation_response>)> callback);

    // The BLS12-381 counterpart of rewards_request.  This works whether or not the switch to
    // BLS12-381 has been confirmed: before it, it shows whether the keys loaded into the contract
    // would give a signature that the contract accepts.
    void bls381_rewards_request(
            const address& addr,
            uint64_t height,
            std::function<void(std::shared_ptr<const bls381_rewards_response>)> callback);

    // The BLS12-381 counterpart of exit_liquidation_request, for the node with service node pubkey
    // `sn_pubkey`, which must be removable (or liquidatable, for a liquidation): see
    // Blockchain::is_node_removable.  Like bls381_rewards_request, this works before the switch to
    // BLS12-381 too.
    void bls381_exit_request(
            const crypto::public_key& sn_pubkey,
            bls_exit_type type,
            std::function<void(std::shared_ptr<const bls381_exit_response>)> callback);

    bls_registration_response registration(
            const address& sender, const crypto::public_key& sn_pubkey) const;

  private:
    // The OxenMQ request handlers, through which nodes ask this node to sign.
    template <bls_scheme S>
    void get_rewards(oxenmq::Message& m) const;
    template <bls_scheme S>
    void get_exit(oxenmq::Message& m, bls_exit_type type) const;

    // The implementations of the requests above, shared by both schemes.
    template <bls_scheme S>
    void request_rewards(
            const address& addr,
            uint64_t height,
            std::function<void(std::shared_ptr<const rewards_response<S>>)> callback);
    template <bls_scheme S>
    void request_exit(
            const typename S::exit_subject& subject,
            bls_exit_type type,
            std::string_view describe,
            std::function<void(std::shared_ptr<const exit_response<S>>)> callback);

    cryptonote::core& core;
    std::unique_ptr<signer_network> network;

    // Recent aggregate signatures, which are served again for a repeat of the same request rather
    // than asking the network again.  The RPC server can call the aggregator from multiple
    // threads, so each cache has a mutex.
    template <bls_scheme S>
    struct response_caches {
        std::mutex rewards_mutex;
        std::unordered_map<address, std::shared_ptr<rewards_response<S>>> rewards;
        std::mutex exits_mutex;
        std::unordered_map<typename S::exit_subject, std::shared_ptr<exit_response<S>>> exits;
    };
    response_caches<bn254_scheme> bn254_caches;
    response_caches<bls381_scheme> bls381_caches;

    template <bls_scheme S>
    response_caches<S>& caches() {
        if constexpr (std::same_as<S, bn254_scheme>)
            return bn254_caches;
        else
            return bls381_caches;
    }

    template <bls_scheme S>
    void expire_caches();
};

namespace detail {
    // The state of a request_signatures call, shared by the handlers of the replies.
    template <typename Response, typename S>
    struct signature_request {
        std::shared_ptr<Response> result;
        typename S::domain domain;
        std::function<typename S::signature(const Response&, std::string_view)> parse;
        std::function<void(std::shared_ptr<Response>, size_t)> done;
        std::vector<service_nodes::service_node_address> nodes;

        std::mutex mutex;
        std::optional<typename S::signature_aggregator> agg_sig;
        std::optional<typename S::pubkey_aggregator> agg_pub;

        // Counts the replies still to come, plus one until all the requests have been sent, so
        // that replies that arrive while requests are still being sent cannot finish it early.
        std::atomic<size_t> remaining = 1;

        void reply(
                const service_nodes::service_node_address& node,
                bool success,
                const std::vector<std::string>& data) {
            try {
                if (!success || data.size() != 2 || data[0] != "200")
                    throw std::runtime_error{"request failed: {}"_format(fmt::join(data, " "))};
                auto sig = parse(*result, data[1]);
                const auto& pubkey = S::node_pubkey(node);
                std::lock_guard lock{mutex};
                // The signature is added first, so that an invalid one (which throws) leaves both
                // aggregates unchanged.
                if (!agg_sig)
                    agg_sig.emplace();
                agg_sig->add(sig);
                if (!agg_pub)
                    agg_pub.emplace();
                agg_pub->add(pubkey);
                result->signatures.emplace(node.sn_pubkey, typename Response::signer{pubkey, sig});
                oxen::log::debug(
                        oxen::log::Cat("bls_aggregator"),
                        "{} signature from {} (unverified): {}",
                        S::name,
                        node.sn_pubkey,
                        sig);
            } catch (const std::exception& e) {
                oxen::log::debug(
                        oxen::log::Cat("bls_aggregator"),
                        "No {} signature from {}: {}",
                        S::name,
                        node.sn_pubkey,
                        e.what());
            }
            finish_one();
        }

        void finish_one() {
            if (--remaining > 0)
                return;
            finalize();
            done(std::move(result), nodes.size());
        }

        // Sets the result's aggregate signature and key, after verifying them; if they don't
        // verify, verifies each signature, and removes those that fail from the aggregates.
        // Verifying the aggregate alone is the common case; the individual verifications, which
        // cost one each, are only needed when a node has given a bad signature.
        void finalize() {
            auto& r = *result;
            if (r.signatures.empty())
                return;
            r.signature = agg_sig->get();
            r.aggregate_pubkey = agg_pub->get();
            if (S::verify(domain, r.signature, r.aggregate_pubkey, r.message))
                return;

            oxen::log::warning(
                    oxen::log::Cat("bls_aggregator"),
                    "{} aggregate signature failed validation; recomputing with full verification",
                    S::name);
            for (auto it = r.signatures.begin(); it != r.signatures.end();) {
                const auto& [sn_pubkey, signer] = *it;
                if (S::verify(domain, signer.signature, signer.pubkey, r.message)) {
                    ++it;
                    continue;
                }
                oxen::log::warning(
                        oxen::log::Cat("bls_aggregator"),
                        "{} signature from {} is invalid; removing it from the aggregate",
                        S::name,
                        sn_pubkey);
                agg_sig->subtract(signer.signature);
                agg_pub->subtract(signer.pubkey);
                bad_signers<S>::add(sn_pubkey);
                it = r.signatures.erase(it);
                if (r.signatures.empty())
                    break;
                r.signature = agg_sig->get();
                r.aggregate_pubkey = agg_pub->get();
                // With a single bad signer this saves verifying the rest one by one.
                if (S::verify(domain, r.signature, r.aggregate_pubkey, r.message))
                    return;
            }
            if (r.signatures.empty()) {
                r.signature = {};
                r.aggregate_pubkey = {};
            }
        }
    };
}  // namespace detail

template <typename Response, typename S>
void request_signatures(
        signer_network& network,
        const std::string& endpoint,
        const std::string& body,
        std::shared_ptr<Response> result,
        typename S::domain domain,
        std::function<typename S::signature(const Response&, std::string_view)> parse,
        std::function<void(std::shared_ptr<Response>, size_t asked)> done) {
    auto req = std::make_shared<detail::signature_request<Response, S>>();
    req->result = std::move(result);
    req->domain = domain;
    req->parse = std::move(parse);
    req->done = std::move(done);
    for (auto& node : network.reachable_nodes())
        if (S::asked(node) && !bad_signers<S>::contains(node.sn_pubkey))
            req->nodes.push_back(std::move(node));

    req->remaining += req->nodes.size();
    for (const auto& node : req->nodes)
        network.request(
                node, endpoint, body, [req, &node](bool success, std::vector<std::string> data) {
                    req->reply(node, success, data);
                });
    req->finish_one();
}

template <bls_scheme S>
contract_signature<S> match_contract(
        const aggregate_signed<S>& signed_, std::span<const contract_node<S>> contract) {
    std::unordered_map<typename S::match_id, const crypto::public_key*> signers;
    for (const auto& [sn_pubkey, signer] : signed_.signatures)
        signers.emplace(S::signer_match_id(sn_pubkey, signer.pubkey), &sn_pubkey);

    contract_signature<S> result{};
    std::unordered_set<crypto::public_key> counted;
    for (const auto& node : contract) {
        auto it = signers.find(node.match);
        if (it != signers.end() && signed_.signatures.at(*it->second).pubkey == node.pubkey &&
            counted.insert(*it->second).second)
            continue;
        result.non_signer_ids.push_back(node.id);
    }

    if (counted.empty())
        throw std::runtime_error{"None of the signatures is from a node in the contract"};

    if (counted.size() == signed_.signatures.size()) {
        result.signature = signed_.signature;
        result.aggregate_pubkey = signed_.aggregate_pubkey;
        return result;
    }

    typename S::signature_aggregator agg_sig;
    typename S::pubkey_aggregator agg_pub;
    agg_sig.add(signed_.signature);
    agg_pub.add(signed_.aggregate_pubkey);
    for (const auto& [sn_pubkey, signer] : signed_.signatures)
        if (!counted.contains(sn_pubkey)) {
            agg_sig.subtract(signer.signature);
            agg_pub.subtract(signer.pubkey);
        }
    result.signature = agg_sig.get();
    result.aggregate_pubkey = agg_pub.get();
    return result;
}

}  // namespace eth

template <>
inline constexpr bool formattable::via_to_string<eth::bls_exit_type> = true;

template <typename T>
    requires requires { typename T::scheme; } &&
                     std::derived_from<T, eth::aggregate_signed<typename T::scheme>>
inline constexpr bool ::formattable::via_to_string<T> = true;
