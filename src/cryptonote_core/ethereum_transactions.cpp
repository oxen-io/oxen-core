#include "ethereum_transactions.h"

#include "blockchain.h"
#include "bls/bls381.h"
#include "l2_tracker/events.h"

namespace eth {

namespace {

    // Calls `f` with a default-constructed event of the StateChangeVariant alternative whose
    // transaction type is `type`, returning its result, or returns nullopt if no alternative has
    // that type.
    template <size_t I = 1, typename F>
    std::optional<bool> visit_event_type(cryptonote::txtype type, F&& f) {
        if constexpr (I == std::variant_size_v<event::StateChangeVariant>) {
            return std::nullopt;
        } else {
            using Event = std::variant_alternative_t<I, event::StateChangeVariant>;
            if (type == Event::txtype)
                return f(Event{});
            return visit_event_type<I + 1>(type, std::forward<F>(f));
        }
    }

}  // namespace

bool validate_bls381_pubkeys(
        const event::BLS381PubkeysLoaded& loaded,
        const cryptonote::transaction& tx,
        std::string* reason) {
    for (const auto& [sn_pubkey, bls381_pubkey] : loaded.pubkeys) {
        try {
            bls381::uncompress(bls381_pubkey);
        } catch (const std::invalid_argument& e) {
            if (reason)
                *reason = "{} loads an invalid BLS12-381 pubkey {} for {}: {}"_format(
                        tx, bls381_pubkey, sn_pubkey, e.what());
            return false;
        }
    }
    return true;
}

// Returns true for the one exception to the rejection of the old purge type from
// feature::BLS381_EVENTS: testnet's chain already contains such a purge, in its block at height
// 935576.
//
// TODO: this exception exists only so that the existing testnet chain still syncs, and must be
// deleted the next time testnet is restarted from scratch.
static bool testnet_purge_exception(
        cryptonote::txtype tx_type,
        cryptonote::network_type nettype,
        std::optional<uint64_t> block_height) {
    return nettype == cryptonote::network_type::TESTNET && block_height == 935576 &&
           tx_type == cryptonote::txtype::ethereum_purge_missing_service_node;
}

bool validate_event_tx(
        cryptonote::txtype tx_type,
        cryptonote::hf hf_version,
        cryptonote::network_type nettype,
        std::optional<uint64_t> block_height,
        const cryptonote::transaction& tx,
        std::string* reason) {
    // From the fork, oxend produces StakingRequirementUpdatedV2 and ServiceNodePurgeV2 instead of
    // these.  This only applies to transactions being validated for the mempool or a new block: an
    // old-type transaction mined before the fork stays pending, and is voted down.
    if (hf_version >= cryptonote::feature::BLS381_EVENTS &&
        (tx_type == cryptonote::txtype::ethereum_staking_requirement_updated ||
         tx_type == cryptonote::txtype::ethereum_purge_missing_service_node) &&
        !testnet_purge_exception(tx_type, nettype, block_height)) {
        if (reason)
            *reason = "{} transactions are not allowed from HF{}"_format(
                    tx_type, static_cast<int>(cryptonote::feature::BLS381_EVENTS));
        return false;
    }

    auto valid = visit_event_type(tx_type, [&]<typename Event>(const Event&) {
        return validate_event_tx<Event>(hf_version, tx, reason);
    });
    if (!valid && reason)
        *reason = "Invalid or unhandled event tx type {}"_format(tx_type);
    return valid.value_or(false);
}

event::StateChangeVariant extract_event(
        cryptonote::transaction const& tx, std::string* fail_reason) {
    event::StateChangeVariant result;
    if (!is_l2_event_tx(tx.type)) {
        if (fail_reason)
            *fail_reason = "Transaction {} is not a eth state change tx type"_format(tx);
        return result;
    }
    auto success = visit_event_type(tx.type, [&]<typename Event>(const Event&) {
        return extract_event(tx, result.emplace<Event>(), fail_reason);
    });
    if (!success.value_or(false))
        result.emplace<std::monostate>();
    return result;
}

event::StateChangeVariant extract_event(
        cryptonote::Blockchain& blockchain, const crypto::hash& txid, std::string* fail_reason) {
    try {
        return extract_event(blockchain.db().get_tx(txid), fail_reason);
    } catch (const std::runtime_error& e) {
        if (fail_reason)
            *fail_reason = "Could not retrieve L2 event: {}"_format(e.what());
        return std::monostate{};
    }
}

std::optional<uint64_t> extract_event_l2_height(
        const cryptonote::transaction& tx, std::string* fail_reason) {
    std::string fail;
    if (!fail_reason)
        fail_reason = &fail;
    auto result = std::visit(
            []<typename T>(const T& e) -> std::optional<uint64_t> {
                if constexpr (std::is_same_v<std::monostate, T>)
                    return std::nullopt;
                else
                    return e.l2_height;
            },
            extract_event(tx, fail_reason));
    if (!result)
        log::debug(
                log::Cat("l2"),
                "Failed to extract L2 event height from {}: {}",
                get_transaction_hash(tx),
                *fail_reason);
    return result;
}

}  // namespace eth
