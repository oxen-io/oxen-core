#include "node_removal.h"

#include "logging/oxen_logger.h"

namespace cryptonote {

static auto logcat = oxen::log::Cat("blockchain");

bool node_removable(
        const node_removal_facts& facts,
        uint64_t height,
        bool liquidatable,
        std::string_view node) {
    if (facts.liquidation_height) {
        // The only difference between liquidatable and removable is that a recently removed node
        // is not liquidatable until its liquidation height; a node removable for any other reason
        // is also liquidatable.
        bool result = !liquidatable || height >= *facts.liquidation_height;
        log::debug(
                logcat,
                "{} is a recently removed node with liq. height {}: {}",
                node,
                *facts.liquidation_height,
                result ? "removable" : "removable but not liquidatable");
        return result;
    }
    if (facts.pending_registration) {
        log::debug(
                logcat, "{} is not removable: a registration of it is awaiting confirmation", node);
        return false;
    }
    if (facts.registered) {
        log::debug(logcat, "{} is not removable: it is a registered service node", node);
        return false;
    }
    if (facts.in_contract.value_or(false)) {
        log::debug(logcat, "{} is removable: found in contract but not in oxend SN list", node);
        return true;
    }
    log::debug(
            logcat,
            "{} is not removable: it is neither registered, nor {}",
            node,
            facts.in_contract ? "in the L2 contract" : "known to be in the L2 contract");
    return false;
}

}  // namespace cryptonote
