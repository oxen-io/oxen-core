#include "rewards_contract.h"

#include <bls/bls381.h>
#include <common/bigint.h>
#include <common/formattable.h>
#include <common/guts.h>
#include <common/string_util.h>
#include <crypto/crypto.h>
#include <cryptonote_config.h>
#include <logging/oxen_logger.h>

#include <ethyl/provider.hpp>
#include <ethyl/utils.hpp>
#include <nlohmann/json.hpp>

#include "contracts.h"

namespace {
auto logcat = oxen::log::Cat("l2_tracker");

enum class EventType {
    NewServiceNodeV2,
    ServiceNodeExitRequest,
    ServiceNodeExit,
    StakingRequirementUpdated,
    NewServiceNodeV3,
    ServiceNodeExitRequestV2,
    ServiceNodeExitV2,
    BLS381PubkeysLoaded,
    BLS381Activated,
    Other
};

static constexpr std::string_view to_string(EventType type) {
    switch (type) {
        case EventType::NewServiceNodeV2: return "NewServiceNodeV2";
        case EventType::ServiceNodeExitRequest: return "ServiceNodeExitRequest";
        case EventType::ServiceNodeExit: return "ServiceNodeExit";
        case EventType::StakingRequirementUpdated: return "StakingRequirementUpdated";
        case EventType::NewServiceNodeV3: return "NewServiceNodeV3";
        case EventType::ServiceNodeExitRequestV2: return "ServiceNodeExitRequestV2";
        case EventType::ServiceNodeExitV2: return "ServiceNodeExitV2";
        case EventType::BLS381PubkeysLoaded: return "BLS381PubkeysLoaded";
        case EventType::BLS381Activated: return "BLS381Activated";
        case EventType::Other: return "Other";
    }
    return "eth_event_type_ERROR";
}

EventType get_log_type(const ethyl::LogEntry& log) {
    if (log.topics.empty())
        throw std::runtime_error("No topics in log entry");

    namespace event = eth::contract::event;
    auto event_sig = tools::make_from_hex_guts<crypto::hash>(log.topics[0]);
    if (event_sig == event::ServiceNodeExitRequest)
        return EventType::ServiceNodeExitRequest;
    if (event_sig == event::ServiceNodeExit)
        return EventType::ServiceNodeExit;
    if (event_sig == event::StakingRequirementUpdated)
        return EventType::StakingRequirementUpdated;
    if (event_sig == event::NewServiceNodeV2)
        return EventType::NewServiceNodeV2;
    if (event_sig == event::NewServiceNodeV3)
        return EventType::NewServiceNodeV3;
    if (event_sig == event::ServiceNodeExitRequestV2)
        return EventType::ServiceNodeExitRequestV2;
    if (event_sig == event::ServiceNodeExitV2)
        return EventType::ServiceNodeExitV2;
    if (event_sig == event::BLS381PubkeysLoaded)
        return EventType::BLS381PubkeysLoaded;
    if (event_sig == event::BLS381Activated)
        return EventType::BLS381Activated;
    return EventType::Other;
}

}  // namespace

template <>
inline constexpr bool formattable::via_to_string<EventType> = true;

namespace eth {

using u256 = std::array<std::byte, 32>;
using tools::skip;
using tools::skip_t;

// The size of a word of ABI-encoded data, such as an integer, an address or an offset.
constexpr size_t ABI_WORD = 32;

// The size of a BLS12-381 public key in ABI-encoded data: bytes32[3] holding the key's X || Y.
constexpr size_t ABI_BLS381_PUBKEY = 3 * ABI_WORD;
static_assert(sizeof(bls381::pubkey_coordinates) == ABI_BLS381_PUBKEY);

// Returns the hex of a log's data with one 32-byte word per line, for logging.
static std::string data_words(std::string_view hex) {
    if (hex.starts_with("0x") || hex.starts_with("0X"))
        hex.remove_prefix(2);
    fmt::memory_buffer buffer{};
    while (hex.size()) {
        fmt::format_to(std::back_inserter(buffer), "  {}\n", tools::string_safe_substr(hex, 0, 64));
        hex = tools::string_safe_substr(hex, 64, hex.size());
    }
    return fmt::to_string(buffer);
}

// Returns the key that a registration event registers the node with: its BN254 key for
// NewServiceNodeV2, its BLS12-381 key for NewServiceNodeV3.
static std::string registration_key(const event::NewServiceNodeV2& item) {
    return "BLS Public Key:    {}"_format(item.bls_pubkey);
}
static std::string registration_key(const event::NewServiceNodeV3& item) {
    return "BLS381 Public Key: {}"_format(item.bls381_pubkey);
}

template <typename Event>
static std::string log_new_service_node_tx(const Event& item, std::string_view hex) {
    fmt::memory_buffer buffer{};
    fmt::format_to(
            std::back_inserter(buffer),
            "{} TX components were:\n"
            "- SN Public Key:     {}\n"
            "- {}\n"
            "- ED25519 Signature: {}\n"
            "- Fee:               {}\n"
            "- Contributor(s):    {}\n",
            Event::description,
            item.sn_pubkey,
            registration_key(item),
            item.ed_signature,
            item.fee,
            item.contributors.size());

    for (size_t index = 0; index < item.contributors.size(); index++) {
        const auto& contributor = item.contributors[index];
        fmt::format_to(
                std::back_inserter(buffer),
                "  - {:02} [address: {}, beneficiary: {}, amount: {}]\n",
                index,
                contributor.address,
                contributor.beneficiary,
                contributor.amount);
    }

    fmt::format_to(
            std::back_inserter(buffer),
            "\nThe raw blob was (32 byte chunks/line):\n\n{}",
            data_words(hex));
    return fmt::to_string(buffer);
}

static std::string log_new_service_node_exit_request_tx(
        const event::ServiceNodeExitRequest& item, std::string_view hex) {
    return "New service exit request components were:\n"
           "  - Chain ID:   {}\n"
           "  - BLS Pubkey: {}\n"
           "  - L2 Height:  {}\n"
           "\nThe raw blob was (32 byte chunks/line):\n\n{}"_format(
                   item.chain_id, item.bls_pubkey, item.l2_height, data_words(hex));
}

static std::string log_new_service_node_exit_tx(
        const event::ServiceNodeExit& item, std::string_view hex) {
    return "New service exit components were:\n"
           "  - Chain ID:          {}\n"
           "  - BLS Pubkey:        {}\n"
           "  - L2 Height:         {}\n"
           "  - Returned Amount:   {}\n"
           "\nThe raw blob was (32 byte chunks/line):\n\n{}"_format(
                   item.chain_id,
                   item.bls_pubkey,
                   item.l2_height,
                   item.returned_amount,
                   data_words(hex));
}

// Parses the fee and the contributors of a registration event (NewServiceNodeV2 or V3) into `item`,
// whose keys and signature have already been parsed.  `fee256` is the fee word of the event's
// ServiceNodeParams; `c_offset` and `c_len` are the offset of the contributors array and its
// length, and `contrib_hex` is the data after them.  `head_size` is the size of the data that comes
// before the contributors array, which is where the contract's (canonical) encoding puts it.
template <typename Event>
static void parse_registration_contributors(
        Event& item,
        const u256& fee256,
        const u256& c_offset,
        const u256& c_len,
        std::string_view contrib_hex,
        uint64_t head_size,
        const ethyl::LogEntry& log) {
    item.fee = tools::decode_integer_be(fee256);
    if (item.fee > cryptonote::STAKING_FEE_BASIS)
        throw std::invalid_argument{"Invalid {} data: fee must be in [0, {}]"_format(
                Event::description, cryptonote::STAKING_FEE_BASIS)};

    uint64_t num_contributors = tools::decode_integer_be(c_len);
    if (num_contributors > oxen::MAX_CONTRIBUTORS_HF19)
        throw std::invalid_argument(
                "Invalid {} data: the number of contributors ({}) exceeds the maximum ({}) at "
                "height {}\n{}"_format(
                        Event::description,
                        num_contributors,
                        oxen::MAX_CONTRIBUTORS_HF19,
                        log.blockNumber ? "{}"_format(*log.blockNumber) : "(latest)",
                        log_new_service_node_tx(item, log.data)));

    if (num_contributors == 0)
        throw std::invalid_argument(
                "Invalid {} data: There must be at least one contributor, received 0\n{}"_format(
                        Event::description, log_new_service_node_tx(item, log.data)));
    item.contributors.reserve(num_contributors);

    const uint64_t c_offset_value = tools::decode_integer_be(c_offset);
    if (c_offset_value != head_size)
        throw std::invalid_argument(
                "Invalid {} data: The offset to the contributor payload ({} bytes) did not match "
                "the offset we derived {}\n{}"_format(
                        Event::description,
                        c_offset_value,
                        head_size,
                        log_new_service_node_tx(item, log.data)));

    const size_t expected_contrib_hex_size =
            2 /*hex*/ * num_contributors * (/*address*/ 32 + /*beneficiary*/ 32 + /*amount*/ 32);
    if (contrib_hex.size() != expected_contrib_hex_size)
        throw std::invalid_argument{
                "Invalid {} data: The hex payload length ({}) derived for {} contributors did not "
                "match the size we derived of {} hex characters\n{}"_format(
                        Event::description,
                        contrib_hex.size(),
                        num_contributors,
                        expected_contrib_hex_size,
                        log_new_service_node_tx(item, log.data))};

    // TODO: Validate the amount, can't be 0, should be min contribution. Is this done in
    // the SNL? Maybe.
    for (size_t index = 0; index < num_contributors; index++) {
        auto& [addr, beneficiary, amt] = item.contributors.emplace_back();
        u256 amt256;
        std::tie(addr, beneficiary, amt256, contrib_hex) = tools::split_hex_into<
                skip<12>,
                eth::address,
                skip<12>,
                eth::address,
                u256,
                std::string_view>(contrib_hex);
        amt = tools::decode_integer_be(amt256);
    }

    oxen::log::debug(logcat, "{}", log_new_service_node_tx(item, log.data));
}

// Parses the data of a BLS381PubkeysLoaded event, an ABI-encoded uint256[] of Ed25519 pubkeys and a
// bytes32[3][] of BLS12-381 keys, requiring the canonical encoding that the contract emits: the two
// offsets, then the first array's length and elements, then the second's.  Throws if the data is
// not such an encoding, or if any of the keys is not a valid BLS12-381 public key.
static std::vector<event::BLS381LoadedPubkey> parse_loaded_pubkeys(std::string_view hex) {
    if (hex.starts_with("0x") || hex.starts_with("0X"))
        hex.remove_prefix(2);

    auto [ed_offset, bls_offset, ed_len, rest] =
            tools::split_hex_into<u256, u256, u256, std::string_view>(hex);
    const uint64_t count = tools::decode_integer_be(ed_len);
    if (tools::decode_integer_be(ed_offset) != 2 * ABI_WORD)
        throw std::invalid_argument{
                "Invalid BLS381PubkeysLoaded data: unexpected offset of the "
                "Ed25519 pubkeys"};
    // A count too large for the data would also overflow the sizes computed from it.
    if (count > rest.size() / (2 * (ABI_WORD + ABI_BLS381_PUBKEY)))
        throw std::invalid_argument{
                "Invalid BLS381PubkeysLoaded data: {} pubkeys do not fit in the data"_format(
                        count)};
    if (tools::decode_integer_be(bls_offset) != 3 * ABI_WORD + count * ABI_WORD)
        throw std::invalid_argument{
                "Invalid BLS381PubkeysLoaded data: unexpected offset of the "
                "BLS12-381 pubkeys"};
    if (rest.size() != 2 * (count * ABI_WORD + ABI_WORD + count * ABI_BLS381_PUBKEY))
        throw std::invalid_argument{"Invalid BLS381PubkeysLoaded data: unexpected data size"};

    auto ed_hex = rest.substr(0, 2 * count * ABI_WORD);
    auto [bls_len, bls_hex] =
            tools::split_hex_into<u256, std::string_view>(rest.substr(2 * count * ABI_WORD));
    if (tools::decode_integer_be(bls_len) != count)
        throw std::invalid_argument{
                "Invalid BLS381PubkeysLoaded data: the arrays have different lengths"};

    std::vector<event::BLS381LoadedPubkey> result;
    result.reserve(count);
    for (uint64_t i = 0; i < count; i++) {
        auto& loaded = result.emplace_back();
        bls381::pubkey_coordinates coords;
        std::tie(loaded.sn_pubkey, ed_hex) =
                tools::split_hex_into<crypto::public_key, std::string_view>(ed_hex);
        std::tie(coords, bls_hex) =
                tools::split_hex_into<bls381::pubkey_coordinates, std::string_view>(bls_hex);
        loaded.bls381_pubkey = bls381::compress(coords);
    }
    return result;
}

event::StateChangeVariant get_log_event(
        const uint64_t chain_id, const ethyl::LogEntry& log, cryptonote::hf hf_version) {
    event::StateChangeVariant result;
    const uint64_t l2_height = log.blockNumber.value_or(0);
    if (l2_height == 0) {
        log::warning(logcat, "Received L2 event without a block number; ignoring");
        return result;
    }

    EventType event_type = get_log_type(log);
    log::trace(logcat, "Parsing L2 log {} ({}) at height {}", event_type, log.topics[0], l2_height);

    switch (event_type) {
        case EventType::NewServiceNodeV2: {
            // event NewServiceNodeV2(
            //      uint64 indexed serviceNodeID,
            //      address initiator,
            //      { // struct ServiceNodeParams
            //          BN256G1.G1Point pubkey,
            //          uint256 serviceNodePubkey,
            //          (uint256,uint256) serviceNodeSignature,
            //          uint256 fee,
            //      },
            //      [ // Contributors contributors[]
            //        {
            //          { // struct Staker
            //            address addr,
            //            address beneficiary,
            //          }
            //          uint256 stakeAmount,
            //        }
            //      ]
            //
            // Note:
            // - address is 32 bytes, the first 12 of which are padding
            // - fee is between 0 and 10000, despite being packed into a gigantic 256-bit int.

            auto& item = result.emplace<event::NewServiceNodeV2>(chain_id, l2_height);

            u256 fee256, c_offset, c_len;
            std::string_view contrib_hex;
            std::tie(
                    item.bls_pubkey,
                    item.sn_pubkey,
                    item.ed_signature,
                    fee256,
                    c_offset,
                    c_len,
                    contrib_hex) =
                    tools::split_hex_into<
                            skip<12 + 20>,
                            bls_public_key,
                            crypto::public_key,
                            crypto::ed25519_signature,
                            u256,
                            u256,
                            u256,
                            std::string_view>(log.data);

            parse_registration_contributors(
                    item,
                    fee256,
                    c_offset,
                    c_len,
                    contrib_hex,
                    ABI_WORD /*initiator*/ + sizeof(bls_public_key) + ABI_WORD /*SN key*/ +
                            2 * ABI_WORD /*SN sig*/ + ABI_WORD /*fee*/ +
                            ABI_WORD /*contributors offset*/,
                    log);
            break;
        }

        case EventType::NewServiceNodeV3: {
            // event NewServiceNodeV3(
            //      uint64 indexed serviceNodeID,
            //      address initiator,
            //      bytes32[3] pubkey,
            //      ServiceNodeParams serviceNode,
            //      Contributor[] contributors);
            //
            // The layout is that of NewServiceNodeV2, with the 96-byte BLS12-381 key X || Y in
            // place of the 64-byte BN254 key.
            auto& item = result.emplace<event::NewServiceNodeV3>(l2_height);

            bls381::pubkey_coordinates coords;
            u256 fee256, c_offset, c_len;
            std::string_view contrib_hex;
            std::tie(
                    coords,
                    item.sn_pubkey,
                    item.ed_signature,
                    fee256,
                    c_offset,
                    c_len,
                    contrib_hex) =
                    tools::split_hex_into<
                            skip<12 + 20>,
                            bls381::pubkey_coordinates,
                            crypto::public_key,
                            crypto::ed25519_signature,
                            u256,
                            u256,
                            u256,
                            std::string_view>(log.data);
            item.bls381_pubkey = bls381::compress(coords);

            parse_registration_contributors(
                    item,
                    fee256,
                    c_offset,
                    c_len,
                    contrib_hex,
                    ABI_WORD /*initiator*/ + ABI_BLS381_PUBKEY + ABI_WORD /*SN key*/ +
                            2 * ABI_WORD /*SN sig*/ + ABI_WORD /*fee*/ +
                            ABI_WORD /*contributors offset*/,
                    log);
            break;
        }

        case EventType::ServiceNodeExitRequest: {
            // event ServiceNodeRemovalRequest(
            //      uint64 indexed serviceNodeID,
            //      address contributor,
            //      BN256G1.G1Point pubkey);
            // service node id is a topic so only address and pubkey are in data
            // address is 32 bytes (with 12-byte prefix padding)
            // pubkey is 64 bytes,
            auto& item = result.emplace<event::ServiceNodeExitRequest>(chain_id, l2_height);
            std::tie(item.bls_pubkey) =
                    tools::split_hex_into<skip<12 + 20>, bls_public_key>(log.data);

            oxen::log::debug(logcat, "{}", log_new_service_node_exit_request_tx(item, log.data));
            break;
        }
        case EventType::ServiceNodeExitRequestV2: {
            // event ServiceNodeExitRequestV2(
            //      uint64 indexed serviceNodeID,
            //      address initiator,
            //      uint256 ed25519Pubkey,
            //      bytes32[3] bls381Pubkey);
            // The BLS12-381 key is there for observers of the contract that do not keep their own
            // table of keys: oxend identifies the node by its Ed25519 pubkey.
            auto& item = result.emplace<event::ServiceNodeExitRequestV2>(l2_height);
            std::tie(item.sn_pubkey) = tools::
                    split_hex_into<skip<ABI_WORD>, crypto::public_key, skip<ABI_BLS381_PUBKEY>>(
                            log.data);
            oxen::log::debug(logcat, "{} from L2 log data:\n{}", item, data_words(log.data));
            break;
        }
        case EventType::ServiceNodeExit: {
            // event ServiceNodeRemoval(
            //      uint64 indexed serviceNodeID,
            //      address operator,
            //      uint256 returnedAmount,
            //      BN256G1.G1Point pubkey);
            // service node id is a topic so only address and pubkey are in data
            // address is 32 bytes (with 12-byte prefix padding)
            // pubkey is 64 bytes
            auto& item = result.emplace<event::ServiceNodeExit>(chain_id, l2_height);
            u256 amt256;
            std::tie(amt256, item.bls_pubkey) =
                    tools::split_hex_into<skip<12 + 20>, u256, bls_public_key>(log.data);
            item.returned_amount = tools::decode_integer_be(amt256);

            oxen::log::debug(logcat, "{}", log_new_service_node_exit_tx(item, log.data));
            break;
        }
        case EventType::ServiceNodeExitV2: {
            // event ServiceNodeExitV2(
            //      uint64 indexed serviceNodeID,
            //      address initiator,
            //      uint256 returnedAmount,
            //      uint256 ed25519Pubkey,
            //      bytes32[3] bls381Pubkey);
            // As with ServiceNodeExitRequestV2, the BLS12-381 key is not used.
            auto& item = result.emplace<event::ServiceNodeExitV2>(l2_height);
            u256 amt256;
            std::tie(amt256, item.sn_pubkey) = tools::split_hex_into<
                    skip<ABI_WORD>,
                    u256,
                    crypto::public_key,
                    skip<ABI_BLS381_PUBKEY>>(log.data);
            item.returned_amount = tools::decode_integer_be(amt256);
            oxen::log::debug(logcat, "{} from L2 log data:\n{}", item, data_words(log.data));
            break;
        }
        case EventType::StakingRequirementUpdated: {
            // event StakingRequirementUpdated(uint256 newRequirement);
            auto [amt256] = tools::split_hex_into<u256>(log.data);
            auto requirement = tools::decode_integer_be(amt256);
            if (hf_version >= cryptonote::feature::BLS381_EVENTS)
                result.emplace<event::StakingRequirementUpdatedV2>(l2_height).staking_requirement =
                        requirement;
            else
                result.emplace<event::StakingRequirementUpdated>(chain_id, l2_height)
                        .staking_requirement = requirement;
            break;
        }
        case EventType::BLS381PubkeysLoaded: {
            // event BLS381PubkeysLoaded(uint256[] ed25519Pubkeys, bytes32[3][] bls381Pubkeys);
            auto& item = result.emplace<event::BLS381PubkeysLoaded>(l2_height);
            item.pubkeys = parse_loaded_pubkeys(log.data);
            oxen::log::debug(logcat, "{} from L2 log data:\n{}", item, data_words(log.data));
            break;
        }
        case EventType::BLS381Activated: {
            // event BLS381Activated(uint256 totalNodes);
            auto& item = result.emplace<event::BLS381Activated>(l2_height);
            auto [total256] = tools::split_hex_into<u256>(log.data);
            item.total_nodes = tools::decode_integer_be(total256);
            break;
        }
        case EventType::Other: break;
    }
    return result;
}

RewardsContract::RewardsContract(cryptonote::network_type nettype, ethyl::Provider& provider) :
        contract_address{get_config(nettype).ETHEREUM_REWARDS_CONTRACT}, provider{provider} {}

void RewardsContract::all_service_node_ids(
        std::optional<uint64_t> height,
        std::function<void(std::optional<ServiceNodeIDs>)> callback) {
    std::string call_data = "0x{:x}"_format(contract::call::ServiceNodeRewards_allServiceNodeIDs);
    std::string block_num_arg = height ? "0x{:x}"_format(*height) : "latest";

    provider.callReadFunctionJSONAsync(
            contract_address,
            call_data,
            [callback = std::move(callback)](std::optional<nlohmann::json> response) {
                if (!response)
                    return callback(std::nullopt);
                if (!response->is_string()) {
                    log::warning(
                            logcat, "Invalid allServiceNodeIDs response: value is not a string");
                    return callback(std::nullopt);
                }

                try {
                    callback(parse_all_service_node_ids(response->get<std::string_view>()));
                } catch (const std::exception& e) {
                    log::warning(
                            logcat, "Failed to parse allServiceNodeIDs response: {}", e.what());
                    callback(std::nullopt);
                }
            },
            block_num_arg);
}

ServiceNodeIDs RewardsContract::parse_all_service_node_ids(std::string_view call_result_hex) {

    if (call_result_hex.starts_with("0x") || call_result_hex.starts_with("0X"))
        call_result_hex.remove_prefix(2);

    std::vector<std::pair<uint64_t, bls_public_key>> result;

    // NOTE: Extract the ID payload
    const auto [offset_to_ids_bytes, offset_to_keys_bytes, _unused] =
            tools::split_hex_into<u256, u256, std::string_view>(call_result_hex);
    const uint64_t offset_to_ids = tools::decode_integer_be(offset_to_ids_bytes);
    const uint64_t offset_to_keys = tools::decode_integer_be(offset_to_keys_bytes);

    std::string_view ids_start_hex =
            tools::string_safe_substr(call_result_hex, offset_to_ids * 2, call_result_hex.size());
    auto [num_ids_bytes, ids_remainder_hex] =
            tools::split_hex_into<u256, std::string_view>(ids_start_hex);
    uint64_t num_ids = tools::decode_integer_be(num_ids_bytes);

    constexpr size_t ID_SIZE_IN_HEX = oxenc::to_hex_size(sizeof(u256));
    std::string_view ids_payload =
            tools::string_safe_substr(ids_remainder_hex, 0, num_ids * ID_SIZE_IN_HEX);

    // NOTE: Extract the keys payload
    std::string_view keys_start_hex =
            tools::string_safe_substr(call_result_hex, offset_to_keys * 2, call_result_hex.size());
    auto [num_keys_bytes, keys_remainder_hex] =
            tools::split_hex_into<u256, std::string_view>(keys_start_hex);
    uint64_t num_keys = tools::decode_integer_be(num_keys_bytes);

    constexpr size_t KEY_SIZE_IN_HEX = oxenc::to_hex_size(sizeof(bls_public_key));
    std::string_view keys_payload =
            tools::string_safe_substr(keys_remainder_hex, 0, num_keys * KEY_SIZE_IN_HEX);

    // NOTE: Validate args
    if (num_keys != num_ids)
        throw std::invalid_argument{
                "The number of ids ({}) and bls public keys ({}) returned do not match"_format(
                        num_ids, num_keys)};

    if (ids_payload.size() != (num_ids * ID_SIZE_IN_HEX))
        throw std::invalid_argument{
                "The number of ids ({}) specified when retrieving all SN BLS ids did not "
                "match the size ({} bytes) of the response"_format(
                        num_ids, ids_payload.size() / 2)};

    if (keys_payload.size() != (num_keys * KEY_SIZE_IN_HEX))
        throw std::invalid_argument{
                "The number of keys ({}) specified when retrieving all SN BLS pubkeys did not "
                "match the size ({} bytes) of the response"_format(
                        num_keys, keys_payload.size() / 2)};

    result.reserve(num_ids);
    for (size_t index = 0; index < num_ids; index++) {
        result.emplace_back(
                tools::decode_integer_be(
                        tools::make_from_hex_guts<u256>(ids_payload.substr(0, ID_SIZE_IN_HEX))),
                tools::make_from_hex_guts<bls_public_key>(keys_payload.substr(0, KEY_SIZE_IN_HEX)));
        ids_payload.remove_prefix(ID_SIZE_IN_HEX);
        keys_payload.remove_prefix(KEY_SIZE_IN_HEX);

        log::trace(logcat, "  {:02d} {{{}, {}}}", index, result.back().first, result.back().second);
    }
    assert(ids_payload.empty() && keys_payload.empty());

    return result;
}

// Returns the length of the ABI-encoded dynamic array whose offset is `offset_word`, and the hex of
// its elements, in the ABI-encoded call result `hex`.  Throws unless the result holds
// `element_size` bytes for each element.
static std::pair<uint64_t, std::string_view> abi_dynamic_array(
        std::string_view hex, const u256& offset_word, size_t element_size) {
    const uint64_t offset = tools::decode_integer_be(offset_word);
    if (offset > hex.size() / 2)
        throw std::invalid_argument{"array offset {} is past the end of the data"_format(offset)};
    auto [len_word, elements] =
            tools::split_hex_into<u256, std::string_view>(hex.substr(2 * offset));
    const uint64_t len = tools::decode_integer_be(len_word);
    if (len > elements.size() / (2 * element_size))
        throw std::invalid_argument{"array of {} elements does not fit in the data"_format(len)};
    return {len, elements.substr(0, 2 * len * element_size)};
}

ServiceNodeIDsV2 RewardsContract::parse_all_service_node_ids_v2(std::string_view call_result_hex) {
    if (call_result_hex.starts_with("0x") || call_result_hex.starts_with("0X"))
        call_result_hex.remove_prefix(2);

    // The result is (uint64[] ids, uint256[] ed25519Pubkeys, bytes32[3][] bls381Pubkeys).
    [[maybe_unused]] auto [ids_offset, ed_offset, bls_offset, arrays] =
            tools::split_hex_into<u256, u256, u256, std::string_view>(call_result_hex);
    auto [num_ids, ids_hex] = abi_dynamic_array(call_result_hex, ids_offset, ABI_WORD);
    auto [num_ed, ed_hex] = abi_dynamic_array(call_result_hex, ed_offset, ABI_WORD);
    auto [num_bls, bls_hex] = abi_dynamic_array(call_result_hex, bls_offset, ABI_BLS381_PUBKEY);
    if (num_ed != num_ids || num_bls != num_ids)
        throw std::invalid_argument{
                "The numbers of ids ({}), Ed25519 pubkeys ({}) and BLS12-381 pubkeys ({}) "
                "returned do not match"_format(num_ids, num_ed, num_bls)};

    ServiceNodeIDsV2 result;
    result.reserve(num_ids);
    for (uint64_t i = 0; i < num_ids; i++) {
        u256 id;
        auto& node = result.emplace_back();
        bls381::pubkey_coordinates coords;
        std::tie(id, ids_hex) = tools::split_hex_into<u256, std::string_view>(ids_hex);
        std::tie(node.ed25519_pubkey, ed_hex) =
                tools::split_hex_into<crypto::public_key, std::string_view>(ed_hex);
        std::tie(coords, bls_hex) =
                tools::split_hex_into<bls381::pubkey_coordinates, std::string_view>(bls_hex);
        node.id = tools::decode_integer_be(id);
        if (std::any_of(coords.begin(), coords.end(), [](uint8_t b) { return b != 0; }))
            node.bls381_pubkey = bls381::compress(coords);
    }
    return result;
}

void RewardsContract::all_service_node_ids_v2(
        std::optional<uint64_t> height,
        std::function<void(std::optional<ServiceNodeIDsV2>, bool unsupported)> callback) {
    provider.callReadFunctionAsync(
            contract_address,
            "0x{:x}"_format(contract::call::ServiceNodeRewards_allServiceNodeIDsV2),
            [callback = std::move(callback)](ethyl::Provider::json_response response) {
                if (auto* error = std::get_if<ethyl::Provider::JsonRpcError>(&response)) {
                    bool reverted = error->is_execution_reverted();
                    log::warning(logcat, "allServiceNodeIDsV2 request failed: {}", error->message);
                    return callback(std::nullopt, reverted);
                }
                auto* result = std::get_if<nlohmann::json>(&response);
                if (!result || !result->is_string()) {
                    log::warning(logcat, "No valid allServiceNodeIDsV2 response");
                    return callback(std::nullopt, false);
                }
                try {
                    callback(parse_all_service_node_ids_v2(result->get<std::string_view>()), false);
                } catch (const std::exception& e) {
                    log::warning(
                            logcat, "Failed to parse allServiceNodeIDsV2 response: {}", e.what());
                    callback(std::nullopt, false);
                }
            },
            height ? "0x{:x}"_format(*height) : "latest");
}

}  // namespace eth
