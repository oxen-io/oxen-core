#include <fmt/format.h>
#include <oxenc/bt_serialize.h>
#include <oxenc/hex.h>

#include <list>
#include <stdexcept>
#include <string_view>
#include <vector>

#include "bls/bls381.h"
#include "bls/bls_crypto.h"
#include "common/file.h"
#include "common/guts.h"
#include "common/string_util.h"
#include "crypto/eth.h"
#include "cryptonote_config.h"
#include "cryptonote_core/uptime_proof.h"
#include "networks.h"

std::string_view prog;

// The exit status of --verify-bls-proofs-file when the file holds no proofs or any invalid one.
constexpr int EXIT_INVALID_PROOFS = 5;

int usage(std::string_view argument = "", std::string_view extra_info = "") {
    if (!argument.empty())
        fmt::print(
                "\nInvalid argument: '{}'{}\n\n",
                argument,
                extra_info.empty() ? "" : ": {}"_format(extra_info));

    fmt::print(
            R"(
{0} -- BLS pubkey/signature aggregator and verifier

Usage:

pubkey addition/subtraction:

    {0} BLSPK +BLSPK [+BLSPK ...] # aggregates 2 or more pubkey, prints the aggregate
    {0} BLSPK -BLSPK [-BLSPK ...] # subtracts 1 or more pubkeys from another pubkey
    {0} BLSPK -BLSPK +BLSPK +BLSPK -BLSPK ... # combined addition/subtraction
    {0} -BLSPK # negation
    {0} +BLSPK # same as just BLSPK

signature addition/subtraction:

    {0} BLSSIG +BLSSIG [+BLSSIG ...] # aggregates signatures
    {0} BLSSIG -BLSSIG [-BLSSIG ...] # subtracts signatures
    {0} BLSSIG +BLSSIG -BLSSIG +BLSSIG ... # combined addition/subtraction
    {0} -BLSSIG # negation
    {0} +BLSSIG # same as just BLSSIG

signature verification (with optional aggregation):

    {0} NETWORK MSG BLSPK BLSSIG
    {0} NETWORK MSG BLSPK [{{+|-}}BLSPK ...] BLSSIG [{{+|-}}BLSSIG ...]

NETWORK must be mainnet, stagenet, devnet, etc.

MSG is the message that was allegedly signed, either with auto-detected hex or plaintext (but can be
prefixed with 0x or _ to force hex or plaintext interpretation).

uptime proof verification:

    {0} --verify-bls-proofs-file NETWORK FILE

FILE holds the output of the get_all_uptime_proofs RPC, as written by utils/dump_uptime_proofs.py:
one proof per line, in four columns separated by spaces:

    PUBKEY_ED25519 PUBKEY_BLS381 PROOF ED_SIG

each in hex, with PUBKEY_BLS381 or ED_SIG given as - when the RPC omitted it.  Empty lines and lines
starting with # are ignored.

Each proof is verified as oxend verifies a proof it receives on NETWORK: by the rules from before
hard fork {2} if the line has an ED_SIG, and by the rules from hard fork {2} on if it does not.  The
proof must also carry a BLS12-381 pubkey, and the listed pubkeys must be the ones in the proof.

For each valid proof this prints a line with four columns separated by spaces:

    PUBKEY_ED25519 PUBKEY_BLS381 X Y

where X and Y are the affine coordinates of the BLS12-381 pubkey's point, each as 48 bytes of
big-endian hex.  Each invalid proof is reported on stderr with its line number and the reason.  The
exit status is {1} if the file holds no proofs or any invalid proof.

)",
            prog,
            EXIT_INVALID_PROOFS,
            static_cast<int>(cryptonote::feature::PROOF_BLS381));

    return 1;
}

// Parses the hex of a fixed-size value from a column of a proofs file, throwing an error that
// names the column if it isn't valid.
template <typename T>
T parse_column(std::string_view hex, std::string_view column) {
    if (hex.size() != oxenc::to_hex_size(sizeof(T)) || !oxenc::is_hex(hex))
        throw std::runtime_error{"invalid {}"_format(column)};
    return tools::make_from_hex_guts<T>(hex, false);
}

// Verifies one line of a proofs file (see the usage text), returning the line to print for it, or
// throwing an error that says why it is invalid.
std::string verify_proof_line(cryptonote::network_type nettype, std::string_view line) {
    constexpr std::string_view ABSENT = "-";

    auto cols = tools::split_any(line, " \t\r", true);
    if (cols.size() != 4)
        throw std::runtime_error{"expected 4 columns, found {}"_format(cols.size())};

    auto pubkey_ed25519 = parse_column<crypto::ed25519_public_key>(cols[0], "Ed25519 pubkey");
    std::optional<eth::bls381_public_key> pubkey_bls381;
    if (cols[1] != ABSENT)
        pubkey_bls381 = parse_column<eth::bls381_public_key>(cols[1], "BLS12-381 pubkey");

    cryptonote::NOTIFY_BTENCODED_UPTIME_PROOF::request req;
    if (!oxenc::is_hex(cols[2]))
        throw std::runtime_error{"invalid proof"};
    req.proof = oxenc::from_hex(cols[2]);
    if (cols[3] != ABSENT)
        req.ed_sig = tools::view_guts(parse_column<crypto::ed25519_signature>(cols[3], "ed_sig"));

    namespace feature = cryptonote::feature;
    const auto hardfork =
            req.ed_sig.empty() ? feature::PROOF_BLS381 : cryptonote::hf_prev(feature::PROOF_BLS381);
    // A proof from after the rewards contract's switch to BLS12-381 keys has no BN254 key.
    const bool bls381_active = !oxenc::bt_dict_consumer{req.proof}.skip_until("bk");
    uptime_proof::Proof proof{hardfork, bls381_active, nettype, req};

    if (!proof.pubkey_bls381)
        throw std::runtime_error{"the proof carries no BLS12-381 pubkey"};
    if (pubkey_ed25519 != proof.pubkey_ed25519)
        throw std::runtime_error{
                "the listed Ed25519 pubkey is not the proof's ({})"_format(proof.pubkey_ed25519)};
    if (pubkey_bls381 != proof.pubkey_bls381)
        throw std::runtime_error{
                "the listed BLS12-381 pubkey is not the proof's ({})"_format(proof.pubkey_bls381)};

    auto coords = eth::bls381::uncompress(proof.pubkey_bls381);
    auto y_start = coords.begin() + eth::bls381::FIELD_ELEMENT_SIZE;
    return "{} {} {} {}"_format(
            proof.pubkey_ed25519,
            proof.pubkey_bls381,
            oxenc::to_hex(coords.begin(), y_start),
            oxenc::to_hex(y_start, coords.end()));
}

int verify_proofs_file(cryptonote::network_type nettype, std::string_view filename) {
    std::string contents;
    if (!tools::slurp_file(filename, contents)) {
        fmt::print(stderr, "Failed to read file {}\n", filename);
        return 4;
    }

    int valid = 0, invalid = 0, line_number = 0;
    for (auto line : tools::split(contents, "\n")) {
        line_number++;
        if (line.find_first_not_of(" \t\r") == std::string_view::npos || line.starts_with('#'))
            continue;
        try {
            fmt::print("{}\n", verify_proof_line(nettype, line));
            valid++;
        } catch (const std::exception& e) {
            fmt::print(stderr, "line {}: {}\n", line_number, e.what());
            invalid++;
        }
    }

    fmt::print(stderr, "{} valid and {} invalid proofs\n", valid, invalid);
    return valid > 0 && invalid == 0 ? 0 : EXIT_INVALID_PROOFS;
}

int main(int argc, char* argv[]) {
    prog = argv[0];
    std::list<std::string_view> args;
    for (int i = 1; i < argc; i++)
        args.emplace_back(argv[i]);

    eth::pubkey_aggregator pk_agg;
    eth::signature_aggregator sig_agg;
    size_t n_pk = 0, n_sig = 0;

    std::optional<std::pair<cryptonote::network_type, std::vector<unsigned char>>> verify;

    if (args.empty())
        return usage();

    if (args.front() == "--verify-bls-proofs-file"sv) {
        if (args.size() != 3)
            return usage(
                    args.front(),
                    "--verify-bls-proofs-file must be followed by a network and a filename, and "
                    "nothing else");
        auto network = *std::next(args.begin());
        auto nettype = cryptonote::network_type_from_string(network);
        if (nettype == cryptonote::network_type::UNDEFINED)
            return usage(network, "invalid network");
        return verify_proofs_file(nettype, args.back());
    }

    if (cryptonote::network_type nettype = cryptonote::network_type_from_string(args.front());
        nettype != cryptonote::network_type::UNDEFINED) {
        auto network = args.front();
        args.pop_front();
        if (args.empty())
            return usage(network, "verification message must follow network type");
        auto msg_in = args.front();
        args.pop_front();
        verify.emplace();
        verify->first = nettype;
        bool is_hex;
        if (msg_in.starts_with("0x")) {
            is_hex = true;
            msg_in.remove_prefix(2);
        } else if (msg_in.starts_with('_')) {
            is_hex = false;
            msg_in.remove_prefix(1);
        } else if (oxenc::is_hex(msg_in)) {
            is_hex = true;
        } else {
            is_hex = false;
        }
        if (is_hex)
            oxenc::from_hex(msg_in.begin(), msg_in.end(), std::back_inserter(verify->second));
        else {
            verify->second.resize(msg_in.size());
            std::memcpy(verify->second.data(), msg_in.data(), msg_in.size());
        }
    }

    for (auto& arg : args) {
        bool add = arg.starts_with('+');
        bool sub = arg.starts_with('-');
        if (add || sub)
            arg.remove_prefix(1);
        if (!oxenc::is_hex(arg))
            return usage(arg);

        if (arg.size() == oxenc::to_hex_size(sizeof(eth::bls_public_key))) {
            if (n_pk > 0 && !add && !sub)
                return usage(arg, "+ or - required for pubkey aggregation");

            try {
                pk_agg.add(tools::make_from_hex_guts<eth::bls_public_key>(arg), sub);
            } catch (const std::invalid_argument& e) {
                fmt::print("\e[35;1mInvalid BLS pubkey \e[34m{}\e[31m: {}\e[0m\n", arg, e.what());
                return 2;
            }

            n_pk++;
        } else if (arg.size() == oxenc::to_hex_size(sizeof(eth::bls_signature))) {
            if (n_sig > 0 && !add && !sub)
                return usage(arg, "+ or - required for signature aggregation");

            try {
                sig_agg.add(tools::make_from_hex_guts<eth::bls_signature>(arg), sub);
            } catch (const std::invalid_argument& e) {
                fmt::print(
                        "\e[31;1mInvalid BLS signature \e[34m{}\e[31m: {}\e[0m\n", arg, e.what());
                return 3;
            }
            n_sig++;
        }
    }

    if (verify && (!n_pk || !n_sig))
        return usage(
                "NETWORK", "Cannot perform verification without at least one pubkey and signature");

    eth::bls_public_key pk{};
    eth::bls_signature sig{};
    fmt::print("\n");
    if (n_pk) {
        pk = pk_agg.get();
        fmt::print("\e[35;1m{}\e[0m: {}\n\n", n_pk > 1 ? "Aggregate pubkey" : "Pubkey", pk);
    }

    if (n_sig) {
        sig = sig_agg.get();
        fmt::print("\e[36;1m{}\e[0m: {}\n\n", n_sig > 1 ? "Aggregate signature" : "Signature", sig);
    }

    if (verify) {
        const auto& [nettype, msg] = *verify;
        auto good = eth::verify(nettype, sig, pk, msg);
        fmt::print(
                "\e[{}\e[0m\n\n",
                good ? "32;1mSignature verified!" : "31;1mSIGNATURE VERIFICATION FAILED!");
        return good ? 0 : 42;
    }
}
