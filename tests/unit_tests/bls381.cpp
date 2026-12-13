#include <gtest/gtest.h>
#include <oxenc/hex.h>
#include <sodium/crypto_sign_ed25519.h>

#include <array>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "bls/bls381.h"
#include "common/guts.h"
#include "crypto/eth.h"

using namespace std::literals;

namespace {

// Unless noted otherwise, the known-answer values below are from the ethereum/bls12-381-tests
// v0.1.2 release (bls_tests_json.tar.gz from https://github.com/ethereum/bls12-381-tests/releases),
// and the name of the vector file that each comes from is given alongside it.  All of those vectors
// use Ethereum's proof-of-possession ciphersuite, so they are checked with its domain separation
// tag.
constexpr auto ETH_DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"sv;

// Secret keys used by the sign vectors, and the public keys that the verify vectors pair with the
// same signatures.
constexpr auto SK_A = "0x263dbd792f5b1be47ed85f8938c0f29586af0d3ac7b977f21c278fe1462040e3"sv;
constexpr auto SK_B = "0x47b8192d77bf871b62e87859d653922725724a5c031afeabc60bcef5ff665138"sv;
constexpr auto SK_C = "0x328388aff0d4a5b7dc9205abd374e7e98f3cd9f3418edb4eafda5fb16473d216"sv;
constexpr auto PK_A =
        "0xa491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
        "d6e10c1b77654d067c0618f6e5a7f79a"sv;
constexpr auto PK_B =
        "0xb301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491"
        "af75d0707adab3b70c6a6a580217bf81"sv;
constexpr auto PK_C =
        "0xb53d21a4cfd562c469cc81514d4ce5a6b577d8403d32a394dc265dd190b47fa9"
        "f829fdd7963afdf972e5e77854051f6f"sv;

constexpr auto MSG_00 = "0x0000000000000000000000000000000000000000000000000000000000000000"sv;
constexpr auto MSG_56 = "0x5656565656565656565656565656565656565656565656565656565656565656"sv;
constexpr auto MSG_AB = "0xabababababababababababababababababababababababababababababababab"sv;
constexpr auto MSG_12 = "0x1212121212121212121212121212121212121212121212121212121212121212"sv;

// Signatures from the sign vectors, named by secret key and message.
constexpr auto SIG_A_00 =
        "0xb6ed936746e01f8ecf281f020953fbf1f01debd5657c4a383940b020b26507f6"
        "076334f91e2366c96e9ab279fb5158090352ea1c5b0c9274504f4f0e7053af24"
        "802e51e4568d164fe986834f41e55c8e850ce1f98458c0cfc9ab380b55285a55"sv;
constexpr auto SIG_A_56 =
        "0x882730e5d03f6b42c3abc26d3372625034e1d871b65a8a6b900a56dae22da98a"
        "bbe1b68f85e49fe7652a55ec3d0591c20767677e33e5cbb1207315c41a9ac03b"
        "e39c2e7668edc043d6cb1d9fd93033caa8a1c5b0e84bedaeb6c64972503a43eb"sv;
constexpr auto SIG_A_AB =
        "0x91347bccf740d859038fcdcaf233eeceb2a436bcaaee9b2aa3bfb70efe29dfb2"
        "677562ccbea1c8e061fb9971b0753c240622fab78489ce96768259fc01360346"
        "da5b9f579e5da0d941e4c6ba18a0e64906082375394f337fa1af2b7127b0d121"sv;
constexpr auto SIG_B_00 =
        "0xb23c46be3a001c63ca711f87a005c200cc550b9429d5f4eb38d74322144f1b63"
        "926da3388979e5321012fb1a0526bcd100b5ef5fe72628ce4cd5e904aeaa3279"
        "527843fae5ca9ca675f4f51ed8f83bbf7155da9ecc9663100a885d5dc6df96d9"sv;
constexpr auto SIG_B_56 =
        "0xaf1390c3c47acdb37131a51216da683c509fce0e954328a59f93aebda7e4ff97"
        "4ba208d9a4a2a2389f892a9d418d618418dd7f7a6bc7aa0da999a9d3a5b815bc"
        "085e14fd001f6a1948768a3f4afefc8b8240dda329f984cb345c6363272ba4fe"sv;
constexpr auto SIG_B_AB =
        "0x9674e2228034527f4c083206032b020310face156d4a4685e2fcaec2f6f3665a"
        "a635d90347b6ce124eb879266b1e801d185de36a0a289b85e9039662634f2eea"
        "1e02e670bc7ab849d006a70b2f93b84597558a05b879c8d445f387a5d5b653df"sv;
constexpr auto SIG_C_00 =
        "0x948a7cb99f76d616c2c564ce9bf4a519f1bea6b0a624a02276443c245854219f"
        "abb8d4ce061d255af5330b078d5380681751aa7053da2c98bae898edc218c75f"
        "07e24d8802a17cd1f6833b71e58f5eb5b94208b4d0bb3848cecb075ea21be115"sv;
constexpr auto SIG_C_56 =
        "0xa4efa926610b8bd1c8330c918b7a5e9bf374e53435ef8b7ec186abf62e1b1f65"
        "aeaaeb365677ac1d1172a1f5b44b4e6d022c252c58486c0a759fbdc7de15a756"
        "acc4d343064035667a594b4c2a6f0b0b421975977f297dba63ee2f63ffe47bb6"sv;
constexpr auto SIG_C_AB =
        "0xae82747ddeefe4fd64cf9cedb9b04ae3e8a43420cd255e3c7cd06a8d88b7c7f8"
        "638543719981c5d16fa3527c468c25f0026704a6951bde891360c7e8d12ddee0"
        "559004ccdbe6046b55bae1b257ee97f7cdb955773d7cf29adf3ccbb9975e4eb9"sv;

// Aggregate signatures from the aggregate and fast_aggregate_verify vectors.
constexpr auto SIG_ABC_00 =
        "0x9683b3e6701f9a4b706709577963110043af78a5b41991b998475a3d3fd62abf"
        "35ce03b33908418efc95a058494a8ae504354b9f626231f6b3f3c849dfdeaf50"
        "17c4780e2aee1850ceaf4b4d9ce70971a3d2cfcd97b7e5ecf6759f8da5f76d31"sv;
constexpr auto SIG_ABC_56 =
        "0xad38fc73846583b08d110d16ab1d026c6ea77ac2071e8ae832f56ac0cbcdeb9f"
        "5678ba5ce42bd8dce334cc47b5abcba40a58f7f1f80ab304193eb98836cc14d8"
        "183ec14cc77de0f80c4ffd49e168927a968b5cdaa4cf46b9805be84ad7efa77b"sv;
constexpr auto SIG_ABC_AB =
        "0x9712c3edd73a209c742b8250759db12549b3eaf43b5ca61376d9f30e2747dbcf"
        "842d8b2ac0901d2a093713e20284a7670fcf6954e9ab93de991bb9b313e66478"
        "5a075fc285806fa5224c82bde146561b446ccfc706a64b8579513cfc4ff1d930"sv;
constexpr auto SIG_AB_56 =
        "0x912c3615f69575407db9392eb21fee18fff797eeb2fbe1816366ca2a08ae574d"
        "8824dbfafb4c9eaa1cf61b63c6f9b69911f269b664c42947dd1b53ef1081926c"
        "1e82bb2a465f927124b08391a5249036146d6f3f1e17ff5f162f779746d830d1"sv;

constexpr auto INFINITY_PK =
        "0xc000000000000000000000000000000000000000000000000000000000000000"
        "00000000000000000000000000000000"sv;
constexpr auto INFINITY_SIG =
        "0xc000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"sv;

// From deserialization_G1/deserialization_fails_not_in_G1.json and
// deserialization_G2/deserialization_fails_not_in_G2.json: points that are on the curve but not in
// the prime-order subgroup.
constexpr auto NOT_IN_G1 =
        "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "0123456789abcdef0123456789abcdef"sv;
constexpr auto NOT_IN_G2 =
        "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"sv;

eth::bls381_secret_key secret_key(std::string_view hex) {
    return tools::make_from_hex_guts<eth::bls381_secret_key>(hex);
}
eth::bls381_public_key pubkey(std::string_view hex) {
    return tools::make_from_hex_guts<eth::bls381_public_key>(hex);
}
eth::bls381_signature signature(std::string_view hex) {
    return tools::make_from_hex_guts<eth::bls381_signature>(hex);
}
std::vector<uint8_t> message(std::string_view hex) {
    if (hex.starts_with("0x"))
        hex.remove_prefix(2);
    auto bytes = oxenc::from_hex(hex);
    return {bytes.begin(), bytes.end()};
}

// Returns the message of the std::invalid_argument that `f` throws, or an empty string if it throws
// nothing.
std::string invalid_argument_message(const std::function<void()>& f) {
    try {
        f();
    } catch (const std::invalid_argument& e) {
        return e.what();
    }
    return "";
}

// Implements Ethereum's FastAggregateVerify by aggregating the public keys and then verifying the
// signature against the aggregate.
bool fast_aggregate_verify(
        const std::vector<std::string_view>& pubkeys,
        std::string_view msg,
        std::string_view sig) {
    try {
        eth::bls381::pubkey_aggregator agg;
        for (auto pk : pubkeys)
            agg.add(pubkey(pk));
        return eth::bls381::verify(signature(sig), agg.get(), message(msg), ETH_DST);
    } catch (const std::invalid_argument&) {
        return false;
    }
}

}  // namespace

TEST(BLS381, types) {
    auto pk = pubkey(PK_A);
    EXPECT_TRUE(pk);
    EXPECT_FALSE(eth::bls381_public_key{});
    EXPECT_EQ("{}"_format(pk), PK_A.substr(2));

    auto sig = signature(SIG_A_00);
    EXPECT_TRUE(sig);
    EXPECT_FALSE(eth::bls381_signature{});
    EXPECT_EQ("{}"_format(sig), SIG_A_00.substr(2));
}

TEST(BLS381, keygen) {
    // EIP-2333 (now ERC-2333) test cases 1 to 3, whose derive_master_SK(seed) is the KeyGen that
    // keygen implements.  (Test case 0 has a 64-byte seed, which keygen does not take.)  The
    // expected keys are published as decimal integers, and are given here in the 32-byte big-endian
    // encoding.
    struct keygen_case {
        std::string_view seed;
        std::string_view master_sk;
    };
    constexpr keygen_case cases[] = {
            // 29757020647961307431480504535336562678282505419141012933316116377660817309383
            {"3141592653589793238462643383279502884197169399375105820974944592"sv,
             "41c9e07822b092a93fd6797396338c3ada4170cc81829fdfce6b5d34bd5e7ec7"sv},
            // 27580842291869792442942448775674722299803720648445448686099262467207037398656
            {"0099ff991111002299dd7744ee3355bbdd8844115566cc55663355668888cc00"sv,
             "3cfa341ab3910a7d00d933d8f7c4fe87c91798a0397421d6b19fd5b815132e80"sv},
            // 19022158461524446591288038168518313374041767046816487870552872741050760015818
            {"d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"sv,
             "2a0e28ffa5fbbe2f8e7aad4ed94f745d6bf755c51182e119bb1694fe61d3afca"sv},
    };
    for (const auto& c : cases) {
        auto seed = tools::make_from_hex_guts<std::array<uint8_t, 32>>(c.seed);
        auto sk = eth::bls381::keygen(seed);
        EXPECT_EQ(oxenc::to_hex(sk.begin(), sk.end()), c.master_sk) << "seed " << c.seed;
    }
}

TEST(BLS381, derive_from_ed25519) {
    // The expected input keying material, secret keys and public keys were computed independently
    // of this code base, with Python's hashlib.blake2b, an implementation of ERC-2333's HKDF_mod_r
    // and an affine implementation of G1 scalar multiplication and point compression.  The
    // second and third seeds are those of RFC 8032's Ed25519 test vectors 1 and 2, whose public
    // keys are published with them.
    struct derive_case {
        std::string_view seed;
        std::string_view ed25519_pubkey;  // Empty where there is no published value.
        std::string_view ikm;
        std::string_view bls381_seckey;
        std::string_view bls381_pubkey;
    };
    constexpr derive_case cases[] = {
            {"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"sv,
             ""sv,
             "95b9943bf51f5cce8f785114682dc65625ceec97ef18be149bf023dd380676ff"sv,
             "26eea380cb1a7316736951966ddf083254846b3d23e0d64885e4f0e45aa253ef"sv,
             "b97d4a6942d2848977d6bfe8c9c39dc454bfa3bd1cde2afd0c0f8062dfeaa774"
             "47c40bec7fa77daff6cd653e39c0191c"sv},
            {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"sv,
             "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"sv,
             "8dcfc6236758ad5ba30f568b4918001443d1c2d927980d9facf1c8a7a69dba06"sv,
             "4cb54d9df8e3500b2745c33d207de802fa9d07330398d9b360df3ac01756f3e1"sv,
             "8223ede8c88af0648ed32cd8f8362d279ebbc6b1f78e12ac73a26a2438965110"
             "a00dbbec115fe69901d6aea808df361f"sv},
            {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"sv,
             "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"sv,
             "9319e1b38c10d44dd9545a41eb67d8802a74fc241d93a8ae3a270a88e05768dd"sv,
             "6902efed3978347c0f20ce5d54af8a5fa21526c15898c99d3de94eb40264ad68"sv,
             "ac4394ddd185f2feb9f9a4fcd28fcb070b77f9533f2aad8f082a090de4436d7b"
             "80795351d5398ee8c763c6942f0c005d"sv},
            {"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"sv,
             ""sv,
             "e578e6c27ec1bb2badaa3027f7b167697a6449d0130ae210f9b2dcbd4e36ba31"sv,
             "30446c54068e81f7d966d41d9e568c5fb7d755186c8bac16a602241e40535e84"sv,
             "955773d890d8bd87a769393182e58531c9731a305c88d96932519f510856bae2"
             "79da9ede600a3a4a0af8f3b8ad6f858d"sv},
    };

    std::vector<eth::bls381_public_key> pubkeys;
    for (const auto& c : cases) {
        auto seed = tools::make_from_hex_guts<std::array<uint8_t, crypto_sign_ed25519_SEEDBYTES>>(
                c.seed);
        crypto::ed25519_public_key ed_pk;
        crypto::ed25519_secret_key ed_sk;
        crypto_sign_ed25519_seed_keypair(ed_pk.data(), ed_sk.data(), seed.data());

        // A libsodium Ed25519 secret key is the seed followed by the public key.
        ASSERT_EQ(oxenc::to_hex(ed_sk.begin(), ed_sk.begin() + seed.size()), c.seed);
        ASSERT_EQ(oxenc::to_hex(ed_sk.begin() + seed.size(), ed_sk.end()), tools::hex_guts(ed_pk));
        if (!c.ed25519_pubkey.empty()) {
            ASSERT_EQ(tools::hex_guts(ed_pk), c.ed25519_pubkey);
        }

        auto ikm = tools::make_from_hex_guts<std::array<uint8_t, 32>>(c.ikm);
        EXPECT_EQ(tools::hex_guts(eth::bls381::keygen(ikm)), c.bls381_seckey) << "seed " << c.seed;

        auto sk = eth::bls381::derive_from_ed25519(ed_sk);
        EXPECT_EQ(tools::hex_guts(sk), c.bls381_seckey) << "seed " << c.seed;
        auto pk = eth::bls381::get_pubkey(sk);
        EXPECT_EQ(pk, pubkey(c.bls381_pubkey)) << "seed " << c.seed;
        pubkeys.push_back(pk);
    }

    // A seed that differs from the first case's in one bit also gives a different key.
    auto seed = tools::make_from_hex_guts<std::array<uint8_t, crypto_sign_ed25519_SEEDBYTES>>(
            cases[0].seed);
    seed.back() ^= 1;
    crypto::ed25519_public_key ed_pk;
    crypto::ed25519_secret_key ed_sk;
    crypto_sign_ed25519_seed_keypair(ed_pk.data(), ed_sk.data(), seed.data());
    pubkeys.push_back(eth::bls381::get_pubkey(eth::bls381::derive_from_ed25519(ed_sk)));

    for (size_t i = 0; i < pubkeys.size(); i++)
        for (size_t j = i + 1; j < pubkeys.size(); j++)
            EXPECT_NE(pubkeys[i], pubkeys[j]) << "seeds " << i << " and " << j;
}

TEST(BLS381, get_pubkey) {
    EXPECT_EQ(eth::bls381::get_pubkey(secret_key(SK_A)), pubkey(PK_A));
    EXPECT_EQ(eth::bls381::get_pubkey(secret_key(SK_B)), pubkey(PK_B));
    EXPECT_EQ(eth::bls381::get_pubkey(secret_key(SK_C)), pubkey(PK_C));

    // sign/sign_case_zero_privkey.json requires a zero secret key to be rejected; so is the group
    // order r, the smallest value that is too large.
    EXPECT_THROW(eth::bls381::get_pubkey(eth::bls381_secret_key{}), std::invalid_argument);
    auto r = secret_key("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"sv);
    EXPECT_THROW(eth::bls381::get_pubkey(r), std::invalid_argument);
}

TEST(BLS381, uncompress) {
    // The coordinates of the G1 generator (whose compressed encoding is the public key of secret
    // key 1) are the ones published in the definition of BLS12-381.  The others were computed in
    // affine coordinates as SK * G with independent Python code, which also checked that each point
    // satisfies y^2 = x^3 + 4 (mod p) and compresses to the expected public key.
    struct uncompress_case {
        std::string_view pk, x, y;
    };
    const uncompress_case cases[] = {
            {"97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
             "6c55e83ff97a1aeffb3af00adb22c6bb"sv,
             "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
             "6c55e83ff97a1aeffb3af00adb22c6bb"sv,
             "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
             "d03cc744a2888ae40caa232946c5e7e1"sv},
            {PK_A,
             "0491d1b0ecd9bb917989f0e74f0dea0422eac4a873e5e2644f368dffb9a6e20f"
             "d6e10c1b77654d067c0618f6e5a7f79a"sv,
             "17cd7061575d3e8034fcea62adaa1a3bc38dca4b50e4c5c01d04dd78037c9cee"
             "914e17944ea99e7ad84278e5d49f36c4"sv},
            {PK_B,
             "1301803f8b5ac4a1133581fc676dfedc60d891dd5fa99028805e5ea5b08d3491"
             "af75d0707adab3b70c6a6a580217bf81"sv,
             "0e4efa61b558d043cd3fed5c44ac75415de0d032586fecb22acbb67d508cde9f"
             "9536a7609d69c1d6e60450843e4ec59a"sv},
            {PK_C,
             "153d21a4cfd562c469cc81514d4ce5a6b577d8403d32a394dc265dd190b47fa9"
             "f829fdd7963afdf972e5e77854051f6f"sv,
             "14e22fd412a826a329fb40cbdc01b5e4e2f931ed84d8e45932ec62a039f9d61a"
             "9dbf2c6eedc5db6fa585b6e0bdde100c"sv},
    };
    for (const auto& c : cases) {
        auto coords = eth::bls381::uncompress(pubkey(c.pk));
        EXPECT_EQ(oxenc::to_hex(coords.begin(), coords.end()), std::string{c.x} + std::string{c.y})
                << c.pk;
    }

    EXPECT_EQ(
            invalid_argument_message([] { eth::bls381::uncompress(pubkey(INFINITY_PK)); }),
            "Invalid BLS12-381 public key: point at infinity");
    EXPECT_EQ(
            invalid_argument_message([] { eth::bls381::uncompress(pubkey(NOT_IN_G1)); }),
            "Invalid BLS12-381 public key: point not in G1");
    EXPECT_EQ(
            invalid_argument_message([] {
                eth::bls381::uncompress(
                        pubkey("8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                               "0123456789abcdef0123456789abcde0"sv));
            }),
            "Invalid BLS12-381 public key: point not on curve");
}

TEST(BLS381, compress) {
    auto coordinates = [](std::string_view hex) {
        return tools::make_from_hex_guts<eth::bls381::pubkey_coordinates>(hex);
    };
    auto compress_error = [&](std::string_view hex) {
        return invalid_argument_message([&] { eth::bls381::compress(coordinates(hex)); });
    };

    for (auto pk : {PK_A, PK_B, PK_C})
        EXPECT_EQ(eth::bls381::compress(eth::bls381::uncompress(pubkey(pk))), pubkey(pk)) << pk;

    // The coordinates of the G1 generator, as published in the definition of BLS12-381.
    constexpr auto G1_X =
            "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
            "6c55e83ff97a1aeffb3af00adb22c6bb"sv;
    constexpr auto G1_Y =
            "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3ed"
            "d03cc744a2888ae40caa232946c5e7e1"sv;
    EXPECT_EQ(
            eth::bls381::compress(coordinates(std::string{G1_X} + std::string{G1_Y})),
            pubkey("97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
                   "6c55e83ff97a1aeffb3af00adb22c6bb"sv));

    // The generator's Y changed in its last byte is not on the curve.
    EXPECT_EQ(
            compress_error(
                    std::string{G1_X} + std::string{G1_Y.substr(0, G1_Y.size() - 2)} + "e2"),
            "Invalid BLS12-381 public key: point not on curve");

    // This is the point of NOT_IN_G1, which is on the curve but outside the prime-order subgroup;
    // its Y was computed with independent Python code as the square root of X^3 + 4 (mod p) with
    // the sign that the compressed encoding's flag bits select.
    EXPECT_EQ(
            compress_error(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    "0123456789abcdef0123456789abcdef"
                    "00c15a1b5e4d33d69d5b38f528b4f0c9fe5ee2538426c867ec915689611d5da8"
                    "335c4d106f0644d05c266e1dd74b3e61"sv),
            "Invalid BLS12-381 public key: point not in G1");

    // The contract writes the point at infinity as all zeros; the standard uncompressed
    // serialization of it sets the infinity flag bit instead, which coordinates never have.
    EXPECT_EQ(
            compress_error(std::string(4 * eth::bls381::FIELD_ELEMENT_SIZE, '0')),
            "Invalid BLS12-381 public key: point at infinity");
    EXPECT_EQ(
            compress_error("40" + std::string(4 * eth::bls381::FIELD_ELEMENT_SIZE - 2, '0')),
            "Invalid BLS12-381 public key: bad encoding");

    // X equal to the field modulus p is not a field element.
    EXPECT_EQ(
            compress_error(
                    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
                    "1eabfffeb153ffffb9feffffffffaaab" +
                    std::string{G1_Y}),
            "Invalid BLS12-381 public key: bad encoding");

    // A compressed public key's flag bits in the first byte of X are not accepted either.
    EXPECT_EQ(
            compress_error(std::string{"9"} + std::string{G1_X.substr(1)} + std::string{G1_Y}),
            "Invalid BLS12-381 public key: bad encoding");
}

TEST(BLS381, uncompress_signature) {
    // The hash_to_G2 vectors are those of RFC 9380 for the suite BLS12381G2_XMD:SHA-256_SSWU_RO_,
    // so unlike the other vectors they use the RFC's test tag rather than Ethereum's.  They give
    // each coordinate of a point as its real (c0) part followed by its imaginary (c1) part, and
    // are listed that way below; uncompress returns c1 before c0, which standard_order converts
    // to.  Signing with the secret key 1 gives the hash of the message to G2 itself, so these
    // vectors give the expected coordinates of a signature.
    constexpr size_t ELEMENT_HEX = 2 * eth::bls381::FIELD_ELEMENT_SIZE;
    auto standard_order = [](std::string_view c0_first) {
        std::string result;
        for (size_t coord = 0; coord < c0_first.size(); coord += 2 * ELEMENT_HEX) {
            result += c0_first.substr(coord + ELEMENT_HEX, ELEMENT_HEX);
            result += c0_first.substr(coord, ELEMENT_HEX);
        }
        return result;
    };
    constexpr auto HASH_TO_G2_DST = "QUUX-V01-CS02-with-BLS12381G2_XMD:SHA-256_SSWU_RO_"sv;
    auto sk_1 = secret_key("0000000000000000000000000000000000000000000000000000000000000001"sv);
    struct hash_case {
        std::string_view file;
        std::string msg;
        std::string_view coords;
    };
    const hash_case cases[] = {
            {"hash_to_G2__a54942c8e365f378.json"sv,
             "",
             "0141ebfbdca40eb85b87142e130ab689c673cf60f1a3e98d69335266f30d9b8d"
             "4ac44c1038e9dcdd5393faf5c41fb78a"  // X.c0
             "05cb8437535e20ecffaef7752baddf98034139c38452458baeefab379ba13dff"
             "5bf5dd71b72418717047f5b0f37da03d"  // X.c1
             "0503921d7f6a12805e72940b963c0cf3471c7b2a524950ca195d11062ee75ec0"
             "76daf2d4bc358c4b190c0c98064fdd92"  // Y.c0
             "12424ac32561493f3fe3c260708a12b7c620e7be00099a974e259ddc7d1f6395"
             "c3c811cdd19f1e8dbf3e9ecfdcbab8d6"sv},  // Y.c1
            {"hash_to_G2__7590bd067999bbfb.json"sv,
             "abc",
             "02c2d18e033b960562aae3cab37a27ce00d80ccd5ba4b7fe0e7a210245129dbe"
             "c7780ccc7954725f4168aff2787776e6"  // X.c0
             "139cddbccdc5e91b9623efd38c49f81a6f83f175e80b06fc374de9eb4b41dfe4"
             "ca3a230ed250fbe3a2acf73a41177fd8"  // X.c1
             "1787327b68159716a37440985269cf584bcb1e621d3a7202be6ea05c4cfe244a"
             "eb197642555a0645fb87bf7466b2ba48"  // Y.c0
             "00aa65dae3c8d732d10ecd2c50f8a1baf3001578f71c694e03866e9f3d49ac1e"
             "1ce70dd94a733534f106d4cec0eddd16"sv},  // Y.c1
            {"hash_to_G2__c938b486cf69e8f7.json"sv,
             "abcdef0123456789",
             "121982811d2491fde9ba7ed31ef9ca474f0e1501297f68c298e9f4c0028add35"
             "aea8bb83d53c08cfc007c1e005723cd0"  // X.c0
             "190d119345b94fbd15497bcba94ecf7db2cbfd1e1fe7da034d26cbba169fb396"
             "8288b3fafb265f9ebd380512a71c3f2c"  // X.c1
             "05571a0f8d3c08d094576981f4a3b8eda0a8e771fcdcc8ecceaf1356a6acf175"
             "74518acb506e435b639353c2e14827c8"  // Y.c0
             "0bb5e7572275c567462d91807de765611490205a941a5a6af3b1691bfe596c31"
             "225d3aabdf15faff860cb4ef17c7c3be"sv},  // Y.c1
            {"hash_to_G2__2782afaa8406d038.json"sv,
             "a512_" + std::string(512, 'a'),
             "01a6ba2f9a11fa5598b2d8ace0fbe0a0eacb65deceb476fbbcb64fd24557c2f4"
             "b18ecfc5663e54ae16a84f5ab7f62534"  // X.c0
             "11fca2ff525572795a801eed17eb12785887c7b63fb77a42be46ce4a34131d71"
             "f7a73e95fee3f812aea3de78b4d01569"  // X.c1
             "0b6798718c8aed24bc19cb27f866f1c9effcdbf92397ad6448b5c9db90d2b9da"
             "6cbabf48adc1adf59a1a28344e79d57e"  // Y.c0
             "03a47f8e6d1763ba0cad63d6114c0accbef65707825a511b251a660a9b399424"
             "9ae4e63fac38b23da0c398689ee2ab52"sv},  // Y.c1
    };
    for (const auto& c : cases) {
        auto sig = eth::bls381::sign(
                sk_1, std::vector<uint8_t>(c.msg.begin(), c.msg.end()), HASH_TO_G2_DST);
        auto coords = eth::bls381::uncompress(sig);
        EXPECT_EQ(oxenc::to_hex(coords.begin(), coords.end()), standard_order(c.coords)) << c.file;
    }

    // The expected coordinates of the G2 generator are the expected output of the vector
    // bls_g2mul_(1*g2=g2) in EIP-2537's assets/eip-2537/mul_G2_bls.json, without the 16 zero bytes
    // that pad each element there to 64 bytes.  The generator's compressed encoding was computed
    // with independent Python code from the coordinates that EIP-2537 lists.
    constexpr auto G2_GENERATOR =
            "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
            "334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051"
            "c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"sv;
    constexpr auto G2_GENERATOR_COORDS =
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d177"
            "0bac0326a805bbefd48056c8c121bdb8"  // X.c0
            "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049"
            "334cf11213945d57e5ac7d055d042b7e"  // X.c1
            "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c"
            "923ac9cc3baca289e193548608b82801"  // Y.c0
            "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab"
            "3f370d275cec1da1aaa9075ff05f79be"sv;  // Y.c1
    auto generator = eth::bls381::uncompress(signature(G2_GENERATOR));
    EXPECT_EQ(
            oxenc::to_hex(generator.begin(), generator.end()), standard_order(G2_GENERATOR_COORDS));

    EXPECT_EQ(
            invalid_argument_message([] { eth::bls381::uncompress(signature(INFINITY_SIG)); }),
            "Invalid BLS12-381 signature: point at infinity");
    EXPECT_EQ(
            invalid_argument_message([] { eth::bls381::uncompress(signature(NOT_IN_G2)); }),
            "Invalid BLS12-381 signature: point not in G2");
    EXPECT_EQ(
            invalid_argument_message([] {
                eth::bls381::uncompress(signature(
                        "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde0"sv));
            }),
            "Invalid BLS12-381 signature: point not on curve");
}

TEST(BLS381, sign) {
    struct sign_case {
        std::string_view file, sk, msg, sig;
    };
    constexpr sign_case cases[] = {
            {"sign_case_c82df61aa3ee60fb.json"sv, SK_A, MSG_00, SIG_A_00},
            {"sign_case_d0e28d7e76eb6e9c.json"sv, SK_A, MSG_56, SIG_A_56},
            {"sign_case_f2ae1097e7d0e18b.json"sv, SK_A, MSG_AB, SIG_A_AB},
            {"sign_case_11b8c7cad5238946.json"sv, SK_B, MSG_00, SIG_B_00},
            {"sign_case_142f678a8d05fcd1.json"sv, SK_B, MSG_56, SIG_B_56},
            {"sign_case_37286e1a6d1f6eb3.json"sv, SK_B, MSG_AB, SIG_B_AB},
            {"sign_case_7055381f640f2c1d.json"sv, SK_C, MSG_00, SIG_C_00},
            {"sign_case_8cd3d4d0d9a5b265.json"sv, SK_C, MSG_56, SIG_C_56},
            {"sign_case_84d45c9c7cca6b92.json"sv, SK_C, MSG_AB, SIG_C_AB},
    };
    for (const auto& c : cases)
        EXPECT_EQ(eth::bls381::sign(secret_key(c.sk), message(c.msg), ETH_DST), signature(c.sig))
                << c.file;

    // sign_case_zero_privkey.json
    EXPECT_THROW(
            eth::bls381::sign(eth::bls381_secret_key{}, message(MSG_AB), ETH_DST),
            std::invalid_argument);
}

TEST(BLS381, verify) {
    struct verify_case {
        std::string_view file, pk, msg, sig;
        bool valid;
    };
    constexpr verify_case cases[] = {
            {"verify_valid_case_e8a50c445c855360.json"sv, PK_A, MSG_00, SIG_A_00, true},
            {"verify_valid_case_2ea479adf8c40300.json"sv, PK_A, MSG_56, SIG_A_56, true},
            {"verify_valid_case_8761a0b7e920c323.json"sv, PK_A, MSG_AB, SIG_A_AB, true},
            {"verify_valid_case_2f09d443ab8a3ac2.json"sv, PK_B, MSG_00, SIG_B_00, true},
            {"verify_valid_case_3208262581c8fc09.json"sv, PK_B, MSG_56, SIG_B_56, true},
            {"verify_valid_case_6eeb7c52dfd9baf0.json"sv, PK_B, MSG_AB, SIG_B_AB, true},
            {"verify_valid_case_d34885d766d5f705.json"sv, PK_C, MSG_00, SIG_C_00, true},
            {"verify_valid_case_6b3b17f6962a490c.json"sv, PK_C, MSG_56, SIG_C_56, true},
            {"verify_valid_case_195246ee3bd3b6ec.json"sv, PK_C, MSG_AB, SIG_C_AB, true},
            {"verify_wrong_pubkey_case_e8a50c445c855360.json"sv, PK_A, MSG_00, SIG_C_00, false},
            {"verify_wrong_pubkey_case_3208262581c8fc09.json"sv, PK_B, MSG_56, SIG_A_56, false},
            {"verify_wrong_pubkey_case_195246ee3bd3b6ec.json"sv, PK_C, MSG_AB, SIG_B_AB, false},
            {"verify_tampered_signature_case_e8a50c445c855360.json"sv,
             PK_A,
             MSG_00,
             "0xb6ed936746e01f8ecf281f020953fbf1f01debd5657c4a383940b020b26507f6"
             "076334f91e2366c96e9ab279fb5158090352ea1c5b0c9274504f4f0e7053af24"
             "802e51e4568d164fe986834f41e55c8e850ce1f98458c0cfc9ab380bffffffff"sv,
             false},
            {"verify_tampered_signature_case_3208262581c8fc09.json"sv,
             PK_B,
             MSG_56,
             "0xaf1390c3c47acdb37131a51216da683c509fce0e954328a59f93aebda7e4ff97"
             "4ba208d9a4a2a2389f892a9d418d618418dd7f7a6bc7aa0da999a9d3a5b815bc"
             "085e14fd001f6a1948768a3f4afefc8b8240dda329f984cb345c6363ffffffff"sv,
             false},
            {"verify_tampered_signature_case_195246ee3bd3b6ec.json"sv,
             PK_C,
             MSG_AB,
             "0xae82747ddeefe4fd64cf9cedb9b04ae3e8a43420cd255e3c7cd06a8d88b7c7f8"
             "638543719981c5d16fa3527c468c25f0026704a6951bde891360c7e8d12ddee0"
             "559004ccdbe6046b55bae1b257ee97f7cdb955773d7cf29adf3ccbb9ffffffff"sv,
             false},
            {"verify_infinity_pubkey_and_infinity_signature.json"sv,
             INFINITY_PK,
             MSG_12,
             INFINITY_SIG,
             false},
            {"verifycase_one_privkey_47117849458281be.json"sv,
             "0x97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58"
             "6c55e83ff97a1aeffb3af00adb22c6bb"sv,
             MSG_12,
             "0xa42ae16f1c2a5fa69c04cb5998d2add790764ce8dd45bf25b29b470082923205"
             "2b52352dcff1cf255b3a7810ad7269601810f03b2bc8b68cf289cf295b206770"
             "605a190b6842583e47c3d1c0f73c54907bfb2a602157d46a4353a20283018763"sv,
             true},
    };
    for (const auto& c : cases)
        EXPECT_EQ(
                eth::bls381::verify(signature(c.sig), pubkey(c.pk), message(c.msg), ETH_DST),
                c.valid)
                << c.file;
}

TEST(BLS381, verify_wrong_inputs) {
    auto pk = pubkey(PK_A);
    auto sig = signature(SIG_A_56);
    auto msg = message(MSG_56);
    ASSERT_TRUE(eth::bls381::verify(sig, pk, msg, ETH_DST));

    EXPECT_FALSE(eth::bls381::verify(sig, pk, message(MSG_AB), ETH_DST));
    EXPECT_FALSE(eth::bls381::verify(sig, pubkey(PK_B), msg, ETH_DST));
    EXPECT_FALSE(eth::bls381::verify(
            sig, pk, msg, "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"sv));
    EXPECT_FALSE(eth::bls381::verify(sig, pk, msg, ""sv));

    auto other_dst = "OXEN_TEST_BLS12381G2_XMD:SHA-256_SSWU_RO_"sv;
    auto other_sig = eth::bls381::sign(secret_key(SK_A), msg, other_dst);
    EXPECT_NE(other_sig, sig);
    EXPECT_TRUE(eth::bls381::verify(other_sig, pk, msg, other_dst));
    EXPECT_FALSE(eth::bls381::verify(other_sig, pk, msg, ETH_DST));
}

TEST(BLS381, deserialization_failures) {
    // All the 48- and 96-byte encodings that the deserialization_G1 and deserialization_G2 vectors
    // require to fail.  (The vectors with too few or too many bytes cannot be expressed in the
    // fixed-size types.)
    constexpr std::pair<std::string_view, std::string_view> bad_pubkeys[] = {
            {"deserialization_fails_infinity_with_false_b_flag.json"sv,
             "8000000000000000000000000000000000000000000000000000000000000000"
             "00000000000000000000000000000000"sv},
            {"deserialization_fails_infinity_with_true_b_flag.json"sv,
             "c010000000000000000000000000000000000000000000000000000000000000"
             "00000000000000000000000000000000"sv},
            {"deserialization_fails_not_in_G1.json"sv, NOT_IN_G1},
            {"deserialization_fails_not_in_curve.json"sv,
             "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcde0"sv},
            {"deserialization_fails_with_b_flag_and_a_flag_true.json"sv,
             "e000000000000000000000000000000000000000000000000000000000000000"
             "00000000000000000000000000000000"sv},
            {"deserialization_fails_with_b_flag_and_x_nonzero.json"sv,
             "c123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef"sv},
            {"deserialization_fails_with_wrong_c_flag.json"sv,
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef"sv},
            {"deserialization_fails_x_equal_to_modulus.json"sv,
             "9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
             "1eabfffeb153ffffb9feffffffffaaab"sv},
            {"deserialization_fails_x_greater_than_modulus.json"sv,
             "9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
             "1eabfffeb153ffffb9feffffffffaaac"sv},
    };
    constexpr std::pair<std::string_view, std::string_view> bad_signatures[] = {
            {"deserialization_fails_infinity_with_false_b_flag.json"sv,
             "8000000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"sv},
            {"deserialization_fails_infinity_with_true_b_flag.json"sv,
             "c010000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"sv},
            {"deserialization_fails_not_in_G2.json"sv, NOT_IN_G2},
            {"deserialization_fails_not_in_curve.json"sv,
             "8123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde0"sv},
            {"deserialization_fails_with_b_flag_and_a_flag_true.json"sv,
             "e000000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"sv},
            {"deserialization_fails_with_b_flag_and_x_nonzero.json"sv,
             "c123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"sv},
            {"deserialization_fails_with_wrong_c_flag.json"sv,
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"sv},
            {"deserialization_fails_xim_equal_to_modulus.json"sv,
             "9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
             "1eabfffeb153ffffb9feffffffffaaab00000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"sv},
            {"deserialization_fails_xim_greater_than_modulus.json"sv,
             "9a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f624"
             "1eabfffeb153ffffb9feffffffffaaac00000000000000000000000000000000"
             "0000000000000000000000000000000000000000000000000000000000000000"sv},
            {"deserialization_fails_xre_equal_to_modulus.json"sv,
             "8000000000000000000000000000000000000000000000000000000000000000"
             "000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7"
             "64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"sv},
            {"deserialization_fails_xre_greater_than_modulus.json"sv,
             "8000000000000000000000000000000000000000000000000000000000000000"
             "000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7"
             "64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaac"sv},
    };

    auto good_pk = pubkey(PK_A);
    auto good_sig = signature(SIG_A_00);
    auto msg = message(MSG_00);
    ASSERT_TRUE(eth::bls381::verify(good_sig, good_pk, msg, ETH_DST));

    for (const auto& [file, hex] : bad_pubkeys) {
        auto pk = pubkey(hex);
        EXPECT_FALSE(eth::bls381::verify(good_sig, pk, msg, ETH_DST)) << file;
        eth::bls381::pubkey_aggregator agg;
        EXPECT_THROW(agg.add(pk), std::invalid_argument) << file;
        EXPECT_THROW(agg.subtract(pk), std::invalid_argument) << file;
    }
    for (const auto& [file, hex] : bad_signatures) {
        auto sig = signature(hex);
        EXPECT_FALSE(eth::bls381::verify(sig, good_pk, msg, ETH_DST)) << file;
        eth::bls381::signature_aggregator agg;
        EXPECT_THROW(agg.add(sig), std::invalid_argument) << file;
        EXPECT_THROW(agg.subtract(sig), std::invalid_argument) << file;
    }

    // deserialization_succeeds_correct_point.json, for both groups.
    eth::bls381::pubkey_aggregator pk_agg;
    EXPECT_NO_THROW(pk_agg.add(pubkey(PK_A)));
    eth::bls381::signature_aggregator sig_agg;
    EXPECT_NO_THROW(sig_agg.add(signature(
            "b2cc74bc9f089ed9764bbceac5edba416bef5e73701288977b9cac1ccb696426"
            "9d4ebf78b4e8aa7792ba09d3e49c8e6a1351bdf582971f796bbaf6320e81251c"
            "9d28f674d720cca07ed14596b96697cf18238e0e03ebd7fc1353d885a39407e0"sv)));
}

TEST(BLS381, infinity_rejected) {
    // The deserialization_succeeds_infinity_with_true_b_flag vectors decode successfully, but the
    // point at infinity is never acceptable as a public key or signature here, including as part of
    // an aggregate (which aggregate_infinity_signature.json would allow).
    auto inf_pk = pubkey(INFINITY_PK);
    auto inf_sig = signature(INFINITY_SIG);
    auto msg = message(MSG_00);

    EXPECT_FALSE(eth::bls381::verify(signature(SIG_A_00), inf_pk, msg, ETH_DST));
    EXPECT_FALSE(eth::bls381::verify(inf_sig, pubkey(PK_A), msg, ETH_DST));
    EXPECT_FALSE(eth::bls381::verify(inf_sig, inf_pk, msg, ETH_DST));

    eth::bls381::pubkey_aggregator pk_agg;
    EXPECT_EQ(
            invalid_argument_message([&] { pk_agg.add(inf_pk); }),
            "Invalid BLS12-381 public key: point at infinity");
    EXPECT_EQ(
            invalid_argument_message([&] { pk_agg.subtract(inf_pk); }),
            "Invalid BLS12-381 public key: point at infinity");

    eth::bls381::signature_aggregator sig_agg;
    EXPECT_EQ(
            invalid_argument_message([&] { sig_agg.add(inf_sig); }),
            "Invalid BLS12-381 signature: point at infinity");
    EXPECT_EQ(
            invalid_argument_message([&] { sig_agg.subtract(inf_sig); }),
            "Invalid BLS12-381 signature: point at infinity");
}

TEST(BLS381, off_subgroup_rejected) {
    // The exception messages show that these points decode (so are on the curve) and are rejected
    // by the subgroup check.
    auto pk = pubkey(NOT_IN_G1);
    auto sig = signature(NOT_IN_G2);
    auto msg = message(MSG_00);

    EXPECT_FALSE(eth::bls381::verify(signature(SIG_A_00), pk, msg, ETH_DST));
    EXPECT_FALSE(eth::bls381::verify(sig, pubkey(PK_A), msg, ETH_DST));

    eth::bls381::pubkey_aggregator pk_agg;
    EXPECT_EQ(
            invalid_argument_message([&] { pk_agg.add(pk); }),
            "Invalid BLS12-381 public key: point not in G1");
    EXPECT_EQ(
            invalid_argument_message([&] { pk_agg.subtract(pk); }),
            "Invalid BLS12-381 public key: point not in G1");

    eth::bls381::signature_aggregator sig_agg;
    EXPECT_EQ(
            invalid_argument_message([&] { sig_agg.add(sig); }),
            "Invalid BLS12-381 signature: point not in G2");
    EXPECT_EQ(
            invalid_argument_message([&] { sig_agg.subtract(sig); }),
            "Invalid BLS12-381 signature: point not in G2");
}

TEST(BLS381, aggregate_signatures) {
    struct aggregate_case {
        std::string_view file;
        std::vector<std::string_view> sigs;
        std::string_view aggregate;
    };
    const aggregate_case cases[] = {
            {"aggregate_0x0000000000000000000000000000000000000000000000000000000000000000.json"sv,
             {SIG_A_00, SIG_B_00, SIG_C_00},
             SIG_ABC_00},
            {"aggregate_0x5656565656565656565656565656565656565656565656565656565656565656.json"sv,
             {SIG_A_56, SIG_B_56, SIG_C_56},
             SIG_ABC_56},
            {"aggregate_0xabababababababababababababababababababababababababababababababab.json"sv,
             {SIG_A_AB, SIG_B_AB, SIG_C_AB},
             SIG_ABC_AB},
            {"aggregate_single_signature.json"sv, {SIG_A_00}, SIG_A_00},
    };
    for (const auto& c : cases) {
        eth::bls381::signature_aggregator agg;
        for (auto sig : c.sigs)
            agg.add(signature(sig));
        EXPECT_EQ(agg.get(), signature(c.aggregate)) << c.file;
    }

    // aggregate_na_signatures.json
    EXPECT_THROW(eth::bls381::signature_aggregator{}.get(), std::invalid_argument);
    EXPECT_THROW(eth::bls381::pubkey_aggregator{}.get(), std::invalid_argument);
}

TEST(BLS381, fast_aggregate_verify) {
    // The fast_aggregate_verify vectors, which check the public key aggregator against published
    // aggregate signatures.
    EXPECT_TRUE(fast_aggregate_verify({PK_A}, MSG_00, SIG_A_00));
    EXPECT_TRUE(fast_aggregate_verify({PK_A, PK_B}, MSG_56, SIG_AB_56));
    EXPECT_TRUE(fast_aggregate_verify({PK_A, PK_B, PK_C}, MSG_AB, SIG_ABC_AB));

    // fast_aggregate_verify_extra_pubkey_*.json
    EXPECT_FALSE(fast_aggregate_verify({PK_A, PK_C}, MSG_00, SIG_A_00));
    EXPECT_FALSE(fast_aggregate_verify({PK_A, PK_B, PK_C}, MSG_56, SIG_AB_56));
    EXPECT_FALSE(fast_aggregate_verify({PK_A, PK_B, PK_C, PK_C}, MSG_AB, SIG_ABC_AB));

    // fast_aggregate_verify_infinity_pubkey.json
    EXPECT_FALSE(fast_aggregate_verify(
            {PK_A, PK_B, PK_C, INFINITY_PK},
            MSG_12,
            "0xafcb4d980f079265caa61aee3e26bf48bebc5dc3e7f2d7346834d76cbc812f63"
            "6c937b6b44a9323d8bc4b1cdf71d6811035ddc2634017faab2845308f568f2b9"
            "a0356140727356eae9eded8b87fd8cb8024b440c57aee06076128bb32921f584"sv));

    // fast_aggregate_verify_na_pubkeys_and_infinity_signature.json
    EXPECT_FALSE(fast_aggregate_verify({}, MSG_AB, INFINITY_SIG));
}

TEST(BLS381, aggregators) {
    const std::array sks{secret_key(SK_A), secret_key(SK_B), secret_key(SK_C)};
    auto msg = message(MSG_AB);
    auto other_msg = message(MSG_00);

    eth::bls381::pubkey_aggregator pk_agg;
    eth::bls381::signature_aggregator sig_agg;
    for (const auto& sk : sks) {
        pk_agg.add(eth::bls381::get_pubkey(sk));
        sig_agg.add(eth::bls381::sign(sk, msg, ETH_DST));
    }
    auto agg_pk = pk_agg.get();
    auto agg_sig = sig_agg.get();
    EXPECT_TRUE(eth::bls381::verify(agg_sig, agg_pk, msg, ETH_DST));
    EXPECT_FALSE(eth::bls381::verify(agg_sig, agg_pk, other_msg, ETH_DST));

    // Adding and then subtracting a member returns to the previous aggregate.
    auto extra_sk = eth::bls381::keygen(tools::make_from_hex_guts<std::array<uint8_t, 32>>(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"sv));
    pk_agg.add(eth::bls381::get_pubkey(extra_sk));
    sig_agg.add(eth::bls381::sign(extra_sk, msg, ETH_DST));
    EXPECT_NE(pk_agg.get(), agg_pk);
    EXPECT_NE(sig_agg.get(), agg_sig);
    EXPECT_TRUE(eth::bls381::verify(sig_agg.get(), pk_agg.get(), msg, ETH_DST));
    pk_agg.subtract(eth::bls381::get_pubkey(extra_sk));
    sig_agg.subtract(eth::bls381::sign(extra_sk, msg, ETH_DST));
    EXPECT_EQ(pk_agg.get(), agg_pk);
    EXPECT_EQ(sig_agg.get(), agg_sig);

    // Subtracting an original member leaves an aggregate of the rest, matching the published
    // two-signer aggregate for message 0x56...56.
    eth::bls381::pubkey_aggregator pk_agg2;
    eth::bls381::signature_aggregator sig_agg2;
    for (auto pk : {PK_A, PK_B, PK_C})
        pk_agg2.add(pubkey(pk));
    for (auto sig : {SIG_A_56, SIG_B_56, SIG_C_56})
        sig_agg2.add(signature(sig));
    pk_agg2.subtract(pubkey(PK_C));
    sig_agg2.subtract(signature(SIG_C_56));
    EXPECT_EQ(sig_agg2.get(), signature(SIG_AB_56));
    EXPECT_TRUE(eth::bls381::verify(sig_agg2.get(), pk_agg2.get(), message(MSG_56), ETH_DST));
}
