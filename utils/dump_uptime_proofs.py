#!/usr/bin/env python3

# Writes the uptime proofs that an oxend started with --keep-uptime-proofs returns from
# get_all_uptime_proofs to a file in the format that `oxen-bls --verify-bls-proofs-file` reads.

import argparse
import sys

import requests

parser = argparse.ArgumentParser(
    description="Writes the uptime proofs kept by an oxend started with --keep-uptime-proofs to a "
    "file for oxen-bls --verify-bls-proofs-file"
)
parser.add_argument(
    "url", nargs="?", default="http://127.0.0.1:22023/", help="URL of the oxend RPC server"
)
parser.add_argument("-o", "--output", default="bls_proofs.txt", help="file to write")
args = parser.parse_args()

response = requests.post(
    args.url.rstrip("/") + "/json_rpc",
    json={"jsonrpc": "2.0", "id": "0", "method": "get_all_uptime_proofs"},
    timeout=50,
)
response.raise_for_status()
response = response.json()
if "error" in response:
    sys.exit(f"get_all_uptime_proofs failed: {response['error']['message']}")
proofs = response["result"]["proofs"]

with open(args.output, "w") as f:
    f.write("# pubkey_ed25519 pubkey_bls381 proof ed_sig\n")
    for proof in proofs:
        f.write(
            "{} {} {} {}\n".format(
                proof["pubkey_ed25519"],
                proof.get("pubkey_bls381", "-"),
                proof["proof"],
                proof.get("ed_sig", "-"),
            )
        )
print(f"Wrote {len(proofs)} uptime proofs to {args.output}")
