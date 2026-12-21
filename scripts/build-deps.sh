#!/usr/bin/env bash
# Fetch and build the upstream tools this demo drives, pinned to the commits it was tested with.
# They live next to this repo (../predge-zcash-escrow-deps) so their code stays separate.
# Builds are niced and capped at 2 jobs. Needs rustup's toolchain (rustc >= 1.91).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPS="${ZESCROW_DEPS:-$ROOT/../predge-zcash-escrow-deps}"
export PATH="$HOME/.cargo/bin:$PATH"
mkdir -p "$DEPS"
fetch() { # repo dir commit
  [[ -d "$DEPS/$2" ]] || git clone -q "https://github.com/$1.git" "$DEPS/$2"
  git -C "$DEPS/$2" fetch -q origin "$3" 2>/dev/null || true
  git -C "$DEPS/$2" checkout -q "$3"
}
patch_in() { # dir patch: apply once; a second run of this script finds it already applied
  git -C "$DEPS/$1" apply --check "$ROOT/patches/$2" 2>/dev/null && git -C "$DEPS/$1" apply "$ROOT/patches/$2"
  git -C "$DEPS/$1" apply -R --check "$ROOT/patches/$2" || { echo "$1: $2 is not applied" >&2; exit 1; }
}
# frost-tools unpatched: `zcash-sign generate` (escrow address and viewing key), frost-client, frostd.
fetch ZcashFoundation/frost-tools frost-tools 53df99c
# zcash-devtool for the private regtest chain only: chain/ stops at NU6.3, and its Zaino 0.10.2 cannot
# answer the NU8 wallet's address queries. Transactions built with it are rejected on testnet and mainnet.
fetch zcash/zcash-devtool zcash-devtool 0b3436b
# zcash-devtool for testnet, on the first released librustzcash crates that know NU8 (consensus branch id
# 0x42E13092). Marketplace-fee payouts need a PCZT with two payment outputs. `pczt create` takes one
# --address/--value; the patch lets it take a ZIP 321 payment request (--payment-uri) instead.
fetch zcash/zcash-devtool zcash-devtool-nu8 8bb1378341765f2f0c88499a0b35581f24c905c1
patch_in zcash-devtool-nu8 zcash-devtool-payment-uri.patch
# A second zcash-sign on the same released crates: `sign` must know the chain's branch id, and
# frost-tools has no NU8 version yet. Only `sign` works in this build.
fetch ZcashFoundation/frost-tools frost-tools-nu8 53df99c
patch_in frost-tools-nu8 zcash-sign-nu8.patch
(cd "$DEPS/frost-tools" && nice -n 15 cargo build --release -j 2 -p zcash-sign -p frost-client -p frostd)
# Static liblzma avoids linking a Homebrew x86_64 dylib on Apple Silicon.
(cd "$DEPS/zcash-devtool" && LZMA_API_STATIC=1 PKG_CONFIG=/usr/bin/false nice -n 15 cargo build --release -j 2 --features regtest_support)
(cd "$DEPS/zcash-devtool-nu8" && LZMA_API_STATIC=1 PKG_CONFIG=/usr/bin/false nice -n 15 cargo build --release --locked -j 2 --features regtest_support)
(cd "$DEPS/frost-tools-nu8" && nice -n 15 cargo build --release --locked -j 2 -p zcash-sign)
(cd "$ROOT/crates/zescrow-frost" && nice -n 15 cargo build --release --locked -j 2)
(cd "$ROOT/app" && npm ci)
echo "built: $DEPS/frost-tools/target/release/zcash-sign, $DEPS/zcash-devtool{,-nu8}/target/release/zcash-devtool, $DEPS/frost-tools-nu8/target/release/zcash-sign, crates/zescrow-frost"
