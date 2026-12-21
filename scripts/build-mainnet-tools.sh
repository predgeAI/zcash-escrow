#!/usr/bin/env bash
# Build the two upstream tools that mainnet orders need, from pinned commits plus the patches in
# patches/, into their own directory and their own cargo target dirs:
#
#   zcash-devtool  (zcash/zcash-devtool)       view-only wallets, PCZT create/prove/send
#   zcash-sign     (ZcashFoundation/frost-tools) PCZT sighash + signature injection
#
# Both are built on the released librustzcash crates that know NU8 on mainnet (zcash_protocol
# 0.12.1: height 3,685,000, consensus branch id 0x42E13092), as their lockfiles pin them.
# No mainnet transaction has been made with these builds yet.
#
#   scripts/build-mainnet-tools.sh          fetch, patch, build, print sha256, run the self-check
#
# Output: $ZESCROW_DEPS/mainnet-nu8/bin/{zcash-devtool,zcash-sign} and BUILD-INFO.txt next to them.
# Use them with ZCASH_DEVTOOL=<…>/bin/zcash-devtool ZCASH_SIGN_PCZT=<…>/bin/zcash-sign.
# The build is niced and uses at most half of the CPU cores (JOBS=n to use fewer).
# Needs git, rustup's cargo (rustc >= 1.91) and a C compiler. macOS (Apple Silicon) and Linux.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPS="${ZESCROW_DEPS:-$ROOT/../predge-zcash-escrow-deps}"
mkdir -p "$DEPS"; DEPS="$(cd "$DEPS" && pwd)"
OUT="$DEPS/mainnet-nu8"
P="$ROOT/patches"
export PATH="$HOME/.cargo/bin:$PATH"

# Pinned upstream commits (full hashes; a fetch by hash cannot be moved by a force-push).
DEVTOOL_REV=8bb1378341765f2f0c88499a0b35581f24c905c1
FROST_TOOLS_REV=53df99c2bd61f7cb60a0d1f634822a76be3799cf

for t in git cargo rustc cc; do command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 1; }; done
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

CORES=$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu)
HALF=$(( CORES / 2 )); [ "$HALF" -ge 1 ] || HALF=1
JOBS=${JOBS:-$HALF}; [ "$JOBS" -le "$HALF" ] || JOBS=$HALF

# fetch <github repo> <dir> <commit>: a clean checkout of exactly <commit> (local changes are
# discarded; these directories belong to this script).
fetch() {
  local d="$OUT/$2"
  if [ ! -d "$d/.git" ]; then
    mkdir -p "$d"; git -C "$d" init -q; git -C "$d" remote add origin "https://github.com/$1.git"
  fi
  if ! git -C "$d" cat-file -e "$3^{commit}" 2>/dev/null; then git -C "$d" fetch -q --depth 1 origin "$3"; fi
  git -C "$d" checkout -q --force "$3"
  git -C "$d" clean -fdxq
  [ "$(git -C "$d" rev-parse HEAD)" = "$3" ] || { echo "$2: not at $3" >&2; exit 1; }
}
patch_in() { # <dir> <patch>…
  local d="$OUT/$1"; shift
  for f in "$@"; do git -C "$d" apply --whitespace=nowarn "$P/$f"; done
}

echo "== fetch pinned sources into $OUT"
fetch zcash/zcash-devtool zcash-devtool "$DEVTOOL_REV"
fetch ZcashFoundation/frost-tools frost-tools "$FROST_TOOLS_REV"

echo "== apply patches/"
# payment-uri: `pczt create --payment-uri` (ZIP 321) so one payout can pay several recipients.
patch_in zcash-devtool zcash-devtool-payment-uri.patch
# nu8: moves zcash-sign to the released NU8 crates, with its Cargo.lock; only `sign` works in this build.
patch_in frost-tools zcash-sign-nu8.patch

# Same paths in the binaries on every machine, so two builds with the same rustc and OS can compare hashes.
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$OUT=/zescrow-mainnet --remap-path-prefix=$HOME/.cargo=/cargo"
# Static liblzma: no Homebrew x86_64 dylib on Apple Silicon, no system liblzma needed on Linux.
export LZMA_API_STATIC=1 PKG_CONFIG=/usr/bin/false

echo "== build zcash-devtool ($JOBS jobs of $CORES cores, niced; the first build takes 10-20 minutes)"
(cd "$OUT/zcash-devtool" && nice -n 15 cargo build --release --locked -j "$JOBS" --target-dir "$OUT/target-zcash-devtool")
echo "== build zcash-sign"
(cd "$OUT/frost-tools" && nice -n 15 cargo build --release --locked -j "$JOBS" -p zcash-sign --target-dir "$OUT/target-frost-tools")

mkdir -p "$OUT/bin"
cp "$OUT/target-zcash-devtool/release/zcash-devtool" "$OUT/bin/zcash-devtool"
cp "$OUT/target-frost-tools/release/zcash-sign" "$OUT/bin/zcash-sign"
{
  echo "built_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "zescrow_commit: $(git -C "$ROOT" rev-parse HEAD)"
  echo "host: $(uname -sm)"
  echo "rustc: $(rustc -V)"
  echo "cargo: $(cargo -V)"
  echo "zcash-devtool: $DEVTOOL_REV"
  echo "frost-tools: $FROST_TOOLS_REV"
  for f in "$P"/*.patch; do echo "patch $(basename "$f"): $(sha256 "$f")"; done
  echo "sha256 zcash-devtool: $(sha256 "$OUT/bin/zcash-devtool")"
  echo "sha256 zcash-sign: $(sha256 "$OUT/bin/zcash-sign")"
} > "$OUT/bin/BUILD-INFO.txt"

echo "== built"
grep -E '^(rustc|host|sha256)' "$OUT/bin/BUILD-INFO.txt"
"$ROOT/scripts/verify-mainnet-tools.sh"
echo
echo "Use them with:"
echo "  export ZCASH_DEVTOOL=$OUT/bin/zcash-devtool"
echo "  export ZCASH_SIGN_PCZT=$OUT/bin/zcash-sign"
