#!/usr/bin/env bash
# Self-check of the mainnet tools built by scripts/build-mainnet-tools.sh. It does not trust the
# build log; it checks what is on disk now:
#   1. the binaries are the ones the build recorded (sha256 against BUILD-INFO.txt);
#   2. each source tree is at its pinned commit with exactly the patches from patches/ applied,
#      and librustzcash has MainNetwork NU7 at 3,543,405;
#   3. both lockfiles take every librustzcash crate from that patched checkout, none from git;
#   4. the binaries run: zcash-devtool has `pczt create --payment-uri`, zcash-sign has `sign`;
#   5. with --pczt FILE (a PCZT that this zcash-devtool built on mainnet, e.g. stage-1.proven.pczt):
#      it is a V6 (NU7) transaction. A build without the mainnet height gives V5 (NU6.3).
#
#   scripts/verify-mainnet-tools.sh [--pczt FILE]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPS="${ZESCROW_DEPS:-$ROOT/../predge-zcash-escrow-deps}"
mkdir -p "$DEPS"; DEPS="$(cd "$DEPS" && pwd)"
OUT="$DEPS/mainnet"
P="$ROOT/patches"
DT="${ZCASH_DEVTOOL:-$OUT/bin/zcash-devtool}"
ZS="${ZCASH_SIGN_PCZT:-$OUT/bin/zcash-sign}"
PCZT=""
[ "${1:-}" = "--pczt" ] && PCZT="${2:?--pczt needs a file}"

fails=0
ok() { echo "  ok   $*"; }
bad() { echo "  FAIL $*"; fails=$((fails + 1)); }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
info() { sed -n "s/^$1: //p" "$OUT/bin/BUILD-INFO.txt"; }

echo "== verify mainnet tools in $OUT"
[ -f "$OUT/bin/BUILD-INFO.txt" ] || { echo "  FAIL no $OUT/bin/BUILD-INFO.txt: run scripts/build-mainnet-tools.sh"; exit 1; }

# 1. Hashes.
for pair in "zcash-devtool:$DT" "zcash-sign:$ZS"; do
  name=${pair%%:*}; bin=${pair#*:}
  if [ ! -x "$bin" ]; then bad "$name: no executable at $bin"; continue; fi
  want=$(info "sha256 $name"); got=$(sha256 "$bin")
  if [ "$want" = "$got" ]; then ok "$name sha256 $got"; else bad "$name sha256 $got, BUILD-INFO says $want"; fi
done

# 2. Sources: pinned commit, and the working tree equals the pinned files with patches/ applied
#    in order (rebuilt from git in a scratch directory; nothing in the tree is touched).
tree() { # <dir> <pinned> <patch>…
  local name=$1 d="$OUT/$1" rev=$2; shift 2
  if [ "$(git -C "$d" rev-parse HEAD 2>/dev/null)" != "$rev" ]; then bad "$name not at $rev"; return; fi
  local want_files got_files f tmp
  want_files=$(for f in "$@"; do sed -n 's#^diff --git a/\([^ ]*\) b/.*#\1#p' "$P/$f"; done | sort -u)
  got_files=$( (git -C "$d" diff HEAD --name-only; git -C "$d" ls-files --others --exclude-standard) | sort -u)
  if [ "$want_files" != "$got_files" ]; then bad "$name: changed files are not the ones patches/ change: $(echo $got_files)"; return; fi
  tmp=$(mktemp -d)
  # shellcheck disable=SC2086
  git -C "$d" archive "$rev" -- $want_files | tar -x -C "$tmp"
  for f in "$@"; do
    if ! git -C "$tmp" apply --whitespace=nowarn "$P/$f" 2>/dev/null; then bad "$name: $f does not apply to $rev"; rm -rf "$tmp"; return; fi
  done
  for f in $want_files; do
    cmp -s "$tmp/$f" "$d/$f" || { bad "$name: $f differs from $rev + patches/"; rm -rf "$tmp"; return; }
  done
  rm -rf "$tmp"
  ok "$name at ${rev:0:12} + $(echo "$@" | sed 's/\.patch//g')"
}
tree librustzcash eb38d7a373661179dbc083a2fd58b3a6c9b25818 librustzcash-mainnet-nu7-height.patch
tree zcash-devtool 0b3436bb8d235c67cd36b800cb45a7b1b489c415 zcash-devtool-payment-uri.patch zcash-devtool-mainnet-librustzcash.patch
tree frost-tools 53df99c2bd61f7cb60a0d1f634822a76be3799cf zcash-sign-nu7.patch frost-tools-mainnet-librustzcash.patch
if grep -q 'NetworkUpgrade::Nu7 => Some(BlockHeight(3_543_405))' "$OUT/librustzcash/components/zcash_protocol/src/consensus.rs"; then
  ok "librustzcash MainNetwork NU7 activation height 3,543,405"
else
  bad "librustzcash has no mainnet NU7 height"
fi
for d in librustzcash zcash-devtool frost-tools; do
  [ "$(info "$d")" = "$(git -C "$OUT/$d" rev-parse HEAD)" ] || bad "$d commit differs from BUILD-INFO.txt"
done

# 3. Lockfiles: every librustzcash crate from ../librustzcash (path deps have no `source`).
for d in zcash-devtool frost-tools; do
  n=$(grep -c 'source = "git+https://github.com/zcash/librustzcash' "$OUT/$d/Cargo.lock" || true)
  # zcash_protocol (where the NU7 height lives) must be there as a path package (no `source`).
  m=$(awk 'BEGIN { RS = "" } /name = "zcash_protocol"/ && !/source = / { c++ } END { print c + 0 }' "$OUT/$d/Cargo.lock")
  if [ "$n" = 0 ] && [ "$m" -ge 1 ]; then ok "$d: librustzcash crates come from the patched checkout"; else bad "$d: $n librustzcash crates from git"; fi
done

# 4. The binaries run.
if "$DT" pczt create --help 2>&1 | grep -q -- '--payment-uri'; then ok "zcash-devtool pczt create --payment-uri"; else bad "zcash-devtool has no --payment-uri"; fi
if "$ZS" sign --help 2>&1 | grep -qi 'pczt\|input'; then ok "zcash-sign sign runs"; else bad "zcash-sign sign --help failed"; fi

# 5. A PCZT built on mainnet with this zcash-devtool. `pczt inspect` does not print the branch id,
#    but it prints the transaction version: V6 (Ironwood) exists only from NU7 on; a build without
#    the mainnet NU7 height makes V5 (NU6.3) transactions.
if [ -n "$PCZT" ]; then
  version=$("$DT" pczt inspect "$PCZT" 2>&1 | sed -n 's/^Version: //p' | head -1 || true)
  if [ "$version" = V6 ]; then ok "PCZT $(basename "$PCZT"): transaction version V6 (NU7)"
  else bad "PCZT $(basename "$PCZT"): transaction version '${version:-none}', expected V6 (NU7)"; fi
fi

if [ "$fails" -gt 0 ]; then echo "== $fails check(s) failed"; exit 1; fi
echo "== mainnet tools OK"
