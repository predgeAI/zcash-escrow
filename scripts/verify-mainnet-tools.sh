#!/usr/bin/env bash
# Self-check of the mainnet tools built by scripts/build-mainnet-tools.sh. It does not trust the
# build log; it checks what is on disk now:
#   1. the binaries are the ones the build recorded (sha256 against BUILD-INFO.txt);
#   2. each source tree is at its pinned commit with exactly the patches from patches/ applied;
#   3. both lockfiles take zcash_protocol from crates.io at 0.12.1 with the pinned checksum: that
#      release has MainNetwork NU8 at 3,685,000 with consensus branch id 0x42E13092;
#   4. the binaries run: zcash-devtool has `pczt create --payment-uri`, zcash-sign has `sign`;
#   5. with --pczt FILE (a PCZT that this zcash-devtool built on mainnet, e.g. stage-1.proven.pczt):
#      it commits to the NU8 consensus branch id. Needs crates/zescrow-frost built.
#
#   scripts/verify-mainnet-tools.sh [--pczt FILE]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPS="${ZESCROW_DEPS:-$ROOT/../predge-zcash-escrow-deps}"
mkdir -p "$DEPS"; DEPS="$(cd "$DEPS" && pwd)"
OUT="$DEPS/mainnet-nu8"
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
tree zcash-devtool 8bb1378341765f2f0c88499a0b35581f24c905c1 zcash-devtool-payment-uri.patch
tree frost-tools 53df99c2bd61f7cb60a0d1f634822a76be3799cf zcash-sign-nu8.patch
for d in zcash-devtool frost-tools; do
  [ "$(info "$d")" = "$(git -C "$OUT/$d" rev-parse HEAD)" ] || bad "$d commit differs from BUILD-INFO.txt"
done

# 3. Lockfiles: one zcash_protocol, the 0.12.1 release (cargo --locked checks the checksum), and no
#    librustzcash crate from git.
PROTOCOL=2ac8b7e3a46e90f13bb984e2ab5c450cd3943b4d3d7c280b0e766b69e721b77b
for d in zcash-devtool frost-tools; do
  got=$(awk 'BEGIN { RS = "" } /name = "zcash_protocol"/ { match($0, /checksum = "[0-9a-f]*"/); print substr($0, RSTART + 12, RLENGTH - 13) }' "$OUT/$d/Cargo.lock")
  n=$(grep -c 'source = "git+https://github.com/zcash/librustzcash' "$OUT/$d/Cargo.lock" || true)
  if [ "$got" = "$PROTOCOL" ] && [ "$n" = 0 ]; then ok "$d: zcash_protocol 0.12.1 from crates.io (mainnet NU8 at 3,685,000)"
  else bad "$d: zcash_protocol checksum '$(echo $got)', $n librustzcash crates from git"; fi
done

# 4. The binaries run.
if "$DT" pczt create --help 2>&1 | grep -q -- '--payment-uri'; then ok "zcash-devtool pczt create --payment-uri"; else bad "zcash-devtool has no --payment-uri"; fi
if "$ZS" sign --help 2>&1 | grep -qi 'pczt\|input'; then ok "zcash-sign sign runs"; else bad "zcash-sign sign --help failed"; fi

# 5. A PCZT built on mainnet with this zcash-devtool. The transaction version does not tell NU7 from
#    NU8 (both use V6 here), so read the consensus branch id itself.
if [ -n "$PCZT" ]; then
  ZF="${ZESCROW_FROST:-$ROOT/crates/zescrow-frost/target/release/zescrow-frost}"
  branch=$("$ZF" pczt-info --pczt "$PCZT" 2>/dev/null | sed -n 's/.*"consensus_branch_id":"\([0-9a-f]*\)".*/\1/p' || true)
  if [ "$branch" = 42e13092 ]; then ok "PCZT $(basename "$PCZT"): consensus branch id 42e13092 (NU8)"
  else bad "PCZT $(basename "$PCZT"): consensus branch id '${branch:-unreadable}', expected 42e13092 (NU8)"; fi
fi

if [ "$fails" -gt 0 ]; then echo "== $fails check(s) failed"; exit 1; fi
echo "== mainnet tools OK"
