#!/usr/bin/env bash
# Internal mainnet rehearsal: scripts/op-three-parties.sh on mainnet, with real ZEC. All three roles
# are Predge's, in separate directories (one per "machine"); every payee must be our own wallet.
#   A  preview 25% + acceptance 75% (operator + policy)
#   B  preview 25%, then dispute -> arbiter refund_buyer -> arbiter + policy refund the 75%
# Prices are live public quotes: policy takes the median of Kraken, Coinbase and Binance; the
# operator (Gemini) and the arbiter (Coinbase) each look up their own.
#
#   CENTS=300 RESERVE_ADDRESS=<our own u1…> scripts/op-mainnet-rehearsal.sh A
#
# Needs the mainnet tools (scripts/build-mainnet-tools.sh), the funded wallet .mainnet-buyer (the
# client), and .state-mainnet/parties/seller/wallet (the seller). Resume after an error with
# FROM=ack (after funding was recorded) or FROM=payouts ORDER_ID=… RUN_DIR=…
# [RESUME_BUILT=<stage kind already issued and built>].
set -euo pipefail
KIND=${1:?A or B}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export ZESCROW_NETWORK=main
MT=${ZESCROW_DEPS:-$ROOT/../predge-zcash-escrow-deps}/mainnet-nu8/bin
export ZCASH_DEVTOOL=$MT/zcash-devtool ZCASH_SIGN_PCZT=$MT/zcash-sign
[ "${CONFIRM_MAINNET:-}" = zcash ] || { echo "spends real ZEC: set CONFIRM_MAINNET=zcash"; exit 1; }
"$ROOT/scripts/verify-mainnet-tools.sh" >/dev/null || { echo "mainnet tools do not verify: run scripts/verify-mainnet-tools.sh"; exit 1; }
ZF=$ROOT/crates/zescrow-frost/target/release/zescrow-frost
DT=$ZCASH_DEVTOOL
ORDER=${ORDER_ID:-RH$KIND-$(date +%s)}
RUN=${RUN_DIR:-$ROOT/.state-mainnet/rehearsal/$ORDER}
CENTS=${CENTS:?order value in US cents}
BUYER=$ROOT/.mainnet-buyer
OP=$RUN/operator; PO=$RUN/policy; AR=$RUN/arbiter; OD=$PO/order
mkdir -p "$OP" "$PO" "$AR"
M=--allow-mainnet

z() { (cd "$ROOT/app" && npx tsx src/cli.ts "$@"); }
send() { local to=$1; shift; cp "$@" "$to/"; echo "  [chat] -> $(basename "$to"): $(for f in "$@"; do basename "$f"; done | tr '\n' ' ')"; }
step() { echo; echo "== $(date -u +%H:%M:%S) $*"; }
# Live public prices. Policy quotes the median of three; each other signer looks up its own.
kraken() { curl -fsS 'https://api.kraken.com/0/public/Ticker?pair=ZECUSD' | jq -r '.result[].c[0]'; }
coinbase() { curl -fsS 'https://api.coinbase.com/v2/prices/ZEC-USD/spot' | jq -r .data.amount; }
binance() { curl -fsS 'https://api.binance.com/api/v3/ticker/price?symbol=ZECUSDT' | jq -r .price; }
gemini() { curl -fsS 'https://api.gemini.com/v1/pubticker/zecusd' | jq -r .last; }
r2() { awk -v p="$1" 'BEGIN { printf "%.2f", p }'; }
prices() { echo "kraken=$(r2 "$(kraken)") coinbase=$(r2 "$(coinbase)") binance=$(r2 "$(binance)")"; }
median3() { printf '%s\n' "$(kraken)" "$(coinbase)" "$(binance)" | sort -g | sed -n 2p; }
refof() { case $1 in operator) r2 "$(gemini)";; arbiter) r2 "$(coinbase)";; *) r2 "$(median3)";; esac; }
viewof() { case $1 in operator) echo "$OP/view";; arbiter) echo "$AR/view";; *) echo "$OD/wallet";; esac; }
addr() { "$DT" wallet -w "$1" list-addresses --receiver orchard | grep -o 'Receiver(orchard): [^ ]*' | head -1 | awk '{print $2}'; }
# The signer's own cap for the whole payout: the order value at its price, +20%, plus the fee budget.
maxzat() { awk -v c="$CENTS" -v p="$1" 'BEGIN { printf "%d", c / 100 / p * 1e8 * 1.2 + 30000 }'; }

payout() {
  local kind=$1 who=$2 wd=$3
  step "stage $kind: policy issues and builds; $who checks and commits; policy packages and signs; $who signs"
  # shellcheck disable=SC2046
  [ "${RESUME_BUILT:-}" = "$kind" ] || z order stage --dir "$OD" --key "$PO/policy-ed25519.pem" --stage "$kind" --quote-key "$PO/quote-ed25519.pem" --prices $(prices)
  local sf; sf=$(ls -t "$OD"/stage-*-"$kind".json | head -1)
  local n; n=$(jq -r .instruction.seq "$sf")
  [ "${RESUME_BUILT:-}" = "$kind" ] || z order build --dir "$OD" --stage "$sf" $M
  local pczt=$OD/stage-$n.proven.pczt
  "$ROOT/scripts/verify-mainnet-tools.sh" --pczt "$pczt" | tail -2
  send "$wd" "$OD/order.json" "$sf" "$pczt"
  local wsf=$wd/$(basename "$sf") wpczt=$wd/$(basename "$pczt")
  local wref; wref=$(refof "$who")
  local wargs=(--key "$wd/$who.key.json" --dir "$wd" --order "$wd/order.json" --stage "$wsf" --pczt "$wpczt" --event-key "$wd/$who-ed25519.pem" --wallet "$(viewof "$who")" --reference-price-usd "$wref" --max-stage-zat "$(maxzat "$wref")" $M)
  z order show --order "$wd/order.json" --group "$wd/group.json" --wallet "$(viewof "$who")" >/dev/null
  z order commit "${wargs[@]}"
  send "$PO" "$wd"/$who-s$n-*.commit.json
  local pref; pref=$(refof policy)
  local pargs=(--key "$PO/policy.key.json" --dir "$PO" --order "$OD/order.json" --stage "$sf" --pczt "$pczt" --event-key "$PO/policy-ed25519.pem" --wallet "$OD/wallet" --reference-price-usd "$pref" $M)
  z order commit "${pargs[@]}"
  z order package --dir "$OD" --stage "$sf" --pczt "$pczt" --commits "$PO"/$who-s$n-*.commit.json "$PO"/policy-s$n-*.commit.json
  z order sign "${pargs[@]}" --packages "$OD/package-$n-0.json" --coordinator
  send "$wd" "$OD/package-$n-0.json"
  z order sign "${wargs[@]}" --packages "$wd/package-$n-0.json"
  echo "  try: $who signs the same stage a second time"
  if z order sign "${wargs[@]}" --packages "$wd/package-$n-0.json" 2>&1 | tail -1; then :; fi
  send "$PO" "$wd/$who-$n-0.sigshare.json"
  z order finish --dir "$OD" --stage "$sf" --pczt "$pczt" --shares "$PO/policy-$n-0.sigshare.json" "$PO/$who-$n-0.sigshare.json" $M
  send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
}

if [ "${FROM:-}" = "" ]; then
step "$ORDER: event keys (each party on its own machine; only the public keys travel)"
OPK=$(z order event-key --out "$OP/operator-ed25519.pem")
ARK=$(z order event-key --out "$AR/arbiter-ed25519.pem")
z order event-key --out "$PO/policy-ed25519.pem" >/dev/null
z order event-key --out "$PO/quote-ed25519.pem" >/dev/null
POK=$(z order show-key --key "$PO/policy-ed25519.pem")
echo "  operator ${OPK:0:8}…, arbiter ${ARK:0:8}…, policy ${POK:0:8}…"

step "DKG over files: each party creates its own share; round-2 files are encrypted to their addressee"
for p in operator policy arbiter; do
  d=$RUN/$p
  "$ZF" dkg-start --order "$ORDER" --party $p --state "$d/dkg-state.json" --out "$d/$p.dkg1.json" --event-key "$d/$p-ed25519.pem"
done
send "$OP" "$PO/policy.dkg1.json" "$AR/arbiter.dkg1.json"
send "$PO" "$OP/operator.dkg1.json" "$AR/arbiter.dkg1.json"
send "$AR" "$OP/operator.dkg1.json" "$PO/policy.dkg1.json"
for p in operator policy arbiter; do
  d=$RUN/$p; r1=$(ls "$d"/*.dkg1.json | grep -v "/$p.dkg1.json")
  # shellcheck disable=SC2086
  "$ZF" dkg-round2 --state "$d/dkg-state.json" --round1 $r1 --expect-key operator=$OPK policy=$POK arbiter=$ARK --out-dir "$d/out"
done
send "$OP" "$PO/out/policy-to-operator.dkg2.json" "$AR/out/arbiter-to-operator.dkg2.json"
send "$PO" "$OP/out/operator-to-policy.dkg2.json" "$AR/out/arbiter-to-policy.dkg2.json"
send "$AR" "$OP/out/operator-to-arbiter.dkg2.json" "$PO/out/policy-to-arbiter.dkg2.json"
for p in operator policy arbiter; do
  d=$RUN/$p
  # shellcheck disable=SC2086
  "$ZF" dkg-finish --state "$d/dkg-state.json" --round2 $(ls "$d"/*-to-$p.dkg2.json) --key-out "$d/$p.key.json" --group-out "$d/group.json" > "$d/dkg-result.json"
  echo "  $p: group_ak $(jq -r .group_ak "$d/dkg-result.json" | cut -c1-16)… transcript $(jq -r .transcript "$d/dkg-result.json" | cut -c1-16)…"
done
for p in operator arbiter; do
  [ "$(jq -r '.group_ak + .transcript' "$RUN/$p/dkg-result.json")" = "$(jq -r '.group_ak + .transcript' "$PO/dkg-result.json")" ] || { echo "DKG transcripts differ: stop"; exit 1; }
done

step "policy: create the order (all payees are our own wallets)"
SELLER=$(addr "$ROOT/.state-mainnet/parties/seller/wallet")
CLIENT=$(addr "$BUYER")
RESERVE=${RESERVE_ADDRESS:?our own reserve address}
jq -n --arg id "$ORDER" --argjson c "$CENTS" --arg s "$SELLER" --arg b "$CLIENT" --arg r "$RESERVE" --arg o "$OPK" --arg a "$ARK" \
  '{order_id:$id, amount_usd_cents:$c, seller_address:$s, buyer_refund_address:$b, reserve_address:$r, operator_pubkey:$o, arbiter_pubkey:$a, quote_max_age_s:1800}' > "$PO/order-config.json"
z order create --dir "$OD" --config "$PO/order-config.json" --group "$PO/group.json" --policy-key "$PO/policy-ed25519.pem" --quote-key "$PO/quote-ed25519.pem" $M
send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
z order show --order "$OP/order.json" --group "$OP/group.json"
UFVK=$(jq -r .terms.escrow_ufvk "$OD/order.json")
for v in "$OP/view" "$AR/view"; do "$DT" wallet -w "$v" init-fvk --name "escrow-$ORDER" --fvk "$UFVK" -s zecrocks >/dev/null; done
z order verify-escrow --order "$OP/order.json" --group "$OP/group.json" --key "$OP/operator-ed25519.pem" --as operator
send "$PO" "$OP"/event-*-escrow_verified-operator.json
z order add --dir "$OD" --events "$PO"/event-*-escrow_verified-operator.json
send "$AR" "$OD/order.json"
z order verify-escrow --order "$AR/order.json" --group "$AR/group.json" --key "$AR/arbiter-ed25519.pem" --as arbiter
send "$PO" "$AR"/event-*-escrow_verified-arbiter.json
z order add --dir "$OD" --events "$PO"/event-*-escrow_verified-arbiter.json
z order verify-escrow --order "$OD/order.json" --group "$PO/group.json" --key "$PO/policy-ed25519.pem" --as policy --out-dir "$PO"
z order add --dir "$OD" --events "$PO"/event-*-escrow_verified-policy.json
send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"

step "policy: payment request; the client (our mainnet buyer wallet) pays"
# shellcheck disable=SC2046
z order funding --dir "$OD" --quote-key "$PO/quote-ed25519.pem" --prices $(prices)
ZAT=$(jq -r .zat "$OD/funding-request.json"); ESCROW=$(jq -r .address "$OD/funding-request.json")
MEMO=$(jq -r .memo "$OD/funding-request.json")
[ "$ESCROW" = "$(jq -r .terms.escrow_address "$OD/order.json")" ] || { echo "funding address is not the escrow"; exit 1; }
"$DT" wallet -w "$BUYER" sync -s zecrocks >/dev/null
"$DT" wallet -w "$BUYER" send -i "$BUYER/identity.age" --address "$ESCROW" --value "$ZAT" --memo "$MEMO" -s zecrocks | tail -1
z order wait-funding --dir "$OD" --policy-key "$PO/policy-ed25519.pem" $M
send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
fi
if [ "${FROM:-}" = "" ] || [ "${FROM:-}" = ack ]; then
step "each signer acknowledges the funding with its own price and its own wallet"
z order ack-funding --order "$OP/order.json" --key "$OP/operator.key.json" --reference-price-usd "$(refof operator)" --wallet "$OP/view"
z order ack-funding --order "$AR/order.json" --key "$AR/arbiter.key.json" --reference-price-usd "$(refof arbiter)" --wallet "$AR/view"
z order ack-funding --order "$OD/order.json" --key "$PO/policy.key.json" --dir "$PO" --reference-price-usd "$(refof policy)" --wallet "$OD/wallet"

step "operator: preview delivered"
z order event --order "$OP/order.json" --group "$OP/group.json" --key "$OP/operator-ed25519.pem" --as operator --type preview_delivered \
  --evidence-text "preview for $ORDER (internal mainnet rehearsal)" --note "internal rehearsal: preview"
send "$PO" "$OP"/event-*-preview_delivered.json
z order add --dir "$OD" --events "$PO"/event-*-preview_delivered.json
fi

[ "${FROM:-}" = dispute ] || [ "${FROM:-}" = acceptance ] || payout preview_payout operator "$OP"

if [ "$KIND" = A ]; then
  step "operator: client accepted"
  z order event --order "$OP/order.json" --group "$OP/group.json" --key "$OP/operator-ed25519.pem" --as operator --type accepted \
    --evidence-text "acceptance for $ORDER (internal mainnet rehearsal)" --note "internal rehearsal: accepted"
  send "$PO" "$OP"/event-*-accepted.json
  z order add --dir "$OD" --events "$PO"/event-*-accepted.json
  payout acceptance_payout operator "$OP"
else
  step "dispute: the arbiter records the client's dispute and decides a refund"
  z order event --order "$AR/order.json" --group "$AR/group.json" --key "$AR/arbiter-ed25519.pem" --as arbiter --type dispute_opened --by buyer \
    --reason "internal rehearsal: client disputes the final work"
  send "$PO" "$AR"/event-*-dispute_opened.json
  z order add --dir "$OD" --events "$PO"/event-*-dispute_opened.json
  send "$AR" "$OD/order.json"
  z order event --order "$AR/order.json" --group "$AR/group.json" --key "$AR/arbiter-ed25519.pem" --as arbiter --type dispute_resolved --decision refund_buyer \
    --reason "internal rehearsal: refund path" --reason "no acceptance on record"
  send "$PO" "$AR"/event-*-dispute_resolved.json
  z order add --dir "$OD" --events "$PO"/event-*-dispute_resolved.json
  echo "  try: policy issues the acceptance payout to the seller anyway"
  # shellcheck disable=SC2046
  z order stage --dir "$OD" --key "$PO/policy-ed25519.pem" --stage acceptance_payout --quote-key "$PO/quote-ed25519.pem" --prices $(prices) 2>&1 | tail -1 || true
  payout refund arbiter "$AR"
fi

step "summary"
z order show --order "$OD/order.json" --wallet "$OD/wallet"
echo "run directory: $RUN"
