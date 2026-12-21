#!/usr/bin/env bash
# Milestone order with three parties in three separate directories, on the public testnet:
# operator, policy co-signer (Predge, coordinator) and arbiter. Each directory stands for one
# machine; `send` copies a public file from one to another, the way it would go by chat or email.
# No directory ever holds another party's FROST share or event key.
#
#   scripts/op-three-parties.sh A   preview 25% (operator + policy), acceptance 75% (operator + policy)
#   scripts/op-three-parties.sh C   the client pays 10,000 zat too much: the deposit is not recorded as
#                                   funding; the policy co-signer rejects it and arbiter + policy
#                                   return all of it to the client (stage return_deposit)
#   scripts/op-three-parties.sh D   as A, paid out at a price 10% above funding; the first preview payout
#                                   expires unsigned, is abandoned (stage_abandoned) and redone as stage 2
#   scripts/op-three-parties.sh B   preview 25% (operator + policy), then the operator (the seller)
#                                   goes silent: the arbiter records the client's dispute, decides a
#                                   refund, and arbiter + policy sign the refund of the unpaid 75%
#
# Needs: ZESCROW_NETWORK=test, the funded testnet buyer wallet (.testnet-buyer, plays the client),
# the seller and reserve testnet wallets in .state-testnet (their addresses go into the order config).
set -euo pipefail
KIND=${1:?A, B, C or D}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
export ZESCROW_NETWORK=test
ZF=$ROOT/crates/zescrow-frost/target/release/zescrow-frost
DT=${ZCASH_DEVTOOL:-$ROOT/../predge-zcash-escrow-deps/zcash-devtool-nu8/target/release/zcash-devtool}
ORDER=${ORDER_ID:-OP3$KIND-$(date +%s)}
RUN=${RUN_DIR:-$ROOT/.state-testnet/op3/$ORDER}
PRICE=${PRICE_USD:-4000}
# Path D pays out at a price 10% above the funding price (ZEC rose; the surplus goes to the reserve).
PAYPRICE=${PAYPRICE_USD:-$([ "$KIND" = D ] && echo 4400 || echo "$PRICE")}
OP=$RUN/operator; PO=$RUN/policy; AR=$RUN/arbiter; OD=$PO/order
mkdir -p "$OP" "$PO" "$AR"

z() { (cd "$ROOT/app" && npx tsx src/cli.ts "$@"); }
send() { local to=$1; shift; cp "$@" "$to/"; echo "  [chat] -> $(basename "$to"): $(for f in "$@"; do basename "$f"; done | tr '\n' ' ')"; }
step() { echo; echo "== $*"; }
# Each signer looks up its own ZEC/USD price; here they differ from Predge's quote by a few tenths of a percent.
ref() { awk -v p="$PRICE" -v f="$1" 'BEGIN { printf "%.2f", p * f }'; }
refpay() { awk -v p="$PAYPRICE" -v f="$1" 'BEGIN { printf "%.2f", p * f }'; }
OPPRICE=$(refpay 1.003); ARPRICE=$(refpay 0.997)
refof() { case $1 in operator) echo "$OPPRICE";; arbiter) echo "$ARPRICE";; *) echo "$PAYPRICE";; esac; }
# Each signer's own view-only wallet of the escrow (chain tip from lightwalletd, on-chain checks).
viewof() { case $1 in operator) echo "$OP/view";; arbiter) echo "$AR/view";; *) echo "$OD/wallet";; esac; }
addr() { "$DT" wallet -w "$1" list-addresses --receiver orchard | grep -o 'Receiver(orchard): [^ ]*' | head -1 | awk '{print $2}'; }

# One payout. $1 stage kind, $2 the second signer (operator or arbiter) and its directory.
payout() {
  local kind=$1 who=$2 wd=$3
  step "stage $kind: policy issues and builds; $who checks and commits just in time; policy packages and signs; $who signs"
  z order stage --dir "$OD" --key "$PO/policy-ed25519.pem" --stage "$kind" --quote-key "$PO/quote-ed25519.pem" --price-usd "$PAYPRICE"
  local sf; sf=$(ls -t "$OD"/stage-*-"$kind".json | head -1)
  local n; n=$(jq -r .instruction.seq "$sf")
  z order build --dir "$OD" --stage "$sf"
  local pczt=$OD/stage-$n.proven.pczt
  send "$wd" "$OD/order.json" "$sf" "$pczt"
  local wsf=$wd/$(basename "$sf") wpczt=$wd/$(basename "$pczt")
  local wref; wref=$(refof "$who")
  local wargs=(--key "$wd/$who.key.json" --dir "$wd" --order "$wd/order.json" --stage "$wsf" --pczt "$wpczt" --event-key "$wd/$who-ed25519.pem" --wallet "$(viewof "$who")" --reference-price-usd "$wref")
  z order show --order "$wd/order.json" --group "$wd/group.json" --wallet "$(viewof "$who")" >/dev/null
  z order commit "${wargs[@]}"
  send "$PO" "$wd"/$who-s$n-*.commit.json
  local pargs=(--key "$PO/policy.key.json" --dir "$PO" --order "$OD/order.json" --stage "$sf" --pczt "$pczt" --event-key "$PO/policy-ed25519.pem" --wallet "$OD/wallet" --reference-price-usd "$PAYPRICE")
  z order commit "${pargs[@]}"
  z order package --dir "$OD" --stage "$sf" --pczt "$pczt" --commits "$PO"/$who-s$n-*.commit.json "$PO"/policy-s$n-*.commit.json
  z order sign "${pargs[@]}" --packages "$OD/package-$n-0.json" --coordinator
  send "$wd" "$OD/package-$n-0.json"
  z order sign "${wargs[@]}" --packages "$wd/package-$n-0.json" --max-stage-zat 6000000
  echo "  try: $who signs the same stage a second time"
  if z order sign "${wargs[@]}" --packages "$wd/package-$n-0.json" 2>&1 | tail -1; then :; fi
  send "$PO" "$wd/$who-$n-0.sigshare.json"
  z order finish --dir "$OD" --stage "$sf" --pczt "$pczt" --shares "$PO/policy-$n-0.sigshare.json" "$PO/$who-$n-0.sigshare.json"
  send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
}

# FROM=acceptance resumes a path-A run (RUN_DIR, ORDER_ID) at the acceptance payout.
if [ "${FROM:-}" = acceptance ]; then
  payout acceptance_payout operator "$OP"
  step "summary"
  z order show --order "$OD/order.json" --wallet "$OD/wallet"
  echo "run directory: $RUN"
  exit 0
fi

# FROM=payouts resumes an existing run (RUN_DIR, ORDER_ID) after the preview event was recorded;
# FROM=dispute resumes a path-B run after the preview payout.
if [ "${FROM:-}" != payouts ] && [ "${FROM:-}" != dispute ]; then
step "$ORDER: event keys (each party on its own machine; only the public keys travel)"
OPK=$(z order event-key --out "$OP/operator-ed25519.pem")
ARK=$(z order event-key --out "$AR/arbiter-ed25519.pem")
z order event-key --out "$PO/policy-ed25519.pem" >/dev/null
z order event-key --out "$PO/quote-ed25519.pem" >/dev/null
echo "  operator $OPK, arbiter $ARK"

step "DKG: every party creates its own share; round-2 files are encrypted to their addressee"
POK=$(z order show-key --key "$PO/policy-ed25519.pem")
for p in operator policy arbiter; do
  d=$RUN/$p
  "$ZF" dkg-start --order "$ORDER" --party $p --state "$d/dkg-state.json" --out "$d/$p.dkg1.json" --event-key "$d/$p-ed25519.pem"
done
send "$OP" "$PO/policy.dkg1.json" "$AR/arbiter.dkg1.json"
send "$PO" "$OP/operator.dkg1.json" "$AR/arbiter.dkg1.json"
send "$AR" "$OP/operator.dkg1.json" "$PO/policy.dkg1.json"
"$ZF" dkg-round2 --state "$OP/dkg-state.json" --round1 "$OP/policy.dkg1.json" "$OP/arbiter.dkg1.json" --expect-key operator=$OPK policy=$POK arbiter=$ARK --out-dir "$OP/out"
"$ZF" dkg-round2 --state "$PO/dkg-state.json" --round1 "$PO/operator.dkg1.json" "$PO/arbiter.dkg1.json" --expect-key operator=$OPK policy=$POK arbiter=$ARK --out-dir "$PO/out"
"$ZF" dkg-round2 --state "$AR/dkg-state.json" --round1 "$AR/operator.dkg1.json" "$AR/policy.dkg1.json" --expect-key operator=$OPK policy=$POK arbiter=$ARK --out-dir "$AR/out"
send "$OP" "$PO/out/policy-to-operator.dkg2.json" "$AR/out/arbiter-to-operator.dkg2.json"
send "$PO" "$OP/out/operator-to-policy.dkg2.json" "$AR/out/arbiter-to-policy.dkg2.json"
send "$AR" "$OP/out/operator-to-arbiter.dkg2.json" "$PO/out/policy-to-arbiter.dkg2.json"
for p in operator policy arbiter; do
  d=$RUN/$p
  others=$(ls "$d"/*-to-$p.dkg2.json)
  # shellcheck disable=SC2086
  "$ZF" dkg-finish --state "$d/dkg-state.json" --round2 $others --key-out "$d/$p.key.json" --group-out "$d/group.json" | tee "$d/dkg-result.json"
done
for p in operator arbiter; do
  if [ "$(jq -r '.group_ak + .transcript' "$RUN/$p/dkg-result.json")" != "$(jq -r '.group_ak + .transcript' "$PO/dkg-result.json")" ]; then
    echo "DKG transcripts differ: stop"; exit 1
  fi
done
echo "  all three parties report the same group key and transcript"

step "policy: create the order from the agreed config (addresses from the config, not from Predge's wallets)"
SELLER=${SELLER_ADDRESS:-$(addr "$ROOT/.state-testnet/parties/seller/wallet")}
CLIENT=${CLIENT_REFUND_ADDRESS:-$(addr "$ROOT/.testnet-buyer")}
RESERVE=${RESERVE_ADDRESS:-$(addr "$ROOT/.state-testnet/parties/reserve/wallet")}
jq -n --arg id "$ORDER" --arg s "$SELLER" --arg c "$CLIENT" --arg r "$RESERVE" --arg o "$OPK" --arg a "$ARK" \
  '{order_id:$id, amount_usd_cents:20000, seller_address:$s, buyer_refund_address:$c, reserve_address:$r, operator_pubkey:$o, arbiter_pubkey:$a, quote_max_age_s:1800}' > "$PO/order-config.json"
z order create --dir "$OD" --config "$PO/order-config.json" --group "$PO/group.json" --policy-key "$PO/policy-ed25519.pem" --quote-key "$PO/quote-ed25519.pem"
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

step "policy: payment request; the client pays (testnet buyer wallet)"
z order funding --dir "$OD" --quote-key "$PO/quote-ed25519.pem" --price-usd "$PRICE"
ZAT=$(jq -r .zat "$OD/funding-request.json"); ESCROW=$(jq -r .address "$OD/funding-request.json")
MEMO=$(jq -r .memo "$OD/funding-request.json")
PAY=$ZAT; [ "$KIND" = C ] && PAY=$((ZAT + 10000))
"$DT" wallet -w "$ROOT/.testnet-buyer" sync -s zecrocks >/dev/null
"$DT" wallet -w "$ROOT/.testnet-buyer" send -i "$ROOT/.testnet-buyer/identity.age" --address "$ESCROW" --value "$PAY" --memo "$MEMO" -s zecrocks | tail -1
if [ "$KIND" = C ]; then
  if z order wait-funding --dir "$OD" --policy-key "$PO/policy-ed25519.pem" 2>&1 | tail -1; then :; fi
  z order reject-deposit --dir "$OD" --key "$PO/policy-ed25519.pem" --reason over
  send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
  payout return_deposit arbiter "$AR"
  step "summary"
  z order show --order "$OD/order.json" --wallet "$OD/wallet"
  echo "run directory: $RUN"
  exit 0
fi
z order wait-funding --dir "$OD" --policy-key "$PO/policy-ed25519.pem"
send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
step "each signer acknowledges the funding: the funding quote against its own price now, the deposit against its own wallet"
z order ack-funding --order "$OP/order.json" --key "$OP/operator.key.json" --reference-price-usd "$(ref 1.003)" --wallet "$OP/view"
z order ack-funding --order "$AR/order.json" --key "$AR/arbiter.key.json" --reference-price-usd "$(ref 0.997)" --wallet "$AR/view"
z order ack-funding --order "$OD/order.json" --key "$PO/policy.key.json" --dir "$PO" --reference-price-usd "$PRICE" --wallet "$OD/wallet"

step "operator: preview delivered (signed on the operator's machine)"
z order event --order "$OP/order.json" --group "$OP/group.json" --key "$OP/operator-ed25519.pem" --as operator --type preview_delivered \
  --evidence-text "preview link for $ORDER sent to the client (testnet run)" --note "seller sent the client a working preview link"
send "$PO" "$OP"/event-*-preview_delivered.json
z order add --dir "$OD" --events "$PO"/event-*-preview_delivered.json
fi
if [ "$KIND" = D ]; then
  step "rehearsal: the first preview payout is built but never signed; it expires, is abandoned and redone as the next stage"
  z order stage --dir "$OD" --key "$PO/policy-ed25519.pem" --stage preview_payout --quote-key "$PO/quote-ed25519.pem" --price-usd "$PAYPRICE"
  z order build --dir "$OD" --stage "$OD/stage-1-preview_payout.json"
  until z order abandon-stage --dir "$OD" --key "$PO/policy-ed25519.pem" --stage "$OD/stage-1-preview_payout.json" --pczt "$OD/stage-1.proven.pczt" 2>&1 | tail -1 | tee /dev/stderr | grep -q "abandoned"; do sleep 120; done
  send "$OP" "$OD/order.json"; send "$AR" "$OD/order.json"
  z order show --order "$OP/order.json" --group "$OP/group.json" --wallet "$OP/view" | grep -E "event|stage|on chain"
fi
[ "${FROM:-}" = dispute ] || payout preview_payout operator "$OP"

if [ "$KIND" = A ] || [ "$KIND" = D ]; then
  step "operator: client accepted (signed on the operator's machine)"
  z order event --order "$OP/order.json" --group "$OP/group.json" --key "$OP/operator-ed25519.pem" --as operator --type accepted \
    --evidence-text "client confirms in writing that the final work for $ORDER matches the spec (testnet run)" --note "client confirmed in writing"
  send "$PO" "$OP"/event-*-accepted.json
  z order add --dir "$OD" --events "$PO"/event-*-accepted.json
  payout acceptance_payout operator "$OP"
else
  step "the operator (the seller) does not act; the arbiter records the client's dispute and decides it"
  z order event --order "$AR/order.json" --group "$AR/group.json" --key "$AR/arbiter-ed25519.pem" --as arbiter --type dispute_opened --by buyer \
    --reason "client: final work does not match the spec (testnet run)"
  send "$PO" "$AR"/event-*-dispute_opened.json
  z order add --dir "$OD" --events "$PO"/event-*-dispute_opened.json
  send "$AR" "$OD/order.json"
  z order event --order "$AR/order.json" --group "$AR/group.json" --key "$AR/arbiter-ed25519.pem" --as arbiter --type dispute_resolved --decision refund_buyer \
    --reason "client's written complaint: final work does not match the spec" --reason "no acceptance on record"
  send "$PO" "$AR"/event-*-dispute_resolved.json
  z order add --dir "$OD" --events "$PO"/event-*-dispute_resolved.json
  echo "  try: policy issues the acceptance payout to the seller anyway"
  z order stage --dir "$OD" --key "$PO/policy-ed25519.pem" --stage acceptance_payout --quote-key "$PO/quote-ed25519.pem" --price-usd "$PAYPRICE" 2>&1 | tail -1 || true
  payout refund arbiter "$AR"
fi

step "summary"
z order show --order "$OD/order.json" --wallet "$OD/wallet"
echo "run directory: $RUN"
