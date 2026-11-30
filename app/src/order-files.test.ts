import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadArbiterKey } from "./verdict.ts";
import { localQuoteSigner } from "./pricelock.ts";
import {
  ORDER_NETWORK_FEE_BUDGET_ZAT, ORDER_SCHEMA, applyOrderEvent, newOrder, orderFundingZat, planOrderStage, signOrderEvent, signOrderStage,
  type OrderTerms,
} from "./milestones.ts";
import { ORDER_FILE_SCHEMA, checkStageAmounts, claimNonces, claimStage, medianQuote, readLedger, type OrderFile } from "./order-files.ts";
import { existsSync, writeFileSync } from "node:fs";

const dir = mkdtempSync(join(tmpdir(), "of-"));
const op = loadArbiterKey(join(dir, "op.pem"));
const arb = loadArbiterKey(join(dir, "arb.pem"));
const qPath = join(dir, "q.pem");
const q = localQuoteSigner(qPath);
const H = "b".repeat(64);
const terms: OrderTerms = {
  schema: ORDER_SCHEMA, order_id: "OF-test", amount_usd_cents: 20_000, split: { preview: 2_500, acceptance: 7_500 },
  definitions: { preview: "p", acceptance: "a" }, seller_address: "u-seller", buyer_refund_address: "u-buyer", reserve_address: "u-reserve",
  escrow_address: "u-escrow", escrow_ufvk: "uview", group_ak: "ak", operator_pubkey: op.pubHex, arbiter_pubkey: arb.pubHex, quote_pubkey: q.pubHex,
  quote_max_age_s: 900, price_tolerance_bps: 100, network_fee_budget_zat: ORDER_NETWORK_FEE_BUDGET_ZAT,
};

function previewStage(priceMicros: number) {
  let s = newOrder(terms);
  const fq = q.quote(40_000_000);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "funded", funded_zat: orderFundingZat(terms, fq), quote: fq, paid_at: new Date().toISOString() }, "operator", op));
  s = applyOrderEvent(s, signOrderEvent(s, { type: "preview_delivered", evidence_sha256: H, note: "p" }, "operator", op));
  return signOrderStage(planOrderStage(s, { stage: "preview_payout", quote: q.quote(priceMicros) }), op);
}
const file: OrderFile = { schema: ORDER_FILE_SCHEMA, terms, events: [], stages: [] };

test("H2: a signer's own reference price bounds the payment; --max-stage-zat caps the stage", () => {
  // Funded at $40; the preview ($50) at a quote of $40 pays 125,000,000 zat... capped by the tranche.
  const ss = previewStage(40_000_000);
  checkStageAmounts(file, ss, { referenceMicros: 40_000_000 });
  // The signer sees ZEC at $80: the same payment is twice the dollar value.
  assert.throws(() => checkStageAmounts(file, ss, { referenceMicros: 80_000_000 }), /above \$50\.00 at this signer's price/);
  assert.throws(() => checkStageAmounts(file, ss, { maxStageZat: 1_000 }), /above this signer's cap/);
});

test("H2: median quotes from named exchanges", () => {
  const mq = medianQuote(qPath, ["kraken=41.0", "coinbase=40.0", "binance=42.5"]);
  assert.equal(mq.quote.price_micros, 41_000_000);
  assert.equal(mq.quote.sources.length, 3);
  assert.throws(() => medianQuote(qPath, ["kraken=41", "kraken=42", "x=40"]), /twice/);
  assert.throws(() => medianQuote(qPath, ["kraken"]), /exchange>=<usd>/);
});

test("M4: the ledger pins one sighash per stage; nonces are claimed once", () => {
  const key = join(dir, "operator.key.json");
  claimStage(key, "OF-test/1-preview_payout", "aa", 4_700_040);
  claimStage(key, "OF-test/1-preview_payout", "aa", 4_700_040); // another spend of the same transaction
  assert.throws(() => claimStage(key, "OF-test/1-preview_payout", "bb", 4_700_100), /already signed for sighash aa/);
  // Only after the first transaction has expired, and only by naming it.
  assert.throws(() => claimStage(key, "OF-test/1-preview_payout", "bb", 4_700_100, { expiredSighash: "aa", chainHeight: 4_700_040 }), /already signed/);
  claimStage(key, "OF-test/1-preview_payout", "bb", 4_700_100, { expiredSighash: "aa", chainHeight: 4_700_041 });
  assert.equal(readLedger(key)["OF-test/1-preview_payout"].sighash, "bb");
  const n = join(dir, "n1.json");
  writeFileSync(n, "{}");
  const inuse = claimNonces(n);
  assert.ok(existsSync(inuse) && !existsSync(n));
  assert.throws(() => claimNonces(n), /already used or are in use/);
});
