import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadArbiterKey } from "./verdict.ts";
import { localQuoteSigner } from "./pricelock.ts";
import {
  ORDER_NETWORK_FEE_BUDGET_ZAT, ORDER_SCHEMA, applyOrderEvent, applyOrderStage, checkOrderStage, newOrder, orderFundingZat, planOrderStage,
  signOrderEvent, signOrderStage, type OrderState, type OrderTerms,
} from "./milestones.ts";

const dir = mkdtempSync(join(tmpdir(), "ms-"));
const op = loadArbiterKey(join(dir, "op.pem"));
const arb = loadArbiterKey(join(dir, "arb.pem"));
const q = localQuoteSigner(join(dir, "q.pem"));
const H = "a".repeat(64);

const terms = (): OrderTerms => ({
  schema: ORDER_SCHEMA, order_id: "OP-test", amount_usd_cents: 20_000, split: { preview: 2_500, acceptance: 7_500 },
  definitions: { preview: "working preview link sent to the client", acceptance: "client confirms in writing" },
  seller_address: "u-seller", buyer_refund_address: "u-buyer", reserve_address: "u-reserve", escrow_address: "u-escrow",
  escrow_ufvk: "uview", group_ak: "ak", operator_pubkey: op.pubHex, arbiter_pubkey: arb.pubHex, quote_pubkey: q.pubHex,
  quote_max_age_s: 900, price_tolerance_bps: 100, network_fee_budget_zat: ORDER_NETWORK_FEE_BUDGET_ZAT,
});

function funded(): OrderState {
  let s = newOrder(terms());
  const quote = q.quote(4_000_000_000);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "funded", funded_zat: orderFundingZat(s.terms, quote), quote, paid_at: new Date().toISOString() }, "operator", op));
  return s;
}
const ev = (s: OrderState, e: Parameters<typeof signOrderEvent>[1], who: "operator" | "arbiter" = "operator") =>
  applyOrderEvent(s, signOrderEvent(s, e, who, who === "operator" ? op : arb));
const stage = (s: OrderState, kind: "preview_payout" | "acceptance_payout" | "refund") => {
  const ss = signOrderStage(planOrderStage(s, { stage: kind, quote: q.quote(4_000_000_000) }), op);
  checkOrderStage(s, ss);
  return { ss, next: applyOrderStage(s, ss) };
};

test("path A: 25% on preview, 75% on acceptance, escrow empty", () => {
  let s = funded();
  assert.equal(s.escrow_zat, 5_000_000 + 30_000);
  assert.throws(() => planOrderStage(s, { stage: "preview_payout", quote: q.quote(4_000_000_000) }), /locked/);
  s = ev(s, { type: "preview_delivered", evidence_sha256: H, note: "preview" });
  assert.throws(() => planOrderStage(s, { stage: "acceptance_payout", quote: q.quote(4_000_000_000) }), /locked/);
  const p = stage(s, "preview_payout");
  assert.deepEqual(p.ss.instruction.payments.map((x) => [x.party, x.zat]), [["seller", 1_250_000]]);
  assert.equal(p.ss.instruction.change?.zat, 5_030_000 - 1_250_000 - 10_000);
  assert.throws(() => checkOrderStage(p.next, p.ss), /replay/);
  s = ev(p.next, { type: "accepted", evidence_sha256: H, note: "ok" });
  const f = stage(s, "acceptance_payout");
  assert.deepEqual(f.ss.instruction.payments.map((x) => [x.party, x.zat]), [["seller", 3_750_000], ["reserve", 5_000]]);
  assert.equal(f.next.status, "closed");
});

test("path B: preview paid, dispute, arbiter refund, unpaid 75% to the client", () => {
  let s = funded();
  s = ev(s, { type: "preview_delivered", evidence_sha256: H, note: "preview" });
  s = stage(s, "preview_payout").next;
  s = ev(s, { type: "dispute_opened", by: "buyer", reason: "final work does not match the spec" });
  assert.throws(() => planOrderStage(s, { stage: "acceptance_payout", quote: q.quote(4_000_000_000) }), /dispute open/);
  assert.throws(() => planOrderStage(s, { stage: "refund", quote: q.quote(4_000_000_000) }), /dispute open/);
  assert.throws(() => ev(s, { type: "dispute_resolved", decision: "refund_buyer", reasons: ["x"] }, "operator"), /must be issued|only the arbiter/);
  s = ev(s, { type: "dispute_resolved", decision: "refund_buyer", reasons: ["x"] }, "arbiter");
  assert.throws(() => planOrderStage(s, { stage: "acceptance_payout", quote: q.quote(4_000_000_000) }), /only the refund/);
  const r = stage(s, "refund");
  assert.deepEqual(r.ss.instruction.payments.map((x) => [x.party, x.zat]), [["buyer", 3_750_000], ["reserve", 5_000]]);
  assert.equal(r.next.shares.preview, "paid");
  assert.equal(r.next.shares.acceptance, "refunded");
  assert.equal(r.next.status, "closed");
});

test("a tampered instruction is refused", () => {
  let s = funded();
  s = ev(s, { type: "preview_delivered", evidence_sha256: H, note: "preview" });
  const ins = planOrderStage(s, { stage: "preview_payout", quote: q.quote(4_000_000_000) });
  ins.payments[0].to = "u-attacker";
  assert.throws(() => checkOrderStage(s, signOrderStage(ins, op)), /does not match/);
});

test("the order cap: $200 by default, a higher cap only when the caller sets it", () => {
  const t = { ...terms(), amount_usd_cents: 20_001 };
  assert.throws(() => newOrder(t), /above the order cap of 20000/);
  assert.equal(newOrder(t, { max_usd_cents: 50_000 }).terms.amount_usd_cents, 20_001);
  assert.throws(() => newOrder({ ...terms(), amount_usd_cents: 9_000 }, { max_usd_cents: 5_000 }), /above the order cap/);
});

test("refund without the operator: the arbiter records the dispute, the policy co-signer issues the refund", () => {
  const pol = loadArbiterKey(join(dir, "pol.pem"));
  const t = { ...terms(), policy_pubkey: pol.pubHex };
  let s = newOrder(t);
  const quote = q.quote(4_000_000_000);
  // The policy co-signer may record the deposit; the operator's events stay the operator's.
  s = applyOrderEvent(s, signOrderEvent(s, { type: "funded", funded_zat: orderFundingZat(t, quote), quote, paid_at: new Date().toISOString() }, "policy", pol));
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "preview_delivered", evidence_sha256: H, note: "x" }, "policy", pol)), /must be issued by the operator/);
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "accepted", evidence_sha256: H, note: "x" }, "arbiter", arb)), /must be issued by the operator/);
  s = ev(s, { type: "preview_delivered", evidence_sha256: H, note: "preview" });
  const p = signOrderStage(planOrderStage(s, { stage: "preview_payout", quote: q.quote(4_000_000_000), issuer: "policy" }), pol);
  checkOrderStage(s, p);
  s = applyOrderStage(s, p);
  // The operator is the seller and stays silent: the arbiter opens the client's dispute and decides it.
  s = ev(s, { type: "dispute_opened", by: "buyer", reason: "final work does not match the spec" }, "arbiter");
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "dispute_resolved", decision: "refund_buyer", reasons: ["x"] }, "policy", pol)), /must be issued by the arbiter/);
  s = ev(s, { type: "dispute_resolved", decision: "refund_buyer", reasons: ["client's complaint"] }, "arbiter");
  const r = signOrderStage(planOrderStage(s, { stage: "refund", quote: q.quote(4_000_000_000), issuer: "policy" }), pol);
  assert.equal(checkOrderStage(s, r).to, "u-buyer");
  const done = applyOrderStage(s, r);
  assert.equal(done.shares.acceptance, "refunded");
  assert.equal(done.status, "closed");
  // Without a policy key in the terms, the policy co-signer cannot issue anything.
  assert.throws(() => planOrderStage(funded(), { stage: "refund", quote: q.quote(4_000_000_000), issuer: "policy" }), /no policy key|refund/);
});

test("H3: escrow_verified must name exactly the terms' group key, transcript, address and UFVK, before funding", () => {
  const t = { ...terms(), dkg_transcript: "c".repeat(64) };
  let s = newOrder(t);
  const good = { type: "escrow_verified" as const, terms_sha256: s.terms_sha256, group_ak: t.group_ak, dkg_transcript: t.dkg_transcript, escrow_address: t.escrow_address, escrow_ufvk: t.escrow_ufvk };
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { ...good, escrow_address: "u-other" }, "operator", op)), /another group key, address or UFVK/);
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { ...good, dkg_transcript: "d".repeat(64) }, "operator", op)), /another DKG transcript/);
  s = applyOrderEvent(s, signOrderEvent(s, good, "operator", op));
  assert.deepEqual(s.escrow_verified_by, ["operator"]);
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, good, "operator", op)), /already verified/);
  // M1: funding needs both the operator's and the arbiter's signature over the terms.
  const quote = q.quote(4_000_000_000);
  const fund = { type: "funded" as const, funded_zat: orderFundingZat(t, quote), quote, paid_at: new Date().toISOString() };
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, fund, "operator", op)), /both signed escrow_verified/);
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { ...good, terms_sha256: "e".repeat(64) }, "arbiter", arb)), /other terms/);
  s = applyOrderEvent(s, signOrderEvent(s, good, "arbiter", arb));
  assert.equal(applyOrderEvent(s, signOrderEvent(s, fund, "operator", op)).status, "funded");
});

test("M2: an event names its terms hash and network; one signed for other terms or another network is refused", () => {
  const s = funded();
  const se = signOrderEvent(s, { type: "preview_delivered", evidence_sha256: H, note: "p" }, "operator", op);
  assert.equal(se.envelope.terms_sha256, s.terms_sha256);
  // Same order id, other terms (e.g. a second escrow for a re-run order): the operator's event does not carry over.
  const other = newOrder({ ...terms(), amount_usd_cents: 10_000 });
  const forOther = signOrderEvent(other, { type: "dispute_opened", by: "buyer", reason: "x" }, "operator", op);
  assert.throws(() => applyOrderEvent(s, { ...forOther, envelope: { ...forOther.envelope, seq: s.event_seq + 1 } }), /other terms|signature/);
  const tampered = signOrderEvent(s, { type: "preview_delivered", evidence_sha256: H, note: "p" }, "operator", op);
  tampered.envelope.network = "main";
  assert.throws(() => applyOrderEvent(s, tampered), /network main/);
});

test("M3: after acceptance, payable milestones cannot be disputed or refunded", () => {
  let s = funded();
  s = ev(s, { type: "preview_delivered", evidence_sha256: H, note: "p" });
  s = ev(s, { type: "accepted", evidence_sha256: H, note: "ok" });
  assert.equal(s.shares.acceptance, "payable");
  assert.throws(() => ev(s, { type: "dispute_opened", by: "buyer", reason: "changed my mind" }, "arbiter"), /no locked milestone/);
  assert.throws(() => ev(s, { type: "dispute_opened", by: "buyer", reason: "changed my mind" }), /no locked milestone/);
  // The preview payout is still payable to the seller.
  assert.equal(stage(s, "preview_payout").ss.instruction.payments[0].party, "seller");
});

test("M5: a rejected deposit goes back whole to the client with return_deposit, and nothing else runs", () => {
  const pol = loadArbiterKey(join(dir, "pol5.pem"));
  const t = { ...terms(), policy_pubkey: pol.pubHex };
  let s = newOrder(t);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "deposit_rejected", reason: "over", escrow_zat: 5_040_000, notes: 1 }, "policy", pol));
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "preview_delivered", evidence_sha256: H, note: "p" }, "operator", op)), /refunded|deposit|before/);
  assert.throws(() => planOrderStage(s, { stage: "preview_payout", quote: q.quote(4_000_000_000) }), /only return_deposit/);
  assert.throws(() => planOrderStage(s, { stage: "return_deposit", quote: q.quote(4_000_000_000), issuer: "policy" }), /takes no quote/);
  const r = signOrderStage(planOrderStage(s, { stage: "return_deposit", issuer: "policy" }), pol);
  assert.equal(r.instruction.quote, null);
  assert.deepEqual(r.instruction.payments.map((p) => [p.party, p.zat]), [["buyer", 5_030_000]]);
  assert.equal(checkOrderStage(s, r).to, "u-buyer");
  const done = applyOrderStage(s, r);
  assert.equal(done.status, "closed");
  // Two notes: one more action, a higher fee.
  let s2 = newOrder(t);
  s2 = applyOrderEvent(s2, signOrderEvent(s2, { type: "deposit_rejected", reason: "2 notes", escrow_zat: 100_000, notes: 3 }, "arbiter", arb));
  assert.equal(planOrderStage(s2, { stage: "return_deposit", issuer: "arbiter" }).network_fee_zat, 15_000);
  // Not after funding.
  assert.throws(() => applyOrderEvent(funded(), signOrderEvent(funded(), { type: "deposit_rejected", reason: "x", escrow_zat: 1, notes: 1 }, "arbiter", arb)), /instead of funding/);
});

test("N2: an expired stage is abandoned and redone under the next seq", () => {
  const pol = loadArbiterKey(join(dir, "pol-n2.pem"));
  const t = { ...terms(), policy_pubkey: pol.pubHex };
  let s = newOrder(t);
  const quote = q.quote(4_000_000_000);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "funded", funded_zat: orderFundingZat(t, quote), quote, paid_at: new Date().toISOString() }, "policy", pol));
  s = ev(s, { type: "preview_delivered", evidence_sha256: H, note: "p" });
  const first = planOrderStage(s, { stage: "preview_payout", quote: q.quote(4_000_000_000), issuer: "policy" });
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "stage_abandoned", stage_id: "OP-test/2-preview_payout", sighash: H, expiry_height: 10 }, "policy", pol)), /pending stage seq 1/);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "stage_abandoned", stage_id: first.stage_id, sighash: H, expiry_height: 10 }, "policy", pol));
  const again = planOrderStage(s, { stage: "preview_payout", quote: q.quote(4_000_000_000), issuer: "policy" });
  assert.equal(again.stage_id, "OP-test/2-preview_payout");
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "stage_abandoned", stage_id: "OP-test/2-preview_payout", sighash: H, expiry_height: 10 }, "operator", op)), /must be issued by the policy or the arbiter/);
});

test("H3: mainnet terms need the DKG transcript; funding needs both escrow_verified", () => {
  const main = { ...terms(), escrow_address: "u1mainnetescrow" };
  assert.throws(() => newOrder(main), /mainnet terms need the DKG transcript/);
  const t = { ...main, dkg_transcript: "f".repeat(64) };
  const s = newOrder(t);
  const quote = q.quote(4_000_000_000);
  assert.throws(() => applyOrderEvent(s, signOrderEvent(s, { type: "funded", funded_zat: orderFundingZat(t, quote), quote, paid_at: new Date().toISOString() }, "operator", op)), /both signed escrow_verified/);
});
