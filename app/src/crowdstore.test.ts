import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { canonical, loadArbiterKey, sha256, signCanonical, verifyCanonical } from "./verdict.ts";
import { localQuoteSigner, zatForFiat } from "./pricelock.ts";
import {
  CS_NETWORK_FEE_BUDGET_ZAT, CS_SCHEMA, RULES_VERSION, applyCsEvent, applyCsStage, auditOrder, checkCsStage, csFundingZat, decideDispute,
  disputeInputs, newCsOrder, planCsStage, signCsEvent, signCsStage, type CsEvent, type CsStageKind, type CsState, type CsTerms,
  type Issuer, type SignedCsStage,
} from "./crowdstore.ts";

const dir = mkdtempSync(join(tmpdir(), "cs-"));
const psp = loadArbiterKey(join(dir, "psp.pem"));
const rules = loadArbiterKey(join(dir, "rules.pem"));
const rep = loadArbiterKey(join(dir, "rep.pem"));
const aud = loadArbiterKey(join(dir, "aud.pem"));
const q = localQuoteSigner(join(dir, "q.pem"));
const H = "b".repeat(64);
const TX = "c".repeat(64);
const P0 = 400_000_000; // $400.00 / ZEC at funding

const terms = (): CsTerms => ({
  schema: CS_SCHEMA, order_id: "CS-test", amount_usd_cents: 2_000, split: { seller_bps: 9_500, reward_bps: 400, fee_bps: 100 },
  fee_address: "u-fee", ops_address: "u-ops", exchange: { name: "test exchange", deposit_address: "u-exchange", simulated: true },
  escrow_address: "u-escrow", escrow_ufvk: "uview", group_ak: "ak",
  key_holders: { psp: "CrowdStore PSP", rules: "CrowdStore rules engine", recovery: "CrowdStore recovery (offline)" },
  psp_pubkey: psp.pubHex, rules_pubkey: rules.pubHex, reputation_pubkey: rep.pubHex, auditor_pubkey: aud.pubHex, quote_pubkey: q.pubHex,
  quote_max_age_s: 900, price_tolerance_bps: 100, conversion_tolerance_bps: 100,
  dispute_rules: { version: RULES_VERSION, min_seller_score_release: 70, min_buyer_score_refund: 60 },
  network_fee_budget_zat: CS_NETWORK_FEE_BUDGET_ZAT,
});

const keyOf: Record<Issuer, typeof psp> = { psp, rules, reputation: rep };
const ev = (s: CsState, e: CsEvent, who: Issuer = "psp") => applyCsEvent(s, signCsEvent(s, e, who, keyOf[who]));
const stage = (s: CsState, kind: CsStageKind) => {
  const ss = signCsStage(planCsStage(s, { stage: kind }), psp);
  checkCsStage(s, ss);
  return { ss, next: applyCsStage(s, ss) };
};

/** funded -> convert stage -> conversion record -> addresses bound. */
function converted(): CsState {
  let s = newCsOrder(terms());
  const quote = q.quote(P0);
  s = ev(s, { type: "funded", funded_zat: csFundingZat(s.terms, quote), quote, paid_at: new Date().toISOString() });
  assert.equal(s.principal_zat, 5_000_000);
  const c = stage(s, "convert_to_fiat");
  assert.deepEqual(c.ss.instruction.payments.map((p) => [p.party, p.to, p.zat]), [["exchange", "u-exchange", 5_000_000]]);
  assert.equal(c.ss.instruction.change?.zat, CS_NETWORK_FEE_BUDGET_ZAT - 10_000);
  s = c.next;
  assert.equal(s.money, "at_exchange");
  s = ev(s, { type: "converted_to_fiat", zat_sold: 5_000_000, usd_cents_executed: 1_996, quote: q.quote(399_500_000), exchange_ref: "SELL-1" });
  assert.equal(s.money, "fiat_held");
  assert.equal(s.fiat_held_cents, 2_000);
  s = ev(s, { type: "address_bound", party: "seller", address: "u-seller", source: "seller account" });
  s = ev(s, { type: "address_bound", party: "buyer", address: "u-buyer", source: "buyer account" });
  return s;
}
const ret = (s: CsState, shares: ("seller" | "reward" | "fee")[], price: number, zat?: number) => {
  const usd = shares.reduce((a, k) => a + s.fiat_cents[k], 0);
  return ev(s, { type: "zec_returned", shares, usd_cents: usd, zat: zat ?? zatForFiat(usd, price), quote: q.quote(price), exchange_ref: "BUY-1", txid: TX });
};

test("normal order: convert to fiat, back at a higher price, one payout of seller + reward + fee", () => {
  let s = converted();
  assert.throws(() => planCsStage(s, { stage: "payout" }), /no ZEC has come back/);
  s = ev(s, { type: "delivered", proof: "verified", evidence_sha256: H });
  assert.throws(() => ret(s, ["reward"], 420_000_000), /reward share is locked/);
  assert.throws(() => ret(s, ["fee"], 420_000_000), /fee is collected only with or after the seller/);
  s = ev(s, { type: "review", sentiment: "positive" });
  // The exchange returns less than the obligation at the quote: refused.
  assert.throws(() => ret(s, ["seller", "reward", "fee"], 420_000_000, 4_600_000), /tolerance/);
  s = ret(s, ["seller", "reward", "fee"], 420_000_000);
  assert.equal(s.pending_return?.zat, 4_761_904);
  assert.equal(s.fiat_held_cents, 0);
  const p = stage(s, "payout");
  assert.deepEqual(p.ss.instruction.payments.map((x) => [x.party, x.zat]),
    [["seller", 4_523_808], ["buyer", 190_476], ["crowdstore_fee", 47_620], ["crowdstore_ops", 5_000]]);
  assert.equal(p.ss.instruction.network_fee_zat, 25_000);
  assert.equal(p.next.status, "closed");
  assert.equal(p.next.escrow_zat, 0);
  assert.throws(() => checkCsStage(p.next, p.ss), /replay|closed/);
});

test("the PSP cannot send the deposit anywhere but the declared exchange, nor change a payout address", () => {
  let s = newCsOrder(terms());
  const quote = q.quote(P0);
  s = ev(s, { type: "funded", funded_zat: csFundingZat(s.terms, quote), quote, paid_at: new Date().toISOString() });
  const ins = planCsStage(s, { stage: "convert_to_fiat" });
  const bad: SignedCsStage = signCsStage({ ...ins, payments: [{ ...ins.payments[0], to: "u-psp-own" }] }, psp);
  assert.throws(() => checkCsStage(s, bad), /does not match/);
  // An instruction not signed by the PSP key (here: by the rules key) is refused.
  assert.throws(() => checkCsStage(s, { instruction: ins, signature: signCanonical(ins, rules) }), /not the PSP's/);
  // A bound address can only be the party's: not the exchange, fee, ops or escrow address.
  let c = converted();
  assert.throws(() => ev(c, { type: "address_bound", party: "seller", address: "u-ops", source: "x" }), /party's own address/);
  c = ev(c, { type: "delivered", proof: "verified", evidence_sha256: H });
  c = ret(c, ["seller"], P0);
  const pay = planCsStage(c, { stage: "payout" });
  assert.throws(() => checkCsStage(c, signCsStage({ ...pay, payments: [{ ...pay.payments[0], to: "u-other" }] }, psp)), /does not match/);
});

test("dispute decided by rules over reputation: refund at a lower price returns the full fiat value, fee included", () => {
  let s = converted();
  s = ev(s, { type: "delivered", proof: "seller_claim", evidence_sha256: H });
  s = ev(s, { type: "review", sentiment: "negative" });
  assert.equal(s.shares.seller, "frozen");
  assert.equal(s.shares.reward, "payable");
  s = ev(s, { type: "dispute_opened", by: "buyer", reason: "item not as described" });
  assert.throws(() => ret(s, ["reward"], P0), /dispute open/);
  assert.throws(() => ev(s, { type: "reputation_snapshot", buyer_score: 88, seller_score: 41, source_sha256: H }, "psp"), /reputation key/);
  assert.throws(() => ev(s, { type: "dispute_decided", outcome: "refund_buyer", rule: "x", inputs_sha256: H }, "rules"), /no reputation snapshot/);
  s = ev(s, { type: "reputation_snapshot", buyer_score: 88, seller_score: 41, source_sha256: H }, "reputation");
  const inputs = disputeInputs(s);
  const d = decideDispute(inputs);
  assert.equal(d.outcome, "refund_buyer");
  assert.match(d.rule, /^R4/);
  const h = sha256(canonical(inputs));
  // The rules key signing an outcome the rules do not give is refused; so is the PSP signing a decision.
  assert.throws(() => ev(s, { type: "dispute_decided", outcome: "release_seller", rule: d.rule, inputs_sha256: h }, "rules"), /rules give refund_buyer/);
  assert.throws(() => ev(s, { type: "dispute_decided", ...d, inputs_sha256: h }, "psp"), /rules key/);
  s = ev(s, { type: "dispute_decided", ...d, inputs_sha256: h }, "rules");
  assert.throws(() => planCsStage(s, { stage: "payout" }), /no ZEC has come back/);
  assert.throws(() => ret(s, ["seller", "reward"], 380_000_000), /every unpaid share/);
  s = ret(s, ["seller", "reward", "fee"], 380_000_000);
  assert.throws(() => planCsStage(s, { stage: "payout" }), /only the refund stage/);
  const r = stage(s, "refund");
  // ZEC fell 5%: the buyer gets $20.00 worth, 5,263,157 zat, more than the 5,000,000 deposited.
  assert.deepEqual(r.ss.instruction.payments.map((x) => [x.party, x.zat]), [["buyer", 5_263_157], ["crowdstore_ops", 15_000]]);
  assert.equal(r.next.status, "closed");
  assert.deepEqual(r.next.shares, { seller: "refunded", reward: "refunded", fee: "refunded" });
});

test("hold, then a positive updated review releases the seller; no rule = no payout", () => {
  let s = converted();
  s = ev(s, { type: "delivered", proof: "seller_claim", evidence_sha256: H });
  s = ev(s, { type: "dispute_opened", by: "buyer", reason: "late" });
  s = ev(s, { type: "reputation_snapshot", buyer_score: 30, seller_score: 50, source_sha256: H }, "reputation");
  const d = decideDispute(disputeInputs(s));
  assert.equal(d.outcome, "hold");
  s = ev(s, { type: "dispute_decided", ...d, inputs_sha256: sha256(canonical(disputeInputs(s))) }, "rules");
  assert.equal(s.shares.seller, "frozen");
  assert.throws(() => ret(s, ["seller"], P0), /seller share is frozen/);
  s = ev(s, { type: "review", sentiment: "negative" });
  s = ev(s, { type: "review_updated", sentiment: "positive" });
  assert.equal(s.shares.seller, "payable");
  s = ret(s, ["seller"], P0);
  const p = stage(s, "payout");
  assert.equal(p.next.shares.seller, "paid");
  assert.ok(p.next.escrow_zat > 0);
});

test("rules table", () => {
  const r = terms().dispute_rules;
  const o = (delivery: "none" | "seller_claim" | "verified", b: number, sl: number) => decideDispute({ rules: r, delivery, buyer_score: b, seller_score: sl }).outcome;
  assert.equal(o("none", 0, 100), "refund_buyer");
  assert.equal(o("verified", 100, 70), "release_seller");
  assert.equal(o("verified", 100, 69), "hold");
  assert.equal(o("seller_claim", 60, 59), "refund_buyer");
  assert.equal(o("seller_claim", 59, 70), "release_seller");
  assert.equal(o("seller_claim", 80, 80), "release_seller");
  assert.equal(o("seller_claim", 59, 20), "hold");
});

test("conversion record must match what the exchange received and the quote", () => {
  let s = newCsOrder(terms());
  const quote = q.quote(P0);
  s = ev(s, { type: "funded", funded_zat: csFundingZat(s.terms, quote), quote, paid_at: new Date().toISOString() });
  assert.throws(() => ev(s, { type: "converted_to_fiat", zat_sold: 5_000_000, usd_cents_executed: 2_000, quote, exchange_ref: "S" }), /no conversion stage/);
  s = stage(s, "convert_to_fiat").next;
  assert.throws(() => ev(s, { type: "converted_to_fiat", zat_sold: 4_000_000, usd_cents_executed: 1_600, quote, exchange_ref: "S" }), /exchange received/);
  assert.throws(() => ev(s, { type: "converted_to_fiat", zat_sold: 5_000_000, usd_cents_executed: 1_900, quote, exchange_ref: "S" }), /bps from the quote/);
  assert.throws(() => planCsStage(s, { stage: "convert_to_fiat" }), /already gone/);
});

test("audit receipt: replays the log, signs it, and flags a txid the escrow's viewing key does not show", () => {
  let s = newCsOrder(terms());
  const t = s.terms;
  const events = [] as ReturnType<typeof signCsEvent>[];
  const stages = [] as { after_event: number; stage: SignedCsStage; txid?: string }[];
  const e = (x: CsEvent, who: Issuer = "psp") => { const se = signCsEvent(s, x, who, keyOf[who]); s = applyCsEvent(s, se); events.push(se); };
  const st = (k: CsStageKind, txid: string) => { const ss = signCsStage(planCsStage(s, { stage: k }), psp); checkCsStage(s, ss); stages.push({ after_event: s.event_seq, stage: ss, txid }); s = applyCsStage(s, ss); };
  const quote = q.quote(P0);
  e({ type: "funded", funded_zat: csFundingZat(t, quote), quote, paid_at: new Date().toISOString() });
  st("convert_to_fiat", "1".repeat(64));
  e({ type: "converted_to_fiat", zat_sold: 5_000_000, usd_cents_executed: 2_000, quote: q.quote(P0), exchange_ref: "S" });
  e({ type: "address_bound", party: "seller", address: "u-seller", source: "acct" });
  e({ type: "address_bound", party: "buyer", address: "u-buyer", source: "acct" });
  e({ type: "delivered", proof: "verified", evidence_sha256: H });
  e({ type: "review", sentiment: "positive" });
  e({ type: "zec_returned", shares: ["seller", "reward", "fee"], usd_cents: 2_000, zat: 5_000_000, quote: q.quote(P0), exchange_ref: "B", txid: "2".repeat(64) });
  st("payout", "3".repeat(64));
  const ok = auditOrder(t, events, stages, aud, new Set(["1".repeat(64), "2".repeat(64), "3".repeat(64)]));
  assert.deepEqual(ok.receipt.findings, []);
  assert.equal(ok.receipt.status, "closed");
  assert.deepEqual(ok.receipt.settled_usd_cents, { seller: 1_900, reward: 80, fee: 20 });
  assert.ok(verifyCanonical(ok.receipt, ok.signature, aud.pubHex));
  const miss = auditOrder(t, events, stages, aud, new Set(["1".repeat(64)]));
  assert.equal(miss.receipt.findings.length, 2);
  // A tampered log does not replay.
  const bad = structuredClone(events);
  (bad[6].envelope.event as { sentiment: string }).sentiment = "negative";
  assert.throws(() => auditOrder(t, bad, stages, aud), /signature/);
});
