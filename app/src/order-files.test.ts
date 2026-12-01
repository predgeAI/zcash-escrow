import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { hostname, tmpdir } from "node:os";
import { join } from "node:path";
import { loadArbiterKey } from "./verdict.ts";
import { localQuoteSigner } from "./pricelock.ts";
import {
  ORDER_NETWORK_FEE_BUDGET_ZAT, ORDER_SCHEMA, applyOrderEvent, applyOrderStage, newOrder, orderFundingZat, planOrderStage, signOrderEvent, signOrderStage,
  type OrderTerms,
} from "./milestones.ts";
import { ORDER_FILE_SCHEMA, ledgerPath, withLedgerLock, checkExpiry, checkStageAmounts, classifyDeposit, parseReceivedNotes, claimNonces, claimStage, medianQuote, readLedger, type OrderFile } from "./order-files.ts";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";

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
  // A stage whose reserve output is larger than the fee budget plus the tolerance is refused.
  const fat = { ...ss, instruction: { ...ss.instruction, payments: [...ss.instruction.payments, { to: "u-reserve", party: "reserve" as const, zat: 2_000_000, purpose: "surplus" as const }] } };
  assert.throws(() => checkStageAmounts(file, fat, { referenceMicros: 40_000_000 }), /to the reserve, above this signer's cap/);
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
  assert.equal(readLedger(key)["OF-test/1-preview_payout"].sighash, "aa");
  const n = join(dir, "n1.json");
  writeFileSync(n, "{}");
  const inuse = claimNonces(n);
  assert.ok(existsSync(inuse) && !existsSync(n));
  assert.throws(() => claimNonces(n), /already used or are in use/);
});

const LIST_TX = `Transactions:
1d58d8be6cdcb174c26aba1f1435d17d40845e7f9acb9d8f0f729f3eedb53de7
     Mined: 4682748 (2026-11-30 23:03:51.0 +00:00:00)
    Amount:   0.05030000 TAZ
  Fee paid: Unknown
  Sent 0 notes, received 1 notes, 0 memos
  Output 0 (Ironwood)
    Value:   0.05030000 TAZ
    Received by account: 9c9a82af-4157-4c28-bf5a-fe69c9b76a75 (escrow-OP3A-079817)
    To: utest1twcq
8797a469fdf78f9bf886eb3042a53787d340086dd58df73cf2ed8a85abd46689
     Mined: 4682767 (2026-11-30 23:11:36.0 +00:00:00)
  Output 0 (Ironwood)
    Value:   0.03770000 TAZ (Change)
    Memo: Memo::Empty
  Output 1 (Ironwood)
    Value:   0.01250000 TAZ
    Sent from account: 9c9a82af (escrow-OP3A-079817)
    Memo: Memo::Text("zescrow stage 65e2")
`;

test("M5: the funding is one note of exactly the requested amount; anything else is rejected", () => {
  const notes = parseReceivedNotes(LIST_TX);
  assert.deepEqual(notes, [{ txid: "1d58d8be6cdcb174c26aba1f1435d17d40845e7f9acb9d8f0f729f3eedb53de7", zat: 5_030_000, memo: null }]);
  assert.equal(classifyDeposit(notes, 5_030_000, "m", false), null);
  assert.equal(classifyDeposit(notes, 5_030_000, "m", true), "late");
  assert.equal(classifyDeposit(notes, 5_000_000, "m", false), "over");
  assert.equal(classifyDeposit(notes, 6_000_000, "m", false), "under");
  assert.equal(classifyDeposit([...notes, { txid: "x", zat: 1, memo: null }], 5_030_000, "m", false), "2 notes");
  assert.equal(classifyDeposit([{ ...notes[0], memo: "other" }], 5_030_000, "m", false), "wrong memo");
  assert.equal(classifyDeposit([], 5_030_000, "m", false), "unfunded");
});

test("N1: the terms' event keys must be the keys that signed the DKG round-1 files", async () => {
  const { spawnSync } = await import("node:child_process");
  const { BIN } = await import("./tools.ts");
  const { newEventKey, checkTermsAgainstGroup } = await import("./order-files.ts");
  const d = mkdtempSync(join(tmpdir(), "n1-"));
  const parties = ["operator", "policy", "arbiter"];
  const pub: Record<string, string> = {};
  const zf = (args: string[]) => { const r = spawnSync(BIN.frost, args, { encoding: "utf8" }); if (r.status !== 0) throw new Error(r.stderr); return r.stdout; };
  for (const p of parties) {
    pub[p] = newEventKey(join(d, p, "ev.pem"));
    zf(["dkg-start", "--order", "N1", "--party", p, "--state", join(d, p, "st.json"), "--out", join(d, `${p}.dkg1.json`), "--event-key", join(d, p, "ev.pem")]);
  }
  const expect = parties.map((p) => `${p}=${pub[p]}`);
  for (const p of parties) zf(["dkg-round2", "--state", join(d, p, "st.json"), "--round1", ...parties.filter((x) => x !== p).map((x) => join(d, `${x}.dkg1.json`)), "--expect-key", ...expect, "--out-dir", join(d, "r2")]);
  for (const p of parties) zf(["dkg-finish", "--state", join(d, p, "st.json"), "--round2", ...parties.filter((x) => x !== p).map((x) => join(d, "r2", `${x}-to-${p}.dkg2.json`)), "--key-out", join(d, p, "key.json"), "--group-out", join(d, p, "group.json")]);
  const g = JSON.parse((await import("node:fs")).readFileSync(join(d, "operator", "group.json"), "utf8"));
  const ak = zf(["ak", "--group", join(d, "operator", "group.json")]).trim();
  const t = { ...terms, group_ak: ak, dkg_transcript: g.dkg_transcript, operator_pubkey: pub.operator, arbiter_pubkey: pub.arbiter, policy_pubkey: pub.policy };
  checkTermsAgainstGroup(t, join(d, "operator", "group.json"));
  // Predge puts another arbiter key into the terms: every signer's check refuses.
  assert.throws(() => checkTermsAgainstGroup({ ...t, arbiter_pubkey: op.pubHex }, join(d, "operator", "group.json")), /arbiter key .* is not the key that signed/);
  assert.throws(() => checkTermsAgainstGroup({ ...t, policy_pubkey: undefined }, join(d, "operator", "group.json")), /policy key/);
});

test("N2: a PCZT must expire, soon, and not yet, at the signer's own tip", () => {
  assert.throws(() => checkExpiry(0, 100), /no expiry height/);
  assert.throws(() => checkExpiry(100, 100), /expired/);
  assert.throws(() => checkExpiry(201, 100), /more than 100 blocks/);
  checkExpiry(140, 100);
});

test("M4: the ledger update runs under an exclusive lock", () => {
  const key = join(dir, "lock", "policy.key.json");
  mkdirSync(join(dir, "lock"), { recursive: true });
  // A lock held by a live process (this one) is respected...
  writeFileSync(`${ledgerPath(key)}.lock`, JSON.stringify({ pid: process.pid, host: hostname() }));
  assert.throws(() => claimStage(key, "OF-test/9-refund", "cc", 1), /the ledger is locked/);
  withLedgerLock(join(dir, "other.key.json"), () => assert.ok(existsSync(`${ledgerPath(join(dir, "other.key.json"))}.lock`)));
  assert.ok(!existsSync(`${ledgerPath(join(dir, "other.key.json"))}.lock`));
  // ...one left by a dead process on this host is broken safely; one from another host is not.
  writeFileSync(`${ledgerPath(key)}.lock`, JSON.stringify({ pid: 2_147_483_000, host: hostname() }));
  claimStage(key, "OF-test/9-refund", "cc", 1);
  writeFileSync(`${ledgerPath(key)}.lock`, JSON.stringify({ pid: 2_147_483_000, host: "elsewhere" }));
  assert.throws(() => claimStage(key, "OF-test/9-refund", "cc", 1), /remove the lock by hand/);
});

test("N5: ZEC rises 10% between funding and payout: the payout and the refund still pass the signer's caps", () => {
  // Funded at $40 (tranches fixed then); paid out at $44, the signer's own price also $44.
  let s = newOrder(terms);
  const fq = q.quote(40_000_000);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "funded", funded_zat: orderFundingZat(terms, fq), quote: fq, paid_at: new Date().toISOString() }, "operator", op));
  s = applyOrderEvent(s, signOrderEvent(s, { type: "preview_delivered", evidence_sha256: H, note: "p" }, "operator", op));
  const pay = signOrderStage(planOrderStage(s, { stage: "preview_payout", quote: q.quote(44_000_000) }), op);
  const reserve = pay.instruction.payments.find((p) => p.party === "reserve")!.zat;
  assert.ok(reserve > 10_000_000, `surplus to the reserve: ${reserve}`);
  checkStageAmounts(file, pay, { referenceMicros: 44_000_000 });
  s = applyOrderStage(s, pay);
  s = applyOrderEvent(s, signOrderEvent(s, { type: "dispute_opened", by: "buyer", reason: "x" }, "arbiter", arb));
  s = applyOrderEvent(s, signOrderEvent(s, { type: "dispute_resolved", decision: "refund_buyer", reasons: ["x"] }, "arbiter", arb));
  const refund = signOrderStage(planOrderStage(s, { stage: "refund", quote: q.quote(44_000_000) }), op);
  checkStageAmounts(file, refund, { referenceMicros: 44_000_000 });
  // A reserve output beyond the surplus, the fee budget and the tolerance is still refused.
  const padded = { ...refund, instruction: { ...refund.instruction, payments: refund.instruction.payments.map((p) => (p.party === "reserve" ? { ...p, zat: p.zat + 5_000_000 } : p)) } };
  assert.throws(() => checkStageAmounts(file, padded, { referenceMicros: 44_000_000 }), /to the reserve, above this signer's cap/);
});
