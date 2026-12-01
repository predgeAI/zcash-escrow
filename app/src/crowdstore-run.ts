// CrowdStore mode (crowdstore.ts) on a real escrow: testnet paths CSA and CSB.
//
// One 2-of-3 FROST escrow per order. All three shares are CrowdStore's: PSP, rules engine,
// recovery (offline; not used in these runs). Predge holds no share; it runs the optional audit
// with the escrow's viewing key. In this test Predge runs every role, and the exchange is a
// testnet wallet standing in for the third-party exchange (SIMULATED: it sells and buys nothing,
// it receives TAZ and sends back the amount the test's hand-set prices give).
//
//   CSA (normal):  fund -> convert stage (deposit to the exchange) -> conversion record -> delivered
//                  (verified) -> positive review -> exchange returns ZEC at a higher price -> one
//                  payout: seller 95%, buyer review reward 4%, CrowdStore fee 1%
//   CSB (dispute): fund -> convert -> conversion record -> delivered (seller's claim) -> negative
//                  review -> dispute -> reputation snapshot -> rules decide refund_buyer (R4) ->
//                  exchange returns ZEC at a lower price -> refund of the full fiat value, fee included

import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { checkPayout, type Expect } from "./payout-check.ts";
import {
  CS_NETWORK_FEE_BUDGET_ZAT, CS_SCHEMA, RULES_VERSION, applyCsEvent, applyCsStage, auditOrder, checkCsStage, csFundingZat, decideDispute,
  disputeInputs, fiatForZat, newCsOrder, planCsStage, replayCs, signCsEvent, signCsStage,
  type CsEvent, type CsStageKind, type CsStageRecord, type CsState, type CsTerms, type Issuer, type ShareName, type SignedCsEvent, type SignedCsStage,
} from "./crowdstore.ts";
import {
  STATE, ageFile, balance, ensureBuyerFunds, ensureWallet, fmt, frostSign, jobDir, makeEscrowGroup, minedHeight, partyAddress,
  partyDir, waitChain, walletDir, zip321Uri, type Party,
} from "./escrow.ts";
import { quoteSigner } from "./marketplace.ts";
import { zatForFiat, type SignedQuote } from "./pricelock.ts";
import { LIGHTWALLETD, NETWORK, TESTNET, devtool, say } from "./tools.ts";
import { canonical, loadArbiterKey, sha256 } from "./verdict.ts";

export interface CsOrder {
  id: string;
  terms: CsTerms;
  events: SignedCsEvent[];
  stages: CsStageRecord[];
  fund_txid?: string;
  fund_height?: number;
  funding?: { quote: SignedQuote; paid_at: string };
  returns: { txid: string; zat: number; height?: number }[];
  refusals: { step: string; reason: string }[];
}

const orderFile = (id: string) => join(jobDir(id), "order.json");
export const loadCs = (id: string): CsOrder => JSON.parse(readFileSync(orderFile(id), "utf8")) as CsOrder;
const saveCs = (o: CsOrder) => { mkdirSync(jobDir(o.id), { recursive: true }); writeFileSync(orderFile(o.id), JSON.stringify(o, null, 2)); };
const csState = (o: CsOrder): CsState => replayCs(o.terms, o.events, o.stages);

// Event keys. psp and rules sit with their FROST share holders; the reputation service is CrowdStore's
// too. The auditor key is Predge's and is not a signing key for the escrow.
const keys = {
  psp: () => loadArbiterKey(join(partyDir("psp"), "psp-ed25519.pem")),
  rules: () => loadArbiterKey(join(partyDir("rules"), "rules-ed25519.pem")),
  reputation: () => loadArbiterKey(join(STATE, "crowdstore-reputation", "reputation-ed25519.pem")),
  auditor: () => loadArbiterKey(join(STATE, "auditor-predge", "auditor-ed25519.pem")),
};

const ledgerFile = (p: Party) => join(partyDir(p), "cs-stage-ledger.json");
const signedStages = (p: Party): string[] => (existsSync(ledgerFile(p)) ? (JSON.parse(readFileSync(ledgerFile(p), "utf8")) as string[]) : []);
function recordSigned(p: Party, id: string) {
  const l = signedStages(p);
  if (!l.includes(id)) writeFileSync(ledgerFile(p), JSON.stringify([...l, id], null, 2));
}

export function createCsOrder(id: string, amountUsdCents: number): CsOrder {
  const exchange = ensureWallet("exchange");
  const ops = ensureWallet("ops");
  const fee = ensureWallet("marketplace");
  const g = makeEscrowGroup(id, ["psp", "rules", "recovery"]);
  for (const p of ["psp", "rules", "recovery"] as const) mkdirSync(join(partyDir(p), "nonces"), { recursive: true });
  const terms: CsTerms = {
    schema: CS_SCHEMA, order_id: id, amount_usd_cents: amountUsdCents, split: { seller_bps: 9_500, reward_bps: 400, fee_bps: 100 },
    fee_address: fee, ops_address: ops,
    exchange: { name: "SIMULATED exchange (testnet wallet standing in for CrowdStore's third-party exchange)", deposit_address: exchange, simulated: true },
    escrow_address: g.address, escrow_ufvk: g.ufvk, group_ak: g.ak,
    key_holders: { psp: "CrowdStore PSP (hot signer)", rules: "CrowdStore rules engine", recovery: "CrowdStore recovery key (offline)" },
    psp_pubkey: keys.psp().pubHex, rules_pubkey: keys.rules().pubHex, reputation_pubkey: keys.reputation().pubHex,
    auditor_pubkey: keys.auditor().pubHex, quote_pubkey: quoteSigner().pubHex,
    quote_max_age_s: 900, price_tolerance_bps: 100, conversion_tolerance_bps: 100,
    dispute_rules: { version: RULES_VERSION, min_seller_score_release: 70, min_buyer_score_refund: 60 },
    network_fee_budget_zat: CS_NETWORK_FEE_BUDGET_ZAT,
  };
  newCsOrder(terms);
  const o: CsOrder = { id, terms, events: [], stages: [], returns: [], refusals: [] };
  saveCs(o);
  writeFileSync(join(jobDir(id), "terms.json"), JSON.stringify(terms, null, 2));
  say(`== CrowdStore order ${id}: $${(amountUsdCents / 100).toFixed(2)}, 95/4/1, terms sha256 ${sha256(canonical(terms))}`);
  say(`  escrow ${g.address}`);
  say(`  FROST 2-of-3 (trusted dealer), all CrowdStore: PSP, rules engine, recovery; group key ${g.ak}`);
  say(`  exchange deposit address (SIMULATED) ${exchange}`);
  return o;
}

function event(id: string, e: CsEvent, issuer: Issuer): SignedCsEvent {
  const o = loadCs(id);
  const st = csState(o);
  const se = signCsEvent(st, e, issuer, keys[issuer]());
  const next = applyCsEvent(st, se);
  o.events.push(se);
  saveCs(o);
  writeFileSync(join(jobDir(id), `event-${se.envelope.seq}-${e.type}.json`), JSON.stringify(se, null, 2));
  say(`  event ${se.envelope.seq}: ${e.type}${"outcome" in e ? ` ${e.outcome} (${e.rule})` : ""} signed by ${issuer}; sha256 ${sha256(canonical(se.envelope))}; shares ${JSON.stringify(next.shares)}; money ${next.money}`);
  return se;
}

function refuse(id: string, step: string, f: () => unknown) {
  say(`  try: ${step}`);
  try { f(); } catch (e) {
    const reason = (e as Error).message;
    say(`  -> refused: ${reason}`);
    const o = loadCs(id);
    o.refusals.push({ step, reason });
    saveCs(o);
    return;
  }
  throw new Error(`${step}: accepted (unexpected)`);
}

async function fundCs(id: string, quote: SignedQuote) {
  const o = loadCs(id);
  const ew = join(jobDir(id), "wallet");
  if (csState(o).status !== "created") return;
  if (o.funding) quote = o.funding.quote;
  const need = csFundingZat(o.terms, quote);
  say(`== ${id}: buyer funds ${fmt(need)} ($${(o.terms.amount_usd_cents / 100).toFixed(2)} at $${(quote.quote.price_micros / 1e6).toFixed(2)}/ZEC + ${o.terms.network_fee_budget_zat} zat network fee budget)`);
  if (!o.fund_txid) {
    await ensureBuyerFunds(need + 20_000);
    o.funding = { quote, paid_at: new Date().toISOString() };
    saveCs(o);
    const out = devtool(["wallet", "-w", walletDir("buyer"), "send", "-i", ageFile("buyer"), "--address", o.terms.escrow_address,
      "--value", String(need), "--memo", `zescrow fund ${id} terms ${sha256(canonical(o.terms)).slice(0, 16)}`, "-s", LIGHTWALLETD], { quiet: true });
    o.fund_txid = out.trim().split("\n").pop();
    saveCs(o);
  }
  say(`  fund tx ${o.fund_txid}`);
  await waitChain("the deposit to confirm in the escrow wallet", () => { const b = balance(ew); return { ok: b.ironwood >= need, tip: b.tip }; }, 120);
  o.fund_height = minedHeight(ew, o.fund_txid!);
  saveCs(o);
  event(id, { type: "funded", funded_zat: balance(ew).ironwood, quote, paid_at: o.funding!.paid_at, fund_txid: o.fund_txid }, "psp");
}

const signerExpect = (o: CsOrder, ss: SignedCsStage, p: Party): Expect => {
  const e = checkCsStage(csState(o), ss, { signed: signedStages(p) });
  return { to: e.to, min: e.min, max: e.max, memo: e.memo, exact: e.exact, change: e.change };
};

function buildPczt(id: string, ss: SignedCsStage, out: string, payments: { to: string; zat: number; party: string }[] = ss.instruction.payments) {
  const w = join(jobDir(id), "wallet");
  const ins = ss.instruction;
  const uri = zip321Uri(payments.map((p, i) => ({ to: p.to, amount_zat: p.zat, memo: i === 0 ? ins.memo : `${ins.memo} ${p.party}` })));
  devtool(["pczt", "-w", w, "create", "--payment-uri", uri, "--target-note-count", "1", "--output", out], { quiet: true });
  devtool(["pczt", "-w", w, "prove", out, "--output", out.replace(/\.pczt$/, ".proven.pczt")], { quiet: true });
  return out.replace(/\.pczt$/, ".proven.pczt");
}

async function runStage(id: string, stage: CsStageKind, opts: { divertTo?: string } = {}) {
  let o = loadCs(id);
  const st = csState(o);
  const ss = signCsStage(planCsStage(st, { stage }), keys.psp());
  const ins = ss.instruction;
  writeFileSync(join(jobDir(id), `stage-${ins.seq}-${stage}.json`), JSON.stringify(ss, null, 2));
  say(`== ${id}: stage ${ins.stage_id}`);
  say(`  instruction sha256 ${sha256(canonical(ins))}, memo "${ins.memo}"`);
  say(`  pays ${ins.payments.map((p) => `${p.party} ${p.zat}`).join(", ")} zat; network fee ${ins.network_fee_zat}; change ${ins.change?.zat ?? 0} back to the escrow`);
  const w = join(jobDir(id), "wallet");
  await waitChain(`the escrow's ${fmt(st.escrow_zat)} to be spendable`, () => { const b = balance(w); return { ok: b.ironwood >= st.escrow_zat, tip: b.tip }; }, 120);
  if (opts.divertTo) {
    const step = "PSP builds the conversion with the deposit sent to a CrowdStore-controlled address instead of the declared exchange";
    say(`  try: ${step}`);
    const bad = buildPczt(id, ss, join(jobDir(id), `stage-${ins.seq}-diverted.pczt`), [{ ...ins.payments[0], to: opts.divertTo }]);
    try {
      checkPayout(bad, signerExpect(o, ss, "rules"), o.terms.group_ak);
      throw new Error("rules engine accepted a diverted conversion (unexpected)");
    } catch (e) {
      if (/unexpected/.test(String(e))) throw e;
      const reason = /Error: (.*)/.exec((e as Error).message)?.[1] ?? (e as Error).message.split("\n").pop()!;
      say(`  -> rules engine refuses to co-sign: ${reason}`);
      o.refusals.push({ step, reason });
      saveCs(o);
    }
  }
  const proven = buildPczt(id, ss, join(jobDir(id), `stage-${ins.seq}.pczt`));
  const expects = { psp: signerExpect(o, ss, "psp"), rules: signerExpect(o, ss, "rules") } as Record<Party, Expect>;
  const signed = await frostSign({ id }, ["psp", "rules"], proven, (p) => expects[p], (p) => recordSigned(p, ins.stage_id));
  const txid = devtool(["pczt", "-w", w, "send", "-s", LIGHTWALLETD, signed], { quiet: true }).trim().split("\n").pop()!;
  say(`  stage tx ${txid} broadcast`);
  let height: number | undefined;
  await waitChain("the stage to be mined", () => { const b = balance(w); height = minedHeight(w, txid); return { ok: height !== undefined, tip: b.tip }; });
  say(`  stage mined at height ${height}`);
  o = loadCs(id);
  const next = applyCsStage(st, ss);
  o.stages.push({ after_event: st.event_seq, stage: ss, txid, height });
  saveCs(o);
  say(`  executed; shares ${JSON.stringify(next.shares)}, money ${next.money}, escrow ${fmt(next.escrow_zat)}${next.status === "closed" ? " (empty, order closed)" : ""}`);
  return ss;
}

/** Top up the simulated exchange's float from the buyer wallet so it can return more ZEC than it got (price fell). */
async function ensureExchangeFloat(minZat: number) {
  const ex = walletDir("exchange");
  const b = balance(ex);
  if (b.total >= minZat) return;
  const add = minZat - b.total + 50_000;
  say(`  simulated exchange float ${fmt(b.total)}; buyer wallet sends it ${fmt(add)} so it can buy back at a lower price (test setup, not part of the protocol)`);
  await ensureBuyerFunds(add + 20_000);
  devtool(["wallet", "-w", walletDir("buyer"), "send", "-i", ageFile("buyer"), "--address", partyAddress("exchange"), "--value", String(add),
    "--memo", "zescrow test: exchange float", "-s", LIGHTWALLETD], { quiet: true });
}

/** SIMULATED exchange: sell the deposit at a hand-set execution price and sign the conversion record. */
async function convertToFiat(id: string, quotePrice: number, execPrice: number) {
  const o = loadCs(id);
  const st = csState(o);
  if (st.money !== "at_exchange") return;
  const ex = walletDir("exchange");
  await waitChain("the exchange wallet to see the deposit", () => { const b = balance(ex); return { ok: minedHeight(ex, o.stages[0].txid!) !== undefined, tip: b.tip }; });
  const usd = fiatForZat(st.principal_zat, execPrice);
  say(`== ${id}: SIMULATED exchange sells ${fmt(st.principal_zat)} at $${(execPrice / 1e6).toFixed(2)} -> $${(usd / 100).toFixed(2)} (quote $${(quotePrice / 1e6).toFixed(2)}); obligation stays $${(o.terms.amount_usd_cents / 100).toFixed(2)}`);
  event(id, { type: "converted_to_fiat", zat_sold: st.principal_zat, usd_cents_executed: usd, quote: quoteSigner().quote(quotePrice), exchange_ref: `SIM-SELL-${id}` }, "psp");
}

/** SIMULATED exchange: buy ZEC with the fiat for `shares` and send it to the escrow address; then record it. */
async function returnZec(id: string, shares: ShareName[], price: number) {
  let o = loadCs(id);
  const st = csState(o);
  const usd = shares.reduce((a, k) => a + st.fiat_cents[k], 0);
  const zat = zatForFiat(usd, price);
  const ex = walletDir("exchange");
  const ew = join(jobDir(id), "wallet");
  say(`== ${id}: SIMULATED exchange buys back $${(usd / 100).toFixed(2)} of ZEC at $${(price / 1e6).toFixed(2)} = ${fmt(zat)} and sends it to the escrow`);
  if (!o.returns.length) {
    await waitChain(`the exchange to have ${fmt(zat + 20_000)} spendable`, () => { const b = balance(ex); return { ok: b.ironwood >= zat + 20_000, tip: b.tip }; });
    const txid = devtool(["wallet", "-w", ex, "send", "-i", ageFile("exchange"), "--address", o.terms.escrow_address, "--value", String(zat),
      "--memo", `zescrow return ${id} SIM-BUY-${id}`, "-s", LIGHTWALLETD], { quiet: true }).trim().split("\n").pop()!;
    o.returns.push({ txid, zat });
    saveCs(o);
  }
  const r = o.returns[0];
  say(`  return tx ${r.txid}`);
  await waitChain("the returned ZEC to be spendable in the escrow", () => { const b = balance(ew); return { ok: b.ironwood >= st.escrow_zat + zat, tip: b.tip }; }, 120);
  o = loadCs(id);
  o.returns[0].height = minedHeight(ew, r.txid);
  saveCs(o);
  event(id, { type: "zec_returned", shares, usd_cents: usd, zat, quote: quoteSigner().quote(price), exchange_ref: `SIM-BUY-${id}`, txid: r.txid }, "psp");
}

const evidence = (s: string) => sha256(s);

export async function crowdstoreScenario(kind: "A" | "B", opts: { amountCents: number; resume?: string }) {
  if (!TESTNET) throw new Error("paths CSA/CSB run on testnet");
  const id = opts.resume ?? `CS${kind}-${Date.now().toString(36)}`;
  const q = quoteSigner();
  const P0 = 400_000_000; // $400.00/ZEC at funding (hand-set test price)
  const t0 = Date.now();
  if (!opts.resume) createCsOrder(id, opts.amountCents);
  if (kind === "B") await ensureExchangeFloat(1_000_000);
  await fundCs(id, q.quote(P0));
  const st = () => csState(loadCs(id));

  if (st().money === "zec_in_escrow") {
    refuse(id, "pay the seller before anything is converted back", () => planCsStage(st(), { stage: "payout" }));
    await runStage(id, "convert_to_fiat", { divertTo: kind === "A" ? loadCs(id).terms.ops_address : undefined });
  }
  await convertToFiat(id, 399_500_000, 399_200_000);
  if (!st().addresses.seller) event(id, { type: "address_bound", party: "seller", address: partyAddress("seller"), source: "seller's CrowdStore account (test)" }, "psp");
  if (!st().addresses.buyer) event(id, { type: "address_bound", party: "buyer", address: partyAddress("buyer"), source: "buyer's CrowdStore account (test)" }, "psp");

  if (kind === "A") {
    if (st().delivery === "none") event(id, { type: "delivered", proof: "verified", evidence_sha256: evidence(`carrier delivery confirmation ${id} (test)`) }, "psp");
    if (st().review === "none") event(id, { type: "review", sentiment: "positive" }, "psp");
    const up = 420_000_000; // ZEC up 5%
    if (!st().pending_return && st().status !== "closed") {
      refuse(id, "record a return that short-changes the payees (4,600,000 zat for $20.00 at $420)", () => {
        const s = st();
        applyCsEvent(s, signCsEvent(s, { type: "zec_returned", shares: ["seller", "reward", "fee"], usd_cents: 2_000, zat: 4_600_000, quote: q.quote(up), exchange_ref: "x", txid: "0".repeat(64) }, "psp", keys.psp()));
      });
      await returnZec(id, ["seller", "reward", "fee"], up);
    }
    if (st().status !== "closed") {
      refuse(id, "PSP signs a payout with the seller's share sent to another address", () => {
        const s = st();
        const ins = planCsStage(s, { stage: "payout" });
        checkCsStage(s, signCsStage({ ...ins, payments: [{ ...ins.payments[0], to: s.terms.ops_address }, ...ins.payments.slice(1)] }, keys.psp()), { signed: signedStages("rules") });
      });
      const ss = await runStage(id, "payout");
      refuse(id, "replay the payout (same signed instruction)", () => checkCsStage(st(), ss, { signed: signedStages("rules") }));
    }
  } else {
    if (st().delivery === "none") event(id, { type: "delivered", proof: "seller_claim", evidence_sha256: evidence(`seller says shipped ${id} (test, no carrier confirmation)`) }, "psp");
    if (st().review === "none") event(id, { type: "review", sentiment: "negative" }, "psp");
    if (!st().refund_due && st().status !== "closed" && !st().pending_return) {
      event(id, { type: "dispute_opened", by: "buyer", reason: "item not received as described (test)" }, "psp");
      refuse(id, "convert back and pay while the dispute is open", () => {
        const s = st();
        applyCsEvent(s, signCsEvent(s, { type: "zec_returned", shares: ["reward"], usd_cents: s.fiat_cents.reward, zat: 1, quote: q.quote(P0), exchange_ref: "x", txid: "0".repeat(64) }, "psp", keys.psp()));
      });
      refuse(id, "PSP signs the reputation snapshot itself", () => {
        const s = st();
        applyCsEvent(s, signCsEvent(s, { type: "reputation_snapshot", buyer_score: 10, seller_score: 99, source_sha256: evidence("x") }, "psp", keys.psp()));
      });
      event(id, { type: "reputation_snapshot", buyer_score: 88, seller_score: 41, source_sha256: evidence(`reputation export ${id} (test values)`) }, "reputation");
      const inputs = disputeInputs(st());
      const d = decideDispute(inputs);
      refuse(id, "rules key signs release_seller although the rules give refund_buyer", () => {
        const s = st();
        applyCsEvent(s, signCsEvent(s, { type: "dispute_decided", outcome: "release_seller", rule: d.rule, inputs_sha256: sha256(canonical(inputs)) }, "rules", keys.rules()));
      });
      event(id, { type: "dispute_decided", ...d, inputs_sha256: sha256(canonical(inputs)) }, "rules");
      refuse(id, "after the refund decision, pay the seller anyway", () => planCsStage(st(), { stage: "payout" }));
    }
    const down = 380_000_000; // ZEC down 5%
    if (!st().pending_return && st().status !== "closed") await returnZec(id, ["seller", "reward", "fee"], down);
    if (st().status !== "closed") await runStage(id, "refund");
  }

  // Audit: Predge holds no key share; it replays the log and checks the txids against its own
  // view-only wallet for the escrow (the escrow's UFVK).
  const o = loadCs(id);
  const ew = join(jobDir(id), "wallet");
  balance(ew);
  const seen = new Set((JSON.parse(devtool(["wallet", "-w", ew, "list-tx", "--json"], { quiet: true }).trim().split("\n").pop()!) as { txid: string }[]).map((t) => t.txid));
  const audit = auditOrder(o.terms, o.events, o.stages, keys.auditor(), seen);
  writeFileSync(join(jobDir(id), "audit-receipt.json"), JSON.stringify(audit, null, 2));
  say(`== audit receipt (auditor ${audit.receipt.auditor_pubkey.slice(0, 16)}…, no key share): status ${audit.receipt.status}, findings ${JSON.stringify(audit.receipt.findings)}, receipt sha256 ${sha256(canonical(audit.receipt))}`);

  const s = csState(o);
  say(`== summary (${NETWORK}) ${id}: ${s.status}, shares ${JSON.stringify(s.shares)}, escrow ${fmt(balance(ew).total)}`);
  say(`  fund tx ${o.fund_txid} @${o.fund_height}`);
  for (const r of o.stages) say(`  ${r.stage.instruction.stage_id.padEnd(34)} tx ${r.txid} @${r.height}`);
  for (const r of o.returns) say(`  exchange return (SIMULATED)          tx ${r.txid} @${r.height}`);
  for (const c of s.conversions) say(`  conversion ${c.direction}: ${c.zat} zat <-> $${(c.usd_cents / 100).toFixed(2)} at $${(c.price_micros / 1e6).toFixed(2)} (${c.exchange_ref})`);
  for (const l of s.log) say(`  log: ${l}`);
  say(`  done in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
  return id;
}
