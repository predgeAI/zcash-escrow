// Milestone orders run by three parties on three machines (path OP for real orders).
//
// Each party keeps its own directory and runs only its own steps. Everything that travels between
// the machines is a public file, sent by chat or email:
//   operator (e.g. ZEC Order Pay): a FROST share from the DKG and an Ed25519 event key. Signs
//     preview_delivered, accepted and dispute_opened, and co-signs payouts it checked itself.
//   policy (Predge, also the coordinator): a FROST share, an Ed25519 key and the quote key. Keeps
//     order.json and the escrow's view-only wallet, records the deposit, issues stage instructions,
//     builds and broadcasts the transactions, and co-signs only what the order state allows.
//   arbiter: a FROST share and an Ed25519 key. Decides disputes and, when the operator is the
//     seller and does not act, co-signs the refund with the policy co-signer.
// FROST shares come from `zescrow-frost dkg-start / dkg-round2 / dkg-finish`, so no machine ever
// holds two of them. Commitments, signing packages and signature shares are public.
//
// One payout (stage), with the operator and the policy co-signer:
//   operator  order commit            -> operator-<id>.commit.json       (any time before; reusable pool)
//   policy    order stage / build     -> stage-<n>-<kind>.json, stage-<n>.proven.pczt
//   policy    order commit / package  -> package-<n>-<i>.json
//   policy    order sign              -> policy-<n>-<i>.sigshare.json
//   operator  order sign              -> operator-<n>-<i>.sigshare.json  (checks everything itself)
//   policy    order finish            -> aggregates, broadcasts, records the stage in order.json

import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { hostname } from "node:os";
import { basename, dirname, join } from "node:path";
import {
  DEFAULT_MAX_ORDER_USD_CENTS, ORDER_NETWORK_FEE_BUDGET_ZAT, ORDER_SCHEMA, applyOrderEvent, applyOrderStage, checkOrderStage,
  issuerKey, networkOf, newOrder, orderFundingZat, planOrderStage, replayOrder, signOrderEvent, signOrderStage,
  type Issuer, type OrderEvent, type OrderStageKind, type OrderState, type OrderTerms, type SignedOrderEvent, type SignedOrderStage,
} from "./milestones.ts";
import { balance, escrowFromGroup, fmt, minedHeight, waitChain, zip321Uri } from "./escrow.ts";
import { checkPayout, signPayout, type Expect, type PayoutCheck } from "./payout-check.ts";
import { localQuoteSigner, signQuote, zatForFiat, type SignedQuote } from "./pricelock.ts";
import { LIGHTWALLETD, MAINNET, NETWORK, devtool, frost, say, zcashSign } from "./tools.ts";
import { canonical, loadArbiterKey, sha256, type ArbiterKey } from "./verdict.ts";

export const ORDER_FILE_SCHEMA = "predge.zescrow.order-file/1";
const PACKAGE_SCHEMA = "predge.zescrow.order-package/1";
const SIGSHARE_SCHEMA = "predge.zescrow.order-sigshare/1";
/** A signer other than the coordinator may sign this long after the instruction was issued. */
const SIGNER_MAX_DELAY_S = 6 * 3600;

export interface StageRecord { after_event: number; stage: SignedOrderStage; txid: string; height?: number }
/** The public order log every party keeps a copy of; each party re-verifies it on every command. */
export interface OrderFile {
  schema: typeof ORDER_FILE_SCHEMA;
  terms: OrderTerms;
  events: SignedOrderEvent[];
  stages: StageRecord[];
  funding?: { quote: SignedQuote; requested_at: string; seen_at?: string; fund_txid?: string; fund_height?: number };
}

/** What Predge and the operator agree in writing before an order's escrow is created. */
export interface OrderConfig {
  order_id: string;
  amount_usd_cents: number;
  seller_address: string;
  buyer_refund_address: string;
  reserve_address: string;
  operator_pubkey: string;
  arbiter_pubkey: string;
  split?: { preview: number; acceptance: number };
  definitions?: { preview: string; acceptance: string };
  quote_max_age_s?: number;
  price_tolerance_bps?: number;
}

// ---------- files ----------

const readJson = <T>(p: string): T => JSON.parse(readFileSync(p, "utf8")) as T;
const writeJson = (p: string, v: unknown) => {
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, JSON.stringify(v, null, 2) + "\n");
};

export const loadOrderFile = (p: string): OrderFile => {
  const o = readJson<OrderFile>(p);
  if (o.schema !== ORDER_FILE_SCHEMA) throw new Error(`${p} is not an order file`);
  return o;
};

/** Replay and re-verify every signature in the order log, under this party's own cap. */
export function orderFileState(o: OrderFile, maxUsdCents = DEFAULT_MAX_ORDER_USD_CENTS): OrderState {
  const net = networkOf(o.terms.escrow_address);
  if (net !== NETWORK) throw new Error(`order ${o.terms.order_id} is on ${net}, this run is ${NETWORK} (set ZESCROW_NETWORK=${net})`);
  return replayOrder(o.terms, o.events, o.stages.map((r) => ({ after_event: r.after_event, stage: r.stage })), { max_usd_cents: maxUsdCents });
}

function needMainnetFlag(allow: boolean) {
  if (MAINNET && !allow) throw new Error("this touches Zcash mainnet: add --allow-mainnet");
}

/** A unified address on this network (re-encoding it for the network must give it back unchanged). */
function checkAddress(what: string, ua: string) {
  let same = false;
  try { same = frost(["reencode", "--value", ua, "--network", MAINNET ? "main" : "test"]).trim() === ua; } catch { /* below */ }
  if (!same) throw new Error(`${what} is not a ${NETWORK === "main" ? "mainnet" : "testnet"} unified address: ${ua}`);
}

// ---------- keys ----------

/** A new Ed25519 event key, written with mode 0600; refuses to overwrite one. Returns the public key, hex. */
export function newEventKey(path: string): string {
  if (existsSync(path)) throw new Error(`${path} exists: refusing to overwrite a key`);
  mkdirSync(dirname(path), { recursive: true });
  const { privateKey } = generateKeyPairSync("ed25519");
  writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  return loadArbiterKey(path).pubHex;
}

function eventKey(path: string): ArbiterKey {
  if (!existsSync(path)) throw new Error(`no event key at ${path} (create one with \`order event-key --out ${path}\`)`);
  return loadArbiterKey(path);
}

/** Fewest exchange prices a mainnet quote must be the median of. */
export const MAINNET_MIN_QUOTE_SOURCES = 3;

/** A ZEC/USD quote at a hand-set price, signed with the quote key. Testnet only. */
export function handSetQuote(quoteKeyPath: string, priceUsd: number): SignedQuote {
  if (MAINNET) throw new Error(`a hand-set price is not accepted on mainnet: give --prices <exchange>=<usd> ... (at least ${MAINNET_MIN_QUOTE_SOURCES})`);
  const micros = Math.round(priceUsd * 1e6);
  return signQuote(eventKey(quoteKeyPath), micros, new Date(), [{ name: "hand-set", price_micros: micros }]);
}

/** A ZEC/USD quote at the median of several exchanges' prices (`kraken=41.2 coinbase=41.3 ...`). */
export function medianQuote(quoteKeyPath: string, prices: string[]): SignedQuote {
  const sources = prices.map((p) => {
    const m = /^([A-Za-z0-9_.-]+)=([0-9]+(?:\.[0-9]+)?)$/.exec(p);
    if (!m) throw new Error(`--prices wants <exchange>=<usd>, got ${p}`);
    return { name: m[1], price_micros: Math.round(Number(m[2]) * 1e6) };
  });
  if (new Set(sources.map((x) => x.name)).size !== sources.length) throw new Error("--prices names an exchange twice");
  const q = localQuoteSigner(quoteKeyPath).quoteMedian(sources);
  checkQuoteSources(q);
  return q;
}

/** On mainnet a quote must be the median of at least MAINNET_MIN_QUOTE_SOURCES named exchanges, never hand-set. */
export function checkQuoteSources(q: SignedQuote) {
  if (!MAINNET) return;
  const src = q.quote.sources;
  if (src.length < MAINNET_MIN_QUOTE_SOURCES || src.some((x) => /hand-set|local-test-price/i.test(x.name)) || new Set(src.map((x) => x.name)).size !== src.length)
    throw new Error(`quote is not the median of at least ${MAINNET_MIN_QUOTE_SOURCES} distinct exchange prices: refused on mainnet`);
}

// ---------- coordinator (policy co-signer): create, fund ----------

export function createOrderFile(dir: string, cfg: OrderConfig, opts: { group: string; policyKey: string; quoteKey: string; maxUsdCents: number; allowMainnet: boolean }): OrderFile {
  needMainnetFlag(opts.allowMainnet);
  const file = join(dir, "order.json");
  if (existsSync(file)) throw new Error(`${file} exists`);
  for (const k of ["seller_address", "buyer_refund_address", "reserve_address"] as const) checkAddress(k, cfg[k]);
  const policy = eventKey(opts.policyKey);
  const quote = eventKey(opts.quoteKey);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "group.json"), readFileSync(opts.group));
  const transcript = readJson<{ dkg_transcript?: string }>(opts.group).dkg_transcript;
  if (MAINNET && !transcript) throw new Error("mainnet orders need a group from the DKG (group.json has no dkg_transcript)");
  // Validate the agreed terms (cap included) before creating the view-only wallet.
  const terms = (g: { ak: string; address: string; ufvk: string }): OrderTerms => ({
    schema: ORDER_SCHEMA, order_id: cfg.order_id, amount_usd_cents: cfg.amount_usd_cents,
    split: cfg.split ?? { preview: 2_500, acceptance: 7_500 },
    definitions: cfg.definitions ?? {
      preview: "preview delivered: the seller sends the client a working preview link",
      acceptance: "accepted: the client confirms in writing that the final work matches the spec; once accepted, a payable milestone can no longer be disputed or refunded",
    },
    seller_address: cfg.seller_address, buyer_refund_address: cfg.buyer_refund_address, reserve_address: cfg.reserve_address,
    escrow_address: g.address, escrow_ufvk: g.ufvk, group_ak: g.ak,
    operator_pubkey: cfg.operator_pubkey, arbiter_pubkey: cfg.arbiter_pubkey, quote_pubkey: quote.pubHex, policy_pubkey: policy.pubHex,
    ...(transcript ? { dkg_transcript: transcript } : {}),
    quote_max_age_s: cfg.quote_max_age_s ?? 900, price_tolerance_bps: cfg.price_tolerance_bps ?? 100,
    network_fee_budget_zat: ORDER_NETWORK_FEE_BUDGET_ZAT,
  });
  newOrder(terms({ ak: "-", address: "u-escrow-placeholder", ufvk: "-" }), { max_usd_cents: opts.maxUsdCents });
  const g = escrowFromGroup(join(dir, "group.json"), join(dir, "wallet"), `escrow-${cfg.order_id}`);
  const o: OrderFile = { schema: ORDER_FILE_SCHEMA, terms: terms(g), events: [], stages: [] };
  newOrder(o.terms, { max_usd_cents: opts.maxUsdCents });
  writeJson(file, o);
  writeJson(join(dir, "terms.json"), o.terms);
  say(`order ${cfg.order_id}: $${(cfg.amount_usd_cents / 100).toFixed(2)}, terms sha256 ${sha256(canonical(o.terms))}`);
  say(`  escrow ${g.address}`);
  say(`  group key ${g.ak} (escrow-check passed: UFVK and address belong to it)`);
  say(`  send order.json (or terms.json) to the operator and the arbiter`);
  return o;
}

/** Fix the deposit at a fresh quote and print the payment request for the client. */
export function requestFunding(dir: string, quote: SignedQuote, maxUsdCents: number): { zat: number; uri: string } {
  const file = join(dir, "order.json");
  const o = loadOrderFile(file);
  const st = orderFileState(o, maxUsdCents);
  if (st.status !== "created") throw new Error(`order is ${st.status}`);
  for (const who of ["operator", "arbiter"] as Issuer[])
    if (!st.escrow_verified_by.includes(who))
      throw new Error(`the ${who} has not signed escrow_verified yet: no payment request before the operator and the arbiter each checked the escrow and signed the terms`);
  checkQuoteSources(quote);
  const zat = orderFundingZat(o.terms, quote);
  o.funding = { quote, requested_at: new Date().toISOString() };
  writeJson(file, o);
  const uri = zip321Uri([{ to: o.terms.escrow_address, amount_zat: zat, memo: fundingMemo(o.terms) }]);
  say(`order ${o.terms.order_id}: the client pays ${fmt(zat)} ($${(o.terms.amount_usd_cents / 100).toFixed(2)} at $${(quote.quote.price_micros / 1e6).toFixed(2)}/ZEC + ${o.terms.network_fee_budget_zat} zat network fee budget)`);
  say(`  within ${o.terms.quote_max_age_s} s of the quote (${quote.quote.issued_at}), to ${o.terms.escrow_address}`);
  say(`  payment request: ${uri}`);
  writeJson(join(dir, "funding-request.json"), { order_id: o.terms.order_id, address: o.terms.escrow_address, zat, memo: fundingMemo(o.terms), uri, quote_issued_at: quote.quote.issued_at });
  return { zat, uri };
}

/** Wait for the deposit in the view-only wallet, then record the funded event (signed by the policy key). */
/** A note the escrow received (not change), from `zcash-devtool wallet list-tx`. */
export interface ReceivedNote { txid: string; zat: number; memo: string | null }

/** Parse the received (non-change) notes out of `wallet list-tx` text output. */
export function parseReceivedNotes(text: string): ReceivedNote[] {
  const notes: ReceivedNote[] = [];
  let txid = "";
  let cur: { zat: number; change: boolean; received: boolean; memo: string | null } | null = null;
  const flush = () => { if (cur && cur.received && !cur.change) notes.push({ txid, zat: cur.zat, memo: cur.memo }); cur = null; };
  for (const line of text.split("\n")) {
    const tx = /^([0-9a-f]{64})\s*$/.exec(line.trim());
    if (tx) { flush(); txid = tx[1]; continue; }
    if (/^\s*Output \d+ /.test(line)) { flush(); cur = { zat: 0, change: false, received: false, memo: null }; continue; }
    if (!cur) continue;
    const v = /Value:\s+([0-9]+)\.([0-9]{8})/.exec(line);
    if (v) { cur.zat = Number(v[1]) * 1e8 + Number(v[2]); cur.change = /\(Change\)/.test(line); continue; }
    if (/Received by account/.test(line)) cur.received = true;
    const m = /Memo: Memo::Text\("(.*)"\)/.exec(line);
    if (m) cur.memo = m[1];
  }
  flush();
  return notes;
}

/** Why a deposit is not exactly the requested one (null if it is). */
export function classifyDeposit(notes: ReceivedNote[], need: number, memo: string, late: boolean): string | null {
  if (notes.length === 0) return "unfunded";
  if (late) return "late";
  if (notes.length > 1) return `${notes.length} notes`;
  if (notes[0].zat > need) return "over";
  if (notes[0].zat < need) return "under";
  if (notes[0].memo !== null && notes[0].memo !== memo) return "wrong memo";
  return null;
}

export async function waitFunding(dir: string, policyKey: string, maxUsdCents: number, allowMainnet: boolean): Promise<SignedOrderEvent> {
  needMainnetFlag(allowMainnet);
  const file = join(dir, "order.json");
  let o = loadOrderFile(file);
  if (!o.funding) throw new Error("no funding request: run `order funding` first");
  const need = orderFundingZat(o.terms, o.funding.quote);
  const w = join(dir, "wallet");
  await waitChain(`a deposit of ${fmt(need)} to appear`, () => { const b = balance(w); return { ok: b.total > 0, tip: b.tip }; }, 24 * 60);
  o = loadOrderFile(file);
  o.funding!.seen_at ??= new Date().toISOString();
  writeJson(file, o);
  say(`  deposit seen at ${o.funding!.seen_at}`);
  let b = balance(w);
  await waitChain(`the deposit to be spendable (10 confirmations)`, () => { b = balance(w); return { ok: b.ironwood > 0 && b.ironwood === b.total, tip: b.tip }; }, 120);
  // The funding is one specific note: exactly the requested amount (and memo, when the wallet shows it).
  const notes = parseReceivedNotes(devtool(["wallet", "-w", w, "list-tx"], { quiet: true }));
  const late = (Date.parse(o.funding!.seen_at!) - Date.parse(o.funding!.quote.quote.issued_at)) / 1000 > o.terms.quote_max_age_s;
  const problem = classifyDeposit(notes, need, fundingMemo(o.terms), late);
  if (problem) {
    throw new Error(`deposit not recorded as funding (${problem}): the escrow holds ${b.ironwood} zat in ${notes.length} note(s) (${notes.map((n) => `${n.zat} zat in ${n.txid.slice(0, 16)}…`).join(", ")}), expected exactly ${need} zat in one note. ` +
      `Return it to the client: order reject-deposit --reason "${problem}", then a return_deposit stage signed by the arbiter and the policy co-signer.`);
  }
  const fund = { txid: notes[0].txid };
  if (notes[0].memo === null) say("  the wallet does not show the deposit's memo; matched on the amount and the single note");
  o.funding!.fund_txid = fund.txid;
  o.funding!.fund_height = minedHeight(w, fund.txid);
  const st = orderFileState(o, maxUsdCents);
  const se = signOrderEvent(st, { type: "funded", funded_zat: notes[0].zat, quote: o.funding!.quote, paid_at: o.funding!.seen_at!, fund_txid: fund.txid }, "policy", eventKey(policyKey));
  applyOrderEvent(st, se);
  o.events.push(se);
  writeJson(file, o);
  writeJson(join(dir, `event-${se.envelope.seq}-funded.json`), se);
  say(`order ${o.terms.order_id}: funded with ${fmt(notes[0].zat)}, tx ${fund.txid} @${o.funding!.fund_height}; event ${se.envelope.seq} recorded`);
  return se;
}

/** The memo the payment request asks the client to use. */
const fundingMemo = (t: OrderTerms) => `zescrow fund ${t.order_id} terms ${sha256(canonical(t)).slice(0, 16)}`;

/** Coordinator: the stage's transaction expired unmined (checked at this wallet's tip); redo the payout under the next seq. */
export function abandonStage(dir: string, keyPath: string, issuer: Issuer, stagePath: string, pczt: string, maxUsdCents: number): SignedOrderEvent {
  const file = join(dir, "order.json");
  const o = loadOrderFile(file);
  const ss = readJson<SignedOrderStage>(stagePath);
  const st = orderFileState(o, maxUsdCents);
  // The PCZT must be this stage's transaction: check it against the full instruction (all
  // payments, memo, change), then read its sighash and expiry height from that check.
  const ins = ss.instruction;
  const [main, ...rest] = ins.payments;
  const c = checkPayout(pczt, {
    to: main.to, min: main.zat, max: main.zat, memo: ins.memo,
    exact: rest.length ? rest.map((p) => ({ to: p.to, zat: p.zat })) : undefined,
    change: ins.change ? { ufvk: o.terms.escrow_ufvk, exact: ins.change.zat } : undefined,
  }, o.terms.group_ak);
  const tip = balance(join(dir, "wallet")).tip;
  if (!c.expiry_height || tip <= c.expiry_height) throw new Error(`the transaction can still be mined until height ${c.expiry_height} (tip ${tip}): wait`);
  checkOnChain(o, st, join(dir, "wallet"));
  const unrecorded = unrecordedOutgoing(o, join(dir, "wallet"));
  if (unrecorded.length) throw new Error(`the escrow wallet shows unrecorded outgoing transaction(s) ${unrecorded.join(", ")}: the stage may have been mined; do not abandon it`);
  const se = signOrderEvent(st, { type: "stage_abandoned", stage_id: ss.instruction.stage_id, sighash: c.sighash, expiry_height: c.expiry_height }, issuer, eventKey(keyPath));
  applyOrderEvent(st, se);
  o.events.push(se);
  writeJson(file, o);
  writeJson(join(dir, `event-${se.envelope.seq}-stage_abandoned.json`), se);
  say(`order ${o.terms.order_id}: stage ${ss.instruction.stage_id} abandoned (expired at ${c.expiry_height}, tip ${tip}); the payout is redone as stage ${st.next_stage_seq + 1}`);
  return se;
}

/** Coordinator or arbiter: record a deposit that is not the requested one, so it can be returned. */
export function rejectDeposit(dir: string, keyPath: string, issuer: Issuer, reason: string, maxUsdCents: number, allowMainnet: boolean): SignedOrderEvent {
  needMainnetFlag(allowMainnet);
  const file = join(dir, "order.json");
  const o = loadOrderFile(file);
  const w = join(dir, "wallet");
  const b = balance(w);
  if (b.ironwood !== b.total) throw new Error(`wait until the whole escrow is spendable (${b.ironwood} of ${b.total} zat)`);
  const notes = parseReceivedNotes(devtool(["wallet", "-w", w, "list-tx"], { quiet: true }));
  const st = orderFileState(o, maxUsdCents);
  const se = signOrderEvent(st, { type: "deposit_rejected", reason, escrow_zat: b.ironwood, notes: notes.length }, issuer, eventKey(keyPath));
  applyOrderEvent(st, se);
  o.events.push(se);
  writeJson(file, o);
  writeJson(join(dir, `event-${se.envelope.seq}-deposit_rejected.json`), se);
  say(`order ${o.terms.order_id}: deposit rejected (${reason}): ${b.ironwood} zat in ${notes.length} note(s) go back to ${o.terms.buyer_refund_address}`);
  return se;
}

// ---------- events and stage instructions (any issuer, any machine) ----------

export interface EventArgs {
  type: OrderEvent["type"];
  evidence?: string;
  evidenceText?: string;
  note?: string;
  by?: "buyer" | "seller";
  reason?: string[];
  decision?: "release_seller" | "refund_buyer";
}

function buildEvent(a: EventArgs): OrderEvent {
  const ev = () => {
    if (a.evidence) return sha256(readFileSync(a.evidence));
    if (a.evidenceText) return sha256(Buffer.from(a.evidenceText, "utf8"));
    throw new Error(`${a.type} needs --evidence <file> or --evidence-text <text> (only the SHA-256 is recorded)`);
  };
  switch (a.type) {
    case "preview_delivered":
    case "accepted":
      if (!a.note) throw new Error(`${a.type} needs --note`);
      return { type: a.type, evidence_sha256: ev(), note: a.note };
    case "dispute_opened":
      if (a.by !== "buyer" && a.by !== "seller") throw new Error("dispute_opened needs --by buyer|seller");
      if (!a.reason?.length) throw new Error("dispute_opened needs --reason");
      return { type: "dispute_opened", by: a.by, reason: a.reason.join("; ") };
    case "dispute_resolved":
      if (a.decision !== "release_seller" && a.decision !== "refund_buyer") throw new Error("dispute_resolved needs --decision release_seller|refund_buyer");
      if (!a.reason?.length) throw new Error("dispute_resolved needs at least one --reason");
      return { type: "dispute_resolved", decision: a.decision, reasons: a.reason };
    default:
      throw new Error(`${a.type}: the funded event is recorded by \`order wait-funding\``);
  }
}

/** Sign the next event on this party's own copy of the order; writes event-<seq>-<type>.json. */
export function signEventFile(orderPath: string, keyPath: string, issuer: Issuer, a: EventArgs, outDir: string, maxUsdCents: number, groupFile?: string): string {
  const o = loadOrderFile(orderPath);
  if (!groupFile && (MAINNET || o.terms.dkg_transcript)) throw new Error("give --group <your group.json>: the terms are checked against your own DKG first");
  const st = groupFile ? signerOrderState(o, maxUsdCents, groupFile) : orderFileState(o, maxUsdCents);
  const se = signOrderEvent(st, buildEvent(a), issuer, eventKey(keyPath));
  const next = applyOrderEvent(st, se);
  const out = join(outDir, `event-${se.envelope.seq}-${a.type}.json`);
  writeJson(out, se);
  say(`order ${o.terms.order_id}: event ${se.envelope.seq} ${a.type} signed by the ${issuer}; sha256 ${sha256(canonical(se.envelope))}`);
  say(`  milestones after it: ${JSON.stringify(next.shares)}${next.disputed ? ", dispute open" : ""}${next.refund_due ? ", refund due" : ""}`);
  say(`  send ${out}`);
  return out;
}

/** Coordinator: append signed events (each checked against the replayed state) to order.json. */
export function addEvents(dir: string, files: string[], maxUsdCents: number) {
  const file = join(dir, "order.json");
  const o = loadOrderFile(file);
  let st = orderFileState(o, maxUsdCents);
  for (const f of files) {
    const se = readJson<SignedOrderEvent>(f);
    st = applyOrderEvent(st, se);
    o.events.push(se);
    say(`  added event ${se.envelope.seq} ${se.envelope.event.type} by the ${se.envelope.issuer}`);
  }
  writeJson(file, o);
}

/** Plan the next stage on this party's own copy and sign the instruction; writes stage-<seq>-<kind>.json. */
export function signStageFile(orderPath: string, keyPath: string, issuer: Issuer, stage: OrderStageKind, quote: SignedQuote | undefined, outDir: string, maxUsdCents: number): string {
  const o = loadOrderFile(orderPath);
  const st = orderFileState(o, maxUsdCents);
  const ss = signOrderStage(planOrderStage(st, { stage, quote, issuer }), eventKey(keyPath));
  const ins = ss.instruction;
  const out = join(outDir, `stage-${ins.seq}-${stage}.json`);
  writeJson(out, ss);
  say(`order ${o.terms.order_id}: stage ${ins.stage_id} issued by the ${issuer}, ${quote ? `$${(ins.fiat_usd_cents / 100).toFixed(2)} at $${(quote.quote.price_micros / 1e6).toFixed(2)}/ZEC` : "no quote (returns what the escrow holds)"}`);
  say(`  pays ${ins.payments.map((p) => `${p.party} ${p.zat}`).join(", ")} zat; network fee ${ins.network_fee_zat}; change ${ins.change?.zat ?? 0}; memo "${ins.memo}"`);
  return out;
}

// ---------- the payout: build, commit, package, sign, finish ----------

const stageSeq = (ss: SignedOrderStage) => ss.instruction.seq;

/**
 * A signer's check of a stage: re-plan it from its own replica (order state, signatures, one shot
 * per stage) and check the PCZT's outputs against it. The coordinator checks the quote's age at
 * this moment; another signer, who may answer hours later, checks it at the instruction's
 * issued_at, which must be at most SIGNER_MAX_DELAY_S old (the transaction expires sooner anyway).
 */
/** Most blocks a PCZT's expiry may lie above the signer's own chain tip (zcash-devtool uses 120:
 * 50 minutes of 25 s blocks, as 40 blocks of 75 s were before NU7). */
export const MAX_EXPIRY_AHEAD = 200;

/** The signer's own chain tip: from its view-only wallet (synced via lightwalletd) or typed with --chain-tip. */
export interface SignerChain { wallet?: string; chainTip?: number }
export function signerTip(c: SignerChain): number {
  // On mainnet the tip and the on-chain checks come only from the signer's own view-only wallet,
  // synced through a lightwalletd the signer chooses (LIGHTWALLETD=...), not one run by Predge.
  if (MAINNET && c.chainTip !== undefined) throw new Error("--chain-tip is for testnet only: on mainnet give --wallet <your view-only wallet of the escrow>");
  if (MAINNET && !c.wallet) throw new Error("on mainnet give --wallet <your view-only wallet of the escrow> (synced through a lightwalletd not run by Predge)");
  if (c.wallet) return balance(c.wallet).tip;
  if (c.chainTip !== undefined && Number.isSafeInteger(c.chainTip) && c.chainTip > 0) return c.chainTip;
  throw new Error("give --wallet <your view-only wallet of the escrow> (preferred) or --chain-tip <current height you looked up yourself>");
}

/** A PCZT must expire, soon, and not yet. */
export function checkExpiry(expiry: number | undefined, tip: number) {
  if (!expiry) throw new Error("the PCZT has no expiry height (0): it could be mined at any time later, refusing");
  if (expiry <= tip) throw new Error(`the PCZT expired at height ${expiry} (your tip is ${tip})`);
  if (expiry > tip + MAX_EXPIRY_AHEAD) throw new Error(`the PCZT expires at ${expiry}, more than ${MAX_EXPIRY_AHEAD} blocks above your tip ${tip}: refusing`);
}

/** Transactions in the escrow wallet that are neither a received deposit nor a recorded stage. */
export function unrecordedOutgoing(o: OrderFile, wallet: string): string[] {
  const recorded = new Set(o.stages.map((r) => r.txid));
  const received = new Set(parseReceivedNotes(devtool(["wallet", "-w", wallet, "list-tx"], { quiet: true })).map((n) => n.txid));
  const txs = JSON.parse(devtool(["wallet", "-w", wallet, "list-tx", "--json"], { quiet: true }).trim().split("\n").pop()!) as { txid: string }[];
  return txs.map((t) => t.txid).filter((id) => !recorded.has(id) && !received.has(id));
}

/**
 * With its own view-only wallet, a signer checks every recorded transaction and that the escrow
 * holds what the order state says (for a rejected deposit: the escrow_zat that deposit_rejected
 * claims) before it commits or signs. return_deposit cannot be signed without that wallet.
 */
function ownWalletCheck(o: OrderFile, ss: SignedOrderStage, c: SignerChain) {
  if (!c.wallet) {
    if (ss.instruction.stage === "return_deposit") throw new Error("return_deposit: give --wallet <your view-only wallet of the escrow> to check what the escrow really holds");
    return;
  }
  checkOnChain(o, orderFileState(o), c.wallet);
}

/** Every stage_abandoned in the log names a transaction this signer's tip shows as expired. */
function checkAbandoned(o: OrderFile, keyPath: string, tip: number, wallet?: string) {
  const ledger = readLedger(keyPath);
  const abandoned = o.events.some((e) => e.envelope.event.type === "stage_abandoned");
  if (abandoned) {
    // The abandoned transaction must not have been mined: the escrow holds what the order state
    // says, and the wallet shows no outgoing transaction the order does not record.
    if (!wallet) throw new Error("this order has an abandoned stage: give --wallet <your view-only wallet> to check it was never mined");
    checkOnChain(o, orderFileState(o), wallet);
    const unrecorded = unrecordedOutgoing(o, wallet);
    if (unrecorded.length) throw new Error(`your wallet shows outgoing transaction(s) the order does not record: ${unrecorded.join(", ")}; an abandoned stage may have been mined: stop`);
  }
  for (const e of o.events) {
    const ev = e.envelope.event;
    if (ev.type !== "stage_abandoned") continue;
    const mine = ledger[ev.stage_id];
    const expiry = mine && mine.sighash === ev.sighash && mine.expiry_height ? mine.expiry_height : ev.expiry_height;
    if (mine && mine.sighash !== ev.sighash) throw new Error(`stage_abandoned names sighash ${ev.sighash} for ${ev.stage_id}, but you signed ${mine.sighash}`);
    if (tip <= expiry) throw new Error(`stage ${ev.stage_id} is marked abandoned, but its transaction can still be mined until height ${expiry} (your tip ${tip})`);
  }
}

export interface SignerPriceCheck {
  /** The signer's own ZEC/USD price (USD micros), e.g. its own look at several exchanges. Mandatory on mainnet when signing. */
  referenceMicros?: number;
  /** Absolute cap on what one stage may pay out in total, zat. */
  maxStageZat?: number;
}

export function checkStage(o: OrderFile, ss: SignedOrderStage, pczt: string, opts: { maxUsdCents: number; signed?: string[]; coordinator: boolean } & SignerPriceCheck): { expect: Expect; check: PayoutCheck } {
  const st = orderFileState(o, opts.maxUsdCents);
  if (ss.instruction.quote) checkQuoteSources(ss.instruction.quote);
  checkStageAmounts(o, ss, opts);
  const issued = new Date(ss.instruction.issued_at);
  const age = (Date.now() - issued.getTime()) / 1000;
  if (!Number.isFinite(age) || age < -60) throw new Error("instruction is dated in the future");
  if (!opts.coordinator && age > SIGNER_MAX_DELAY_S) throw new Error(`instruction is ${Math.round(age / 60)} min old: ask for a new one`);
  const e = checkOrderStage(st, ss, { signed: opts.signed, now: opts.coordinator ? new Date() : issued, reference_price_micros: opts.referenceMicros });
  const expect: Expect = { to: e.to, min: e.min, max: e.max, memo: e.memo, exact: e.exact, change: e.change };
  return { expect, check: checkPayout(pczt, expect, o.terms.group_ak) };
}

/**
 * Price-independent bounds a signer applies on top of the stage plan: with its own reference
 * price, the main payment may be at most the stage's dollar value at that price plus the price
 * tolerance; with --max-stage-zat, everything the stage pays out together is capped.
 */
export function checkStageAmounts(o: OrderFile, ss: SignedOrderStage, opts: SignerPriceCheck) {
  const ins = ss.instruction;
  const total = ins.payments.reduce((a, p) => a + p.zat, 0);
  if (opts.maxStageZat !== undefined && total > opts.maxStageZat) throw new Error(`stage pays ${total} zat in total, above this signer's cap of ${opts.maxStageZat} zat`);
  if (opts.referenceMicros !== undefined && ins.stage !== "return_deposit") {
    const fair = zatForFiat(ins.fiat_usd_cents, opts.referenceMicros);
    const bound = Math.floor((fair * (10_000 + o.terms.price_tolerance_bps)) / 10_000);
    if (ins.payments[0].zat > bound) throw new Error(`stage pays ${ins.payments[0].zat} zat to the ${ins.payments[0].party}, above $${(ins.fiat_usd_cents / 100).toFixed(2)} at this signer's price (${bound} zat with tolerance)`);
    // The reserve gets at most the network-fee budget, the PriceLock surplus of the tranche fixed at
    // funding over the amount due at this signer's price (ZEC rose since funding), and the tolerance.
    const reserve = ins.payments.filter((p) => p.party === "reserve").reduce((a, p) => a + p.zat, 0);
    const surplus = Math.max(0, ins.tranche_zat - fair);
    const reserveCap = o.terms.network_fee_budget_zat + surplus + Math.floor((fair * o.terms.price_tolerance_bps) / 10_000);
    if (reserve > reserveCap) throw new Error(`stage pays ${reserve} zat to the reserve, above this signer's cap of ${reserveCap} zat (fee budget + surplus ${surplus} of the tranche over the amount due at its price + ${o.terms.price_tolerance_bps} bps)`);
  }
}

/** Signing on mainnet needs the signer's own reference price. */
function needReference(opts: SignerPriceCheck) {
  if (MAINNET && opts.referenceMicros === undefined) throw new Error("on mainnet every signer checks the price itself: add --reference-price-usd <your own ZEC/USD price>");
}

function describe(o: OrderFile, ss: SignedOrderStage, c: PayoutCheck) {
  const ins = ss.instruction;
  const who = (to: string) => (to === o.terms.seller_address ? "seller" : to === o.terms.buyer_refund_address ? "client refund address" : to === o.terms.reserve_address ? "reserve" : "UNKNOWN");
  say(`  stage ${ins.stage_id} (${ins.transition.event}), issued by the ${ins.issuer} at ${ins.issued_at}`);
  for (const p of ins.payments) say(`    pays ${p.zat} zat to the ${who(p.to)} ${p.to.slice(0, 16)}…${p.to.slice(-8)}`);
  say(`    change ${ins.change?.zat ?? 0} zat back to the escrow; network fee ${c.fee} zat; memo "${ins.memo}"`);
  say(`    PCZT checked: every output opened and matched; sighash ${c.sighash}; ${c.alphas.length} spend(s)`);
}

/** Coordinator: build and prove the PCZT for a stage from the escrow's view-only wallet. */
export async function buildStage(dir: string, stagePath: string, maxUsdCents: number, allowMainnet: boolean): Promise<string> {
  needMainnetFlag(allowMainnet);
  const o = loadOrderFile(join(dir, "order.json"));
  const ss = readJson<SignedOrderStage>(stagePath);
  const st = orderFileState(o, maxUsdCents);
  checkOrderStage(st, ss);
  const ins = ss.instruction;
  const w = join(dir, "wallet");
  await waitChain(`the escrow's ${fmt(st.escrow_zat)} to be spendable`, () => { const b = balance(w); return { ok: b.ironwood >= st.escrow_zat, tip: b.tip }; }, 120);
  const out = join(dir, `stage-${ins.seq}.pczt`);
  const uri = zip321Uri(ins.payments.map((p, i) => ({ to: p.to, amount_zat: p.zat, memo: i === 0 ? ins.memo : `${ins.memo} ${p.party}` })));
  devtool(["pczt", "-w", w, "create", "--payment-uri", uri, "--target-note-count", "1", "--output", out], { quiet: true });
  const proven = out.replace(/\.pczt$/, ".proven.pczt");
  devtool(["pczt", "-w", w, "prove", out, "--output", proven], { quiet: true });
  const { check } = checkStage(o, ss, proven, { maxUsdCents, coordinator: true });
  say(`order ${o.terms.order_id}: built ${proven}`);
  describe(o, ss, check);
  say("  the transaction expires about 120 blocks (~50 min) after it was built: collect the signature shares before then");
  return proven;
}

interface KeyFile { party: string; identifier: string }
const keyInfo = (keyPath: string) => readJson<KeyFile>(keyPath);

/**
 * Any signer: fresh single-use commitments (secret nonces stay in <dir>/nonces, mode 0600 in a
 * 0700 directory). Just in time (preferred): with `stage`, the signer first checks the stage and
 * the PCZT on its own copy of the order and makes one commitment per spend of that PCZT, so no
 * nonce waits on disk longer than one payout. Without `stage`: a pool of `count` commitments.
 */
export function commitPool(keyPath: string, dir: string, count: number, stage?: { order: string; stage: string; pczt: string; maxUsdCents: number; eventKey?: string } & SignerPriceCheck & SignerChain): string[] {
  const { party } = keyInfo(keyPath);
  let n = count;
  let tag = "";
  if (stage) {
    const o = loadOrderFile(stage.order);
    const ss = readJson<SignedOrderStage>(stage.stage);
    needReference(stage);
    signerPreconditions(o, stage.maxUsdCents, { key: keyPath, dir, eventKey: stage.eventKey });
    const tip = signerTip(stage);
    checkAbandoned(o, keyPath, tip, stage.wallet);
    ownWalletCheck(o, ss, stage);
    const { check } = checkStage(o, ss, stage.pczt, { ...stage, coordinator: false });
    checkExpiry(check.expiry_height, tip);
    say(`${party}: order ${o.terms.order_id}`);
    describe(o, ss, check);
    n = check.alphas.length;
    tag = `s${stageSeq(ss)}-`;
  }
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const id = `${tag}${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    const commit = join(dir, `${party}-${id}.commit.json`);
    frost(["commit", "--key", keyPath, "--nonces-out", join(dir, "nonces", `${id}.json`), "--commitments-out", commit]);
    out.push(commit);
  }
  say(`${party}: ${n} commitment(s): ${out.map((f) => basename(f)).join(", ")} (public; the nonces stay in ${join(dir, "nonces")})`);
  return out;
}

/** Coordinator: one signing package per spend from two parties' commitments (one commitment per spend each). */
export function makePackages(dir: string, stagePath: string, pczt: string, commits: string[], maxUsdCents: number): string[] {
  const o = loadOrderFile(join(dir, "order.json"));
  const ss = readJson<SignedOrderStage>(stagePath);
  const { check } = checkStage(o, ss, pczt, { maxUsdCents, coordinator: true });
  const byId = new Map<string, string[]>();
  for (const c of commits) {
    const id = readJson<{ identifier: string }>(c).identifier;
    byId.set(id, [...(byId.get(id) ?? []), c]);
  }
  if (byId.size !== 2) throw new Error("give the commitments of exactly two parties");
  const lists = [...byId.values()];
  if (lists.some((l) => l.length < check.alphas.length)) throw new Error(`each party needs ${check.alphas.length} commitment(s), one per spend`);
  const out: string[] = [];
  check.alphas.forEach((alpha, i) => {
    const tmp = join(dir, `.package-${stageSeq(ss)}-${i}.frost.json`);
    frost(["package", "--message", check.sighash, "--commitments", lists[0][i], lists[1][i], "--out", tmp]);
    const p = join(dir, `package-${stageSeq(ss)}-${i}.json`);
    writeJson(p, { schema: PACKAGE_SCHEMA, order_id: o.terms.order_id, stage_id: ss.instruction.stage_id, sighash: check.sighash, alpha, package: readJson(tmp) });
    rmSync(tmp);
    for (const l of lists) renameUsed(l[i]);
    out.push(p);
  });
  say(`order ${o.terms.order_id}: ${out.length} signing package(s) for sighash ${check.sighash.slice(0, 16)}…: ${out.map((f) => basename(f)).join(", ")}`);
  return out;
}

function renameUsed(f: string) {
  const used = join(dirname(f), "used");
  mkdirSync(used, { recursive: true });
  if (existsSync(f)) renameSync(f, join(used, basename(f)));
}

/** One entry per stage this key share signed: the only sighash it may sign for that stage. */
export interface LedgerEntry {
  sighash: string;
  expiry_height?: number;
  at: string;
  /** Funding acknowledgement: the funding quote's price and this signer's own price at that time. */
  funding_price_micros?: number;
  reference_micros?: number;
}

const fundingKey = (orderId: string) => `funding/${orderId}`;

/**
 * A signer, soon after Predge records the deposit: check the funding quote against its own price
 * at that time (within the terms' tolerance) and the deposit against its own view-only wallet,
 * then record the acknowledgement in its ledger. commit and sign refuse a funded order until this
 * signer acknowledged that funding: the tranches every later payout is priced from come from it.
 */
export function ackFunding(opts: { order: string; key: string; dir: string; maxUsdCents: number; referenceMicros?: number; wallet?: string }) {
  if (opts.referenceMicros === undefined) throw new Error("give --reference-price-usd <your own ZEC/USD price now>");
  if (MAINNET && !opts.wallet) throw new Error("on mainnet give --wallet <your view-only wallet of the escrow>");
  const o = loadOrderFile(opts.order);
  const st = signerOrderState(o, opts.maxUsdCents, groupFor(opts));
  const funded = o.events.find((e) => e.envelope.event.type === "funded");
  if (!funded || funded.envelope.event.type !== "funded") throw new Error("the order has no funded event");
  const q = funded.envelope.event.quote.quote.price_micros;
  const diffBps = (Math.abs(q - opts.referenceMicros) * 10_000) / opts.referenceMicros;
  if (diffBps > o.terms.price_tolerance_bps)
    throw new Error(`the funding quote $${(q / 1e6).toFixed(2)} is ${diffBps.toFixed(0)} bps from your price $${(opts.referenceMicros / 1e6).toFixed(2)}, more than ${o.terms.price_tolerance_bps}: do not acknowledge; tell Predge and the arbiter`);
  if (opts.wallet) checkOnChain(o, st, opts.wallet);
  const h = sha256(canonical(funded.envelope));
  withLedgerLock(opts.key, () => {
    const l = readLedger(opts.key);
    const old = l[fundingKey(o.terms.order_id)];
    if (old && old.sighash !== h) throw new Error("you acknowledged another funded event for this order");
    l[fundingKey(o.terms.order_id)] = { sighash: h, at: new Date().toISOString(), funding_price_micros: q, reference_micros: opts.referenceMicros };
    writeLedger(opts.key, l);
  });
  say(`${keyInfo(opts.key).party}: funding of ${o.terms.order_id} acknowledged: ${st.funded_zat} zat at $${(q / 1e6).toFixed(2)}/ZEC, your price $${(opts.referenceMicros / 1e6).toFixed(2)} (${diffBps.toFixed(0)} bps)`);
}

/** commit and sign: a funded order needs this signer's own acknowledgement of that funding. */
function needFundingAck(o: OrderFile, keyPath: string) {
  const funded = o.events.find((e) => e.envelope.event.type === "funded");
  if (!funded) return;
  const ack = readLedger(keyPath)[fundingKey(o.terms.order_id)];
  if (!ack || ack.sighash !== sha256(canonical(funded.envelope)))
    throw new Error("you have not acknowledged this order's funding: run order ack-funding with your own price (soon after the deposit is recorded)");
}
export type Ledger = Record<string, LedgerEntry>;
/** The ledger sits at a fixed path next to the key share, whatever directory a command is run with. */
export const ledgerPath = (keyPath: string) => join(dirname(keyPath), "signed-stages.json");
export function readLedger(keyPath: string): Ledger {
  const p = ledgerPath(keyPath);
  if (!existsSync(p)) return {};
  const l = readJson<Ledger | string[]>(p);
  // Older ledgers listed stage ids only: any sighash for those stages is refused.
  return Array.isArray(l) ? Object.fromEntries(l.map((id) => [id, { sighash: "unknown", at: "" }])) : l;
}
function writeLedger(keyPath: string, l: Ledger) {
  const p = ledgerPath(keyPath);
  const tmp = `${p}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(l, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  renameSync(tmp, p);
}

/**
 * Record (stage -> sighash) before any share for it is released. The same sighash may be signed
 * again (another spend of the same transaction); a different one for the same stage is always
 * refused. An expired transaction is redone under a new stage seq (stage_abandoned).
 */
export function claimStage(keyPath: string, stageId: string, sighash: string, expiryHeight: number | undefined): void {
  withLedgerLock(keyPath, () => {
    const l = readLedger(keyPath);
    const old = l[stageId];
    if (old && old.sighash !== sighash)
      throw new Error(`stage ${stageId} was already signed for sighash ${old.sighash}: refusing a second transaction for the same stage (an expired one is redone under a new stage seq)`);
    l[stageId] = { sighash, expiry_height: expiryHeight, at: new Date().toISOString() };
    writeLedger(keyPath, l);
  });
}

/**
 * The ledger's read-modify-write runs under an O_EXCL lock file next to it, so two signing runs
 * cannot both read the old ledger. The lock records the pid and host of its holder. A lock whose
 * holder is on this host and no longer running is stale and is broken safely; any other lock is
 * left for the signer to remove by hand after checking that no signing run is active.
 */
export function withLedgerLock<T>(keyPath: string, f: () => T): T {
  const lock = `${ledgerPath(keyPath)}.lock`;
  const me = JSON.stringify({ pid: process.pid, host: hostname(), at: new Date().toISOString() });
  for (let i = 0; ; i++) {
    try {
      writeFileSync(lock, me, { flag: "wx", mode: 0o600 });
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      if (staleLock(lock)) {
        say(`  breaking a stale ledger lock (${readFileSync(lock, "utf8")}): its process is no longer running on this host`);
        rmSync(lock, { force: true });
        continue;
      }
      if (i >= 50) throw new Error(`the ledger is locked (${lock}: ${safeRead(lock)}): another signing run is active, or one crashed on another host; remove the lock by hand only if no signing run is active`);
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    }
  }
  try {
    return f();
  } finally {
    rmSync(lock, { force: true });
  }
}

const safeRead = (p: string) => { try { return readFileSync(p, "utf8"); } catch { return "?"; } };

/** A lock written by a process on this host that no longer exists. */
export function staleLock(lock: string): boolean {
  let holder: { pid?: number; host?: string };
  try { holder = JSON.parse(readFileSync(lock, "utf8")); } catch { return false; }
  if (holder.host !== hostname() || !Number.isSafeInteger(holder.pid)) return false;
  try {
    process.kill(holder.pid!, 0);
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ESRCH";
  }
}

/** Take the nonces file for a commitment atomically: only one signing run can ever get it. */
export function claimNonces(nonces: string): string {
  const inuse = `${nonces}.inuse`;
  try {
    renameSync(nonces, inuse);
  } catch {
    throw new Error(`the nonces for ${basename(nonces, ".json")} were already used or are in use: ask for a package with a fresh commitment`);
  }
  return inuse;
}

/**
 * Any signer, on its own machine with its own share: check the stage and the PCZT against its own
 * copy of the order, then produce one signature share per package with `zescrow-frost sign-pczt`.
 * The nonces are found by matching this party's commitment inside the package, and are deleted.
 * The nonces are claimed atomically (renamed to .inuse); the ledger next to the key share records
 * stage -> sighash before any share is released, and a second transaction for a stage is refused.
 */
export function signStage(opts: { order: string; stage: string; pczt: string; key: string; packages: string[]; dir: string; maxUsdCents: number; coordinator: boolean; allowMainnet?: boolean; eventKey?: string } & SignerPriceCheck & SignerChain): string[] {
  needMainnetFlag(!!opts.allowMainnet);
  needReference(opts);
  const o = loadOrderFile(opts.order);
  const ss = readJson<SignedOrderStage>(opts.stage);
  const me = keyInfo(opts.key);
  signerPreconditions(o, opts.maxUsdCents, opts);
  const tip = signerTip(opts);
  checkAbandoned(o, opts.key, tip, opts.wallet);
  ownWalletCheck(o, ss, opts);
  const { expect, check } = checkStage(o, ss, opts.pczt, { ...opts });
  say(`${me.party}: order ${o.terms.order_id}`);
  describe(o, ss, check);
  const groupAk = frost(["ak", "--group", groupFor(opts)]).trim();
  if (groupAk !== o.terms.group_ak) throw new Error(`this key's group ${groupAk} is not the order's escrow group ${o.terms.group_ak}`);
  const mine = readdirSync(opts.dir).filter((f) => f.startsWith(`${me.party}-`) && f.endsWith(".commit.json")).map((f) => join(opts.dir, f));
  const used = join(opts.dir, "used");
  if (existsSync(used)) mine.push(...readdirSync(used).filter((f) => f.startsWith(`${me.party}-`) && f.endsWith(".commit.json")).map((f) => join(used, f)));
  // The ledger entry is written before any share leaves this machine.
  checkExpiry(check.expiry_height, tip);
  claimStage(opts.key, ss.instruction.stage_id, check.sighash, check.expiry_height);
  const out: string[] = [];
  for (const pk of opts.packages) {
    const p = readJson<{ schema: string; stage_id: string; sighash: string; alpha: string; package: { signing_commitments: Record<string, unknown> } }>(pk);
    if (p.schema !== PACKAGE_SCHEMA || p.stage_id !== ss.instruction.stage_id) throw new Error(`${pk} is not a package for stage ${ss.instruction.stage_id}`);
    if (p.sighash !== check.sighash) throw new Error(`${pk} is for sighash ${p.sighash}, not this PCZT's ${check.sighash}`);
    const myCommit = p.package.signing_commitments[me.identifier];
    if (!myCommit) throw new Error(`${pk} has no commitment of the ${me.party}`);
    const commitFile = mine.find((f) => canonical(readJson<{ commitments: unknown }>(f).commitments) === canonical(myCommit));
    if (!commitFile) throw new Error(`${pk} uses a commitment of the ${me.party} that is not in ${opts.dir}`);
    const id = basename(commitFile).slice(me.party.length + 1, -".commit.json".length);
    const nonces = claimNonces(join(opts.dir, "nonces", `${id}.json`));
    const tmpPkg = join(opts.dir, `.pkg-${id}.json`);
    const tmpShare = join(opts.dir, `.share-${id}.json`);
    writeJson(tmpPkg, p.package);
    try {
      signPayout(opts.pczt, expect, { key: opts.key, nonces, package: tmpPkg, randomizer: p.alpha, out: tmpShare });
    } finally {
      rmSync(tmpPkg, { force: true });
    }
    const share = join(opts.dir, `${me.party}-${stageSeq(ss)}-${check.alphas.indexOf(p.alpha)}.sigshare.json`);
    writeJson(share, { schema: SIGSHARE_SCHEMA, order_id: o.terms.order_id, stage_id: ss.instruction.stage_id, sighash: check.sighash, alpha: p.alpha, party: me.party, share: readJson(tmpShare) });
    rmSync(tmpShare);
    renameUsed(commitFile);
    out.push(share);
  }
  say(`  signed: send ${out.map((f) => basename(f)).join(", ")}`);
  return out;
}

/**
 * Before a signer commits or signs: its own group.json matches the terms (group key, transcript,
 * every role's event key), and this signer itself signed escrow_verified for these terms with the
 * event key it gives here (--event-key), so it signs only for an escrow it checked itself.
 */
function signerPreconditions(o: OrderFile, maxUsdCents: number, opts: { key: string; dir: string; eventKey?: string }) {
  const role = keyInfo(opts.key).party as Issuer;
  signerOrderState(o, maxUsdCents, groupFor(opts));
  if (!opts.eventKey) throw new Error(`give --event-key <your ${role} event key>: you sign only for an escrow you verified with it`);
  const pub = eventKey(opts.eventKey).pubHex;
  const mine = o.events.find((e) => e.envelope.event.type === "escrow_verified" && e.envelope.issuer === role && e.envelope.issuer_pubkey === pub);
  if (!mine) throw new Error(`no escrow_verified signed by the ${role} with ${pub.slice(0, 16)}… in this order: run order verify-escrow first`);
  needFundingAck(o, opts.key);
}

function groupFor(opts: { key: string; dir: string }): string {
  for (const g of [join(dirname(opts.key), "group.json"), join(opts.dir, "group.json")]) if (existsSync(g)) return g;
  throw new Error("no group.json next to the key share or in the signer's directory");
}

/** Coordinator: aggregate the shares, put the signatures into the PCZT, broadcast, wait, record the stage. */
export async function finishStage(dir: string, stagePath: string, pczt: string, shares: string[], maxUsdCents: number, allowMainnet: boolean): Promise<StageRecord> {
  needMainnetFlag(allowMainnet);
  const file = join(dir, "order.json");
  const o = loadOrderFile(file);
  const ss = readJson<SignedOrderStage>(stagePath);
  const st = orderFileState(o, maxUsdCents);
  const { check } = checkStage(o, ss, pczt, { maxUsdCents, coordinator: false });
  const byAlpha = new Map<string, { party: string; file: string }[]>();
  for (const f of shares) {
    const s = readJson<{ schema: string; stage_id: string; sighash: string; alpha: string; party: string; share: unknown }>(f);
    if (s.schema !== SIGSHARE_SCHEMA || s.stage_id !== ss.instruction.stage_id || s.sighash !== check.sighash) throw new Error(`${f} is not a share for this stage and PCZT`);
    const tmp = join(dir, `.agg-${s.party}-${check.alphas.indexOf(s.alpha)}.json`);
    writeJson(tmp, s.share);
    byAlpha.set(s.alpha, [...(byAlpha.get(s.alpha) ?? []), { party: s.party, file: tmp }]);
  }
  const sigs = new Map<string, string>();
  try {
    for (const [alpha, list] of byAlpha) {
      if (list.length !== 2 || list[0].party === list[1].party) throw new Error(`spend ${alpha.slice(0, 8)}… needs shares from two different parties`);
      const pkg = join(dir, `package-${stageSeq(ss)}-${check.alphas.indexOf(alpha)}.json`);
      const inner = join(dir, `.agg-package-${check.alphas.indexOf(alpha)}.json`);
      writeJson(inner, readJson<{ package: unknown }>(pkg).package);
      sigs.set(alpha, frost(["aggregate", "--group", join(dir, "group.json"), "--package", inner, "--randomizer", alpha, "--shares", ...list.map((x) => x.file)]).trim());
      rmSync(inner);
      say(`  aggregated spend ${alpha.slice(0, 8)}… from ${list.map((x) => x.party).join(" + ")} (verified against the rerandomized group key)`);
    }
  } finally {
    for (const list of byAlpha.values()) for (const x of list) rmSync(x.file, { force: true });
  }
  const signed = pczt.replace(/(\.proven)?\.pczt$/, ".signed.pczt");
  await zcashSign(pczt, signed, async (sighash, rands) => {
    if (sighash !== check.sighash) throw new Error("zcash-sign derived another sighash");
    return rands.map((r) => {
      const s = sigs.get(r.alpha);
      if (!s) throw new Error(`no signature for spend ${r.index}`);
      return s;
    });
  });
  const w = join(dir, "wallet");
  const txid = devtool(["pczt", "-w", w, "send", "-s", LIGHTWALLETD, signed], { quiet: true }).trim().split("\n").pop()!;
  say(`order ${o.terms.order_id}: stage ${ss.instruction.stage_id} tx ${txid} broadcast`);
  let height: number | undefined;
  await waitChain("the stage to be mined", () => { const b = balance(w); height = minedHeight(w, txid); return { ok: height !== undefined, tip: b.tip }; });
  const rec: StageRecord = { after_event: st.event_seq, stage: ss, txid, height };
  const next = applyOrderStage(st, ss);
  const now = loadOrderFile(file);
  now.stages.push(rec);
  writeJson(file, now);
  say(`  mined at ${height}; milestones ${JSON.stringify(next.shares)}, escrow ${fmt(next.escrow_zat)}${next.status === "closed" ? " (empty, order closed)" : ""}`);
  say(`  send the updated order.json to the other parties`);
  return rec;
}

/** The network name zescrow-frost escrow-check expects for this run. */
const escrowNet = () => (NETWORK === "regtest" ? "regtest" : MAINNET ? "main" : "test");

interface GroupInfo { dkg_transcript?: string; event_keys?: Record<string, string> }

/**
 * A signer's own group.json against the terms: the group key, the DKG transcript and, for a DKG
 * group, each role's event key exactly as verified on its signed round-1 file. So the keys that
 * sign events and instructions are the keys whose holders ran this DKG.
 */
export function checkTermsAgainstGroup(t: OrderTerms, groupFile: string) {
  const ak = frost(["ak", "--group", groupFile]).trim();
  if (ak !== t.group_ak) throw new Error(`your group.json has group key ${ak}; the terms name ${t.group_ak}: stop`);
  const g = readJson<GroupInfo>(groupFile);
  if ((g.dkg_transcript ?? null) !== (t.dkg_transcript ?? null)) throw new Error(`your DKG transcript ${g.dkg_transcript} is not the terms' ${t.dkg_transcript}: stop`);
  if (!g.event_keys) {
    if (MAINNET || t.dkg_transcript) throw new Error("your group.json has no DKG event keys (re-run dkg-finish with this version): stop");
    return;
  }
  const roles: [string, string | undefined][] = [["operator", t.operator_pubkey], ["arbiter", t.arbiter_pubkey], ["policy", t.policy_pubkey]];
  for (const [role, key] of roles)
    if (g.event_keys[role] !== key) throw new Error(`the terms' ${role} key ${key} is not the key that signed the ${role}'s DKG round-1 file (${g.event_keys[role]}): stop`);
}

/** The order state a signer acts on: its own group.json checked against the terms first. */
/** Highest price tolerance a signer accepts in the terms. */
export const MAX_PRICE_TOLERANCE_BPS = 200;

export function signerOrderState(o: OrderFile, maxUsdCents: number, groupFile: string): OrderState {
  checkTermsAgainstGroup(o.terms, groupFile);
  if (o.terms.price_tolerance_bps > MAX_PRICE_TOLERANCE_BPS)
    throw new Error(`the terms allow a price tolerance of ${o.terms.price_tolerance_bps} bps; a signer accepts at most ${MAX_PRICE_TOLERANCE_BPS}`);
  return orderFileState(o, maxUsdCents);
}

/**
 * Operator or arbiter, before funding: check on this machine that the order's escrow belongs to
 * the group this party's own DKG produced (group key, DKG transcript, address and UFVK, on this
 * network, Orchard only), then sign escrow_verified over exactly those values.
 */
export function verifyEscrow(orderPath: string, groupFile: string, keyPath: string, issuer: Issuer, outDir: string, maxUsdCents: number): string {
  const o = loadOrderFile(orderPath);
  const t = o.terms;
  const st = signerOrderState(o, maxUsdCents, groupFile);
  const ak = t.group_ak;
  const transcript = t.dkg_transcript ?? null;
  if (issuerKey(t, issuer) !== eventKey(keyPath).pubHex) throw new Error(`--key is not the ${issuer}'s event key in the terms`);
  say(frost(["escrow-check", "--group", groupFile, "--ufvk", t.escrow_ufvk, "--address", t.escrow_address, "--network", escrowNet()]).trim());
  const se = signOrderEvent(st, { type: "escrow_verified", terms_sha256: st.terms_sha256, group_ak: ak, dkg_transcript: transcript, escrow_address: t.escrow_address, escrow_ufvk: t.escrow_ufvk }, issuer, eventKey(keyPath));
  applyOrderEvent(st, se);
  const out = join(outDir, `event-${se.envelope.seq}-escrow_verified-${issuer}.json`);
  writeJson(out, se);
  say(`order ${t.order_id}: escrow_verified signed by the ${issuer} (terms sha256 ${st.terms_sha256}); send ${out}`);
  return out;
}

// ---------- anyone: inspect ----------

/**
 * With this party's own view-only wallet of the escrow (`zcash-devtool wallet init-fvk` with the
 * terms' UFVK): every recorded transaction (deposit and stages) is mined at the recorded height,
 * and the escrow holds what the order state says.
 */
export function checkOnChain(o: OrderFile, st: OrderState, wallet: string) {
  const b = balance(wallet);
  const txs: { what: string; txid: string; height?: number }[] = [];
  for (const e of o.events) if (e.envelope.event.type === "funded" && e.envelope.event.fund_txid) txs.push({ what: "deposit", txid: e.envelope.event.fund_txid });
  for (const r of o.stages) txs.push({ what: r.stage.instruction.stage_id, txid: r.txid, height: r.height });
  for (const x of txs) {
    const h = minedHeight(wallet, x.txid);
    if (h === undefined) throw new Error(`${x.what}: tx ${x.txid} is not mined in this escrow's view-only wallet`);
    if (x.height !== undefined && h !== x.height) throw new Error(`${x.what}: tx ${x.txid} is mined at ${h}, the order says ${x.height}`);
    say(`  on chain: ${x.what} tx ${x.txid.slice(0, 16)}… mined at ${h}`);
  }
  if (b.total !== st.escrow_zat) throw new Error(`the escrow holds ${b.total} zat on chain, the order state says ${st.escrow_zat}`);
  say(`  on chain: the escrow holds ${b.total} zat, as the order state says (tip ${b.tip})`);
}

export function showOrder(orderPath: string, maxUsdCents: number, groupFile?: string, wallet?: string) {
  const o = loadOrderFile(orderPath);
  const t = o.terms;
  const st = orderFileState(o, maxUsdCents);
  say(`order ${t.order_id} (${NETWORK}): $${(t.amount_usd_cents / 100).toFixed(2)}, status ${st.status}, milestones ${JSON.stringify(st.shares)}${st.disputed ? ", DISPUTE OPEN" : ""}${st.refund_due ? ", REFUND DUE" : ""}`);
  say(`  terms sha256 ${st.terms_sha256}`);
  say(`  split ${t.split.preview / 100}% preview / ${t.split.acceptance / 100}% acceptance; cap checked: $${(maxUsdCents / 100).toFixed(2)}`);
  say(`  price tolerance ${t.price_tolerance_bps} bps (signers accept at most ${MAX_PRICE_TOLERANCE_BPS}); quote max age ${t.quote_max_age_s} s; network fee budget ${t.network_fee_budget_zat} zat`);
  say(`  seller ${t.seller_address}`);
  say(`  client refund ${t.buyer_refund_address}`);
  say(`  reserve ${t.reserve_address}`);
  say(`  escrow ${t.escrow_address}`);
  say(`  group key ${t.group_ak}`);
  say(`  event keys: operator ${t.operator_pubkey}, arbiter ${t.arbiter_pubkey}, policy ${t.policy_pubkey ?? "-"}; quote key ${t.quote_pubkey}`);
  if (groupFile) {
    const ak = frost(["ak", "--group", groupFile]).trim();
    if (ak !== t.group_ak) throw new Error(`group.json has group key ${ak}, the terms name ${t.group_ak}: do not fund`);
    say(`  ${frost(["escrow-check", "--group", groupFile, "--ufvk", t.escrow_ufvk, "--address", t.escrow_address, "--network", escrowNet()]).trim()}`);
  }
  for (const e of o.events) say(`  event ${e.envelope.seq} ${e.envelope.event.type}${"decision" in e.envelope.event ? ` ${e.envelope.event.decision}` : ""} by the ${e.envelope.issuer} at ${e.envelope.at}`);
  for (const r of o.stages) say(`  stage ${r.stage.instruction.stage_id}: tx ${r.txid} @${r.height ?? "?"}`);
  if (wallet) checkOnChain(o, st, wallet);
}

// ---------- CLI ----------

function parseFlags(argv: string[], bool: string[] = []): Record<string, string[]> {
  const f: Record<string, string[]> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) throw new Error(`unexpected argument ${a}`);
    const k = a.slice(2);
    if (bool.includes(k)) { f[k] = ["1"]; continue; }
    const vals: string[] = [];
    while (i + 1 < argv.length && !argv[i + 1].startsWith("--")) vals.push(argv[++i]);
    if (!vals.length) throw new Error(`--${k} needs a value`);
    (f[k] ??= []).push(...vals);
  }
  return f;
}

export const ORDER_USAGE = `order commands (each party runs only its own; ZESCROW_NETWORK=test|main selects the network):
  anyone    order event-key --out <pem>                                    new Ed25519 event key; prints the public key
  anyone    order show-key --key <pem>                                     print an event key's public key
  anyone    order show --order <order.json> [--group <group.json>] [--wallet <view-only wallet dir>]
              replay and verify the order; --group checks the escrow; --wallet checks every recorded tx and the balance on chain
  policy    order create --dir <d> --config <cfg.json> --group <group.json> --policy-key <pem> --quote-key <pem> [--allow-mainnet]
  policy    order funding --dir <d> --quote-key <pem> (--prices <exchange>=<usd>... | --price-usd <n> on testnet)   fix the deposit; prints the payment request
  policy    order wait-funding --dir <d> --policy-key <pem> [--allow-mainnet]
  op / arb  order event --order <order.json> --key <pem> --as operator|arbiter --type preview_delivered|accepted|dispute_opened|dispute_resolved
              [--evidence <file> | --evidence-text <text>] [--note <text>] [--by buyer|seller] [--reason <text>...] [--decision release_seller|refund_buyer] [--out-dir <d>]
  op / arb  order verify-escrow --order <order.json> --group <group.json> --key <pem> --as operator|arbiter   before funding
  signer    order ack-funding --order <order.json> --key <party.key.json> --reference-price-usd <n> --wallet <view-only wallet>   after funding
  policy    order abandon-stage --dir <d> --key <pem> --stage <stage.json> --pczt <p>   its tx expired unmined: redo under the next seq
  policy    order reject-deposit --dir <d> --key <pem> --reason <text>        deposit late / wrong / several notes: return it (stage return_deposit)
  policy    order add --dir <d> --events <event.json>...
  policy    order stage --dir <d> --key <pem> --stage preview_payout|acceptance_payout|refund --quote-key <pem> (--prices ... | --price-usd <n>)
  policy    order build --dir <d> --stage <stage.json> [--allow-mainnet]
  signer    order commit --key <party.key.json> --dir <d> --order <order.json> --stage <stage.json> --pczt <p>   (just in time; or --count <n> for a pool)
  policy    order package --dir <d> --stage <stage.json> --pczt <p> --commits <a.commit.json> <b.commit.json>
  signer    order sign --order <order.json> --stage <stage.json> --pczt <p> --key <party.key.json> --packages <package.json>... --dir <d> [--coordinator] [--allow-mainnet]
  policy    order finish --dir <d> --stage <stage.json> --pczt <p> --shares <a.sigshare.json> <b.sigshare.json> [--allow-mainnet]
  commit and sign need --event-key <pem> and --wallet <view-only wallet> (--chain-tip <height> on testnet only); they take --reference-price-usd <your own ZEC/USD price> (mandatory on mainnet) and --max-stage-zat <n>
  every command that reads an order takes --max-order-usd <n> (default 200)
  LIGHTWALLETD=<host:port> picks the lightwalletd a view-only wallet syncs through (default zecrocks); signers should not use one run by Predge`;

export async function orderCli(argv: string[]) {
  const [sub, ...rest] = argv;
  const f = parseFlags(rest, ["allow-mainnet", "coordinator"]);
  const one = (k: string, dflt?: string) => {
    const v = f[k]?.[0] ?? dflt;
    if (v === undefined) throw new Error(`--${k} is required`);
    return v;
  };
  const max = Math.round(Number(one("max-order-usd", "200")) * 100);
  if (!Number.isSafeInteger(max) || max <= 0) throw new Error("--max-order-usd must be a positive number");
  const allow = !!f["allow-mainnet"];
  const refMicros = () => (f["reference-price-usd"] ? Math.round(Number(f["reference-price-usd"][0]) * 1e6) : undefined);
  const maxStageZat = () => (f["max-stage-zat"] ? Number(f["max-stage-zat"][0]) : undefined);
  const quote = () => (f.prices ? medianQuote(one("quote-key"), f.prices) : handSetQuote(one("quote-key"), Number(one("price-usd"))));
  switch (sub) {
    case "event-key":
      return void console.log(newEventKey(one("out")));
    case "show-key":
      return void console.log(eventKey(one("key")).pubHex);
    case "show":
      return showOrder(one("order"), max, f.group?.[0], f.wallet?.[0]);
    case "create":
      return void createOrderFile(one("dir"), readJson<OrderConfig>(one("config")),
        { group: one("group"), policyKey: one("policy-key"), quoteKey: one("quote-key"), maxUsdCents: max, allowMainnet: allow });
    case "funding":
      return void requestFunding(one("dir"), quote(), max);
    case "wait-funding":
      return void (await waitFunding(one("dir"), one("policy-key"), max, allow));
    case "verify-escrow":
      return void verifyEscrow(one("order"), one("group"), one("key"), one("as") as Issuer, one("out-dir", dirname(one("order"))), max);
    case "event": {
      const as = one("as") as Issuer;
      return void signEventFile(one("order"), one("key"), as, {
        type: one("type") as OrderEvent["type"], evidence: f.evidence?.[0], evidenceText: f["evidence-text"]?.join(" "), note: f.note?.join(" "),
        by: f.by?.[0] as "buyer" | "seller" | undefined, reason: f.reason, decision: f.decision?.[0] as EventArgs["decision"],
      }, one("out-dir", dirname(one("order"))), max, f.group?.[0]);
    }
    case "ack-funding":
      return ackFunding({ order: one("order"), key: one("key"), dir: one("dir", dirname(one("key"))), maxUsdCents: max, referenceMicros: refMicros(), wallet: f.wallet?.[0] });
    case "abandon-stage":
      return void abandonStage(one("dir"), one("key"), (f.as?.[0] ?? "policy") as Issuer, one("stage"), one("pczt"), max);
    case "reject-deposit":
      return void rejectDeposit(one("dir"), one("key"), (f.as?.[0] ?? "policy") as Issuer, one("reason"), max, allow);
    case "add":
      return addEvents(one("dir"), f.events ?? [], max);
    case "stage": {
      const dir = one("dir");
      return void signStageFile(one("order", join(dir, "order.json")), one("key"), (f.as?.[0] ?? "policy") as Issuer, one("stage") as OrderStageKind,
        one("stage") === "return_deposit" ? undefined : quote(), dir, max);
    }
    case "build":
      return void (await buildStage(one("dir"), one("stage"), max, allow));
    case "commit":
      if (f.stage) needMainnetFlag(allow);
      return void commitPool(one("key"), one("dir"), Number(one("count", "1")),
        f.stage ? { order: one("order"), stage: one("stage"), pczt: one("pczt"), maxUsdCents: max, referenceMicros: refMicros(), maxStageZat: maxStageZat(), eventKey: f["event-key"]?.[0], wallet: f.wallet?.[0], chainTip: f["chain-tip"] ? Number(f["chain-tip"][0]) : undefined } : undefined);
    case "package":
      return void makePackages(one("dir"), one("stage"), one("pczt"), f.commits ?? [], max);
    case "sign":
      return void signStage({ order: one("order"), stage: one("stage"), pczt: one("pczt"), key: one("key"), packages: f.packages ?? [], dir: one("dir"), maxUsdCents: max, coordinator: !!f.coordinator, referenceMicros: refMicros(), maxStageZat: maxStageZat(),
        allowMainnet: allow, eventKey: f["event-key"]?.[0], wallet: f.wallet?.[0], chainTip: f["chain-tip"] ? Number(f["chain-tip"][0]) : undefined });
    case "finish":
      return void (await finishStage(one("dir"), one("stage"), one("pczt"), f.shares ?? [], max, allow));
    default:
      console.log(ORDER_USAGE);
  }
}

export type { OrderState };
