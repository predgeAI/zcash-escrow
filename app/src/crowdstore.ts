// CrowdStore mode: a fiat-denominated marketplace order held in a shielded 2-of-3 FROST escrow
// whose three key shares are all CrowdStore's, with PriceLock done by a real conversion to fiat at
// an exchange and back, and disputes decided by fixed rules over reputation data.
//
// Written against the two reasons CrowdStore gave for not adopting marketplace mode (deal.ts):
//
//   1. PriceLock. Obligations are in fiat; the PSP converts the received ZEC to fiat at a third-party
//      exchange and back to ZEC when a payout is due; CrowdStore carries no exchange-rate risk and
//      funds no reserve. Here the conversion is a stage of its own: the escrow may send the deposit
//      only to the exchange deposit address fixed in the terms, the PSP records the sale as a signed
//      conversion record, and when a payout is due the exchange buys ZEC back with the fiat and sends
//      it to the escrow address. The payout or refund then pays exactly the ZEC that came back,
//      which must be the fiat obligation at a signed quote (within the terms' tolerance). Nobody
//      tops anything up: the price move is absorbed by the fiat leg, as in CrowdStore's PriceLock.
//
//   2. Control. No outside co-signer and no outside arbiter. The key holders are CrowdStore's PSP
//      (hot signer that proposes stages), CrowdStore's rules engine (re-derives every stage from the
//      signed log and co-signs only that) and a CrowdStore recovery key kept offline. Any two sign.
//      A dispute is decided by `decideDispute`, a pure function of the signed delivery proof and a
//      signed reputation snapshot; the rules key signs the outcome, and every replica (and any
//      auditor) recomputes it and refuses a decision that differs. Predge holds no key: an auditor
//      can be given the escrow's viewing key and the log, and signs a receipt (`auditOrder`).
//
// What this does *not* do, plainly: while the deposit is at the exchange, it is custodied by the
// exchange under the PSP's account and the escrow constrains nothing; whether the ZEC comes back is
// up to the PSP and the exchange. And because every share is CrowdStore's, CrowdStore can move the
// escrow alone (two of its own keys). See docs/crowdstore-mode.md, "Who trusts whom".
//
// Pure: no chain, no files. crowdstore-run.ts runs it on a real escrow.

import { checkQuote, zatForFiat, type QuotePolicy, type SignedQuote } from "./pricelock.ts";
import { canonical, sha256, signCanonical, verifyCanonical, type ArbiterKey } from "./verdict.ts";
import { MARGINAL_FEE_ZAT, STAGE_SCHEMA, zip317Fee } from "./deal.ts";

export const CS_SCHEMA = "predge.zescrow.crowdstore-order/1";
export const CS_EVENT_SCHEMA = "predge.zescrow.crowdstore-event/1";
export const CS_AUDIT_SCHEMA = "predge.zescrow.crowdstore-audit/1";
export const RULES_VERSION = "crowdstore-rules/1";
export const BPS = 10_000;

export type ShareName = "seller" | "reward" | "fee";
export const SHARES: ShareName[] = ["seller", "reward", "fee"];

/** Convert (1 payment + change) and one final stage with up to 4 payments + devtool's zero change. */
export const CS_NETWORK_FEE_BUDGET_ZAT = zip317Fee(2) + zip317Fee(5) + MARGINAL_FEE_ZAT;

export interface DisputeRules {
  version: typeof RULES_VERSION;
  /** Seller reputation (0-100) at or above which a delivered order is released to the seller. */
  min_seller_score_release: number;
  /** Buyer reputation at or above which an unverified delivery is refunded, if the buyer outranks the seller. */
  min_buyer_score_refund: number;
}

export interface CsTerms {
  schema: typeof CS_SCHEMA;
  order_id: string;
  amount_usd_cents: number;
  split: { seller_bps: number; reward_bps: number; fee_bps: number };
  /** CrowdStore's fee (revenue) address. */
  fee_address: string;
  /** CrowdStore's operations address: receives the unused network fee budget when the escrow closes. */
  ops_address: string;
  /** The only address the deposit may be sent to for conversion. */
  exchange: { name: string; deposit_address: string; simulated: boolean };
  escrow_address: string;
  escrow_ufvk: string;
  group_ak: string;
  /** Who holds the three FROST shares (descriptive; all CrowdStore). */
  key_holders: { psp: string; rules: string; recovery: string };
  /** Ed25519: PSP (ordinary events, conversion records, stage instructions). */
  psp_pubkey: string;
  /** Ed25519: rules engine (dispute decisions only). */
  rules_pubkey: string;
  /** Ed25519: CrowdStore's reputation service (reputation snapshots only). */
  reputation_pubkey: string;
  /** Ed25519 of an optional auditor that signs receipts; it holds no FROST share. */
  auditor_pubkey: string | null;
  quote_pubkey: string;
  quote_max_age_s: number;
  price_tolerance_bps: number;
  /** How far an exchange execution may be from the signed quote, in bps. */
  conversion_tolerance_bps: number;
  dispute_rules: DisputeRules;
  network_fee_budget_zat: number;
}

export type DeliveryProof = "none" | "seller_claim" | "verified";
export type Outcome = "release_seller" | "refund_buyer" | "hold";

export type CsEvent =
  | { type: "funded"; funded_zat: number; quote: SignedQuote; paid_at: string; fund_txid?: string }
  /** The exchange sold the deposit: the PSP's signed conversion record. */
  | { type: "converted_to_fiat"; zat_sold: number; usd_cents_executed: number; quote: SignedQuote; exchange_ref: string }
  /** A payout address from the party's authenticated CrowdStore account (may come late). */
  | { type: "address_bound"; party: "seller" | "buyer"; address: string; source: string }
  | { type: "delivered"; proof: Exclude<DeliveryProof, "none">; evidence_sha256: string }
  | { type: "review"; sentiment: "positive" | "negative" }
  | { type: "review_updated"; sentiment: "positive" | "negative" }
  | { type: "dispute_opened"; by: "buyer" | "seller"; reason: string }
  /** Verified reputation data at the time of the dispute (issued by the reputation key). */
  | { type: "reputation_snapshot"; buyer_score: number; seller_score: number; source_sha256: string }
  /** Issued by the rules key; must equal decideDispute() over the state. */
  | { type: "dispute_decided"; outcome: Outcome; rule: string; inputs_sha256: string }
  /** The exchange bought ZEC with the fiat for these shares and sent it to the escrow address. */
  | { type: "zec_returned"; shares: ShareName[]; usd_cents: number; zat: number; quote: SignedQuote; exchange_ref: string; txid: string };

export type Issuer = "psp" | "rules" | "reputation";

export interface CsEnvelope {
  schema: typeof CS_EVENT_SCHEMA;
  order_id: string;
  seq: number;
  at: string;
  event: CsEvent;
  issuer: Issuer;
  issuer_pubkey: string;
}
export interface SignedCsEvent {
  envelope: CsEnvelope;
  signature: string;
}

export type ShareState = "locked" | "payable" | "frozen" | "paid" | "refunded";
export type Money = "zec_in_escrow" | "at_exchange" | "fiat_held" | "closed";

export interface CsState {
  terms: CsTerms;
  terms_sha256: string;
  status: "created" | "funded" | "closed";
  /** Where the order's value is: ZEC in the escrow, ZEC sent to the exchange, or fiat at the exchange. */
  money: Money;
  delivery: DeliveryProof;
  review: "none" | "positive" | "negative";
  disputed: boolean;
  refund_due: boolean;
  reputation: { buyer_score: number; seller_score: number; source_sha256: string; seq: number } | null;
  decisions: { outcome: Outcome; rule: string }[];
  addresses: { seller?: string; buyer?: string };
  shares: Record<ShareName, ShareState>;
  fiat_cents: Record<ShareName, number>;
  principal_zat: number;
  funded_zat: number;
  escrow_zat: number;
  /** Fiat still held at the exchange for this order, in USD cents. */
  fiat_held_cents: number;
  conversions: { direction: "to_fiat" | "to_zec"; zat: number; usd_cents: number; price_micros: number; exchange_ref: string }[];
  /** ZEC that came back for these shares and has not been paid out yet. */
  pending_return: { shares: ShareName[]; zat: number; usd_cents: number } | null;
  event_seq: number;
  next_stage_seq: number;
  executed: string[];
  log: string[];
}

export class IllegalTransition extends Error {}
const illegal = (m: string): never => { throw new IllegalTransition(m); };
const isInt = (n: unknown, min = 0): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= min;
const settled = (x: ShareState) => x === "paid" || x === "refunded";
const clone = <T>(s: T): T => JSON.parse(JSON.stringify(s)) as T;
const isHash = (h: string) => /^[0-9a-f]{64}$/.test(h);
/** The fee has no trigger of its own: it is due with or after the seller payout. */
const payableIn = (s: CsState, k: ShareName, with_: ShareName[]) =>
  k === "fee"
    ? !settled(s.shares.fee) && (s.shares.seller === "paid" || (with_.includes("seller") && s.shares.seller === "payable"))
    : s.shares[k] === "payable";

export const quotePolicy = (t: CsTerms): QuotePolicy =>
  ({ quote_pubkey: t.quote_pubkey, quote_max_age_s: t.quote_max_age_s, price_tolerance_bps: t.price_tolerance_bps });
function quoteOk(q: SignedQuote, t: CsTerms, at: Date) {
  try { return checkQuote(q, quotePolicy(t), at); } catch (e) { return illegal((e as Error).message); }
}

/** USD cents a ZEC amount is worth at a price, rounded down. */
export const fiatForZat = (zat: number, priceMicros: number) => Number((BigInt(zat) * BigInt(priceMicros)) / 1_000_000_000_000n);
const withinBps = (a: number, ref: number, bps: number) => Math.abs(a - ref) * BPS <= ref * bps;

export function validateCsTerms(t: CsTerms): void {
  if (t.schema !== CS_SCHEMA) throw new Error("not a crowdstore-order/1 terms object");
  if (!t.order_id || /[^A-Za-z0-9_.-]/.test(t.order_id)) throw new Error("order_id must be [A-Za-z0-9_.-]+");
  if (!isInt(t.amount_usd_cents, 1)) throw new Error("amount_usd_cents must be a positive integer");
  const { seller_bps, reward_bps, fee_bps } = t.split;
  if (![seller_bps, reward_bps, fee_bps].every((b) => isInt(b, 1)) || seller_bps + reward_bps + fee_bps !== BPS)
    throw new Error("split must be three positive integers summing to 10000 bps");
  const addrs = [t.fee_address, t.ops_address, t.exchange?.deposit_address, t.escrow_address];
  if (addrs.some((a) => !a) || new Set(addrs).size !== addrs.length) throw new Error("fee, ops, exchange deposit and escrow addresses are required and must differ");
  const keys = [t.psp_pubkey, t.rules_pubkey, t.reputation_pubkey, t.quote_pubkey];
  if (keys.some((k) => !k) || new Set(keys).size !== keys.length) throw new Error("psp, rules, reputation and quote keys are required and must differ");
  if (t.auditor_pubkey && keys.includes(t.auditor_pubkey)) throw new Error("the auditor key must not be a CrowdStore signing key");
  for (const k of ["escrow_ufvk", "group_ak"] as const) if (!t[k]) throw new Error(`${k} is required`);
  if (!isInt(t.quote_max_age_s, 1) || !isInt(t.price_tolerance_bps) || !isInt(t.conversion_tolerance_bps) || !isInt(t.network_fee_budget_zat))
    throw new Error("bad quote policy, conversion tolerance or fee budget");
  const r = t.dispute_rules;
  if (r?.version !== RULES_VERSION || !isInt(r.min_seller_score_release) || !isInt(r.min_buyer_score_refund) || r.min_seller_score_release > 100 || r.min_buyer_score_refund > 100)
    throw new Error(`dispute_rules must be ${RULES_VERSION} with scores 0..100`);
}

/** Split an integer total by the bps: seller and reward rounded down, the fee takes the rest. */
export function splitShares(total: number, s: CsTerms["split"]): Record<ShareName, number> {
  const seller = Number((BigInt(total) * BigInt(s.seller_bps)) / BigInt(BPS));
  const reward = Number((BigInt(total) * BigInt(s.reward_bps)) / BigInt(BPS));
  return { seller, reward, fee: total - seller - reward };
}

export function newCsOrder(terms: CsTerms): CsState {
  validateCsTerms(terms);
  return {
    terms, terms_sha256: sha256(canonical(terms)), status: "created", money: "zec_in_escrow", delivery: "none", review: "none",
    disputed: false, refund_due: false, reputation: null, decisions: [], addresses: {},
    shares: { seller: "locked", reward: "locked", fee: "locked" }, fiat_cents: splitShares(terms.amount_usd_cents, terms.split),
    principal_zat: 0, funded_zat: 0, escrow_zat: 0, fiat_held_cents: 0, conversions: [], pending_return: null,
    event_seq: 0, next_stage_seq: 1, executed: [], log: [],
  };
}

export const csFundingZat = (t: CsTerms, q: SignedQuote) => zatForFiat(t.amount_usd_cents, q.quote.price_micros) + t.network_fee_budget_zat;

// ---------- automated dispute rules ----------

export interface DisputeInputs {
  rules: DisputeRules;
  delivery: DeliveryProof;
  buyer_score: number;
  seller_score: number;
}

/**
 * crowdstore-rules/1. Deterministic: same inputs, same outcome, on every replica.
 *   R1 no delivery proof                                               -> refund_buyer
 *   R2 verified delivery, seller score >= min_seller_score_release     -> release_seller
 *   R3 verified delivery, seller below that                            -> hold
 *   R4 seller's claim only, buyer >= min_buyer_score_refund and buyer > seller -> refund_buyer
 *   R5 seller's claim only, seller score >= min_seller_score_release   -> release_seller
 *   R6 anything else                                                   -> hold
 */
export function decideDispute(i: DisputeInputs): { outcome: Outcome; rule: string } {
  const r = i.rules;
  if (i.delivery === "none") return { outcome: "refund_buyer", rule: "R1 no delivery proof" };
  if (i.delivery === "verified")
    return i.seller_score >= r.min_seller_score_release
      ? { outcome: "release_seller", rule: "R2 verified delivery, seller reputation at or above threshold" }
      : { outcome: "hold", rule: "R3 verified delivery, seller reputation below threshold" };
  if (i.buyer_score >= r.min_buyer_score_refund && i.buyer_score > i.seller_score)
    return { outcome: "refund_buyer", rule: "R4 unverified delivery, buyer reputation above threshold and above the seller's" };
  if (i.seller_score >= r.min_seller_score_release) return { outcome: "release_seller", rule: "R5 unverified delivery, seller reputation at or above threshold" };
  return { outcome: "hold", rule: "R6 no rule releases or refunds" };
}

export function disputeInputs(s: CsState): DisputeInputs {
  if (!s.reputation) return illegal("no reputation snapshot since the dispute was opened");
  return { rules: s.terms.dispute_rules, delivery: s.delivery, buyer_score: s.reputation.buyer_score, seller_score: s.reputation.seller_score };
}

// ---------- events ----------

const issuerKey = (t: CsTerms, i: Issuer) =>
  i === "psp" ? t.psp_pubkey : i === "rules" ? t.rules_pubkey : i === "reputation" ? t.reputation_pubkey : illegal("unknown issuer");
const ISSUER_OF: Partial<Record<CsEvent["type"], Issuer>> = { dispute_decided: "rules", reputation_snapshot: "reputation" };

export function signCsEvent(state: CsState, event: CsEvent, issuer: Issuer, key: ArbiterKey, at = new Date()): SignedCsEvent {
  const envelope: CsEnvelope = {
    schema: CS_EVENT_SCHEMA, order_id: state.terms.order_id, seq: state.event_seq + 1, at: at.toISOString(), event, issuer, issuer_pubkey: key.pubHex,
  };
  return { envelope, signature: signCanonical(envelope, key) };
}

export function applyCsEvent(state: CsState, se: SignedCsEvent): CsState {
  const e = se.envelope;
  const t = state.terms;
  if (e.schema !== CS_EVENT_SCHEMA || e.order_id !== t.order_id) illegal("event is for another order");
  const want = issuerKey(t, e.issuer);
  if (e.issuer_pubkey !== want || !verifyCanonical(e, se.signature, want)) illegal(`event signature is not the ${e.issuer}'s`);
  if (e.seq !== state.event_seq + 1) illegal(`event seq ${e.seq} replayed or out of order (expected ${state.event_seq + 1})`);
  const ev = e.event;
  const mustBe = ISSUER_OF[ev.type] ?? "psp";
  if (e.issuer !== mustBe) illegal(`${ev.type} must be issued by the ${mustBe} key, not the ${e.issuer} key`);
  const s = clone(state);
  s.event_seq = e.seq;
  const at = new Date(e.at);
  if (s.status === "closed") illegal(`order is closed; ${ev.type} not allowed`);
  if (ev.type !== "funded" && s.status !== "funded") illegal(`${ev.type} before funding`);
  switch (ev.type) {
    case "funded": {
      if (s.status !== "created") illegal("order is already funded");
      const paid = Date.parse(ev.paid_at);
      if (!Number.isFinite(paid) || paid > at.getTime() + 60_000) illegal("funding paid_at is missing or after the event");
      quoteOk(ev.quote, t, new Date(paid));
      const principal = zatForFiat(t.amount_usd_cents, ev.quote.quote.price_micros);
      if (ev.funded_zat !== principal + t.network_fee_budget_zat)
        illegal(`escrow funded with ${ev.funded_zat} zat, expected ${principal + t.network_fee_budget_zat} (principal ${principal} + network fee budget ${t.network_fee_budget_zat})`);
      s.status = "funded";
      s.principal_zat = principal;
      s.funded_zat = s.escrow_zat = ev.funded_zat;
      break;
    }
    case "converted_to_fiat": {
      if (s.money !== "at_exchange") illegal("no conversion stage has sent the deposit to the exchange");
      if (ev.zat_sold !== s.principal_zat) illegal(`conversion record sells ${ev.zat_sold} zat, the exchange received ${s.principal_zat}`);
      const q = quoteOk(ev.quote, t, at);
      const atQuote = fiatForZat(ev.zat_sold, q.price_micros);
      if (!isInt(ev.usd_cents_executed, 1) || !withinBps(ev.usd_cents_executed, atQuote, t.conversion_tolerance_bps))
        illegal(`execution $${(ev.usd_cents_executed / 100).toFixed(2)} is more than ${t.conversion_tolerance_bps} bps from the quote's $${(atQuote / 100).toFixed(2)}`);
      if (!ev.exchange_ref) illegal("conversion record needs the exchange's reference");
      s.money = "fiat_held";
      // The order's obligation is the fiat amount; any execution difference is the PSP's spread, recorded.
      s.fiat_held_cents = t.amount_usd_cents;
      s.conversions.push({ direction: "to_fiat", zat: ev.zat_sold, usd_cents: ev.usd_cents_executed, price_micros: q.price_micros, exchange_ref: ev.exchange_ref });
      break;
    }
    case "address_bound":
      if (!ev.address || [t.escrow_address, t.exchange.deposit_address, t.fee_address, t.ops_address].includes(ev.address))
        illegal(`${ev.party} address must be the party's own address`);
      if (!ev.source) illegal("address binding needs a source");
      s.addresses[ev.party] = ev.address;
      break;
    case "delivered":
      if (s.delivery !== "none") illegal("already delivered");
      if (s.disputed) illegal("dispute open: delivery is decided by the rules");
      if (s.refund_due) illegal("order is being refunded");
      if (!isHash(ev.evidence_sha256)) illegal("delivery needs an evidence hash");
      s.delivery = ev.proof;
      if (s.shares.seller === "locked") s.shares.seller = "payable";
      break;
    case "review":
    case "review_updated":
      if (s.delivery === "none") illegal("a verified review needs a delivered item");
      if (ev.type === "review" && s.review !== "none") illegal("already reviewed; use review_updated");
      if (ev.type === "review_updated" && s.review === "none") illegal("no review to update");
      s.review = ev.sentiment;
      if (s.shares.reward === "locked") s.shares.reward = "payable";
      if (ev.sentiment === "negative") { if (s.shares.seller === "payable" || s.shares.seller === "locked") s.shares.seller = "frozen"; }
      else if (s.shares.seller === "frozen" && !s.disputed && !s.refund_due) s.shares.seller = "payable";
      break;
    case "dispute_opened":
      if (s.disputed) illegal("dispute already open");
      if (SHARES.every((k) => settled(s.shares[k]))) illegal("nothing left in escrow to dispute");
      if (s.pending_return) illegal("ZEC for a payout is already back in the escrow; pay it out first");
      s.disputed = true;
      s.reputation = null;
      break;
    case "reputation_snapshot":
      if (!s.disputed) illegal("a reputation snapshot is only taken for an open dispute");
      if (![ev.buyer_score, ev.seller_score].every((x) => isInt(x) && x <= 100) || !isHash(ev.source_sha256)) illegal("bad reputation snapshot");
      s.reputation = { buyer_score: ev.buyer_score, seller_score: ev.seller_score, source_sha256: ev.source_sha256, seq: e.seq };
      break;
    case "dispute_decided": {
      if (!s.disputed) illegal("no dispute to decide");
      const inputs = disputeInputs(s);
      const d = decideDispute(inputs);
      if (ev.inputs_sha256 !== sha256(canonical(inputs))) illegal("decision names other inputs than the signed log");
      if (ev.outcome !== d.outcome || ev.rule !== d.rule) illegal(`rules give ${d.outcome} (${d.rule}); the signed decision says ${ev.outcome}`);
      s.disputed = false;
      s.decisions.push(d);
      if (d.outcome === "release_seller") { if (s.shares.seller === "frozen" || s.shares.seller === "locked") s.shares.seller = "payable"; }
      else if (d.outcome === "refund_buyer") s.refund_due = true;
      else if (s.shares.seller === "payable" || s.shares.seller === "locked") s.shares.seller = "frozen";
      break;
    }
    case "zec_returned": {
      if (s.money !== "fiat_held") illegal("no fiat held for this order: nothing to convert back");
      if (s.disputed) illegal("dispute open: nothing is converted back until the rules decide");
      if (s.pending_return) illegal("an earlier return has not been paid out yet");
      const shares = [...new Set(ev.shares)];
      if (shares.length !== ev.shares.length || shares.length === 0 || !shares.every((k) => SHARES.includes(k))) illegal("bad share list");
      for (const k of shares) {
        if (settled(s.shares[k])) illegal(`${k} share is already ${s.shares[k]}`);
        if (!s.refund_due && k === "fee" && !payableIn(s, k, shares)) illegal("the fee is collected only with or after the seller payout");
        if (!s.refund_due && !payableIn(s, k, shares)) illegal(`${k} share is ${s.shares[k]}`);
      }
      if (s.refund_due && SHARES.some((k) => !settled(s.shares[k]) && !shares.includes(k))) illegal("a refund converts back every unpaid share at once");
      const usd = shares.reduce((a, k) => a + s.fiat_cents[k], 0);
      if (ev.usd_cents !== usd) illegal(`return converts $${(ev.usd_cents / 100).toFixed(2)}, the shares are $${(usd / 100).toFixed(2)}`);
      const q = quoteOk(ev.quote, t, at);
      const due = zatForFiat(usd, q.price_micros);
      if (!isInt(ev.zat, 1) || !withinBps(ev.zat, due, t.conversion_tolerance_bps))
        illegal(`${ev.zat} zat came back for $${(usd / 100).toFixed(2)}; at the quote that is ${due} zat (tolerance ${t.conversion_tolerance_bps} bps)`);
      if (!/^[0-9a-f]{64}$/.test(ev.txid) || !ev.exchange_ref) illegal("return needs the exchange reference and the txid into the escrow");
      s.pending_return = { shares, zat: ev.zat, usd_cents: usd };
      s.escrow_zat += ev.zat;
      s.fiat_held_cents -= usd;
      s.conversions.push({ direction: "to_zec", zat: ev.zat, usd_cents: usd, price_micros: q.price_micros, exchange_ref: ev.exchange_ref });
      break;
    }
    default:
      illegal(`unknown event ${(ev as { type: string }).type}`);
  }
  const extra = "sentiment" in ev ? ` ${ev.sentiment}` : "outcome" in ev ? ` ${ev.outcome}` : "proof" in ev ? ` ${ev.proof}` : "";
  s.log.push(`event ${e.seq} ${ev.type}${extra} by ${e.issuer}`);
  return s;
}

// ---------- stages ----------

export type CsStageKind = "convert_to_fiat" | "payout" | "refund";
export type CsParty = "exchange" | "seller" | "buyer" | "crowdstore_fee" | "crowdstore_ops";

export interface CsPayment {
  to: string;
  party: CsParty;
  zat: number;
  /** Which share it pays, or the conversion deposit, or the unused network fee budget. */
  purpose: ShareName | "refund" | "conversion" | "unused_fee_budget";
}

export interface CsStageInstruction {
  schema: typeof STAGE_SCHEMA;
  kind: "stage";
  order_schema: typeof CS_SCHEMA;
  deal_id: string;
  terms_sha256: string;
  escrow_address: string;
  group_ak: string;
  stage_id: string;
  seq: number;
  stage: CsStageKind;
  shares: ShareName[];
  state_sha256: string;
  payments: CsPayment[];
  escrow_before_zat: number;
  network_fee_zat: number;
  change: { to: "escrow-internal"; zat: number } | null;
  memo: string;
  issuer: "psp";
  issuer_pubkey: string;
  issued_at: string;
}
export interface SignedCsStage {
  instruction: CsStageInstruction;
  signature: string;
}

export function csStateHash(s: CsState): string {
  const { log: _log, ...rest } = s;
  return sha256(canonical(rest));
}

/** Split `zat` across shares in proportion to their fiat value; the last share takes the remainder. */
export function splitReturn(zat: number, shares: ShareName[], fiat: Record<ShareName, number>): Record<string, number> {
  const total = shares.reduce((a, k) => a + fiat[k], 0);
  const out: Record<string, number> = {};
  let left = zat;
  shares.forEach((k, i) => {
    const v = i === shares.length - 1 ? left : Number((BigInt(zat) * BigInt(fiat[k])) / BigInt(total));
    out[k] = v;
    left -= v;
  });
  return out;
}

export function planCsStage(s: CsState, req: { stage: CsStageKind; at?: Date }): CsStageInstruction {
  const t = s.terms;
  const at = req.at ?? new Date();
  if (s.status === "created") illegal("escrow not funded");
  if (s.status === "closed") illegal("order is closed: the escrow is empty");
  let payments: CsPayment[];
  let shares: ShareName[] = [];
  let final = false;
  if (req.stage === "convert_to_fiat") {
    if (s.money !== "zec_in_escrow" || s.conversions.length) illegal("the deposit has already gone to the exchange");
    payments = [{ to: t.exchange.deposit_address, party: "exchange", zat: s.principal_zat, purpose: "conversion" }];
  } else {
    if (s.disputed) illegal("dispute open: nothing is paid until the rules decide");
    const r = s.pending_return ?? illegal("no ZEC has come back from the exchange for a payout");
    if (req.stage === "refund" && !s.refund_due) illegal("a refund needs the rules' refund_buyer decision");
    if (req.stage === "payout" && s.refund_due) illegal("the rules decided a refund: only the refund stage may run");
    shares = r.shares;
    const amounts = splitReturn(r.zat, shares, s.fiat_cents);
    if (req.stage === "refund") {
      const to = s.addresses.buyer ?? illegal("no buyer address bound for the refund");
      // One output to the buyer for every unpaid share, the fee included: CrowdStore keeps nothing.
      payments = [{ to, party: "buyer", zat: r.zat, purpose: "refund" }];
    } else {
      payments = shares.map((k): CsPayment => {
        if (!payableIn(s, k, shares)) illegal(`${k} share is ${s.shares[k]}`);
        if (k === "seller") return { to: s.addresses.seller ?? illegal("no seller address bound"), party: "seller", zat: amounts[k], purpose: k };
        if (k === "reward") return { to: s.addresses.buyer ?? illegal("no buyer address bound"), party: "buyer", zat: amounts[k], purpose: k };
        return { to: t.fee_address, party: "crowdstore_fee", zat: amounts[k], purpose: k };
      });
    }
    final = SHARES.every((k) => shares.includes(k) || settled(s.shares[k]));
  }
  if (payments.some((p) => p.zat <= 0)) illegal("stage pays a zero amount");
  const paid = payments.reduce((a, p) => a + p.zat, 0);
  let fee: number;
  let change = 0;
  if (final) {
    // Empties the escrow: the unused network fee budget to CrowdStore's ops address. zcash-devtool
    // always adds a zero-value change output, so the actions are the payments plus one.
    fee = zip317Fee(payments.length + 2);
    let ops = s.escrow_zat - paid - fee;
    if (ops <= 0) {
      fee = zip317Fee(payments.length + 1);
      ops = s.escrow_zat - paid - fee;
      if (ops > 0) illegal(`the last ${ops} zat cannot pay for their own output`);
      if (ops < 0) illegal(`escrow of ${s.escrow_zat} zat cannot cover this stage`);
    } else payments.push({ to: t.ops_address, party: "crowdstore_ops", zat: ops, purpose: "unused_fee_budget" });
  } else {
    fee = zip317Fee(payments.length + 1);
    change = s.escrow_zat - paid - fee;
    if (change <= 0) illegal(`escrow of ${s.escrow_zat} zat cannot cover this stage and leave change`);
  }
  const seq = s.next_stage_seq;
  const body: Omit<CsStageInstruction, "memo" | "issuer" | "issuer_pubkey" | "issued_at"> = {
    schema: STAGE_SCHEMA, kind: "stage", order_schema: CS_SCHEMA, deal_id: t.order_id, terms_sha256: s.terms_sha256,
    escrow_address: t.escrow_address, group_ak: t.group_ak, stage_id: `${t.order_id}/${seq}-${req.stage}`, seq, stage: req.stage, shares,
    state_sha256: csStateHash(s), payments, escrow_before_zat: s.escrow_zat, network_fee_zat: fee,
    change: change > 0 ? { to: "escrow-internal", zat: change } : null,
  };
  return { ...body, memo: `zescrow stage ${sha256(canonical(body)).slice(0, 32)}`, issuer: "psp", issuer_pubkey: t.psp_pubkey, issued_at: at.toISOString() };
}

export function signCsStage(ins: CsStageInstruction, key: ArbiterKey): SignedCsStage {
  if (ins.issuer_pubkey !== key.pubHex) throw new Error("instruction names a different issuer key");
  return { instruction: ins, signature: signCanonical(ins, key) };
}

export interface CsStageExpect {
  to: string;
  min: number;
  max: number;
  memo: string;
  exact?: { to: string; zat: number }[];
  change?: { ufvk: string; exact: number };
}

/** The rules engine's (and any signer's) check: re-plan from its own replica, compare exactly, one shot per stage id. */
export function checkCsStage(s: CsState, ss: SignedCsStage, opts: { signed?: Iterable<string> } = {}): CsStageExpect {
  const ins = ss.instruction;
  const t = s.terms;
  if (ins.schema !== STAGE_SCHEMA || ins.kind !== "stage" || ins.order_schema !== CS_SCHEMA) illegal("not a CrowdStore stage instruction");
  if (ins.deal_id !== t.order_id || ins.terms_sha256 !== s.terms_sha256 || ins.escrow_address !== t.escrow_address || ins.group_ak !== t.group_ak)
    illegal("instruction is for another order or escrow");
  if (ins.issuer !== "psp" || ins.issuer_pubkey !== t.psp_pubkey || !verifyCanonical(ins, ss.signature, t.psp_pubkey)) illegal("instruction signature is not the PSP's");
  const signed = new Set(opts.signed ?? []);
  if (s.executed.includes(ins.stage_id) || signed.has(ins.stage_id)) illegal(`stage ${ins.stage_id} already executed: replay refused`);
  if (ins.seq !== s.next_stage_seq) illegal(`stage seq ${ins.seq} is not the next stage (${s.next_stage_seq})`);
  const plan = planCsStage(s, { stage: ins.stage, at: new Date(ins.issued_at) });
  if (canonical(plan) !== canonical(ins)) illegal("instruction does not match the stage the order's rules allow");
  const [main, ...rest] = ins.payments;
  return {
    to: main.to, min: main.zat, max: main.zat, memo: ins.memo,
    exact: rest.length ? rest.map((p) => ({ to: p.to, zat: p.zat })) : undefined,
    change: ins.change ? { ufvk: t.escrow_ufvk, exact: ins.change.zat } : undefined,
  };
}

export function applyCsStage(s: CsState, ss: SignedCsStage): CsState {
  const ins = ss.instruction;
  if (s.executed.includes(ins.stage_id)) illegal(`stage ${ins.stage_id} already executed: replay refused`);
  if (ins.seq !== s.next_stage_seq || ins.state_sha256 !== csStateHash(s)) illegal("stage was planned from another state");
  const n = clone(s);
  if (ins.stage === "convert_to_fiat") n.money = "at_exchange";
  else {
    for (const k of ins.shares) n.shares[k] = ins.stage === "refund" ? "refunded" : "paid";
    if (ins.stage === "refund") n.refund_due = false;
    n.pending_return = null;
  }
  n.escrow_zat = ins.change?.zat ?? 0;
  n.executed.push(ins.stage_id);
  n.next_stage_seq += 1;
  if (SHARES.every((k) => settled(n.shares[k]))) {
    if (n.escrow_zat !== 0) illegal("order settled but the escrow is not empty");
    if (n.fiat_held_cents !== 0) illegal("order settled but fiat is still held");
    n.status = "closed";
    n.money = "closed";
  }
  n.log.push(`stage ${ins.stage_id}: ${ins.payments.map((p) => `${p.party} ${p.zat}`).join(", ")} zat; change ${ins.change?.zat ?? 0}`);
  return n;
}

export interface CsStageRecord { after_event: number; stage: SignedCsStage; txid?: string; height?: number }

export function replayCs(terms: CsTerms, events: SignedCsEvent[], stages: { after_event: number; stage: SignedCsStage }[]): CsState {
  let s = newCsOrder(terms);
  const pending = [...stages].sort((a, b) => a.stage.instruction.seq - b.stage.instruction.seq);
  const flush = () => { while (pending.length && pending[0].after_event === s.event_seq) s = applyCsStage(s, pending.shift()!.stage); };
  flush();
  for (const e of events) { s = applyCsEvent(s, e); flush(); }
  if (pending.length) illegal("stage log refers to events that are not in the event log");
  return s;
}

// ---------- audit receipt (no key share) ----------

export interface CsAudit {
  schema: typeof CS_AUDIT_SCHEMA;
  order_id: string;
  terms_sha256: string;
  state_sha256: string;
  status: CsState["status"];
  events: number;
  stages: { stage_id: string; txid: string | null; payments: { party: CsParty; zat: number }[] }[];
  /** Every on-chain stage txid was seen by the auditor's view-only wallet for the escrow (when checked). */
  chain_checked: boolean;
  conversions: CsState["conversions"];
  decisions: CsState["decisions"];
  /** Fiat obligations settled: USD cents paid out or refunded, per share. */
  settled_usd_cents: Record<ShareName, number>;
  findings: string[];
  auditor_pubkey: string;
  issued_at: string;
}

/**
 * Replays the log (every signature, every rule, every stage re-derived) and signs what it found.
 * `seenTxids` is what the auditor's own view-only wallet for the escrow shows; pass it to tie the
 * log to the chain. Throws if the log does not replay.
 */
export function auditOrder(terms: CsTerms, events: SignedCsEvent[], stages: CsStageRecord[], key: ArbiterKey, seenTxids?: Set<string>, at = new Date()) {
  const s = replayCs(terms, events, stages);
  const findings: string[] = [];
  for (const r of stages) {
    if (!r.txid) findings.push(`stage ${r.stage.instruction.stage_id} has no txid`);
    else if (seenTxids && !seenTxids.has(r.txid)) findings.push(`stage ${r.stage.instruction.stage_id} tx ${r.txid} not seen in the escrow's view-only wallet`);
  }
  for (const e of events) {
    const ev = e.envelope.event;
    if (ev.type === "zec_returned" && seenTxids && !seenTxids.has(ev.txid)) findings.push(`return tx ${ev.txid} not seen in the escrow's view-only wallet`);
  }
  const fiatSettled = { seller: 0, reward: 0, fee: 0 } as Record<ShareName, number>;
  for (const k of SHARES) if (settled(s.shares[k])) fiatSettled[k] = s.fiat_cents[k];
  if (s.terms.auditor_pubkey && s.terms.auditor_pubkey !== key.pubHex) findings.push("auditor key differs from the one named in the terms");
  const receipt: CsAudit = {
    schema: CS_AUDIT_SCHEMA, order_id: terms.order_id, terms_sha256: s.terms_sha256, state_sha256: csStateHash(s), status: s.status,
    events: events.length,
    stages: stages.map((r) => ({ stage_id: r.stage.instruction.stage_id, txid: r.txid ?? null, payments: r.stage.instruction.payments.map((p) => ({ party: p.party, zat: p.zat })) })),
    chain_checked: seenTxids !== undefined, conversions: s.conversions, decisions: s.decisions, settled_usd_cents: fiatSettled, findings,
    auditor_pubkey: key.pubHex, issued_at: at.toISOString(),
  };
  return { receipt, signature: signCanonical(receipt, key) };
}
