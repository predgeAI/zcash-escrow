# CrowdStore mode

CrowdStore mode is a version of marketplace mode (`docs/marketplace-mode.md`) built around the
two reasons CrowdStore gave for not adopting it:

1. **PriceLock.** Obligations are in fiat. CrowdStore's PSP converts the ZEC it receives to fiat
   at a third-party exchange and converts back to ZEC when a payout is due. CrowdStore must not
   carry exchange-rate risk or fund a reserve, so the PSP needs operational access to the escrowed
   funds for those conversions.
2. **Control.** An independent policy co-signer and arbiter would make CrowdStore depend on
   outside parties that could block legitimate transactions or collude. CrowdStore's disputes are
   settled by automated rules and verified reputation data, not by a discretionary arbiter.

> **Trusted-dealer testnet demo.** Key shares come from a trusted dealer, all signers run in one
> process, prices are set by hand and signed by a local test key, and the exchange is a testnet
> wallet that stands in for a real one (**simulated**: it sells and buys nothing). Not for real funds.

Code: `app/src/crowdstore.ts` (state machine, rules, stage instructions, audit receipt),
`app/src/crowdstore-run.ts` (running it on an escrow), `app/src/crowdstore.test.ts`. Testnet:
`ZESCROW_NETWORK=test npx tsx src/cli.ts testnet CSA` (normal order) or `CSB` (dispute, refund).

## What changes compared with marketplace mode

| | Marketplace mode | CrowdStore mode |
|---|---|---|
| FROST 2-of-3 key holders | marketplace operator, independent policy co-signer, independent arbiter | **CrowdStore PSP** (hot signer, proposes stages), **CrowdStore rules engine** (re-derives every stage, co-signs only that), **CrowdStore recovery key** (offline). Any two sign. No Predge key. |
| PriceLock | escrow stays in ZEC; a marketplace reserve pays shortfalls and keeps surpluses | the deposit is **converted to fiat at the exchange** and **back to ZEC** when a payout is due; no reserve |
| Disputes | arbiter signs `release_seller` / `refund_buyer` | the rules key signs the outcome of `decideDispute()` over the signed delivery proof and a signed **reputation snapshot**; every replica recomputes it and refuses a different outcome. Outcomes: `release_seller`, `refund_buyer`, `hold` |
| Predge's role | arbiter (key holder) | none required. Optional **auditor**: holds the escrow's viewing key (UFVK) and the log, signs a receipt; cannot move or block funds |

## The PriceLock flow

```
buyer --ZEC--> escrow (2-of-3, all CrowdStore)
  stage convert_to_fiat:  escrow --principal--> exchange deposit address (fixed in the terms)
  event converted_to_fiat: PSP's signed conversion record (zat sold, USD executed, quote, exchange ref)
        ... fiat held at the exchange; obligations are USD cents ...
  event zec_returned:     exchange bought ZEC with the shares' USD and sent it to the escrow address
  stage payout | refund:  escrow --exactly that ZEC--> seller / buyer / CrowdStore fee
```

What the code enforces:

- The conversion stage can pay **only** the exchange deposit address named in the terms, and only
  the principal (the deposit minus the network fee budget); the rest returns to the escrow's own
  internal address. A PCZT that sends it anywhere else is refused by the rules engine's
  `zescrow-frost` check before it produces a signature share (shown on testnet in path CSA).
- The conversion record must sell exactly what the exchange received, and its USD execution must
  be within `conversion_tolerance_bps` of a signed quote. The obligation stays the fiat amount;
  the execution difference is recorded, so the PSP's spread is visible.
- A return must convert exactly the fiat value of the shares it pays (USD cents), and the ZEC
  that came back must be within `conversion_tolerance_bps` of fiat / quote. A return that
  short-changes the payees is refused.
- The payout or refund pays **exactly** the ZEC that came back, split across the shares by their
  fiat value, to addresses bound in the log (seller, buyer) or fixed in the terms (fee). The
  unused network fee budget goes to CrowdStore's ops address when the escrow closes.
- A refund converts back every unpaid share at once (fee included) and pays it to the buyer: the
  buyer gets the fiat value, not the original ZEC amount. If ZEC fell, that is more ZEC than was
  deposited, and it comes from the fiat at the exchange, not from a CrowdStore reserve.

What the code cannot enforce:

- **While the money is at the exchange, the escrow constrains nothing.** It is in the PSP's
  exchange account, custodied by the exchange. Whether ZEC comes back, and when, depends on the PSP
  and the exchange. The escrow only records what came back and refuses to pay out less than the
  obligation.
- The conversion record is the PSP's statement. With a real exchange, the record should carry
  the exchange's own fill or withdrawal reference so an auditor can check it; here the
  references are labelled `SIM-…`.

## Disputes by rules (`crowdstore-rules/1`)

Inputs: the delivery proof in the log (`none`, `seller_claim`, `verified`) and a reputation
snapshot signed by CrowdStore's reputation key after the dispute was opened (buyer and seller
scores, 0–100, and the hash of the source data). Thresholds are fixed in the terms.

| Rule | Condition | Outcome |
|---|---|---|
| R1 | no delivery proof | refund_buyer |
| R2 | verified delivery, seller score ≥ `min_seller_score_release` | release_seller |
| R3 | verified delivery, seller below that | hold |
| R4 | seller's claim only, buyer ≥ `min_buyer_score_refund` and buyer > seller | refund_buyer |
| R5 | seller's claim only, seller ≥ `min_seller_score_release` | release_seller |
| R6 | otherwise | hold |

These rules are an example. CrowdStore would put its own rules in `decideDispute` and its own
thresholds in the terms. What matters is that the outcome is a function of signed inputs: the
rules key cannot sign a different outcome, and the PSP key cannot sign a decision or a reputation
snapshot. `hold` keeps the seller's share frozen. A later positive review update releases it,
or a new dispute round takes a new snapshot.

Marketplace mode's other CrowdStore requirements carry over: 95/4/1 split, the reward on any
verified review (also after the seller was paid), a negative review freezing the seller's share,
an updated review releasing it but never reversing a payout, full refunds without the fee, and
payout addresses bound late (`address_bound`, attested by the PSP from the party's account).

## Who trusts whom

Read this before anything else in this document.

- **CrowdStore can move the escrow on its own.** It holds all three shares. The software makes
  its two online signers check each other, but if CrowdStore runs two signers that skip the check,
  or uses the recovery key with either, nothing stops it. For the buyer and seller this is the
  same custody trust they place in CrowdStore's PSP today.
- **The exchange holds the funds during the fiat period**, as it does today.
- **The reputation service and the rules are CrowdStore's.** A decision follows the rules over
  the signed inputs, but CrowdStore chooses the rules and produces the inputs.
- **Predge (or any auditor) holds no key**, so it can neither block nor authorize anything. With
  the viewing key and the log it can check after the fact that every on-chain movement matches a
  stage the rules allowed and that payouts and refunds matched the fiat obligations at the signed
  quotes. It signs a receipt saying so (`auditOrder`).

### What the buyer gains compared with CrowdStore's current PSP

Honestly, **little in custody terms**. CrowdStore keeps full control, which is what it asked for,
and the buyer still trusts CrowdStore and the exchange. What changes:

1. **Separation of duties inside CrowdStore.** A compromised PSP host alone cannot move the
   escrow. It needs the rules engine, which signs only a stage derived from the signed log, and
   only to the declared exchange or to bound payees. This protects CrowdStore as much as the buyer.
2. **A verifiable record.** Every event, conversion and stage is a signed, hash-linked object.
   The funding memo commits to the terms hash. With the viewing key, an auditor (or the buyer,
   if CrowdStore shares the log and key for their order) can check that a refund was the full
   fiat value and that the fee was not kept.
3. **Shielded holding while the money is in ZEC.** The escrow is a shielded address and every
   stage is a shielded transaction. The value is visible only to holders of the viewing key.

If CrowdStore already runs a separated, audited PSP, items 1 and 2 are mostly things it has
already, and this mode adds little beyond a shielded, verifiable format for them.

## Testnet runs

See the run reports for the transaction ids. Each run exercises: funding at a signed quote, a
conversion stage to the (simulated) exchange, a conversion record, the return from the exchange
to the escrow address, and a payout (CSA) or a rules-decided refund (CSB). Both runs also try
several refused steps: a diverted conversion, a short-changing return, a payout to another
address, a replay, a PSP-signed reputation snapshot, a rules-key decision that contradicts the
rules, and a payout after a refund decision.
