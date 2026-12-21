# Shielded 2-of-3 escrow for P2P commerce on Zcash

> **Status, 21 Dec 2026.** The basic demo below uses a trusted dealer and a stub relay and is
> testnet only. Milestone orders (`zescrow order`, DKG keys, signing on separate machines)
> ran on mainnet before NU8: one internal rehearsal on 1 Dec 2026, every role played by Predge and every
> payee our own wallet (txids in [Mainnet](#mainnet) and the milestone section). No merchant
> order has run on mainnet yet. Not audited; mainnet orders are capped at $200.

> **NU8, 21 Dec 2026.** Zcash activated NU8 on testnet at height 4,726,000 and on mainnet at
> 3,685,000 (consensus branch id `0x42E13092`). Payouts built with this repo's earlier NU7 pins
> have been rejected since then: we saw testnet refuse one, and mainnet applies the same consensus rule. The current
> pins work on public testnet: release, dispute
> refund, the arbiter's refusal and a three-party milestone order ran on 21 Dec 2026
> ([NU8 runs](#nu8-runs-public-testnet)). **Mainnet on NU8 is not proven:** the tools build and pass
> their offline checks, but no mainnet transaction has been made with them.

A buyer pays into a shielded address that nobody controls alone. The buyer, the seller and a
neutral arbiter each hold one FROST share of that address's spend key. Any two can pay out:

- **Deal goes fine:** buyer + seller sign, the seller is paid. The arbiter never has to sign (it
  still sees the deposit and the payment through the escrow's viewing key).
- **Dispute:** both sides send evidence to the arbiter. The arbiter publishes a signed verdict
  and co-signs **only** the payment that verdict names, together with the winning party.
- **The arbiter cannot move funds by itself**, and it has no wallet and no seed. It holds one
  share out of three.

On chain this is an ordinary shielded transaction in the Ironwood pool. Nobody watching the
chain can tell it is an escrow, who the parties are, or that there was a dispute.

The arbiter in this repo is Predge. The protocol does not depend on that: the parties can
choose any arbiter that runs the same verdict-and-co-sign service.

Status: working MVP on a private regtest chain (NU6.3) and on the public Zcash testnet (NU8), plus an
internal mainnet rehearsal of milestone orders on 1 Dec 2026, on NU7. **Not audited. Do not use the trusted-dealer demo with real funds.**

## What works today (verified by running it)

`npm run demo` runs three escrows end to end on a local Zebra 7.0.0 regtest chain. Each
payment below is a real v6 transaction, authorized by a 2-of-3 rerandomized FROST signature,
accepted by Zebra and mined.

| Path | Signers | Result in the last run (31.10.2026) |
|---|---|---|
| A. Release | buyer + seller | seller paid 0.9999 ZEC, tx `30fc8ff6…cbbb` |
| B. Dispute, nothing delivered | buyer + arbiter | buyer refunded 1.9999 ZEC, tx `214db34f…123d` |
| B'. Arbiter asked to pay the loser instead | arbiter alone checks | **refused**: "PCZT pays 0 zat to the agreed address" |
| C. Dispute, delivery proven | seller + arbiter | seller paid 2.9999 ZEC, tx `a8543ad2…31f5` |

The same three paths and the refusal passed again on 21.12.2026 with the current signer code (this
chain stops at NU6.3, see "Known limits"). The full run takes about 3.5 minutes on an M-series Mac. Proving takes about 3 s per payment.

### NU8 runs (public testnet)

21 Dec 2026, `npm run testnet -- B A`, `npm run testnet -- AF` and `scripts/op-three-parties.sh B`, via the `zecrocks`
lightwalletd. All transactions are V6 with consensus branch id `42e13092`, read from the raw bytes of
the mined transactions:

| Path | Signers | Funding tx (height) | Payment tx (height) | Result |
|---|---|---|---|---|
| B. Dispute, nothing delivered | buyer + arbiter | `415a8f6e4ef046a9e92f3fcbd321d93df241d5d26fc30ddb51688b942cfeb989` (4768927) | `b9179a467f2f4598fcf1c19bbe90408d8079eaeb5a4af83a54d509e676b05db5` (4768937) | buyer refunded 0.09998 of 0.1 TAZ |
| B'. Arbiter asked to pay the seller instead | arbiter alone checks | same escrow as B | (no tx) | **refused**: "PCZT pays 0 zat to the agreed address, expected >= 9980000" |
| A. Release | buyer + seller | `98a1edfe2f5706249bd600d6136dfd4d2610a7229fde2814117289a3e620ae5d` (4768948) | `5e0d5c673dfce7e5cba8b0aa550e505f5b10655d376022560930530a1ff163af` (4768958) | seller paid 0.04998 of 0.05 TAZ |
| Milestone order, preview 25% | operator + policy | `b29db5add54d4e81d600390135313d83ec39563efb9c824302ea5f0fcf70e330` (4768960) | `d3046b9b343505a9ea49e492879bd2cb9ac761c06386da3d4fe57556149fc40d` (4768972) | seller 1,250,000 zat, change 3,754,000 back to the escrow |
| Same order, arbiter decides a refund | **arbiter + policy** | same escrow | `e0422497192f561c71ea9300ab785e3e5dc84b43df2e079c4d32baa7d9b33bcd` (4768979) | client 3,750,000 zat, reserve 1,000; escrow empty |
| AF. Release with a 2.5% marketplace fee | buyer + seller | `19385abfcdcc0ce0a4264a2faa5db0d6029704c67b835f41c06afa359982b393` (4768991) | `3140f280ebb302ffe40dda1857fe2af218e9244ea424e483e464d5d9833bd52e` (4769003) | seller 4,872,000 zat, marketplace 125,000, fee 3,000; a release without the marketplace output was refused |

**What NU8 changed for this repo.** V5 and V6 transactions stay valid; the new V7 format is optional
and these signers refuse it. The consensus branch id is part of every sighash, so tools that do not
know NU8 cannot make a valid payment: the NU7 wallet builds one that testnet rejects with
"transaction uses an incorrect consensus branch id", and the NU7 `zcash-sign` stops at
`UnknownConsensusBranchId`. The released NU8 wallet pays 1,000 zat per action (ZIP 317 revision 2)
instead of 5,000, so the signers' exact-fee check follows the branch id, and its transactions expire
after 120 blocks instead of 40.

Not re-run on NU8: paths C, M (marketplace mode), CSA/CSB (CrowdStore mode), milestone paths A, C and
D, and anything on mainnet. Their unit tests pass with the new fee.

### Earlier runs

**Public testnet, 31.10.2026** (`npm run testnet`, NU7, v6 Ironwood transactions via the
`zecrocks` lightwalletd). Same code, same 2-of-3 FROST signing; every transaction below is
mined on testnet:

| Path | Signers | Escrow | Funding tx (height) | Payment tx (height) |
|---|---|---|---|---|
| B. Dispute, nothing delivered | buyer + arbiter | 0.1 TAZ, buyer refunded 0.0999 | `9be35e8ee4e8ac867e29f7bd3929161fb1cc5b6043a29adafc5360a201ced80d` (4560069) | `2bc943804f1b30eb256a3f33b79a60677621c01e4cb41320ba7a32ee70c1f711` (4560131) |
| B'. Arbiter asked to pay the seller instead | arbiter alone checks | same escrow as B | (no tx) | **refused**: "PCZT pays 0 zat to the agreed address, expected >= 9980000" |
| A. Release | buyer + seller | 0.05 TAZ, seller paid 0.0499 | `b3287844c5f166ba93b2511c5827dc5feab8537fe7ddceca5639d6a517e3e807` (4560131) | `a22f6d89cb456f2613a077114f47ae220efae147aa3cbf7763ef647d365b40f9` (4560141) |
| C. Dispute, delivery proven | seller + arbiter | 0.05 TAZ, seller paid 0.0499 | `0ef86d4ef8450af48b15f9f0e10ea02b72ecf185da71f1c1e1e366781aeb5e19` (4560174) | `1e54334c4ee9afdd0c678548fdfc9da71a638b090377589ecd30eea39a5899d9` (4560212) |

Each escrow took about 15–25 minutes on testnet: the deposit needs 10 confirmations before the
view-only escrow wallet will spend it, and payments waited from 1 to about 35 blocks to be mined.

| Part | Status |
|---|---|
| 2-of-3 key generation | **trusted dealer** (ZF `reddsa` `generate_with_dealer`). Each share is written to its party's directory and the dealer copy is deleted. DKG is milestone 1. |
| Escrow address and viewing key | ZF `zcash-sign generate` from the FROST group key. Funds land in **Ironwood**. |
| Funding | buyer's own `zcash-devtool` wallet, ordinary shielded send. |
| Payment | `zcash-devtool pczt create-max` (or `pczt create --payment-uri` with a marketplace fee) → `pczt prove` → ZF `zcash-sign` (sighash + randomizer) → FROST rounds → `zcash-sign` applies the signature → `pczt send`. |
| Signer policy | **every** signer releases its share through one `zescrow-frost sign-pczt` call, which reads the PCZT once and, from those bytes (over the `pczt`/`orchard`/`zcash_note_encryption` crates): opens each output against its note commitment; opens the note ciphertext of each output that carries value, so the payee's wallet will see it, and checks that the payee's memo is the expected one (the verdict hash on the arbiter path); requires the fee to be exactly the ZIP 317 conventional fee; checks that the outputs pay the agreed address at least the agreed amount and nothing else; derives the sighash and refuses a signing package whose message is anything else. `zescrow-frost outputs` runs the same checks without signing. |
| Verdicts | Ed25519-signed canonical JSON: job id, decision, reasons, evidence hashes, exact payment. Anyone can check it offline (`zescrow verify`). The payment memo carries the verdict hash. |
| Adjudication | **stub rule** for sealed-listing digital goods (below). Real evidence review plugs in at `adjudicate()`. |
| Signer transport | **stub**: round messages are JSON files relayed by a local coordinator. Milestone 1 moves this to ZF `frostd`. |
| Network | regtest (`npm run demo`) and public testnet (`npm run testnet`, see "Testnet"). Signing uses a locally patched `zcash-sign` build, because upstream frost-tools does not know the NU8 branch id. Regtest stops at NU6.3. |

## Run it

Requirements: Docker, rustup (rustc 1.91+), Node 20.

```bash
./scripts/build-deps.sh        # clones + builds pinned ZF frost-tools, zcash-devtool (NU8), this repo's crate
./scripts/chain-up.sh --reset  # Zebra 7.0.0 + Zaino 0.10.2 regtest, NU5..NU6.3 active at height 2
cd app && npm run demo         # the three escrows above
npm run ui                     # optional: the same flows in a browser at http://127.0.0.1:4747
npm test                       # verdict, adjudication, PCZT payout-check, deal state machine and quote tests
```

Check a verdict by itself:

```bash
npx tsx src/cli.ts verify ../.state/jobs/<job>/verdict.json [arbiter_pubkey_hex]
```

### Demo script for the stage (about 4 minutes)

1. `npm run ui`. Three cards: buyer, seller, arbiter. The arbiter card shows 0 ZEC, no wallet.
2. **New escrow**: a fresh FROST group is created and the buyer pays 1 ZEC. The log shows the
   shielded send and the escrow's Ironwood balance.
3. **Dispute: no delivery**. Evidence hashes go in, the verdict comes out (Ed25519), then
   buyer + arbiter co-sign the refund. Open **View verdict**: decision, reasons, evidence
   hashes, the exact payment, "signature valid".
4. Make the point with the CLI run (job B'): the arbiter was asked to sign a payment to the
   other side and refused. Its share is only usable for the verdict's payment.
5. **New escrow** → **Release**: buyer + seller pay out without the arbiter.

## How it works

```
buyer wallet ──(shielded send)──▶ escrow address  (FROST group key; 2-of-3: B, S, A)
                                        │
            ┌───────────────────────────┼─────────────────────────────┐
     buyer + seller               dispute: evidence → arbiter         │
     sign payment to seller       → signed verdict (Ed25519)          │
                                  → winner + arbiter sign exactly     │
                                    the verdict's payment             │
```

- **Per-job keys.** Every escrow gets its own FROST group and its own address. A share is
  only worth anything for the lifetime of one deal.
- **What the arbiter sees.** Like every party, it stores the escrow's viewing key (see
  "Share backup" below), so it sees the deposit, any memo, the balance and the payment out, even
  when there is no dispute. During a dispute it also sees the evidence the parties choose to
  send (it stores only hashes in the verdict) and the PCZT it is asked to co-sign. It sees
  nothing about the parties' other funds, because each escrow uses a new address.
- **What the chain sees.** One shielded deposit and one shielded payment, both v6 Ironwood
  transactions. FROST signatures look like single-signer RedPallas signatures.
- **Verdict ↔ transaction binding.** The verdict names the payment address and minimum
  amount. The arbiter signs only if the PCZT's outputs match it, the payment memo carries the
  verdict hash, and the FROST message equals the sighash it computed itself. It records `{verdict_sha256, sighash}`, and the payment memo
  carries the verdict hash, so the recipient can link the two.

### Verdict format (`predge.zescrow.verdict/1`)

```json
{
  "verdict": {
    "schema": "predge.zescrow.verdict/1",
    "job_id": "C-…", "escrow_address": "u…", "group_ak": "dd…", "terms_sha256": "15…",
    "decision": "release_to_seller",
    "reasons": ["seller delivered, on time, a file matching the committed item hash", "…"],
    "evidence": [{ "party": "seller", "kind": "delivery", "sha256": "f382…", "submitted_at": "…", "note": "…" }],
    "payout": { "to": "u…", "party": "seller", "min_amount_zat": 299980000 },
    "cosigner_with": "seller",
    "issued_at": "…", "arbiter_pubkey": "a0ba…"
  },
  "signature": "Ed25519 over the canonical JSON (sorted keys, no whitespace)"
}
```

A verdict for a deal with a marketplace fee uses `predge.zescrow.verdict/2`: `payout` is replaced
by `payments`, a list of `{to, party, min_amount_zat, max_amount_zat}` (see "Marketplace fee").
Deals without a fee keep getting `/1` verdicts, and `zescrow verify` reads both.

## Marketplace fee

A marketplace that lists the deal (for example a P2P store) can take its fee through the
escrow. The fee is part of the deal terms, so it is fixed before the buyer funds the escrow
(the funding memo carries the terms hash):

```json
"marketplace_fee": { "address": "u…", "bps": 250, "on_refund": "keep" }
```

- `bps` (basis points of `price_zat`, rounded down) or `fixed_zat`: exactly one of the two.
- `on_refund`: `"keep"` = when the buyer is refunded, the marketplace still keeps its fee;
  `"return"` = the buyer gets the whole escrow back.
- No `marketplace_fee` in the terms = the behaviour above, unchanged.

**Payout.** The payout transaction has two outputs: the winner (seller, or the buyer on a
refund) and the marketplace's fee address. The fee output gets exactly the fee; the winner gets
the rest minus the ZIP 317 network fee. Nothing goes back to the escrow address: the escrow note
is emptied and there is no change output. A refund with `"return"` is a single output, as before.

**Signer check.** The fee output goes through the same `zescrow-frost sign-pczt` check as the
winner's output, from the same single read of the PCZT. The output is opened against its note
commitment, and its note ciphertext must open, so the marketplace's wallet sees the note. The
ZIP 317 fee is counted over all the transaction's actions (3 for one spend and two paying
outputs). On top of that, the policy gets the fee as an exact payment (`--exact <address>:<zat>`)
and an upper bound for the winner (`--max`). The marketplace output must be exactly the fee, and
the winner's output must be within `FEE_ALLOWANCE_ZAT` (20,000 zat) of the rest. Any other
output is refused. A PCZT that drops, lowers, raises or redirects the fee output is refused, so
nobody can change the fee after funding. In a dispute the arbiter's verdict (`/2`) lists both
outputs, and the arbiter signs only that transaction. The verdict-hash memo is required on the
winner's output.

**Building the transaction.** `zcash-devtool pczt create-max` pays one address, and
`pczt create` pays one address and sends change back to the wallet. `patches/zcash-devtool-payment-uri.patch`
(applied by `build-deps.sh` and `build-mainnet-tools.sh`, about 20 lines) lets `pczt create` take a ZIP 321 payment request
with several payments instead (`--payment-uri`). The app sets the fee output exactly and the
winner's output to the rest minus the network fee. It tries fees from 2,000 zat upward until
the wallet accepts one, which is the ZIP 317 conventional fee, so change is zero.

Testnet path `AF` (`npm run testnet -- AF`) runs a release with a 2.5% fee. It also shows the
signers refusing a release that skips the fee output.

**Public testnet, 24.11.2026 (path AF):** escrow of 0.05 TAZ with a 250 bps fee, funded in tx
`19872d6864259b47159438b225d13310e4c64c7db2bc2f0ae1662aea5aeea93e` (height 4660752). A release
paying everything to the seller was refused: "buyer refuses: PCZT pays 0 zat to the marketplace
fee address, expected exactly 125000". Buyer + seller then co-signed the two-output payout,
tx `939b8ec13802a8571f96b0237898022c7554e0428d9b91217180327942ea8564` (height 4660764): seller
0.0486 TAZ, marketplace 0.00125 TAZ, ZIP 317 fee 0.00015 TAZ (3 actions), escrow empty. Both
PCZTs (wallet metadata redacted) are test fixtures for the Rust and npm tests. Re-run the same
day with every signer going through `zescrow-frost sign-pczt --exact`: funded in
`feb536db478e517d696ece29d54f4294ad254f40952b7e00fd3f958f586a642e` (height 4660787), no-fee
release refused by the same check, payout `e8150d4fea3764cbaf52bae624db0b937fefda36e11c2f54a728e081db041233`
(height 4660798), with the same split.

### The demo's adjudication rule (stub)

This rule is for sealed-listing digital goods. When the seller lists an item, it commits to
`sha256(deliverable)` in the terms. If the seller shows a delivery that matches that hash
and arrived before `deliver_by`, the seller is paid. Otherwise the buyer is refunded.

This rule is deliberately simple. It shows the shape of the system; it does not decide real
disputes. For example, it cannot prove the file was actually *sent* to the buyer. Real
disputes go through Predge's evidence review, which produces the same signed verdict object.
The signing path does not change.

## Marketplace mode (staged payouts, fiat terms)

For a P2P marketplace whose payment provider holds funds custodially today. Its requirements
include: obligations in fiat, a 95% / 4% / 1% split paid at different times, a review reward
that can come after the seller payout, a negative review that freezes the seller's unpaid share,
full refunds that do not keep the fee, holds during disputes, and payout addresses known only
later. Full mapping, including what is **not** met: [`docs/marketplace-mode.md`](docs/marketplace-mode.md).

- **Who holds shares:** 2-of-3 of the marketplace operator, a policy co-signer (signs only stages
  its own replica of the deal state machine allows) and an independent arbiter (disputes). Predge
  does not need a share. Key generation is still a trusted dealer in this demo.
- **Staged payouts from one escrow:** each stage spends the escrow and sends the rest back to the
  escrow group's own internal address. Signers accept change only there
  (`zescrow-frost sign-pczt --change-to-group <escrow UFVK> --change-exact <zat>`), and only if
  that UFVK belongs to their own FROST group. Change sent anywhere else is refused.
- **Signed stage instructions** (`predge.zescrow.verdict/3`, kind `stage`): deal, stage id,
  transition, quote, payments, reserve top-up, network fee, exact change. Each stage id signs once.
- **PriceLock without holding fiat:** each stage pays fiat / price from an Ed25519-signed median
  quote. A surplus goes to the marketplace reserve in the same transaction; a shortfall is a
  recorded top-up paid from the reserve. We do not convert to fiat, and the price risk stays with
  the marketplace's reserve, as it does with a PSP today.

**Public testnet, 24.11.2026 (path M, deal `M-mwutpicz`):**
a $2.00 deal funded at $40/ZEC with 5,045,000 zat (0.05 TAZ + 45,000 zat network fee budget).
Signers are operator + policy co-signer; the arbiter never had to sign.

| Step | Tx (height) | Outputs |
|---|---|---|
| Fund | `d7c14a48e7590a3409d5f43807211c34029b7a124fccbd9b743c60af1bdfb099` (4660876) | escrow 5,045,000 |
| Seller payout before delivery | (no tx) | refused: "seller share is locked" |
| Stage 1, seller 95% at $44 | `c2627753cb184e783080f689014b7e482b2d135f59def3cac6831bd0e37af193` (4660889) | seller 4,318,181 ($1.90), reserve 431,819 (surplus), **change 280,000 back to the escrow's internal address**, fee 15,000 |
| Same stage, remainder sent to the marketplace instead | (no tx) | refused by the policy co-signer: "PCZT has outputs to other addresses" |
| Replay of stage 1 | (no tx) | refused: "already executed: replay refused" |
| Negative review after the seller payout | (event) | nothing frozen or reversed; reward claimable |
| Stage 2, reward 4% at $38 | `2e9d7c94d20400e92a843601f19b94406c10c6c9a8f1ae30ff828fac583b2341` (4660893) | buyer 200,000 (whole tranche), change 70,000, fee 10,000; reserve owes 10,526 |
| Stage 3, fee 1% at $40 | `916fda290edd5d0f5286098f4c2a182d9e71d623868d5b1768c54dc9667db44e` (4660896) | marketplace 50,000 ($0.02), reserve 5,000 (unused budget), fee 15,000; **escrow empty** |
| Reserve top-up to the buyer | `81e9a1c0270dfa7c973890876ac364c937420259a9445be59d129afa4e45d6d1` | 10,526 from the reserve wallet (ordinary send) |

The run was resumed once on the same funded escrow after a fix to the last stage's fee (the wallet
always adds a zero-value change output). Stage 1 and the diverted PCZT
are test fixtures (`testnet-stage-change`, `testnet-stage-diverted`) for the Rust and npm tests.

## Milestone orders on three machines (`zescrow order`, path OP3)

The milestone order (25% on preview, 75% on acceptance, dispute refund; `app/src/milestones.ts`)
for a real operator who runs their own machine and works in writing. Each party runs only its own
steps in its own directory; everything exchanged is a public file.

- **Keys:** ZF FROST DKG per order (`zescrow-frost dkg-start`, `dkg-round2`, `dkg-finish`). Each
  party creates its own share; round-2 packages are age-encrypted to the addressee's X25519 key and
  checked against the sender's commitment; the three parties compare the printed group key and
  transcript hash. No machine ever holds two shares. Each round-1 file is signed with its party's
  Ed25519 event key, and `dkg-round2 --expect-key <party>=<hex>` refuses a file not signed by the
  key you expect. The arbiter publishes its event public key on its own channel (its website or
  repository), not only in the shared chat, so the chat alone cannot swap it. The group key and
  the transcript hash go into the terms; before any payment request, the operator and the
  arbiter each sign `escrow_verified` over the terms hash, group key, transcript, address and
  UFVK (`order verify-escrow`), and `funded` is refused without both.
- **Before funding:** `zescrow order show --order order.json --group group.json` replays the order,
  checks the $200 cap and runs `zescrow-frost escrow-check` (the escrow UFVK carries the group key
  and the escrow address belongs to that UFVK).
- **Events:** the operator signs `preview_delivered`, `accepted` and `dispute_opened` with its own
  Ed25519 key (`order event-key`, `order event`); the evidence stays with the operator, only its
  SHA-256 is recorded. The policy co-signer records the deposit and issues stage instructions
  (`policy_pubkey` in the terms); the arbiter decides disputes and may record `dispute_opened`.
- **Signing:** file rounds. Each signer keeps a pool of commitments (`order commit`); the
  coordinator builds the PCZT and one signing package per spend (`order build`, `order package`);
  each signer re-derives the stage from its own copy of the order, checks the PCZT with
  `zescrow-frost sign-pczt` and returns a signature share (`order sign`); the coordinator
  aggregates, broadcasts and records the stage (`order finish`). A PCZT expires about 120 blocks
  (50 minutes) after it is built; a signer refuses one that expires more than 200 blocks above its
  own chain tip.
- **Nonces:** commitments are made just in time (`order commit --stage ... --pczt ...`, after the
  signer checked the payout), one per spend. Nonces are written once (mode 0600, `create_new`) in a
  0700 `nonces/` directory and deleted when used. Keep every signer directory out of iCloud
  Drive, Dropbox and Time Machine (`tmutil addexclusion <dir>`): a synced or backed-up nonce file
  could be used twice.
- **Each signer's own chain view:** `order commit`, `order sign` and `order ack-funding` read the
  chain tip and the escrow from the signer's own view-only wallet (`--wallet`; mandatory on
  mainnet, where `--chain-tip` is refused). Each signer should sync that wallet through a
  lightwalletd it chooses (`LIGHTWALLETD=host:port`), not one run by Predge.
- **Funding acknowledgement:** each signer runs `order ack-funding` promptly, within about an hour
  of the `funded` event, with its own price at that time. A signer acknowledging later must pass
  the historical price as of the funding quote's `issued_at`, not today's price.
- **Key directory:** each signer's key share, event key, nonces and ledger must sit on a local
  disk, never a network share (the nonce rename and the ledger lock rely on local filesystem
  semantics).
- **Price tolerance and reserve (decided 1 Dec 2026):** Predge holds the reserve (`reserve_address`)
  and carries the price-tolerance risk, up to about 4% of the order value: it receives any surplus
  when ZEC rises and pays the recorded `reserve_topup` when ZEC falls, outside the escrow. Each
  signer checks the price independently: it looks up its own ZEC/USD price and passes it as
  `--reference-price-usd`; no signer copies Predge's quote.
- **Refund without the operator:** when the operator is the seller and does not act, the arbiter
  records the client's dispute, decides it, and arbiter + policy co-signer sign the refund.
- **Mainnet:** the `order` commands run on mainnet with `ZESCROW_NETWORK=main` and
  `--allow-mainnet`. Internal rehearsal on 1 Dec 2026 (`scripts/op-mainnet-rehearsal.sh`, all three
  roles Predge's in separate directories, every payee our own wallet, live median-of-3 quotes):

| Order | Stage | Signers | Tx (height) | Outputs (zat) |
|---|---|---|---|---|
| RHA-1796097091 ($3.00) | deposit | client | `a772e05b69ce3333779de8b57ada610d5a81560131a5069b875a1020d10e9bf1` (3629797) | escrow 384,718 |
| RHA-1796097091 | preview 25% | operator + policy | `bd6d8c19650edd70fac3517bb6c48c52cb49b0e9cb6a721be0b8af87e7485b23` (3629809) | seller 88,255, reserve 424, change 281,039 |
| RHA-1796097091 | acceptance 75% | operator + policy | `660b18a667700fc462d39235dd8bb911636a1c3b199004f81dee6c9cc59bdea9` (3629817) | seller 264,973, reserve 1,066; escrow empty |
| RHB-1796097675 ($2.00) | deposit | client | `16dde4f3c7a5b992af74162caf075fe4932d8104beec9b1de7fa86435c50ef82` (3629818) | escrow 265,693 |
| RHB-1796097675 | preview 25% | operator + policy | `15c5717870dcffed2e882129f9109d678b7d242ee676bcbf3fae112caad2a3ee` (3629837) | seller 58,920, reserve 3, change 191,770 |
| RHB-1796097675 | refund of the 75% | **arbiter + policy** | `2badd9bc151c7d226ff31c459093edf3aaae5a554bda768fd80cc091d792663a` (3629842) | client 176,705, reserve 65; escrow empty |

  Every payout fee was 15,000 zat. Refused as expected: a second signature of a signed stage
  (nonces already used), and an acceptance payout after the arbiter decided a refund. The single-machine test paths OPA/OPB stay testnet only.

`scripts/op-three-parties.sh A|B` runs it on testnet with the three parties in three directories.

**Public testnet, 1.12.2026, after the third security review** ($200 funded at a test price of
$4,000/ZEC; logs `testnet-run-OP6A.log` … `testnet-run-OP6D.log`). Every order ran the DKG with
signed round-1 files, event keys bound to the DKG, `escrow_verified` from all three roles,
`ack-funding` by every signer (its own price against the funding quote, its own wallet against
the deposit), each signer's own view-only wallet and reference price (operator +0.3%, arbiter
-0.3%). A, B and C ran start to finish; D (abandon rehearsal at +10%) needed one code fix
mid-run (abandon-stage checked the PCZT against the main payee only) and continued on the same
escrow.

| Order | Step | Signers | Tx (height) | Outputs |
|---|---|---|---|---|
| OP6A-084714 | fund | client | `4dfbcdd2f8406b007a58165b954f41a15d952b8f18922ecfb1e702f1d9b2fbad` (4682940) | escrow 5,030,000 |
| OP6A-084714 | preview 25% | operator + policy | `6fdf130b5785fa1676b916a8f800d7e4c41e3808be9fb8f0c9e55ec546410e6b` (4682952) | seller 1,250,000, change 3,770,000 |
| OP6A-084714 | acceptance 75% | operator + policy | `3760741373c59437fd471b1c1fa79da554d8f437bdf2d9983cb8efebd801ae0c` (4682957) | seller 3,750,000, reserve 5,000; escrow empty |
| OP6B-084824 | fund | client | `72f69fe6237030a23d56a97c5c8f8cfd009e0561cf3ac2909819167f973cdba3` (4682942) | escrow 5,030,000 |
| OP6B-084824 | preview 25% | operator + policy | `44266cf2670f2ebaf07eaa404d8bc7b9385f9897426ef4e1c047674c185fe36b` (4682952) | seller 1,250,000, change 3,770,000 |
| OP6B-084824 | arbiter dispute + `refund_buyer`; acceptance payout tried | arbiter (events) | (no tx) | refused: "the arbiter decided a refund: only the refund stage may run" |
| OP6B-084824 | refund of the unpaid 75% | **arbiter + policy** | `b60577c9261dd6ad6b646f394d4136b9bcf62081aa71e41c720a4b084ba5849a` (4682957) | client 3,750,000, reserve 5,000; escrow empty |
| OP6C-084934 | client pays 5,040,000 (10,000 too much) | client | `2788606ea9da2dd876066ad569e5bac812fde4d859e3218f63198627b6ce1f27` | not recorded as funding (over) |
| OP6C-084934 | `return_deposit` (no quote) | **arbiter + policy** | `c5448dfa5ba9218a353c377c80821040bab524bb1bafee0ceb3e77ea44e73edd` (4682956) | client 5,030,000; escrow empty |
| OP6D-084604 | fund at $4,000 | client | `d45b69154022c3d1a41c64a2aa50a2f249c83bda63255a4877308fda370b1957` (4682936) | escrow 5,030,000 |
| OP6D-084604 | stage 1 preview at $4,400, built, never signed | (none) | (no tx; sighash `81f93463…`, expired at 4682986) | `stage_abandoned` recorded at tip 4683086 after the wallet showed it unmined |
| OP6D-084604 | stage 2 preview at $4,400 (redone) | operator + policy | `9a78103a037106c6daaa5168cbe73e020e08aa1f58fa1cddb0634ad74746760c` (4683090) | seller 1,136,363 ($50), reserve 113,637 (PriceLock surplus), change 3,765,000 |
| OP6D-084604 | stage 3 acceptance at $4,400 | operator + policy | `910f6b50efd31efadbcb3d46b7f44338a090320dfe351100adef5cc25e6317cc` (4683097) | seller 3,409,090 ($150), reserve 340,910; escrow empty |

In D the reserve outputs (113,637 and 340,910 zat) are the surplus of the tranches fixed at
funding; the signers' new reserve cap allowed them. Earlier runs: OP5*, OP4* and OP3* in the logs.

## CrowdStore mode (marketplace-held keys, PriceLock via an exchange)

Built from the two reasons CrowdStore gave for not adopting marketplace mode: PriceLock is a
real conversion to fiat at an exchange (no reserve), and there must be no outside co-signer or
arbiter. Details and the trust analysis: [`docs/crowdstore-mode.md`](docs/crowdstore-mode.md).

- **Who holds shares:** all three are the marketplace's: its PSP, its rules engine and an offline
  recovery key. Predge holds no key; an optional auditor checks the log against the chain with the
  escrow's viewing key and signs a receipt.
- **PriceLock:** a `convert_to_fiat` stage may pay only the exchange deposit address in the terms.
  The PSP signs the conversion record. A payout or refund pays exactly the ZEC the exchange sends
  back for the shares' fiat value, within a tolerance of a signed quote.
- **Disputes:** `crowdstore-rules/1` over the delivery proof and a signed reputation snapshot;
  the rules key cannot sign a different outcome.
- **Not a custody change for the buyer:** the marketplace can move the escrow with its own keys,
  and funds at the exchange are outside the escrow.

**Public testnet, 25.11.2026 (paths CSA, CSB; exchange simulated by a testnet wallet):**

| Order | Fund | Convert to exchange | Exchange return | Payout / refund |
|---|---|---|---|---|
| CSA-mwvwe9sy (normal, ZEC +5% at payout) | `28817582ffc594d970c5bac6fad34c39cf6d43354d413a08eb0fa29827d198fa` (4663436) | `c79a28b3eb1e09dae5548db2c3e48773f1725bb8f569078019eace85032a9ea3` (4663446) | `ef7897727e20653d662cc98b7d1ae63ae0fec24f88d944416030e21c1485a1b9` (4663456) | `9a65465383b887c45bf59f0d2be1ce2932eee2920f90abdef3e8cb7aec38c1a7` (4663466): seller 4,523,808, reward 190,476, fee 47,620, ops 5,000 |
| CSB-mwvwv2me (rules-decided refund R4, ZEC −5%) | `a3edf3a6890568fd4d20283f1ee9f22ed81f7310dd884c1649fb5fe85c746b11` (4663468) | `b964e6f1c1d12d494fe3d57971bbedb6191c3147f4c0fa6eae3e622d4c7b6177` (4663478) | `078b06cffca4316f7e47d74b24451bd1dcea7eccba9b16ac81e496a292309a0d` (4663488) | `17ee0dab6c609f77490f294ece66198f7cc0d7a7fb880e7eba7521475b102549` (4663499): buyer 5,263,157 (full $20.00, fee included), ops 15,000 |

Refused without a transaction: a conversion PCZT sent to a CrowdStore address instead of the
exchange (the rules engine refuses to co-sign), a short-changing return, a payout to another
address, a replay, a PSP-signed reputation snapshot, and a rules-key decision that contradicts
the rules.

## Answers to the committee's FROST questions

These are the problems raised when earlier FROST grants were reviewed (20 Jul minutes):
peer-to-peer messaging, transaction delivery, share backup, and recovery.

**Signer messaging.**
- *Today (MVP):* the coordinator relays only public data: commitments, signing packages,
  signature shares and the PCZT. Nonces and shares never leave a party's directory, and each
  nonce file is deleted the moment it is used.
- *Milestone 1:* use the Zcash Foundation's `frostd`, which was audited by Least Authority.
  Parties authenticate with communication keys. Round messages are end-to-end encrypted with
  Noise (`Noise_K_25519_ChaChaPoly_BLAKE2s` in `frost-client`), so the server sees only
  ciphertext and session metadata.
- *No dedicated server:* the coordinator can be the arbiter, the buyer, or a `frostd` that
  the parties pick. It is not trusted with funds. At worst it can refuse to relay.
- *Async disputes:* a party who goes offline just stops being one of the two signers. Any
  other pair can still finish.

**Transaction delivery.**
- The PCZT is built from a view-only wallet and proven once. Every signer re-checks it
  independently, from a single read of the file: outputs opened against their note
  commitments and ciphertexts, memo, ZIP 317 fee, then the sighash, which the FROST signing
  package must carry.
- Broadcast is a plain `SendTransaction` to any lightwalletd/Zaino, so whoever finishes
  aggregation can broadcast.
- The payment memo carries the verdict hash for the recipient.

**Share backup.**
- Shares are per-escrow and short-lived. Losing one after payment costs nothing.
- While an escrow is open, back up two things:
  1. The share (32-byte scalar + group data, about 1 KB JSON). Milestone 2 encrypts it to the
     party's age identity, the same mechanism `zcash-devtool` uses for seeds.
  2. The escrow UFVK. It is needed to find the notes and build the payment. `zcash-sign` derives
     it with fresh randomness, so it **cannot** be recomputed from the group key. Every party
     stores a copy (it is a viewing key for this escrow only).

**Recovery.**
- *One share lost:* funds are not stuck, because the other two parties can still sign. For
  example, buyer + arbiter can refund if the seller disappears, and seller + arbiter can pay
  out if the buyer vanishes after delivery.
- *Restoring a lost share:* the other two parties can rebuild it without revealing their own
  shares. This uses the repairable threshold scheme, `reddsa::frost::redpallas::keys::repairable`
  (`repair_share_step_1..3`), already in the ZF crate. Wiring it into the CLI is milestone 2.
- *Two shares lost or colluding:* this is the trust assumption of any 2-of-3. Per-job keys
  keep the blast radius to one deal.
- *Arbiter disappears:* buyer + seller can still settle between themselves. Milestone 2 adds
  a deadline rule: after `deliver_by` plus a grace period, the client prompts buyer + seller to
  agree, or picks a backup arbiter named in the terms. A backup arbiter needs a 2-of-4 group;
  this is a protocol choice to settle in the spec.

## Known limits and upstream dependencies

- `zcash-sign generate` uses the Orchard `from_sk_ak` constructor, which upstream marks
  "incompatible with quantum recoverability and will be removed" (frost-tools #591).
  `orchard` is pinned to a fork carrying the FROST constructor (zcash/orchard#475). Both are
  ZF/ECC work in progress, and we will track them rather than fork.
- Zaino 0.10.2 cannot parse the NU7 consensus branch id (zingolabs/zaino#1655). The regtest
  chain therefore stops at NU6.3, keeps the older `zcash-devtool` (`0b3436b`; Zaino cannot answer the
  NU8 wallet's address queries) and says nothing about NU8. NU8 testing happens on testnet.
- `zcash-devtool init-fvk` writes default regtest heights. The app pins them to the chain's
  heights (`pinHeights`).
- `zcash-sign` reads signatures from stdin, so the app drives it over a pipe. A
  non-interactive mode is a small upstream PR (milestone 3).
- `zcash-devtool` is a developer tool ("DO NOT USE IN PRODUCTION"). For production, the
  wallet side moves to Zallet's PCZT RPCs or to an existing wallet that supports FROST
  (Zkool) or the co-signing spec under review.

## Testnet

`ZESCROW_NETWORK=test` switches the app to the public testnet. What changes:
- wallets use `-n test` and the `zecrocks` lightwalletd; state lives in `.state-testnet/`;
- the escrow address and UFVK from `zcash-sign generate -n test` are used as they are (no
  regtest re-encode, no height pinning);
- there is no mining: the app polls the light wallets until the deposit is spendable (10
  confirmations) and until the payment is mined;
- the buyer is a pre-funded wallet in `.testnet-buyer/` (seed age-encrypted to
  `.testnet-buyer/identity.age`, both git-ignored). About 0.25 TAZ covers all three escrows.
- `zcash-devtool` is the build on the NU8 crates (`zcash-devtool-nu8`). A wallet directory made with the
  previous build needs `zcash-devtool wallet -w <dir> upgrade` once; that is one-way, so copy it first;
- `zcash-sign sign` runs from a second build (`scripts/build-deps.sh` makes both): the same
  frost-tools commit with `patches/zcash-sign-nu8.patch`, which moves it to the released
  librustzcash crates that `zcash-devtool` uses, so it knows the NU8 branch id (`0x42E13092`).
  Only `sign` works in the patched build; released orchard has no FROST FVK constructor, so
  `generate` still uses the unpatched build (keys and addresses do not depend on the branch).

```bash
./scripts/build-deps.sh
cd app && npm run testnet          # paths B (with B'), A, C; or: npm run testnet -- B
ZESCROW_NETWORK=test npx tsx src/cli.ts enforce <job>   # resume a funded job after an error
```

Results are in the tables under "What works today". In the 31.10.2026 run (NU7) the buyer wallet
went from 1.0 TAZ to 0.89945 TAZ, and the seller wallet received 0.0998 TAZ. Fees were 0.00075 TAZ
in total (ZIP 317: 0.00025 for the first deposit, 0.0001 for each other transaction).

ZF frost-tools PR #593 already showed 2-of-3 FROST spends of Ironwood notes on public testnet
(txs `c5a1c4a1…410e`, `23ec9a37…7740`).

## Mainnet

> **Not run on NU8.** The mainnet transactions listed in this README were made on NU7, before mainnet
> activated NU8 at height 3,685,000. The tools below target NU8 mainnet and their branch id and
> height are checked offline, but nobody has made a mainnet transaction with them. Payouts built
> with the earlier (NU7) version of this repo carry the old branch id, which is invalid on NU8.

`ZESCROW_NETWORK=main` runs the same three paths on Zcash mainnet with real ZEC, at a fifth of the
testnet amounts (0.01 + 0.005 + 0.005 ZEC). It is a demonstration of the protocol, not a product:
key generation is still a trusted dealer and the signer transport is still a local relay.

- wallets use `-n main` and the `zecrocks` lightwalletd; state lives in `.state-mainnet/`;
- the buyer is a pre-funded wallet in `.mainnet-buyer/` (about 0.025 ZEC in the Ironwood pool;
  transparent funds can be moved there with `zcash-devtool wallet shield`);
- mainnet is on NU8 (activation height 3,685,000, consensus branch id `0x42E13092`). Build the mainnet
  `zcash-devtool` and `zcash-sign` with `scripts/build-mainnet-tools.sh` (below) and point the app at them with
  `ZCASH_DEVTOOL=...` and `ZCASH_SIGN_PCZT=...`;
- the run refuses to start without `CONFIRM_MAINNET=zcash`.

### Mainnet tools (`scripts/build-mainnet-tools.sh`)

The script fetches two pinned upstream commits by full hash into `../predge-zcash-escrow-deps/mainnet-nu8/`, applies
the patches in `patches/`, builds with `--locked` in separate target dirs (niced, at most half the cores), copies
the two binaries to `mainnet-nu8/bin/`, writes `mainnet-nu8/bin/BUILD-INFO.txt` (commits, patch and binary sha256, rustc)
and runs `scripts/verify-mainnet-tools.sh`.

| Upstream | Commit | Patches |
|---|---|---|
| zcash/zcash-devtool | `8bb1378341765f2f0c88499a0b35581f24c905c1` | `zcash-devtool-payment-uri.patch` (`pczt create --payment-uri`, ZIP 321, used by every stage) |
| ZcashFoundation/frost-tools | `53df99c2bd61f7cb60a0d1f634822a76be3799cf` | `zcash-sign-nu8.patch` (zcash-sign on the released NU8 crates, with its Cargo.lock; only `sign` works) |

librustzcash itself is no longer patched: both lockfiles take the crates.io releases (`zcash_protocol` 0.12.1, `pczt`
0.11.0, `zcash_client_backend` 0.26.0, `orchard` 0.17.0), which have the NU7 and NU8 heights for both networks. The
patches for the NU7 builds are in the git history up to commit `8211f12`.

```bash
./scripts/build-mainnet-tools.sh            # 10-20 min the first time
./scripts/verify-mainnet-tools.sh           # any time later; exit code 0 = OK
./scripts/verify-mainnet-tools.sh --pczt <d>/stage-1.proven.pczt   # a PCZT built on mainnet must carry 42e13092
export ZCASH_DEVTOOL=../predge-zcash-escrow-deps/mainnet-nu8/bin/zcash-devtool
export ZCASH_SIGN_PCZT=../predge-zcash-escrow-deps/mainnet-nu8/bin/zcash-sign
```

`verify-mainnet-tools.sh` checks the binaries' sha256 against BUILD-INFO.txt, that each source tree is exactly
its pinned commit plus `patches/` (rebuilt from git in a scratch dir and compared file by file), that both
lockfiles take `zcash_protocol` 0.12.1 from crates.io with the pinned checksum (the release with the mainnet NU8
height), that `zcash-devtool` has `--payment-uri`, and with `--pczt` that a PCZT built on mainnet commits to the NU8
branch id (`zescrow-frost pczt-info`). Paths are remapped in the binaries, so two builds on the same OS,
architecture and rustc can compare hashes; a different rustc gives a different hash, which is not an error by
itself. Our build: rustc 1.96.1 on macOS.

```bash
cd app && CONFIRM_MAINNET=zcash npm run mainnet      # or: npm run mainnet -- B
```

**Mainnet run on NU7, 13 Nov 2026 (path B, dispute refund):** 0.02 ZEC funded into the escrow
(tx `97dca221d9a2221e1a5b634fb2aca071c8e5494ed98e54a80f7d2cff51ae2d60`, height 3568796); the arbiter refused a payout
to the seller that its verdict did not name; buyer + arbiter co-signed the refund
(tx `50407885adf3b688f30d3a2e8d020297f1adb775dc9b5e2be9e6d50c61fcd5f2`, height 3568807).

## Verifying a payout memo without the viewing key

A payout's memo (`zescrow verdict <hash>` or `zescrow stage <hash>`) is encrypted to the payee, so
normally only the payee or a holder of the escrow's viewing key can read it. To show anyone that one
payout carries a given verdict, the payer publishes a disclosure package for that single output:
txid (+ height), pool (`orchard` | `ironwood`), action index, payee address, the output's ephemeral
secret key `esk`, its note commitment `cmx`, the memo text and the value. The verifier derives the
note key from `esk` and the payee's `pk_d`, decrypts that one note ciphertext, and checks the note
against `epk` and `cmx` in the transaction. `esk` is fresh per output: it opens no other output and
gives no viewing or spending capability (the verifier learns that note's plaintext but not its
nullifier, so cannot see when the payee spends it).

Verifier, with no key of any kind (fetch the transaction from any node or explorer you trust; the
txid of the bytes is checked, so the source cannot substitute another transaction):

```bash
cd crates/zescrow-frost && cargo build --release && cd ../..
ZF=crates/zescrow-frost/target/release/zescrow-frost
scripts/fetch-raw-tx.sh 2badd9bc151c7d226ff31c459093edf3aaae5a554bda768fd80cc091d792663a /tmp/tx.hex   # lightwalletd GetTransaction; 3rd arg = host:port, default zec.rocks:443
$ZF verify-disclosure --disclosure docs/disclosure-example/refund-2badd9bc.disclosure.json --tx /tmp/tx.hex \
  --verdict docs/disclosure-example/RHB-1796097675-stage-2-refund.json   # optional: the memo must carry this file's hash
```

The package format, the verification steps and shared test vectors are written up in
[docs/disclosure-spec](docs/disclosure-spec/README.md).

It prints each check and `"result": "PASS"`, or `"result": "FAIL"` with the reason (exit status 1).
Any explorer's raw hex works too, e.g.
`curl -s https://api.blockchair.com/zcash/raw/transaction/<txid> | jq -r '.data[].raw_transaction'`.

Payer (a signer that kept the proven PCZT of the payout, or holds the escrow UFVK):

```bash
$ZF disclose --tx /tmp/tx.hex --pczt <stage>.proven.pczt --network main --to <payee unified address> \
  --height <height> --out payout.disclosure.json
# or, without the PCZT: --ufvk <escrow UFVK> (recovers esk from out_ciphertext with the escrow's OVK)
```

`disclose` reads `esk` from the PCZT's note fields (`rseed`, `rho`; bound to `cmx`), matching the
PCZT's outputs to the mined transaction by `cmx`, or from the escrow OVK's `out_ciphertext`. It
runs the verifier's checks on the package before writing it. The UFVK is used locally only and
never written. Pick the output with `--to`, or with `--pool` and `--action`.

`docs/disclosure-example/` is the real one: the 1 Dec mainnet rehearsal refund (RHB, tx `2badd9bc…`,
height 3,629,842, 176,705 zat to the client, Ironwood action 1, memo
`zescrow stage ed0c4cec528f4aaa947d2b4bbe804c17`, the hash of the policy-signed refund instruction
issued after the arbiter's `refund_buyer` decision). The transaction bytes were fetched from
zec.rocks, na/eu.zec.rocks, zcash.mysideoftheweb.com and Blockchair; all were identical.
`verify.json` is the verifier's output.

## Roadmap (proposed ZCG grant, $15,000)

Estimates assume one developer and include review cycles with the FROST maintainers. Each
milestone ends with a public forum update. The public testnet deployment above is already done.

| # | Deliverable | Effort | Amount |
|---|---|---|---|
| Startup | Draft protocol spec published for comment | 1 week | $2,000 |
| M1 | **Protocol spec + test vectors**, reviewed by a FROST maintainer: roles, verdict format, verdict ↔ sighash binding, timeouts, what each party sees. **DKG** (ZF `frost` DKG) instead of the trusted dealer. **Signer messaging over ZF `frostd`** with end-to-end encryption. All paths re-run on testnet. | 4 weeks | $5,500 |
| M2 | **Share backup and recovery**: age-encrypted share export/import, share repair via `repairable`, deadline/timeout handling, arbiter-unavailable path. A usable web flow for buyer and seller. One P2P integration partner on testnet, then a first small mainnet escrow. | 4 weeks | $4,500 |
| M3 | **Independent review** of the escrow app and its signer policy checks. Fixes. Docs. Upstream PRs (non-interactive `zcash-sign`, regtest/network encoding in `zcash-sign generate`). Mainnet release. | 3 weeks | $3,000 |

Two design commitments:
- **The escrow layer has to be reusable.** The spec and the signer policy check should land
  where wallets can pick them up: the co-signing spec under review, Zkool, or the frost-tools
  docs. They should not exist only in this repo.
- **The arbiter must stay swappable.** Predge is one arbiter. Nothing in the protocol requires it.

## Layout

```
chain/            regtest compose file (Zebra 7.0.0 + Zaino 0.10.2), configs, activation heights
crates/zescrow-frost/  per-party FROST CLI over ZF reddsa / frost-rerandomized, PCZT checks over pczt / orchard (no crypto of its own)
app/src/escrow.ts      protocol: jobs, funding, PCZT spend, signer checks, verdict enforcement
app/src/payout-check.ts  wrappers for the signer's PCZT check and check-and-sign
app/src/verdict.ts     verdict schema (/1, /2), Ed25519 signing, adjudication rule, marketplace fee split
app/src/deal.ts        marketplace mode: fiat deal state machine, signed events, stage instructions (/3), signer check
app/src/pricelock.ts   signed ZEC/USD quotes, fiat -> zat
app/src/marketplace.ts marketplace mode on a real escrow: staged payouts with change back to the group (testnet path M)
docs/marketplace-mode.md  requirements mapping, trust model, formats
app/src/cli.ts         demo + verify; app/src/server.ts + app/ui: demo UI
scripts/          build-deps.sh (pinned upstream tools), chain-up.sh, build-mainnet-tools.sh, verify-mainnet-tools.sh,
                  fetch-raw-tx.sh (raw transaction from any lightwalletd, for verify-disclosure)
patches/          zcash-sign-nu8.patch (signing on NU8), zcash-devtool-payment-uri.patch (multi-output PCZTs)
docs/disclosure-example/  a mainnet payout disclosure package, the raw tx and the verifier's output
```

License: MIT.
