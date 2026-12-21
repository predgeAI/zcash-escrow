# Changelog

## Unreleased

### Changed: NU8

NU8 activated on testnet at height 4,726,000 and on mainnet at 3,685,000 with consensus branch id
`0x42E13092` (ZIP 280). Payouts built with the previous pins (librustzcash `eb38d7a`, NU7 branch id
`0x77190AD9`) are rejected: a testnet send with them fails with "transaction uses an incorrect
consensus branch id". The V6 transaction format stays valid, so the PCZT checks and the sighash
rules are unchanged.

- `zcash-devtool` moved to `8bb1378` and `zcash-sign` (patch `zcash-sign-nu8.patch`) and
  `zescrow-frost` to the released crates (`pczt` 0.11.0, `orchard` 0.17.0, `zcash_primitives` 0.32.1,
  `zcash_protocol` 0.12.1). librustzcash is no longer patched. New build directories:
  `zcash-devtool-nu8`, `frost-tools-nu8`, `mainnet-nu8`. `build-deps.sh` always builds the
  testnet tools, so `--testnet` is no longer needed. Needs rustc 1.91. The private regtest chain stays
  on NU6.3 with the previous wallet build: Zaino 0.10.2 cannot answer the new wallet's address queries.
- Fee rule: the signers require 1,000 zat per action on the NU8 branch (ZIP 317 revision 2, ZIP 2009)
  instead of 5,000, and still 5,000 for earlier branches. Stage instructions and default network fee
  budgets follow (milestone order 6,000 zat, marketplace deal 9,000, CrowdStore order 8,000).
- The new wallet sets the expiry 120 blocks ahead (50 minutes of 25 s blocks). The order signers'
  limit was 100 blocks above their tip, which would have refused every NU8 payout; it is now 200.
- `sign-pczt` / `outputs` refuse transaction versions other than 5 and 6 (V7 has an explicit fee,
  burns and post-quantum outputs that the checks do not read), refuse a PCZT for another network
  than the payee's address, and refuse an output labelled with another address than it pays. They
  print the consensus branch id.
- `zescrow-frost pczt-info` prints a PCZT's version, consensus branch id and expiry.
  `verify-mainnet-tools.sh --pczt` uses it: V6 no longer tells NU7 from NU8.
- A wallet directory made with the previous `zcash-devtool` needs `zcash-devtool wallet -w <dir> upgrade`
  once. The upgrade is one-way: work on a copy.
- New fixture: the NU8 testnet refund (tx `b9179a46…5db5`).

### Added

- Disclosure package spec, v1 draft (`docs/disclosure-spec/`): fields, the 11 verification steps,
  memo attachments, and 15 shared test vectors on real mainnet transactions (3 pass, 12 fail with
  the expected reason), run in CI as `shared_test_vectors`.
- Payout disclosure: `zescrow-frost disclose` writes a package for one Orchard/Ironwood output of a
  mined transaction (txid, height, pool, action index, payee, that output's `esk`, `cmx`, memo,
  value); `zescrow-frost verify-disclosure` checks it against raw transaction bytes the verifier
  fetched itself (txid, `cmx`, decryption with `esk` + payee `pk_d`, note commitment, value, memo,
  optionally the hash of a signed verdict or stage file) with no viewing key. `esk` comes from the
  kept proven PCZT (`rseed`, `rho`) or from the escrow OVK (`out_ciphertext`).
  `scripts/fetch-raw-tx.sh` fetches raw bytes from any lightwalletd. Worked example on the mainnet
  rehearsal refund tx `2badd9bc…` in `docs/disclosure-example/`. Promised on the Zcash forum (t/59212).
- First mainnet run of the three-party order flow (internal rehearsal, 1 Dec 2026, our own funds):
  RHA (preview + acceptance) and RHB (preview, dispute, arbiter + policy refund);
  `scripts/op-mainnet-rehearsal.sh`.

### Fixed

- `verify-mainnet-tools.sh --pczt` checks the transaction version (V6 = NU7): `pczt inspect`
  prints no consensus branch line.
- The wait loop said "testnet tip" on mainnet.

- `scripts/build-mainnet-tools.sh`: reproducible build of the mainnet `zcash-devtool` and
  `zcash-sign` (pinned upstream commits by full hash, patches in `patches/`, `--locked`, separate
  target dirs, niced, at most half the cores, sha256 in `BUILD-INFO.txt`). Adds the payment-uri
  patch that the hand-built mainnet `zcash-devtool` of 13 Nov lacked.
- `scripts/verify-mainnet-tools.sh`: checks the binaries against BUILD-INFO, each source tree
  against its commit plus `patches/`, the mainnet NU7 height, the lockfiles, `--payment-uri`, and
  (`--pczt`) that a PCZT built on mainnet carries the NU7 branch.
- Decision recorded: Predge holds the price-tolerance reserve (up to about 4% of the order
  value); each signer checks the price independently.

### Changed

- `scripts/zcash-devtool-payment-uri.patch` and `scripts/zcash-sign-nu7.patch` moved to `patches/`.

### Added (PR #5)

- Third review of PR #5: reserve cap from the tranche fixed at funding (PriceLock surplus no
  longer blocks payouts after ZEC rises), `order ack-funding` (each signer checks the funding
  quote against its own price and records it), mainnet signers must use their own view-only
  wallet (`--chain-tip` testnet only), an abandoned stage must show as unmined in the signer's
  wallet, `abandon-stage` checks the PCZT against the full instruction, ledger lock records pid
  and host and breaks only a dead same-host lock. Testnet path D rehearses abandonment at +10%.
- Second review of PR #5: the terms' event keys are bound to the keys that signed the DKG
  round-1 files (group.json `event_keys`), and every signer checks its own group.json and its own
  `escrow_verified` before acting; no re-sign after expiry (`stage_abandoned` redoes a payout
  under the next seq), PCZT expiry checked against the signer's own tip; mainnet terms need the
  DKG transcript and funding needs both `escrow_verified` in the state machine; signer caps on
  the reserve output and on `price_tolerance_bps` (200); signers check the escrow against their
  own view-only wallet; `return_deposit` carries no quote; the ledger update is locked.
- Security fixes for three-machine milestone orders (review of PR #5): nonces written once (0600,
  0700 dir) and claimed atomically, just-in-time commitments; signer-side reference price
  (mandatory on mainnet), median-of-3 quotes on mainnet, per-stage zat cap; Orchard-only escrow
  check on a given network; DKG round-1 files signed with event keys; `escrow_verified` by the
  operator and the arbiter before funding; events bound to the terms hash and network; no
  dispute or refund of payable milestones after acceptance; ledger pinning one sighash per
  stage; funding from one exact deposit note, `deposit_rejected` + `return_deposit` otherwise;
  `--allow-mainnet` / `--network` on signing; `order show --wallet` checks recorded txs on chain.
- Milestone orders on three machines (`zescrow order ...`, `app/src/order-files.ts`,
  `scripts/op-three-parties.sh`). Each party (operator, policy co-signer, arbiter) runs only its
  own steps in its own directory and exchanges public files: DKG files, events, stage
  instructions, PCZTs, commitments, signing packages and signature shares. The operator signs
  its own events with its own Ed25519 key (`order event-key`, `order event`) and co-signs payouts
  it re-derived and re-checked itself (`order commit`, `order sign`). Orders are created from an
  agreed config: seller, client refund and reserve addresses come from it, not from test
  wallets. Commands that touch mainnet need `--allow-mainnet`.
- `zescrow-frost dkg-start / dkg-round2 / dkg-finish`: ZF FROST DKG over files. Round-2 packages
  are age-encrypted to each addressee's X25519 key; all parties compare a transcript hash.
- `zescrow-frost escrow-check`: the escrow UFVK carries the group key and the escrow address is
  one of its addresses, checked before funding.
- Milestone orders: `$200` default cap in `validateOrderTerms` (`--max-order-usd`); optional
  `policy_pubkey` in the terms (the policy co-signer may record `funded` and issue stages); the
  arbiter may record `dispute_opened`, so a refund runs with arbiter + policy when the operator is
  the seller.

- CrowdStore mode (`docs/crowdstore-mode.md`, `app/src/crowdstore.ts`, `app/src/crowdstore-run.ts`,
  testnet paths `CSA` / `CSB`). All three FROST shares belong to the marketplace: PSP (proposes
  stages), rules engine (re-derives every stage from the signed log and co-signs only that) and an
  offline recovery key. There is no outside co-signer or arbiter. PriceLock is a real conversion: a
  `convert_to_fiat` stage may pay only the exchange deposit address in the terms. The PSP signs
  the conversion record, and a payout or refund pays exactly the ZEC the exchange returns for the
  shares' fiat value, within a tolerance of a signed quote. There is no reserve. Disputes are
  decided by `decideDispute` (`crowdstore-rules/1`) over the delivery proof and a reputation
  snapshot signed by the reputation key, with outcomes release, refund or hold. A rules-key
  decision that differs from the rules is refused. An optional auditor with no key share replays
  the log, checks the txids against the escrow's viewing key and signs a receipt (`auditOrder`).
  The docs state what this does not give the buyer: CrowdStore can still move the escrow on its
  own, and funds at the exchange are not constrained.

- Marketplace mode (`docs/marketplace-mode.md`). A deal with fiat-denominated terms (USD cents,
  split 9500/400/100 bps by default) is paid out in stages from one 2-of-3 FROST escrow held by
  the marketplace operator, a policy co-signer and an independent arbiter. Each stage spends the
  escrow and sends the rest back to the escrow group's own internal address as change.
  `zescrow-frost outputs` / `sign-pczt` take `--change-to-group <escrow UFVK>` with
  `--change-exact` or `--change-min`. Change is accepted only to an address of the UFVK's
  internal scope, and the UFVK's `ak` must be the signing share's FROST group key. A payment to the
  escrow's own address is refused, and so is any other unnamed output. All existing checks still
  apply. `keygen --parties` names the share holders.
- Deal state machine (`app/src/deal.ts`): signed, one-shot event log (funded, delivered, review,
  review_updated, dispute_opened, arbiter-only dispute_resolved). Stages are seller payout,
  review reward (before or after the seller payout), fee (after the seller payout) and refund
  (every unpaid share, fee included). A negative review freezes only the unpaid seller share,
  an updated review releases it, and no payout is reversed. A dispute stops every stage until the
  arbiter resolves it.
- Stage instructions, `predge.zescrow.verdict/3` kind `stage`: deal, stage id, transition, quote,
  payments, reserve top-up, network fee and exact change, Ed25519-signed by the operator or the
  arbiter. Signers re-plan the stage from their own replica and refuse anything else. Each signer
  keeps a ledger of stage ids, so a replayed stage is refused. `zescrow verify` reads them.
- PriceLock (`app/src/pricelock.ts`): Ed25519-signed ZEC/USD median quotes with a maximum age and
  a tolerance against the signer's own reference price. Each stage pays fiat / price; a surplus
  goes to the marketplace reserve in the same transaction, and a shortfall is recorded as a top-up
  the reserve pays. Late payout addresses are bound into the instruction by operator attestation,
  plus the party's own signature when the terms register a key for it.
- Testnet path `M` (`npm run testnet -- M`): fund, then the seller's 95% with change back to the
  escrow, a negative review after that payout, the 4% reward, the 1% fee, and an empty escrow.

- Marketplace fee. Deal terms take an optional `marketplace_fee` (`bps` rounded down or
  `fixed_zat`, and `on_refund: keep | return`). The payout then has two outputs, the winner and
  the fee address, and no change. `zescrow-frost outputs` / `sign-pczt` take `--exact
  <address>:<zat>` (an exact payment) and `--max`, and run every existing check on the fee
  output too (commitment, ciphertext, ZIP 317 fee over all actions). A PCZT that drops or alters
  the fee is refused. Verdict schema `predge.zescrow.verdict/2` (`payments` list) for fee deals;
  `/1` is unchanged for deals without a fee. `scripts/zcash-devtool-payment-uri.patch` lets
  `pczt create` take a ZIP 321 request. Run on public testnet (path AF).

### Security

Three further signer-side gaps, reported by @danielgorgonha (DeegaLabs) in a review of the
previous fix. Thank you.

- The paying output's note ciphertext is now checked. `verify_note_commitment` binds the
  output's recipient and value to `cmx`, but not its `enc_ciphertext`, so a builder could keep
  the commitment honest and attach a ciphertext the payee cannot decrypt (the payee's wallet
  would never see the note), or any memo. For every output that carries value the signer now
  re-derives `esk` and `pk_d` from the commitment-verified note and opens the ciphertext with
  `zcash_note_encryption::try_output_recovery_with_pkd_esk`, in the domain of the output's pool
  (Orchard or Ironwood), and refuses if it does not open. When a memo is expected the payee's
  output must carry exactly it: on the verdict path, `zescrow verdict <verdict hash>`.
- The fee is now read and checked. The signer takes the fee from the Orchard and Ironwood
  bundles' value balance (the value the sighash commits to; transparent and Sapling parts are
  refused) and requires it to be exactly the ZIP 317 conventional fee
  (5,000 zat x max(2, actions)). A bundle may not carry more actions than one per real spend
  plus one per paying output (minimum 2), so padding cannot inflate the fee. Previously the fee
  was only bounded by the 20,000 zat allowance in the payout minimum.
- The signer reads the PCZT once. The new `zescrow-frost sign-pczt` reads the file a single
  time, runs every check above, derives the sighash from the same bytes with the `pczt` Signer
  role, refuses a signing package with any other message or a randomizer that is not one of the
  PCZT's spends, and only then produces the FROST share. The app no longer runs
  `zescrow-frost outputs` and `zcash-sign` separately on the same file for each signer.
  `zescrow-frost outputs` runs the same checks without signing.

### Tests and CI

- New Rust tests: undecryptable ciphertext refused, ciphertext replaced with another memo
  refused, wrong memo refused (including a real testnet PCZT with an empty memo), excess fee and
  padded actions refused, `sign-pczt` happy path and refusals. Real regtest, testnet and mainnet
  payout PCZTs (spend-side wallet metadata redacted) pass every check, and the sighash derived
  in Rust equals the one ZF `zcash-sign` prints for each.
- The npm tests against the `zescrow-frost` binary still skip locally when it is not built, now
  with a warning, and fail in CI (`CI=true`) instead of skipping.
- GitHub Actions workflow: builds the binary, runs `cargo fmt --check`, `cargo clippy`,
  `cargo test`, `npm run typecheck` and `npm test`.

### Security (earlier)

Two signer-side checks did not bind what they checked to what was signed. Neither was
exploitable in the current demo, where one process plays every role, but both would matter
once the builder, coordinator and signers are separate parties (milestone M1). Reported
privately by Daniel Gorgonha (DeegaLabs) against commit `1354fc7`. Thank you.

- FROST round 2 is now bound to the signer's own sighash. `zescrow-frost sign` takes a required
  `--expected-message` (the sighash the signer recomputed from the PCZT with `zcash-sign`) and
  refuses to produce a share if the coordinator's `SigningPackage` carries any other message.
  Previously the app compared the coordinator's sighash string, but the share was computed over
  whatever message the package contained.
- PCZT outputs are now verified against their note commitments. The new
  `zescrow-frost outputs` command opens every Orchard and Ironwood output (recipient, value,
  rseed, rho from the action's nullifier) against its `cmx` using the `pczt` and `orchard` crates
  on the same librustzcash revision zcash-devtool uses, and fails if any output cannot be opened,
  including an output with no value. Transparent and Sapling outputs are refused. The signer
  policy compares the committed Orchard receiver with the agreed address. Previously it parsed
  `zcash-devtool pczt inspect`, which shows the unauthenticated `user_address` label and silently
  skipped outputs without a value.
