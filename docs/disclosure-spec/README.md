# Shielded payout disclosure package, v1

Status: draft for review, December 2026. Schema id `zescrow.payout-disclosure/1`.

This spec describes a small JSON package that lets anyone check one shielded payout on Zcash: that a given mined transaction paid a given address a given value with a given memo. The checker needs no viewing key and does not trust the discloser. It fetches the transaction bytes itself, from any node or explorer.

It started in the [zescrow-frost](../../crates/zescrow-frost) escrow, where a payout memo carries the hash of a signed verdict. The same shape fits other uses, for example evidence anchors or proving one salary payment to an auditor. The aim is one format that wallets and verifiers implement once.

## What it reveals

The package carries the output's ephemeral secret key `esk`. `esk` is fresh per output, so it opens that one output and nothing else: no other output of the same transaction, no other transaction, and no spending or viewing capability. Anyone holding the package learns the payee address, the value, and the memo of that output, which is the point of disclosing it.

## Package

A JSON object. Unknown fields must be ignored by verifiers.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema` | string | yes | `zescrow.payout-disclosure/1` |
| `network` | string | yes | `main`, `test` or `regtest` |
| `txid` | string | yes | Transaction id, hex, as block explorers show it |
| `height` | integer | no | Block height. Informational: the verifier's own node is the source of truth |
| `pool` | string | yes | `orchard` or `ironwood`: which bundle of the transaction holds the action |
| `action_index` | integer | yes | Index of the action in that bundle, from 0 |
| `payee` | string | yes | Unified address of `network` with an Orchard receiver (Ironwood uses the same receivers) |
| `esk` | string | yes | The output's ephemeral secret key, 32 bytes, hex |
| `cmx` | string | yes | The action's extracted note commitment, 32 bytes, hex, as in the transaction |
| `memo` | string | yes | The output's memo as UTF-8 text |
| `value` | integer | yes | Output value in zatoshi |

Example (Zcash mainnet, 1 December 2026):

```json
{
  "schema": "zescrow.payout-disclosure/1",
  "network": "main",
  "txid": "2badd9bc151c7d226ff31c459093edf3aaae5a554bda768fd80cc091d792663a",
  "height": 3629842,
  "pool": "ironwood",
  "action_index": 1,
  "payee": "u1k5ghdvwa530qnqgz7q35hqgg9t6x4lpryfss6xhv3dal0gfp7hrmnyzyt85cea2ld8pu3uxwfsd5fpj76q4z6es6gv5xae7ssc598mvs",
  "esk": "36f87c9d57b28b8ac67d187eaff6bf900adb77fc427bfbe55923fc9b6640de38",
  "cmx": "6c436870d8ecf19d69a4387ea2ecf7d00c437e7ccd128efa0aaff0be11900f18",
  "memo": "zescrow stage ed0c4cec528f4aaa947d2b4bbe804c17",
  "value": 176705
}
```

## Verification

Input: the package, the raw transaction bytes the verifier fetched itself, and optionally an attachment (see below). Every step must pass. Any failure means the package is rejected.

1. `schema` is `zescrow.payout-disclosure/1`.
2. `payee` decodes as a unified address of `network` and has an Orchard receiver. Take its 43 raw bytes; `pk_d` is bytes 11..43.
3. The transaction bytes parse as exactly one transaction with no trailing bytes, and its txid equals `txid` (case-insensitive hex).
4. The `pool` bundle of the transaction has an action at `action_index`.
5. That action's `cmx` equals the package `cmx`.
6. Decrypt the action's `enc_ciphertext` with `pk_d` and `esk` (the sender's path: `KA(esk, pk_d)`, then the KDF over the action's `epk`) in the domain of `pool`. The recovered note must be consistent with the action: `esk` re-derives from the note's `rseed` and `rho`, and `epk` matches. This is `try_output_recovery_with_pkd_esk` in `zcash_note_encryption`.
7. The recovered note's commitment equals the action's `cmx`.
8. The recovered note pays the payee's Orchard receiver (same diversifier and `pk_d`, not another diversified address of the same key).
9. The note value equals `value`.
10. The note memo is a text memo and equals `memo`.
11. If an attachment is given, it matches the memo (below).

On success a verifier should report PASS together with the checked values and the list of checks, as `zescrow-frost verify-disclosure` does.

## Attachments: memos that commit to a document

A memo may name the hash of a JSON document, so the package proves which signed decision a payout carried out. Hashes are SHA-256 over canonical JSON (object keys sorted at every level, no whitespace, standard JSON string escaping), and the memo carries the first 32 hex characters.

- `zescrow verdict <h>`: `h` is the hash prefix of the canonical JSON of the whole signed verdict file.
- `zescrow stage <h>`: the file is a signed stage instruction `{instruction, signature}` or its `instruction`. Hash the instruction without the fields `memo`, `issuer`, `issuer_pubkey` and `issued_at`. If the instruction has a `memo` field it must equal the memo.

Checking the attachment's own signature is outside this spec; it depends on who issued it.

Other memo prefixes can be added for other uses (for example evidence anchors) as long as they define which document is hashed and how.

## Where `esk` comes from

The discloser needs `esk` for the output. Two sources work:

- The proven PCZT the signers kept: it holds the output note (recipient, value, `rseed`, `rho`), and `esk = ToScalar(PRF^expand_rseed([4] || rho))`.
- The outgoing viewing key the transaction was built with: `out_ciphertext` decrypts to `pk_d || esk`.

A discloser should run the verification on its own package before publishing it.

## Test vectors

[`vectors/`](vectors) holds the cases as files and [`vectors/vectors.json`](vectors/vectors.json) lists them: 3 that must pass and 12 that must fail, each with the reason a verifier gives. All transactions are real Zcash mainnet transactions, so a verifier can also fetch the bytes from its own node and compare. The cases run in CI as `shared_test_vectors` in `crates/zescrow-frost/src/disclosure.rs`.

| Case | Expect |
|---|---|
| stage-refund-pass | PASS |
| stage-refund-pass-no-attachment | PASS |
| verdict-refund-pass | PASS |
| unknown-schema | unknown disclosure schema |
| payee-on-other-network | payee address is not a test address |
| tx-bytes-of-another-tx | the transaction bytes have txid |
| action-index-out-of-range | there is no action 9 |
| wrong-pool | there is no action 1 |
| cmx-of-another-action | has cmx |
| wrong-esk | does not decrypt |
| esk-of-another-output | does not decrypt |
| claimed-value-differs | note value is 176705 zat |
| claimed-memo-differs | the note's memo is |
| attachment-of-another-deal | but the given file hashes to |
| verdict-memo-with-stage-file | but the given file hashes to |

Run them with the reference implementation:

```bash
cd crates/zescrow-frost && cargo test --release shared_test_vectors
```

Or check one package by hand:

```bash
zescrow-frost verify-disclosure --disclosure refund-2badd9bc.disclosure.json --tx 2badd9bc.tx.hex --verdict RHB-1796097675-stage-2-refund.json
```

## Open for v2

- Evidence-anchor fields and the bound-note variant, from the Shielded Evidence proposal: see [evidence-anchor-v2.md](evidence-anchor-v2.md) (proposal under discussion).
- Sapling outputs.
- Binary memos (today only text memos are accepted).
- Several outputs of one transaction in one package.
