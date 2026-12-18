# Evidence anchors and the bound-note variant — v2 proposal

Status: proposal for discussion, December 2026. Contributed by the
Shielded Evidence proposal (anggadzatma / dzatm) in response to the
"Open for v2" list in [README.md](README.md). Nothing here changes v1:
a v1 package without an `evidence_anchor` object verifies exactly as
before, and a v1 verifier that ignores unknown fields will still PASS
the payout — but that PASS says nothing about any evidence claim. An
evidence verifier must require the object below and run the extra steps.

## What an evidence anchor proves — and does not

An evidence anchor proves that a specific evidence bundle (a JSON
document) existed, byte-for-byte after canonicalisation, no later than
the block containing the anchor transaction, and has not changed since.
It does not prove the claims inside the bundle are true; claim-checking
is the verifier's job. The timestamp that matters is the block height
the verifier reads from its own node, never a timestamp inside the memo
(that is an untrusted claim by the anchorer).

## Fields

One optional object added to the v1 package:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `evidence_anchor.kind` | string | yes | `memo` or `bound_note` |
| `evidence_anchor.bundle_sha256` | string | yes | Full SHA-256 (64 hex, lowercase) of the canonical bundle JSON. Full hash, not the 32-hex prefix used by v1 attachments: the bundle is the whole point of the anchor, so no truncation. |
| `evidence_anchor.memo_form` | string | memo kind only | `text` or `binary` |
| `evidence_anchor.secret` | string | bound_note kind only | The ≥256-bit secret (≥64 hex) that binds the bundle hash into the note. Disclosing the package discloses the secret; that is the disclosure. |

Canonical bundle JSON is the same canonicalisation v1 already defines
for attachments (keys sorted at every level, no whitespace, standard
JSON string escaping), so implementers need one canonicaliser, not two.
Non-JSON bundles are out of scope for the shared spec; a bundle that
wants to anchor arbitrary bytes puts their hash inside the JSON.
Known discrepancy, flagged rather than hidden: our reference
implementation currently emits non-ASCII characters as raw UTF-8
instead of `\uXXXX` escapes, so for bundles containing non-ASCII text
its hash differs from the v1 canonicalisation. The vectors below are
ASCII-only and unaffected. We will align the implementation to the v1
rule; until then, treat the v1 rule as normative and our non-ASCII
hashes as non-conforming.

An evidence verifier must hard-reject a package carrying viewing- or
spending-key material (`fvk`, `full_viewing_key`, `viewing_key`,
`ivk`, `incoming_viewing_key`, `spending_key`, `seed`) anywhere at the
top level, even though v1 says unknown fields are ignored. The `esk`
is fine — it opens one output. A full viewing key exposes every
incoming and outgoing transaction of the account; a package format
that silently propagates one is a footgun, so fail loudly instead.

## Memo kind

The anchor note's memo commits to `bundle_sha256`. Two forms exist in
the wild (our testnet anchors use the text form; the binary form is
offline-verified only and not yet claimed on-chain):

Text form (fits v1 step 10 unchanged):

```
SEA1:{"sha256":"<64 hex>","ts":<unix seconds>}
```

The JSON object must have exactly the keys `sha256` and `ts`;
`sha256` is 64 lowercase hex, `ts` a non-negative integer (not a
boolean, not a float). Extra keys, duplicate keys, or uppercase hex
are malformed, not "close enough" — one encoding per anchor. Note
that many JSON parsers silently accept duplicate keys (last wins);
a conforming verifier must detect and reject them explicitly.

Binary form (needs the v2 binary-memo item; 512-byte ZIP 302
arbitrary-data memo):

| Bytes | Content |
|---|---|
| 0 | `0xFF` (ZIP 302 arbitrary data) |
| 1–4 | `SEA1` magic + version |
| 5 | network: `0` = test, `1` = main. No regtest value is defined; any other byte is malformed. |
| 6–37 | bundle SHA-256, raw bytes |
| 38–45 | timestamp, unsigned 64-bit big-endian unix seconds (untrusted claim, see above) |
| 46–511 | zero padding; non-zero padding is malformed |

For the binary form the package needs the raw memo bytes, so v2 should
carry `memo_bytes` (1024 hex) instead of `memo` when the memo is not
text, and step 10 becomes: the recovered note memo field equals
`memo_bytes` exactly, padding included.

Verification, after v1 steps 1–10 pass:

12. Recompute the bundle hash from the disclosed bundle and check it
    equals `evidence_anchor.bundle_sha256`.
13. Parse the memo per `memo_form`; the embedded hash must equal
    `bundle_sha256`.
14. Binary form only: the network byte must match the package
    `network` (`main`→1, `test`→0; `regtest` has no binary form).
    This binds the anchor against cross-network replay at the memo
    layer itself.

A note on the text form and networks: offline, a text memo alone
carries no network binding, and our offline checker reports it as
`network_unbound` (fail-closed) rather than passing it. Inside this
spec that gap is closed by the transaction layer — the verifier
fetched the transaction from the package's network and checked the
payee address decodes on that network (v1 steps 2–3) — so a text-form
anchor can PASS here. Verifiers that check memos without the
transaction must not reuse that PASS.

Failure reasons should stay distinguishable, as in v1: `not_an_anchor`
(memo is not an evidence anchor at all — ignore), `malformed_anchor`
(carries our magic/prefix but is broken — investigate),
`hash_mismatch`, `network_mismatch`. Collapsing these into one
"invalid" makes forged anchors indistinguishable from foreign memos.

## Bound-note kind — open question, deliberately not specified yet

The bound-note variant binds the record commitment (bundle hash
combined with a ≥256-bit secret, so the record cannot be guessed
before disclosure) into the note itself — value/recipient/`rseed`
derivation — instead of a memo. It covers the private case: nothing
linkable is revealed until the owner discloses bundle + secret, and
then anyone re-derives and checks the note on-chain.

We are **not** proposing a derivation here, because we do not have one
that is implemented and tested, and inventing one in a spec PR would
be exactly the kind of error this shared format exists to prevent.
Known constraints any derivation must satisfy:

- The Orchard builder does not yet accept a caller-supplied `rseed`
  (zcash/orchard#596), so a derivation that needs one must go through
  PCZT or wait for builder support; the memo kind above is the working
  fallback meanwhile.
- The derivation must bind at least: bundle hash, secret, network,
  and a domain string with a version — an anchor derived in one
  context must never verify in another (cross-network and
  cross-protocol replay).
- Disclosure must reveal nothing beyond the one note: no viewing key,
  no other notes of the account.
- The secret must be ≥256 bits from a CSPRNG, never derived from the
  bundle alone (that would make the commitment guessable from a
  guessed bundle).

What we ask from reviewers: is there an existing bound-note derivation
we should adopt rather than design a new one? Once a derivation is
agreed and implemented, its fields (`secret`, plus whatever the
derivation needs disclosed) and real-transaction vectors belong in
this document.

## Test vectors

[`vectors/evidence-anchor-vectors.json`](vectors/evidence-anchor-vectors.json)
holds offline memo-layer vectors: one bundle, its canonical form and
hash, the binary memo that anchors it, and negative mutations
(network mismatch, hash mismatch, non-zero padding, unknown network
byte, text form offline). They are synthetic memos, clearly labelled:
they do not claim a mainnet transaction, and they do not replace the
v1 shared vectors. A full evidence PASS still requires v1 steps 1–10
against raw transaction bytes. Real-transaction evidence vectors
should be added when a mainnet (or testnet, labelled as such) anchor
using this exact package shape exists.

Reference implementation of the memo layer (encoder, decoder, offline
checker, 37 offline tests): https://github.com/dzatm/shielded-evidence-demo
