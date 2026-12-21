//! Payout disclosure: show a third party the memo (and value and payee) of one Orchard/Ironwood
//! output of a mined transaction, without giving them any viewing key.
//!
//! The package names one action of one transaction and carries that output's ephemeral secret
//! key `esk`. With `esk` and the payee's `pk_d` (from the payee address) the verifier derives the
//! note encryption key exactly as the sender did (`KA(esk, pk_d)`, then the KDF over `epk`),
//! decrypts that output's `enc_ciphertext`, and checks the recovered note against the output's
//! `epk` and `cmx` in the transaction (`try_output_recovery_with_pkd_esk`). `esk` is fresh per
//! output, so it opens that output only: no other output of this or any other transaction, and
//! no spending or viewing capability. The verifier reads the transaction bytes from a node or
//! explorer of its own choice and checks their txid; nothing from the discloser is trusted
//! except the claim being tested.
//!
//! Where `esk` comes from (`disclose`):
//! - the proven PCZT the signers kept: each output's note (recipient, value, rseed, rho) is in
//!   it, `cmx` binds those fields, and `esk = ToScalar(PRF^expand_rseed([4] || rho))`; or
//! - the escrow UFVK's outgoing viewing key: `out_ciphertext` holds `pk_d || esk`, if the
//!   transaction builder encrypted it to that OVK.
//!
//! Either way the result is checked by running the third-party verification on it.

use std::collections::BTreeMap;

use eyre::{eyre, Result};
use orchard::note_encryption::{IronwoodDomain, OrchardDomain};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zcash_note_encryption::{Domain, OutPlaintextBytes, ShieldedOutput};
use zcash_primitives::transaction::Transaction;

pub const SCHEMA: &str = "zescrow.payout-disclosure/1";

/// What a payer publishes so anyone can check one payout's memo.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Disclosure {
    pub schema: String,
    /// main | test | regtest
    pub network: String,
    /// Transaction id as explorers show it.
    pub txid: String,
    /// Block height the transaction was mined at (informational: the verifier's own node says).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// orchard | ironwood: which bundle of the transaction the action is in.
    pub pool: String,
    /// Index of the action in that bundle.
    pub action_index: usize,
    /// The payee: a unified address with an Orchard receiver (Ironwood uses the same receivers).
    pub payee: String,
    /// The output's ephemeral secret key, hex (32 bytes). Opens this one output only.
    pub esk: String,
    /// The output's extracted note commitment, hex, as in the transaction.
    pub cmx: String,
    /// The memo the payee received, as text.
    pub memo: String,
    /// Value of the output, zat.
    pub value: u64,
}

/// What `verify-disclosure` found.
#[derive(Serialize, Debug)]
pub struct Verified {
    pub result: &'static str,
    pub txid: String,
    pub pool: String,
    pub action_index: usize,
    pub cmx: String,
    pub value: u64,
    /// Raw Orchard receiver the note pays, hex.
    pub receiver: String,
    pub payee: String,
    pub memo: String,
    /// Set when a verdict / stage file was given: the hash it was checked against.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memo_hash_of: Option<String>,
    pub checks: Vec<String>,
}

fn h32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| eyre!("{what}: expected 32 bytes of hex"))
}

/// Parse a raw transaction (hex, whitespace ignored). Refuses trailing bytes.
pub fn parse_tx(hex_text: &str) -> Result<Transaction> {
    use zcash_protocol_v12::consensus::BranchId;
    let clean: String = hex_text.split_whitespace().collect();
    let bytes = hex::decode(clean).map_err(|e| eyre!("transaction file is not hex: {e}"))?;
    let mut cur = std::io::Cursor::new(&bytes[..]);
    // The branch id argument is only used for pre-v5 transactions; v5/v6 carry their own.
    let tx = Transaction::read(&mut cur, BranchId::Nu6)
        .map_err(|e| eyre!("cannot parse transaction: {e}"))?;
    if cur.position() as usize != bytes.len() {
        return Err(eyre!(
            "transaction file has {} bytes after the transaction",
            bytes.len() - cur.position() as usize
        ));
    }
    Ok(tx)
}

type TxAction = orchard::Action<
    orchard::primitives::redpallas::Signature<orchard::primitives::redpallas::SpendAuth>,
>;

fn bundle<'a>(tx: &'a Transaction, pool: &str) -> Result<Vec<&'a TxAction>> {
    let b = match pool {
        "orchard" => tx.orchard_bundle(),
        "ironwood" => tx.ironwood_bundle(),
        _ => return Err(eyre!("pool must be orchard or ironwood, not {pool:?}")),
    };
    Ok(b.map(|b| b.actions().iter().collect()).unwrap_or_default())
}

/// The `esk` bytes of a note (the encoding the outgoing plaintext uses).
fn esk_bytes<D: Domain<Note = orchard::Note>>(note: &orchard::Note) -> Option<[u8; 32]> {
    let esk = D::derive_esk(note)?;
    D::outgoing_plaintext_bytes(note, &esk).0[32..].try_into().ok()
}

/// Decrypt `action`'s note ciphertext with `pk_d` (from `receiver`) and `esk`. On success the
/// note has been checked against the action's `epk` and `cmx`.
fn open_with_esk<D>(
    domain: &D,
    receiver: &[u8; 43],
    esk: &[u8; 32],
    action: &TxAction,
) -> Option<(orchard::Note, orchard::Address, [u8; 512])>
where
    D: Domain<Note = orchard::Note, Recipient = orchard::Address, Memo = [u8; 512]>,
    TxAction: ShieldedOutput<D>,
{
    let mut op = [0u8; 64];
    op[..32].copy_from_slice(&receiver[11..]);
    op[32..].copy_from_slice(esk);
    let op = OutPlaintextBytes(op);
    let pk_d = D::extract_pk_d(&op)?;
    let esk = D::extract_esk(&op)?;
    zcash_note_encryption::try_output_recovery_with_pkd_esk(domain, pk_d, esk, action)
}

fn open_in_pool(
    pool: &str,
    receiver: &[u8; 43],
    esk: &[u8; 32],
    action: &TxAction,
) -> Option<(orchard::Note, orchard::Address, [u8; 512])> {
    match pool {
        "orchard" => open_with_esk(&OrchardDomain::for_action(action), receiver, esk, action),
        "ironwood" => open_with_esk(&IronwoodDomain::for_action(action), receiver, esk, action),
        _ => None,
    }
}

fn network_type(net: &str) -> Result<zcash_protocol::consensus::NetworkType> {
    use zcash_protocol::consensus::NetworkType;
    Ok(match net {
        "main" => NetworkType::Main,
        "test" => NetworkType::Test,
        "regtest" => NetworkType::Regtest,
        _ => return Err(eyre!("network must be main, test or regtest, not {net:?}")),
    })
}

/// The Orchard receiver of `ua`, which must be an address of `network`.
fn payee_receiver(ua: &str, network: &str) -> Result<[u8; 43]> {
    use zcash_address::unified::{Address, Encoding};
    let (net, _) =
        Address::decode(ua.trim()).map_err(|e| eyre!("payee is not a unified address: {e}"))?;
    if net != network_type(network)? {
        return Err(eyre!("payee address is not a {network} address"));
    }
    crate::orchard_receiver(ua)
}

/// The text memo that `memo_hash_check` accepts for a verdict or stage file.
///
/// - `zescrow verdict <h>`: `h` is the first 32 hex of SHA-256 of the canonical JSON of the
///   signed verdict file (what `app/src/escrow.ts` puts in a verdict payout memo).
/// - `zescrow stage <h>`: the file is a signed stage instruction (`{instruction, signature}`)
///   or its `instruction`; `h` is the first 32 hex of SHA-256 of the canonical JSON of the
///   instruction without `memo`, `issuer`, `issuer_pubkey` and `issued_at` (`app/src/deal.ts`).
pub fn memo_hash_check(memo: &str, file: &[u8]) -> Result<String> {
    let v: serde_json::Value =
        serde_json::from_slice(file).map_err(|e| eyre!("verdict file is not JSON: {e}"))?;
    let (kind, want) = memo
        .split_once(' ')
        .and_then(|(z, rest)| (z == "zescrow").then_some(rest))
        .and_then(|rest| rest.split_once(' '))
        .ok_or_else(|| eyre!("memo {memo:?} does not name a verdict or stage hash"))?;
    let got = match kind {
        "verdict" => sha256_hex(&canonical(&v)),
        "stage" => {
            let ins = v.get("instruction").unwrap_or(&v);
            let mut body =
                ins.as_object().ok_or_else(|| eyre!("stage file is not a JSON object"))?.clone();
            if let Some(m) = body.get("memo") {
                if m.as_str() != Some(memo) {
                    return Err(eyre!("stage file's own memo field is {m}, not {memo:?}"));
                }
            }
            for k in ["memo", "issuer", "issuer_pubkey", "issued_at"] {
                body.remove(k);
            }
            sha256_hex(&canonical(&serde_json::Value::Object(body)))
        }
        _ => return Err(eyre!("memo {memo:?} does not name a verdict or stage hash")),
    };
    if got[..32] != *want {
        return Err(eyre!(
            "memo names {kind} hash {want}, but the given file hashes to {}",
            &got[..32]
        ));
    }
    Ok(got)
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

/// JSON with object keys sorted at every level and no whitespace: `canonical` in app/src/verdict.ts.
pub fn canonical(v: &serde_json::Value) -> String {
    use serde_json::Value;
    match v {
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        Value::Object(o) => {
            let sorted: BTreeMap<_, _> = o.iter().collect();
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| format!("{}:{}", Value::String(k.clone()), canonical(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        other => other.to_string(),
    }
}

/// Check a disclosure against raw transaction bytes the verifier fetched itself. Uses no
/// viewing key: only the package's `esk` and the payee address. Any failed check is an error.
pub fn verify(d: &Disclosure, tx_hex: &str, verdict: Option<&[u8]>) -> Result<Verified> {
    let mut checks = Vec::new();
    if d.schema != SCHEMA {
        return Err(eyre!("unknown disclosure schema {:?}", d.schema));
    }
    let receiver = payee_receiver(&d.payee, &d.network)?;
    checks.push(format!("payee is a {} unified address with an Orchard receiver", d.network));

    let tx = parse_tx(tx_hex)?;
    let txid = tx.txid().to_string();
    if !txid.eq_ignore_ascii_case(d.txid.trim()) {
        return Err(eyre!("the transaction bytes have txid {txid}, not the disclosed {}", d.txid));
    }
    checks.push("txid of the transaction bytes equals the disclosed txid".into());

    let actions = bundle(&tx, &d.pool)?;
    let action = *actions.get(d.action_index).ok_or_else(|| {
        eyre!(
            "the transaction's {} bundle has {} actions; there is no action {}",
            d.pool,
            actions.len(),
            d.action_index
        )
    })?;
    let cmx = action.cmx().to_bytes();
    if cmx != h32(&d.cmx, "cmx")? {
        return Err(eyre!(
            "{} action {} has cmx {}, not the disclosed {}",
            d.pool,
            d.action_index,
            hex::encode(cmx),
            d.cmx
        ));
    }
    checks.push(format!("{} action {} carries the disclosed cmx", d.pool, d.action_index));

    let esk = h32(&d.esk, "esk")?;
    let (note, recipient, memo) = open_in_pool(&d.pool, &receiver, &esk, action).ok_or_else(|| {
        eyre!(
            "{} action {}: the note ciphertext does not decrypt to a valid note for this payee with this esk",
            d.pool,
            d.action_index
        )
    })?;
    checks.push("note ciphertext decrypts with KA(esk, pk_d of the payee); esk matches the note's rseed and rho; epk matches".into());
    let note_cmx = orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    if note_cmx != cmx {
        return Err(eyre!(
            "recovered note commits to {}, not the action's cmx",
            hex::encode(note_cmx)
        ));
    }
    checks.push("recovered note's commitment equals the action's cmx".into());
    if recipient.to_raw_address_bytes() != receiver {
        return Err(eyre!("recovered note pays another diversified address of the payee's key"));
    }
    checks.push("note pays the payee's Orchard receiver".into());
    let value = note.value().inner();
    if value != d.value {
        return Err(eyre!("note value is {value} zat, not the disclosed {}", d.value));
    }
    checks.push(format!("note value is {value} zat"));
    let text =
        crate::memo_text(&memo).ok_or_else(|| eyre!("the note's memo is not a text memo"))?;
    if text != d.memo {
        return Err(eyre!("the note's memo is {text:?}, not the disclosed {:?}", d.memo));
    }
    checks.push("memo equals the disclosed memo".into());
    let memo_hash_of = match verdict {
        Some(f) => {
            let h = memo_hash_check(&text, f)?;
            checks.push(format!("memo carries the hash of the given verdict/stage file ({h})"));
            Some(h)
        }
        None => None,
    };
    Ok(Verified {
        result: "PASS",
        txid,
        pool: d.pool.clone(),
        action_index: d.action_index,
        cmx: hex::encode(cmx),
        value,
        receiver: hex::encode(receiver),
        payee: d.payee.clone(),
        memo: text,
        memo_hash_of,
        checks,
    })
}

/// Where `disclose` gets each output's note from.
pub enum Source<'a> {
    /// The proven (or signed) PCZT the transaction was built from.
    Pczt(&'a [u8]),
    /// The escrow's UFVK: outputs are recovered with its outgoing viewing keys.
    Ufvk(&'a str),
}

/// A note the discloser could recover for an action of the mined transaction.
struct Found {
    pool: &'static str,
    index: usize,
    note: orchard::Note,
}

/// Notes of the PCZT's outputs, keyed by their cmx (each is checked against it).
fn pczt_notes(bytes: &[u8]) -> Result<BTreeMap<[u8; 32], (&'static str, orchard::Note)>> {
    use pczt::roles::verifier::{OrchardError, Verifier};
    let p = pczt::Pczt::parse(bytes).map_err(|e| eyre!("cannot parse PCZT: {e:?}"))?;
    let mut notes = BTreeMap::new();
    let mut collect =
        |pool: &'static str, b: &orchard::pczt::Bundle| -> Result<(), OrchardError<String>> {
            for a in b.actions() {
                let o = a.output();
                if o.verify_note_commitment(a.spend()).is_err() {
                    continue;
                }
                let Some(rho) =
                    Option::from(orchard::note::Rho::from_bytes(&a.spend().nullifier().to_bytes()))
                else {
                    continue;
                };
                let (Some(recipient), Some(value), Some(rseed)) =
                    (*o.recipient(), *o.value(), *o.rseed())
                else {
                    continue;
                };
                if let Some(note) = Option::from(orchard::Note::from_parts(
                    recipient,
                    value,
                    rho,
                    rseed,
                    *o.note_version(),
                )) {
                    notes.insert(o.cmx().to_bytes(), (pool, note));
                }
            }
            Ok(())
        };
    Verifier::new(p)
        .map_err(|e| eyre!("invalid PCZT: {e:?}"))?
        .with_orchard(|b| collect("orchard", b))
        .map_err(|e| eyre!("{e:?}"))?
        .with_ironwood(|b| collect("ironwood", b))
        .map_err(|e| eyre!("{e:?}"))?;
    Ok(notes)
}

fn recover_with_ovk<D>(
    domain: &D,
    ovks: &[orchard::keys::OutgoingViewingKey],
    action: &TxAction,
) -> Option<orchard::Note>
where
    D: Domain<
        Note = orchard::Note,
        Recipient = orchard::Address,
        Memo = [u8; 512],
        OutgoingViewingKey = orchard::keys::OutgoingViewingKey,
        ValueCommitment = orchard::value::ValueCommitment,
    >,
    TxAction: ShieldedOutput<D>,
{
    ovks.iter().find_map(|ovk| {
        zcash_note_encryption::try_output_recovery_with_ovk(
            domain,
            ovk,
            action,
            action.cv_net(),
            &action.encrypted_note().out_ciphertext,
        )
        .map(|(n, _, _)| n)
    })
}

fn ufvk_ovks(ufvk: &str) -> Result<Vec<orchard::keys::OutgoingViewingKey>> {
    use orchard::keys::Scope;
    use zcash_address::unified::{Container, Encoding, Fvk, Ufvk};
    let (_, u) = Ufvk::decode(ufvk.trim()).map_err(|_| eyre!("--ufvk is not a UFVK"))?;
    let raw = u
        .items()
        .into_iter()
        .find_map(|f| match f {
            Fvk::Orchard(b) => Some(b),
            _ => None,
        })
        .ok_or_else(|| eyre!("--ufvk has no Orchard key"))?;
    let fvk = orchard::keys::FullViewingKey::from_bytes(&raw)
        .ok_or_else(|| eyre!("--ufvk has an invalid Orchard key"))?;
    Ok(vec![fvk.to_ovk(Scope::External), fvk.to_ovk(Scope::Internal)])
}

/// The notes the discloser can recover for the transaction's actions.
fn found_notes(tx: &Transaction, source: &Source) -> Result<Vec<Found>> {
    let mut out = Vec::new();
    match source {
        Source::Pczt(bytes) => {
            let notes = pczt_notes(bytes)?;
            for pool in ["orchard", "ironwood"] {
                for (index, a) in bundle(tx, pool)?.iter().enumerate() {
                    if let Some((p, note)) = notes.get(&a.cmx().to_bytes()) {
                        if *p == pool {
                            out.push(Found { pool, index, note: *note });
                        }
                    }
                }
            }
        }
        Source::Ufvk(ufvk) => {
            let ovks = ufvk_ovks(ufvk)?;
            for (index, a) in bundle(tx, "orchard")?.iter().enumerate() {
                if let Some(note) = recover_with_ovk(&OrchardDomain::for_action(a), &ovks, a) {
                    out.push(Found { pool: "orchard", index, note });
                }
            }
            for (index, a) in bundle(tx, "ironwood")?.iter().enumerate() {
                if let Some(note) = recover_with_ovk(&IronwoodDomain::for_action(a), &ovks, a) {
                    out.push(Found { pool: "ironwood", index, note });
                }
            }
        }
    }
    Ok(out)
}

/// What to disclose.
pub struct Target<'a> {
    pub network: &'a str,
    /// Pick the output that pays this unified address (must be unique among paying outputs).
    pub to: Option<&'a str>,
    /// Or pick it by pool and action index.
    pub pool: Option<&'a str>,
    pub action: Option<usize>,
    pub height: Option<u32>,
}

/// Build the disclosure package for one output of a mined transaction, then verify it the way a
/// third party will (no viewing key) before returning it.
pub fn disclose(tx_hex: &str, source: &Source, t: &Target) -> Result<Disclosure> {
    let tx = parse_tx(tx_hex)?;
    let found = found_notes(&tx, source)?;
    if found.is_empty() {
        return Err(eyre!(
            "none of the transaction's outputs could be recovered from the given source"
        ));
    }
    let to = t.to.map(|ua| payee_receiver(ua, t.network)).transpose()?;
    let picked: Vec<&Found> = found
        .iter()
        .filter(|f| t.pool.is_none_or(|p| p == f.pool))
        .filter(|f| t.action.is_none_or(|i| i == f.index))
        .filter(|f| to.is_none_or(|r| f.note.recipient().to_raw_address_bytes() == r))
        .filter(|f| t.to.is_none() || f.note.value().inner() > 0)
        .collect();
    let f = match picked.as_slice() {
        [f] => *f,
        [] => {
            return Err(eyre!(
                "no recoverable output of the transaction matches --to/--pool/--action"
            ))
        }
        _ => {
            return Err(eyre!(
                "{} outputs match ({}); name one with --pool and --action",
                picked.len(),
                picked
                    .iter()
                    .map(|f| format!("{} {}", f.pool, f.index))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }
    };
    let esk = match f.pool {
        "orchard" => esk_bytes::<OrchardDomain>(&f.note),
        _ => esk_bytes::<IronwoodDomain>(&f.note),
    }
    .ok_or_else(|| eyre!("cannot derive esk"))?;
    let action = bundle(&tx, f.pool)?[f.index];
    let receiver = f.note.recipient().to_raw_address_bytes();
    let (_, _, memo) = open_in_pool(f.pool, &receiver, &esk, action).ok_or_else(|| {
        eyre!("{} action {}: output does not open with its own esk", f.pool, f.index)
    })?;
    let memo =
        crate::memo_text(&memo).ok_or_else(|| eyre!("the output's memo is not a text memo"))?;
    let payee = match t.to {
        Some(ua) => ua.trim().to_string(),
        None => {
            use zcash_address::unified::{Address, Encoding, Receiver};
            Address::try_from_items(vec![Receiver::Orchard(receiver)])
                .map_err(|e| eyre!("{e}"))?
                .encode(&network_type(t.network)?)
        }
    };
    let d = Disclosure {
        schema: SCHEMA.into(),
        network: t.network.into(),
        txid: tx.txid().to_string(),
        height: t.height,
        pool: f.pool.into(),
        action_index: f.index,
        payee,
        esk: hex::encode(esk),
        cmx: hex::encode(action.cmx().to_bytes()),
        memo,
        value: f.note.value().inner(),
    };
    verify(&d, tx_hex, None)?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mainnet verdict refund (tx 50407885…, height 3568807): the proven PCZT the signers kept,
    /// the raw transaction as zec.rocks returns it, and the signed verdict whose hash the memo carries.
    const TX: &str = include_str!("../tests/fixtures/mainnet-verdict.tx.hex");
    const PCZT: &[u8] = include_bytes!("../tests/fixtures/mainnet-verdict.proven.pczt");
    const VERDICT: &[u8] = include_bytes!("../tests/fixtures/mainnet-verdict.verdict.json");
    const TXID: &str = "50407885adf3b688f30d3a2e8d020297f1adb775dc9b5e2be9e6d50c61fcd5f2";
    const TO: &str = "u1k5ghdvwa530qnqgz7q35hqgg9t6x4lpryfss6xhv3dal0gfp7hrmnyzyt85cea2ld8pu3uxwfsd5fpj76q4z6es6gv5xae7ssc598mvs";
    const MEMO: &str = "zescrow verdict 9132705bc154edf621ad0c7e8b2bbbfb";
    /// A payout PCZT of another transaction (regtest).
    const OTHER_PCZT: &[u8] = include_bytes!("../tests/fixtures/regtest-payout.proven.pczt");

    /// The 1 Dec 2026 mainnet rehearsal refund (tx 2badd9bc…) as published in docs/.
    const RHB_PKG: &str =
        include_str!("../../../docs/disclosure-example/refund-2badd9bc.disclosure.json");
    const RHB_TX: &str = include_str!("../../../docs/disclosure-example/2badd9bc.tx.hex");
    const RHB_STAGE: &[u8] =
        include_bytes!("../../../docs/disclosure-example/RHB-1796097675-stage-2-refund.json");

    fn target(to: Option<&'static str>) -> Target<'static> {
        Target { network: "main", to, pool: None, action: None, height: Some(3_568_807) }
    }

    fn pkg() -> Disclosure {
        disclose(TX, &Source::Pczt(PCZT), &target(Some(TO))).unwrap()
    }

    fn fails(d: &Disclosure, tx: &str, verdict: Option<&[u8]>, want: &str) {
        let err = verify(d, tx, verdict).unwrap_err().to_string();
        assert!(err.contains(want), "expected {want:?} in: {err}");
    }

    /// Runs every case in docs/disclosure-spec/vectors/vectors.json, the shared test vectors.
    #[test]
    fn shared_test_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/disclosure-spec/vectors");
        let read = |f: &str| std::fs::read(dir.join(f)).unwrap_or_else(|e| panic!("{f}: {e}"));
        let spec: serde_json::Value = serde_json::from_slice(&read("vectors.json")).unwrap();
        let cases = spec["cases"].as_array().unwrap();
        assert!(cases.len() >= 10);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let mut pkg: serde_json::Value =
                serde_json::from_slice(&read(c["package"].as_str().unwrap())).unwrap();
            if let Some(set) = c.get("set").and_then(|s| s.as_object()) {
                for (k, v) in set {
                    let v = match v.as_str().and_then(|s| s.strip_prefix('@')) {
                        Some(r) => {
                            let (file, field) = r.split_once('#').unwrap();
                            let other: serde_json::Value =
                                serde_json::from_slice(&read(file)).unwrap();
                            other[field].clone()
                        }
                        None => v.clone(),
                    };
                    pkg[k] = v;
                }
            }
            let d: Disclosure = serde_json::from_value(pkg).unwrap();
            let tx = String::from_utf8(read(c["tx"].as_str().unwrap())).unwrap();
            let att = c.get("attachment").and_then(|a| a.as_str()).map(&read);
            let got = verify(&d, &tx, att.as_deref());
            match c["expect"].as_str().unwrap() {
                "PASS" => assert_eq!(got.unwrap_or_else(|e| panic!("{name}: {e}")).result, "PASS"),
                want => {
                    let err =
                        got.err().unwrap_or_else(|| panic!("{name}: passed, expected {want:?}"));
                    assert!(err.to_string().contains(want), "{name}: expected {want:?} in: {err}");
                }
            }
        }
    }

    /// Prints the package in docs/disclosure-spec/vectors/verdict-50407885.disclosure.json.
    #[test]
    #[ignore]
    fn print_mainnet_verdict_package() {
        println!("{}", serde_json::to_string_pretty(&pkg()).unwrap());
    }

    #[test]
    fn disclose_from_pczt_names_the_payout_and_verifies() {
        let d = pkg();
        assert_eq!(d.txid, TXID);
        assert_eq!((d.pool.as_str(), d.action_index, d.value), ("ironwood", 0, 1_990_000));
        assert_eq!((d.memo.as_str(), d.payee.as_str()), (MEMO, TO));
        assert_eq!(d.esk.len(), 64);
        let v = verify(&d, TX, Some(VERDICT)).unwrap();
        assert_eq!((v.result, v.value, v.memo.as_str()), ("PASS", 1_990_000, MEMO));
        assert!(v.memo_hash_of.unwrap().starts_with("9132705bc154edf621ad0c7e8b2bbbfb"));
    }

    #[test]
    fn package_survives_json_round_trip() {
        let d = pkg();
        let back: Disclosure = serde_json::from_str(&serde_json::to_string(&d).unwrap()).unwrap();
        assert_eq!(back, d);
        verify(&back, TX, None).unwrap();
    }

    #[test]
    fn disclose_by_pool_and_action_matches_disclose_by_payee() {
        let t = Target { pool: Some("ironwood"), action: Some(0), ..target(None) };
        let d = disclose(TX, &Source::Pczt(PCZT), &t).unwrap();
        let by_payee = pkg();
        assert_eq!(
            (d.esk, d.cmx, d.memo, d.value),
            (by_payee.esk, by_payee.cmx, by_payee.memo, by_payee.value)
        );
    }

    #[test]
    fn disclose_refuses_a_pczt_of_another_transaction() {
        let err = disclose(TX, &Source::Pczt(OTHER_PCZT), &target(Some(TO))).unwrap_err();
        assert!(err.to_string().contains("none of the transaction's outputs"), "{err}");
    }

    #[test]
    fn disclose_refuses_an_unmatched_or_ambiguous_target() {
        let t = Target { pool: Some("orchard"), ..target(Some(TO)) };
        assert!(disclose(TX, &Source::Pczt(PCZT), &t).is_err());
        // Both outputs (payout and zero-value dummy) are recoverable from the PCZT.
        let err = disclose(TX, &Source::Pczt(PCZT), &target(None)).unwrap_err();
        assert!(err.to_string().contains("2 outputs match"), "{err}");
    }

    #[test]
    fn wrong_esk_fails() {
        let mut d = pkg();
        let mut esk = hex::decode(&d.esk).unwrap();
        esk[0] ^= 1;
        d.esk = hex::encode(esk);
        fails(&d, TX, None, "does not decrypt");
        d.esk = "00".repeat(32);
        fails(&d, TX, None, "does not decrypt");
    }

    #[test]
    fn esk_of_another_output_does_not_open_this_one() {
        // The dummy output's own esk (action 1, from the PCZT) applied to the payout (action 0).
        let dummy = Target { pool: Some("ironwood"), action: Some(1), ..target(None) };
        let other = disclose(TX, &Source::Pczt(PCZT), &dummy).unwrap();
        assert_eq!(other.value, 0);
        let mut d = pkg();
        d.esk = other.esk;
        fails(&d, TX, None, "does not decrypt");
    }

    #[test]
    fn wrong_action_index_or_pool_fails() {
        let mut d = pkg();
        d.action_index = 1;
        fails(&d, TX, None, "not the disclosed");
        d.action_index = 2;
        fails(&d, TX, None, "there is no action 2");
        let mut d = pkg();
        d.pool = "orchard".into();
        fails(&d, TX, None, "orchard bundle has 0 actions");
        d.pool = "sapling".into();
        fails(&d, TX, None, "pool must be");
    }

    #[test]
    fn tampered_memo_or_value_expectation_fails() {
        let mut d = pkg();
        d.memo = "zescrow verdict 0000000000000000000000000000000".into();
        fails(&d, TX, None, "not the disclosed");
        let mut d = pkg();
        d.value += 1;
        fails(&d, TX, None, "not the disclosed 1990001");
    }

    #[test]
    fn verdict_file_that_does_not_hash_to_the_memo_fails() {
        let mut v: serde_json::Value = serde_json::from_slice(VERDICT).unwrap();
        v["verdict"]["decision"] = "release_to_seller".into();
        fails(&pkg(), TX, Some(&serde_json::to_vec(&v).unwrap()), "hashes to");
        fails(&pkg(), TX, Some(b"not json"), "not JSON");
    }

    #[test]
    fn txid_mismatch_fails() {
        let mut d = pkg();
        d.txid = RHB_TX.len().to_string();
        fails(&d, TX, None, "not the disclosed");
        // The right package against other transaction bytes.
        fails(&pkg(), RHB_TX, None, "not the disclosed");
    }

    #[test]
    fn altered_transaction_bytes_change_the_txid_and_fail() {
        // Flip one bit of the payout's note ciphertext (the action layout is cmx, epk,
        // enc_ciphertext, ...). The txid commits to it, so the bytes no longer match the package.
        let d = pkg();
        let mut t = hex::decode(TX.trim()).unwrap();
        let cmx = hex::decode(&d.cmx).unwrap();
        let at = t.windows(32).position(|w| w == cmx.as_slice()).unwrap();
        t[at + 32 + 32 + 100] ^= 1;
        fails(&d, &hex::encode(&t), None, "not the disclosed");
        fails(&d, &format!("{}00", TX.trim()), None, "after the transaction");
        fails(&d, "zz", None, "not hex");
    }

    #[test]
    fn wrong_payee_fails() {
        // Same receiver encoded for testnet.
        let mut d = pkg();
        d.network = "test".into();
        fails(&d, TX, None, "not a test address");
        // Another receiver (the dummy output's): pk_d differs, so the ciphertext does not open.
        let dummy = Target { pool: Some("ironwood"), action: Some(1), ..target(None) };
        let other = disclose(TX, &Source::Pczt(PCZT), &dummy).unwrap();
        let mut d = pkg();
        d.payee = other.payee;
        fails(&d, TX, None, "does not decrypt");
    }

    #[test]
    fn mainnet_rehearsal_refund_example_verifies_with_its_stage_instruction() {
        let d: Disclosure = serde_json::from_str(RHB_PKG).unwrap();
        let v = verify(&d, RHB_TX, Some(RHB_STAGE)).unwrap();
        assert_eq!(v.txid, "2badd9bc151c7d226ff31c459093edf3aaae5a554bda768fd80cc091d792663a");
        assert_eq!(
            (v.value, v.memo.as_str()),
            (176_705, "zescrow stage ed0c4cec528f4aaa947d2b4bbe804c17")
        );
        // The stage hash covers the instruction body: changing the amount breaks it.
        let mut s: serde_json::Value = serde_json::from_slice(RHB_STAGE).unwrap();
        s["instruction"]["due_zat"] = 176_706.into();
        fails(&d, RHB_TX, Some(&serde_json::to_vec(&s).unwrap()), "hashes to");
    }

    #[test]
    fn canonical_json_sorts_keys_like_the_app() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"b":[1,{"d":"x\n","c":true}],"a":null}"#).unwrap();
        assert_eq!(canonical(&v), r#"{"a":null,"b":[1,{"c":true,"d":"x\n"}]}"#);
    }
}
