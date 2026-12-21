//! zescrow-frost: one small CLI that each escrow party (buyer, seller, arbiter) runs
//! locally for its own FROST steps. All cryptography comes from the Zcash Foundation's
//! `reddsa` (RedPallas FROST ciphersuite) and `frost-rerandomized` crates, called exactly
//! the way `frost-client` calls them. This crate only moves bytes between files.
//! The PCZT checks (`outputs`, `sign-pczt`) likewise only call the `pczt`, `orchard` and
//! `zcash_note_encryption` crates.
//!
//! Round messages are plain JSON files so the transport is pluggable: in the demo they are
//! passed through the escrow coordinator; in milestone 2 they go over ZF `frostd`.

use std::{collections::BTreeMap, fs, path::PathBuf};

mod disclosure;

use clap::{Parser, Subcommand};
use eyre::{eyre, Result, WrapErr};
use rand::thread_rng;
use reddsa::frost::redpallas as rp;
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Trusted-dealer 2-of-3 key generation, for tests and demos only: the machine that runs it
    /// sees every share. Real orders use dkg-start / dkg-round2 / dkg-finish.
    /// Writes buyer.key.json, seller.key.json, arbiter.key.json and group.json.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        /// The three share holders, in identifier order. Default: buyer,seller,arbiter. Marketplace
        /// mode uses operator,policy,arbiter.
        #[arg(long, value_delimiter = ',', default_value = "buyer,seller,arbiter")]
        parties: Vec<String>,
    },
    /// DKG step 1 (each party, on its own machine): start a 2-of-3 distributed key generation for
    /// one order. Writes the secret DKG state (keep it, never send it) and a public round-1 file
    /// to send to the other two parties. Nobody, the coordinator included, ever sees another
    /// party's key share.
    DkgStart {
        /// The order (escrow) this key is for; every DKG file is bound to it.
        #[arg(long)]
        order: String,
        /// This party's name, one of --parties.
        #[arg(long)]
        party: String,
        /// The three share holders, in identifier order (the same list on every machine).
        #[arg(long, value_delimiter = ',', default_value = "operator,policy,arbiter")]
        parties: Vec<String>,
        /// Secret DKG state (written with mode 0600; deleted by dkg-finish).
        #[arg(long)]
        state: PathBuf,
        /// Public round-1 file to send to the other parties.
        #[arg(long)]
        out: PathBuf,
        /// This party's Ed25519 event key (PKCS#8 PEM, from `order event-key`). Signs the round-1
        /// file, so the others can check it came from the key they know.
        #[arg(long)]
        event_key: PathBuf,
    },
    /// DKG step 2: read the other two parties' round-1 files and write one round-2 file for each
    /// of them, encrypted to that party's own X25519 (age) key from its round-1 file. The files
    /// are safe to send over chat or email: only the addressee can open its file.
    DkgRound2 {
        #[arg(long)]
        state: PathBuf,
        /// The other parties' round-1 files.
        #[arg(long, num_args = 1..)]
        round1: Vec<PathBuf>,
        /// `<party>=<event public key hex>` for each other party, as you got it from that party
        /// (the arbiter's from its own channel). A round-1 file not signed by that key is refused.
        #[arg(long, num_args = 1..)]
        expect_key: Vec<String>,
        /// Directory for the round-2 files (`<from>-to-<to>.dkg2.json`).
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// DKG step 3: decrypt the two round-2 files addressed to this party, check each against its
    /// sender's round-1 commitment, and write this party's key share and the public group file.
    /// Prints the group key and a transcript hash that all three parties must compare.
    DkgFinish {
        #[arg(long)]
        state: PathBuf,
        /// The two round-2 files addressed to this party.
        #[arg(long, num_args = 1..)]
        round2: Vec<PathBuf>,
        /// This party's key share (secret, written with mode 0600).
        #[arg(long)]
        key_out: PathBuf,
        /// The public group file.
        #[arg(long)]
        group_out: PathBuf,
    },
    /// Check, before anyone pays, that an escrow's UFVK belongs to this FROST group (its Orchard
    /// `ak` is the group key) and that the escrow address is an external address of that UFVK.
    EscrowCheck {
        /// group.json, or give --group-ak.
        #[arg(long, conflicts_with = "group_ak")]
        group: Option<PathBuf>,
        #[arg(long)]
        group_ak: Option<String>,
        #[arg(long)]
        ufvk: String,
        #[arg(long)]
        address: String,
        /// main | test | regtest: the UFVK and the address must both be for this network.
        #[arg(long)]
        network: String,
    },
    /// Print the group verifying key (Orchard/Ironwood `ak`) as hex.
    Ak {
        #[arg(long)]
        group: PathBuf,
    },
    /// Round 1: make fresh single-use nonces and the public commitment.
    Commit {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        nonces_out: PathBuf,
        #[arg(long)]
        commitments_out: PathBuf,
    },
    /// Coordinator: build the signing package for a message from 2 commitments.
    Package {
        /// Message to sign (the transaction sighash), hex.
        #[arg(long)]
        message: String,
        #[arg(long, num_args = 1..)]
        commitments: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Round 2: produce this party's signature share. Consumes (deletes) the nonces file.
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        nonces: PathBuf,
        #[arg(long)]
        package: PathBuf,
        /// The spend's randomizer (alpha) from the PCZT, hex.
        #[arg(long)]
        randomizer: String,
        /// The sighash this signer derived itself from the PCZT, hex. The share is refused
        /// unless the signing package's message is exactly this value.
        #[arg(long)]
        expected_message: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print what a PCZT is for, without checking it: transaction version, consensus branch id
    /// (`42e13092` is NU8) and expiry height. A network accepts only its current branch id.
    PcztInfo {
        #[arg(long)]
        pczt: PathBuf,
    },
    /// Signer check, without signing: parse the PCZT once, open every Orchard/Ironwood output
    /// against its note commitment and its note ciphertext, check the fee and the payout policy,
    /// and print the verified outputs, fee and sighash as JSON. Fails if any check fails.
    Outputs {
        #[arg(long)]
        pczt: PathBuf,
        /// The agreed payee (unified address); each output reports whether it pays its Orchard receiver.
        #[arg(long)]
        to: String,
        /// Minimum the payee must receive, zat.
        #[arg(long, default_value_t = 0)]
        min: u64,
        /// Maximum the payee may receive, zat.
        #[arg(long)]
        max: Option<u64>,
        /// Memo every output to the payee must carry (e.g. the verdict hash), as text.
        #[arg(long)]
        memo: Option<String>,
        /// A further payment that must be made exactly, `<unified address>:<zat>` (e.g. a
        /// marketplace fee). Repeatable.
        #[arg(long)]
        exact: Vec<String>,
        /// Staged payout: the escrow's own UFVK. Change is accepted only to an address of this
        /// key's internal (change) scope, and the key's `ak` must be the FROST group key. Without
        /// it, any output to the escrow counts as an output to another address and is refused.
        #[arg(long)]
        change_to_group: Option<String>,
        /// Exact change, zat, that must go back to the group's internal address.
        #[arg(long, requires = "change_to_group", conflicts_with = "change_min")]
        change_exact: Option<u64>,
        /// Minimum change, zat, that must go back to the group's internal address.
        #[arg(long, requires = "change_to_group")]
        change_min: Option<u64>,
        /// The FROST group key (hex) the change UFVK must belong to. `sign-pczt` takes it from
        /// the signer's key package instead.
        #[arg(long, requires = "change_to_group")]
        group_ak: Option<String>,
        /// main | test | regtest: every address and the change UFVK must be for this network.
        #[arg(long)]
        network: Option<String>,
    },
    /// Round 2 from the PCZT itself: read the PCZT once, run every `outputs` check on it, derive
    /// the sighash from those same bytes, and produce this party's signature share only if the
    /// signing package carries that sighash and the randomizer is one of the PCZT's spends.
    /// Consumes (deletes) the nonces file.
    SignPczt {
        #[arg(long)]
        pczt: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        min: u64,
        #[arg(long)]
        max: Option<u64>,
        #[arg(long)]
        memo: Option<String>,
        #[arg(long)]
        exact: Vec<String>,
        /// Staged payout: the escrow's own UFVK. Change is accepted only to an address of this
        /// key's internal (change) scope, and the key's `ak` must be the FROST group key. Without
        /// it, any output to the escrow counts as an output to another address and is refused.
        #[arg(long)]
        change_to_group: Option<String>,
        /// Exact change, zat, that must go back to the group's internal address.
        #[arg(long, requires = "change_to_group", conflicts_with = "change_min")]
        change_exact: Option<u64>,
        /// Minimum change, zat, that must go back to the group's internal address.
        #[arg(long, requires = "change_to_group")]
        change_min: Option<u64>,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        nonces: PathBuf,
        #[arg(long)]
        package: PathBuf,
        /// The spend's randomizer (alpha), hex. Must be the alpha of a spend in this PCZT.
        #[arg(long)]
        randomizer: String,
        #[arg(long)]
        out: PathBuf,
        /// main | test | regtest: every address and the change UFVK must be for this network.
        #[arg(long)]
        network: Option<String>,
    },
    /// Coordinator: aggregate shares into one RedPallas spend-auth signature and verify
    /// it against the rerandomized key. Prints the 64-byte signature as hex.
    Aggregate {
        #[arg(long)]
        group: PathBuf,
        #[arg(long)]
        package: PathBuf,
        #[arg(long)]
        randomizer: String,
        #[arg(long, num_args = 1..)]
        shares: Vec<PathBuf>,
    },
    /// Payer side: write a disclosure package for one Orchard/Ironwood output of a mined
    /// transaction, so anyone can check its memo, value and payee without a viewing key. The
    /// package carries that output's ephemeral secret key (esk), which opens that output only.
    /// esk comes from the proven PCZT the signers kept (--pczt) or, failing that, from the
    /// escrow UFVK's outgoing viewing keys (--ufvk). The package is verified before it is written.
    Disclose {
        /// The mined transaction, raw bytes as hex (see scripts/fetch-raw-tx.sh).
        #[arg(long)]
        tx: PathBuf,
        /// The PCZT the transaction was built from (proven or signed).
        #[arg(long, conflicts_with = "ufvk", required_unless_present = "ufvk")]
        pczt: Option<PathBuf>,
        /// The escrow's UFVK (used locally only, never written to the package).
        #[arg(long)]
        ufvk: Option<String>,
        /// main | test | regtest
        #[arg(long)]
        network: String,
        /// Disclose the output that pays this unified address.
        #[arg(long)]
        to: Option<String>,
        /// orchard | ironwood
        #[arg(long)]
        pool: Option<String>,
        /// Action index within the pool's bundle.
        #[arg(long)]
        action: Option<usize>,
        /// Block height the transaction was mined at (informational).
        #[arg(long)]
        height: Option<u32>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Anyone: check a disclosure package against transaction bytes you fetched yourself. Uses
    /// no viewing key. Prints the checks and PASS, or FAIL and why (exit status 1).
    VerifyDisclosure {
        #[arg(long)]
        disclosure: PathBuf,
        /// The transaction, raw bytes as hex, from a node or explorer of your choice.
        #[arg(long)]
        tx: PathBuf,
        /// Optional signed verdict (or stage instruction) JSON whose hash the memo must carry.
        #[arg(long)]
        verdict: Option<PathBuf>,
    },
    /// Re-encode a unified address or UFVK for another network (e.g. testnet -> regtest).
    /// `zcash-sign generate` only emits main/test encodings.
    Reencode {
        #[arg(long)]
        value: String,
        /// main | test | regtest
        #[arg(long)]
        network: String,
    },
}

#[derive(Serialize, Deserialize)]
struct PartyKey {
    party: String,
    identifier: rp::Identifier,
    key_package: rp::keys::KeyPackage,
}

#[derive(Serialize, Deserialize)]
struct Group {
    threshold: u16,
    parties: BTreeMap<String, rp::Identifier>,
    public_key_package: rp::keys::PublicKeyPackage,
    /// DKG transcript hash (absent for trusted-dealer keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dkg_transcript: Option<String>,
    /// DKG: each party's Ed25519 event public key, as verified on its signed round-1 file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_keys: Option<BTreeMap<String, String>>,
}

#[derive(Serialize, Deserialize)]
struct Commitment {
    identifier: rp::Identifier,
    commitments: rp::round1::SigningCommitments,
}

#[derive(Serialize, Deserialize)]
struct Share {
    identifier: rp::Identifier,
    share: rp::round2::SignatureShare,
}

const DKG1_SCHEMA: &str = "zescrow.dkg-round1/1";
const DKG2_SCHEMA: &str = "zescrow.dkg-round2/1";

/// Public DKG round-1 message: the party's commitment and the key its round-2 messages go to.
#[derive(Serialize, Deserialize, Clone)]
struct DkgRound1 {
    schema: String,
    order: String,
    parties: Vec<String>,
    party: String,
    identifier: rp::Identifier,
    package: rp::keys::dkg::round1::Package,
    /// age X25519 recipient (`age1...`) for the round-2 messages to this party.
    recipient: String,
    /// The party's Ed25519 event public key, hex.
    event_pubkey: String,
    /// Ed25519 signature, hex, over `round1_message` (this file with an empty signature).
    signature: String,
}

/// What a round-1 signature covers: a domain tag and the SHA-256 of the file's JSON with the
/// signature field empty.
fn round1_message(r1: &DkgRound1) -> Result<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let mut body = r1.clone();
    body.signature = String::new();
    let mut m = b"zescrow-dkg-round1/1\0".to_vec();
    m.extend_from_slice(&Sha256::digest(serde_json::to_vec(&body)?));
    Ok(m)
}

fn load_event_key(p: &PathBuf) -> Result<ed25519_dalek::SigningKey> {
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let pem = fs::read_to_string(p).wrap_err_with(|| format!("reading {}", p.display()))?;
    ed25519_dalek::SigningKey::from_pkcs8_pem(&pem)
        .map_err(|e| eyre!("{}: not an Ed25519 PKCS#8 key: {e}", p.display()))
}

fn verify_round1(r1: &DkgRound1, expected_pubkey: &str) -> Result<()> {
    use ed25519_dalek::Verifier;
    if r1.event_pubkey != expected_pubkey.trim().to_ascii_lowercase() {
        return Err(eyre!(
            "round-1 file from {} is signed by {}, not the key you expect ({})",
            r1.party,
            r1.event_pubkey,
            expected_pubkey
        ));
    }
    let pk: [u8; 32] =
        hex::decode(&r1.event_pubkey)?.try_into().map_err(|_| eyre!("bad event key"))?;
    let vk =
        ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|e| eyre!("bad event key: {e}"))?;
    let sig: [u8; 64] =
        hex::decode(&r1.signature)?.try_into().map_err(|_| eyre!("bad signature"))?;
    vk.verify(&round1_message(r1)?, &ed25519_dalek::Signature::from_bytes(&sig))
        .map_err(|_| eyre!("round-1 file from {}: signature does not verify", r1.party))
}

/// Secret DKG state, kept on the party's own machine between the three steps.
#[derive(Serialize, Deserialize)]
struct DkgState {
    order: String,
    parties: Vec<String>,
    party: String,
    identifier: rp::Identifier,
    /// age X25519 identity (`AGE-SECRET-KEY-1...`) that opens this party's round-2 messages.
    age_identity: String,
    own_round1: DkgRound1,
    round1_secret: Option<rp::keys::dkg::round1::SecretPackage>,
    round2_secret: Option<rp::keys::dkg::round2::SecretPackage>,
    /// The other parties' round-1 messages, by party name.
    round1: BTreeMap<String, DkgRound1>,
}

/// DKG round-2 message from one party to another: the round-2 package, encrypted to the
/// addressee's age recipient (hex of the binary age file).
#[derive(Serialize, Deserialize)]
struct DkgRound2 {
    schema: String,
    order: String,
    from: String,
    to: String,
    ciphertext: String,
}

/// Identifier of a party: its 1-based position in the party list (the dealer's default list).
fn party_identifier(parties: &[String], party: &str) -> Result<rp::Identifier> {
    let i = parties
        .iter()
        .position(|p| p == party)
        .ok_or_else(|| eyre!("party {party} is not one of {}", parties.join(",")))?;
    rp::Identifier::try_from(i as u16 + 1).map_err(|e| eyre!("{e:?}"))
}

fn check_parties(names: &[String]) -> Result<()> {
    let unique: std::collections::BTreeSet<_> = names.iter().collect();
    if names.len() != 3
        || unique.len() != 3
        || names.iter().any(|n| n.is_empty() || n.contains(['/', '.']))
    {
        return Err(eyre!("--parties wants three distinct plain names"));
    }
    Ok(())
}

/// Create a new secret file readable only by its owner. Refuses to overwrite an existing file
/// (`create_new`), so a key share, a DKG state or a nonces file is never silently replaced.
fn write_secret_json<T: Serialize>(p: &PathBuf, v: &T) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = p.parent() {
        create_private_dir(dir)?;
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
        .wrap_err_with(|| format!("creating {} (it must not exist yet)", p.display()))?;
    f.write_all(serde_json::to_string_pretty(v)?.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

/// Replace a secret file this command owns (the DKG state between steps): write a new file with
/// mode 0600 next to it, then rename it over the old one.
fn replace_secret_json<T: Serialize>(p: &PathBuf, v: &T) -> Result<()> {
    let tmp = p.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    write_secret_json(&tmp, v)?;
    fs::rename(&tmp, p)?;
    Ok(())
}

/// A directory for secrets: created with mode 0700 when new. An existing directory keeps its mode.
fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    Ok(())
}

/// Hash every party compares at the end of the DKG: the order, the party list and all three
/// round-1 messages (commitments and age recipients). Equal hashes mean every party built its
/// share from the same broadcast; a substituted round-1 file shows up as a different hash.
fn dkg_transcript(state: &DkgState) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"zescrow-dkg-transcript/1\0");
    h.update(state.order.as_bytes());
    h.update(b"\0");
    for name in &state.parties {
        let r1 = if *name == state.party { &state.own_round1 } else { &state.round1[name] };
        h.update(name.as_bytes());
        h.update(b"\0");
        h.update(serde_json::to_string(&r1.package)?.as_bytes());
        h.update(b"\0");
        h.update(r1.recipient.as_bytes());
        h.update(b"\0");
        h.update(r1.event_pubkey.as_bytes());
        h.update(b"\0");
    }
    Ok(hex::encode(h.finalize()))
}

fn dkg_start(
    order: &str,
    party: &str,
    parties: Vec<String>,
    event_key: &ed25519_dalek::SigningKey,
) -> Result<(DkgState, DkgRound1)> {
    use age::secrecy::ExposeSecret;
    use ed25519_dalek::Signer;
    check_parties(&parties)?;
    if order.is_empty() || order.chars().any(|c| !(c.is_ascii_alphanumeric() || "_.-".contains(c)))
    {
        return Err(eyre!("--order must be [A-Za-z0-9_.-]+"));
    }
    let identifier = party_identifier(&parties, party)?;
    let (secret, package) =
        rp::keys::dkg::part1(identifier, 3, 2, thread_rng()).map_err(|e| eyre!("{e:?}"))?;
    let age_id = age::x25519::Identity::generate();
    let r1 = DkgRound1 {
        schema: DKG1_SCHEMA.into(),
        order: order.into(),
        parties: parties.clone(),
        party: party.into(),
        identifier,
        package,
        recipient: age_id.to_public().to_string(),
        event_pubkey: hex::encode(event_key.verifying_key().to_bytes()),
        signature: String::new(),
    };
    let mut r1 = r1;
    r1.signature = hex::encode(event_key.sign(&round1_message(&r1)?).to_bytes());
    let state = DkgState {
        order: order.into(),
        parties,
        party: party.into(),
        identifier,
        age_identity: age_id.to_string().expose_secret().to_string(),
        own_round1: r1.clone(),
        round1_secret: Some(secret),
        round2_secret: None,
        round1: BTreeMap::new(),
    };
    Ok((state, r1))
}

fn dkg_round2(
    state: &mut DkgState,
    others: Vec<DkgRound1>,
    expect: &BTreeMap<String, String>,
) -> Result<Vec<DkgRound2>> {
    let secret = state
        .round1_secret
        .take()
        .ok_or_else(|| eyre!("DKG round 2 already done for this state"))?;
    let mut by_id = BTreeMap::new();
    for r1 in others {
        if r1.schema != DKG1_SCHEMA {
            return Err(eyre!("not a DKG round-1 file"));
        }
        if r1.order != state.order || r1.parties != state.parties {
            return Err(eyre!(
                "round-1 file from {} is for order {} with parties {}, not {} with {}",
                r1.party,
                r1.order,
                r1.parties.join(","),
                state.order,
                state.parties.join(",")
            ));
        }
        if r1.party == state.party {
            return Err(eyre!("give the other parties' round-1 files, not this party's own"));
        }
        if r1.identifier != party_identifier(&state.parties, &r1.party)? {
            return Err(eyre!("round-1 file from {} has the wrong identifier", r1.party));
        }
        let want = expect.get(&r1.party).ok_or_else(|| {
            eyre!("no --expect-key for {}: give {}=<its event public key>", r1.party, r1.party)
        })?;
        verify_round1(&r1, want)?;
        r1.recipient
            .parse::<age::x25519::Recipient>()
            .map_err(|e| eyre!("round-1 file from {} has a bad age recipient: {e}", r1.party))?;
        if state.round1.insert(r1.party.clone(), r1.clone()).is_some() {
            return Err(eyre!("two round-1 files from {}", r1.party));
        }
        by_id.insert(r1.identifier, r1.package);
    }
    if state.round1.len() != state.parties.len() - 1 {
        return Err(eyre!("need the round-1 files of both other parties"));
    }
    let (secret2, packages) = rp::keys::dkg::part2(secret, &by_id).map_err(|e| eyre!("{e:?}"))?;
    state.round2_secret = Some(secret2);
    let mut out = Vec::new();
    for r1 in state.round1.values() {
        let pkg = packages
            .get(&r1.identifier)
            .ok_or_else(|| eyre!("no round-2 package for {}", r1.party))?;
        let recipient: age::x25519::Recipient = r1.recipient.parse().map_err(|e| eyre!("{e}"))?;
        let ct = age::encrypt(&recipient, serde_json::to_string(pkg)?.as_bytes())
            .map_err(|e| eyre!("encrypting to {}: {e}", r1.party))?;
        out.push(DkgRound2 {
            schema: DKG2_SCHEMA.into(),
            order: state.order.clone(),
            from: state.party.clone(),
            to: r1.party.clone(),
            ciphertext: hex::encode(ct),
        });
    }
    Ok(out)
}

fn dkg_finish(state: &DkgState, msgs: Vec<DkgRound2>) -> Result<(PartyKey, Group)> {
    let secret2 = state.round2_secret.as_ref().ok_or_else(|| eyre!("run dkg-round2 first"))?;
    let identity: age::x25519::Identity =
        state.age_identity.parse().map_err(|e| eyre!("bad age identity in state: {e}"))?;
    let mut round2 = BTreeMap::new();
    for m in msgs {
        if m.schema != DKG2_SCHEMA || m.order != state.order {
            return Err(eyre!("round-2 file is not for order {}", state.order));
        }
        if m.to != state.party {
            return Err(eyre!(
                "round-2 file from {} is addressed to {}, not {}",
                m.from,
                m.to,
                state.party
            ));
        }
        let sender = state
            .round1
            .get(&m.from)
            .ok_or_else(|| eyre!("round-2 file from unknown party {}", m.from))?;
        let plain = age::decrypt(&identity, &hex::decode(m.ciphertext.trim())?)
            .map_err(|e| eyre!("cannot open the round-2 file from {}: {e}", m.from))?;
        let pkg: rp::keys::dkg::round2::Package = serde_json::from_slice(&plain)?;
        if round2.insert(sender.identifier, pkg).is_some() {
            return Err(eyre!("two round-2 files from {}", m.from));
        }
    }
    if round2.len() != state.parties.len() - 1 {
        return Err(eyre!("need the round-2 files from both other parties"));
    }
    let round1: BTreeMap<_, _> =
        state.round1.values().map(|r| (r.identifier, r.package.clone())).collect();
    // part3 checks every received secret share against its sender's round-1 commitment.
    let (key_package, public_key_package) =
        rp::keys::dkg::part3(secret2, &round1, &round2).map_err(|e| match e {
            // Name the party whose share does not match its own round-1 commitment.
            rp::Error::InvalidSecretShare { culprit: Some(id) } => {
                let who = state.round1.values().find(|r| r.identifier == id).map(|r| r.party.clone());
                eyre!("DKG failed: the share from {} does not match its round-1 commitment; stop and redo the DKG", who.unwrap_or_else(|| format!("{id:?}")))
            }
            e => eyre!("DKG failed: {e:?}"),
        })?;
    let mut parties = BTreeMap::new();
    for name in &state.parties {
        parties.insert(name.clone(), party_identifier(&state.parties, name)?);
    }
    Ok((
        PartyKey { party: state.party.clone(), identifier: state.identifier, key_package },
        Group {
            threshold: 2,
            parties,
            public_key_package,
            dkg_transcript: Some(dkg_transcript(state)?),
            event_keys: Some(
                state
                    .parties
                    .iter()
                    .map(|n| {
                        let r =
                            if *n == state.party { &state.own_round1 } else { &state.round1[n] };
                        (n.clone(), r.event_pubkey.clone())
                    })
                    .collect(),
            ),
        },
    ))
}

/// The escrow's UFVK must carry the group's `ak`, and the address must be one of its external
/// addresses. Returns the UFVK's network.
fn escrow_check(group_ak: &[u8], ufvk: &str, address: &str, network: &str) -> Result<String> {
    use zcash_address::unified::{Address, Container, Encoding, Fvk, Receiver, Ufvk};
    use zcash_protocol::consensus::NetworkType;
    let want = match network {
        "main" => NetworkType::Main,
        "test" => NetworkType::Test,
        "regtest" => NetworkType::Regtest,
        _ => return Err(eyre!("--network must be main, test or regtest")),
    };
    let (net, u) = Ufvk::decode(ufvk.trim()).map_err(|e| eyre!("not a UFVK: {e}"))?;
    if net != want {
        return Err(eyre!("the UFVK is for {net:?}, not {network}"));
    }
    // Exactly one item, Orchard: no transparent or Sapling key that could receive or reveal funds.
    let items = u.items();
    if items.len() != 1 || !matches!(items[0], Fvk::Orchard(_)) {
        return Err(eyre!(
            "the UFVK must hold exactly one Orchard key and nothing else ({} items)",
            items.len()
        ));
    }
    let (anet, ua) =
        Address::decode(address.trim()).map_err(|e| eyre!("not a unified address: {e}"))?;
    if anet != want {
        return Err(eyre!("the escrow address is for {anet:?}, not {network}"));
    }
    let receivers = ua.items();
    if receivers.len() != 1 || !matches!(receivers[0], Receiver::Orchard(_)) {
        return Err(eyre!(
            "the escrow address must have exactly one receiver, Orchard ({} receivers)",
            receivers.len()
        ));
    }
    let c = ChangePolicy::from_ufvk(ufvk, ChangeAmount::Min(0))?;
    c.check_group_ak(group_ak)?;
    let receiver = orchard_receiver(address)?;
    let addr = Option::from(orchard::Address::from_raw_address_bytes(&receiver))
        .ok_or_else(|| eyre!("escrow address has an invalid Orchard receiver"))?;
    if c.external.diversifier_index(&addr).is_none() {
        return Err(eyre!("the escrow address is not an address of this UFVK"));
    }
    Ok(format!("{net:?}"))
}

/// With `--network`, the payee, every exact payment and the change UFVK must be for that network.
fn check_network(
    network: Option<&str>,
    to: &str,
    exact: &[String],
    ufvk: Option<&str>,
) -> Result<()> {
    use zcash_address::unified::{Address, Encoding, Ufvk};
    use zcash_protocol::consensus::NetworkType;
    let Some(network) = network else { return Ok(()) };
    let want = match network {
        "main" => NetworkType::Main,
        "test" => NetworkType::Test,
        "regtest" => NetworkType::Regtest,
        _ => return Err(eyre!("--network must be main, test or regtest")),
    };
    let mut addrs = vec![to.to_string()];
    for e in exact {
        addrs.push(e.rsplit_once(':').map(|(a, _)| a.to_string()).unwrap_or_default());
    }
    for a in &addrs {
        let (net, _) =
            Address::decode(a.trim()).map_err(|e| eyre!("not a unified address: {e}"))?;
        if net != want {
            return Err(eyre!("refusing: {a} is a {net:?} address, not {network}"));
        }
    }
    if let Some(u) = ufvk {
        let (net, _) = Ufvk::decode(u.trim()).map_err(|e| eyre!("not a UFVK: {e}"))?;
        if net != want {
            return Err(eyre!("refusing: the change UFVK is for {net:?}, not {network}"));
        }
    }
    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(p: &PathBuf) -> Result<T> {
    let s = fs::read_to_string(p).wrap_err_with(|| format!("reading {}", p.display()))?;
    serde_json::from_str(&s).wrap_err_with(|| format!("parsing {}", p.display()))
}

fn write_json<T: Serialize>(p: &PathBuf, v: &T) -> Result<()> {
    if let Some(dir) = p.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(p, serde_json::to_string_pretty(v)?)?;
    Ok(())
}

fn randomizer(hex_str: &str) -> Result<rp::Randomizer> {
    let bytes = hex::decode(hex_str.trim())?;
    frost_rerandomized::Randomizer::deserialize(&bytes).map_err(|e| eyre!("bad randomizer: {e:?}"))
}

/// Round 2 behind the signer's own check: the coordinator-supplied signing package must carry
/// exactly the message (sighash) this signer derived itself from the PCZT.
fn sign_share(
    pkg: &rp::SigningPackage,
    nonces: &rp::round1::SigningNonces,
    key: &rp::keys::KeyPackage,
    randomizer: rp::Randomizer,
    expected_message: &[u8],
) -> Result<rp::round2::SignatureShare> {
    if expected_message.is_empty() {
        return Err(eyre!("refusing to sign: no locally derived sighash given"));
    }
    if pkg.message()[..] != *expected_message {
        return Err(eyre!(
            "refusing to sign: signing package message {} is not the locally derived sighash {}",
            hex::encode(pkg.message()),
            hex::encode(expected_message)
        ));
    }
    rp::round2::sign(pkg, nonces, key, randomizer).map_err(|e| eyre!("{e:?}"))
}

/// The Orchard receiver of a unified address (any network).
fn orchard_receiver(ua: &str) -> Result<[u8; 43]> {
    use zcash_address::unified::{Address, Container, Encoding, Receiver};
    let (_, addr) = Address::decode(ua.trim()).map_err(|e| eyre!("not a unified address: {e}"))?;
    addr.items()
        .into_iter()
        .find_map(|r| match r {
            Receiver::Orchard(b) => Some(b),
            _ => None,
        })
        .ok_or_else(|| eyre!("unified address has no Orchard receiver"))
}

/// The network a unified address is for, as the type the `pczt` Signer role takes.
fn address_network(ua: &str) -> Result<zcash_protocol_v12::consensus::NetworkType> {
    use zcash_address::unified::{Address, Encoding};
    use zcash_protocol::consensus::NetworkType as N;
    use zcash_protocol_v12::consensus::NetworkType;
    let (net, _) = Address::decode(ua.trim()).map_err(|e| eyre!("not a unified address: {e}"))?;
    Ok(match net {
        N::Main => NetworkType::Main,
        N::Test => NetworkType::Test,
        N::Regtest => NetworkType::Regtest,
    })
}

/// One shielded output, as recovered from its note commitment (not from PCZT labels).
#[derive(Serialize, Debug)]
struct VerifiedOutput {
    pool: &'static str,
    action: usize,
    value: u64,
    /// Raw 43-byte Orchard receiver, hex.
    receiver: String,
    to_expected: bool,
    /// Index into the policy's exact payments (e.g. a marketplace fee) that this output pays.
    exact_payment: Option<usize>,
    /// Whether this output is change back to the escrow group's own internal address (only
    /// recognised when the policy names the group's UFVK with `--change-to-group`).
    to_group: bool,
    /// The memo the recipient will read, for an output that carries value: its text, `""` when
    /// empty, or null when it is not a text memo. Null for zero-value outputs (not opened).
    memo: Option<String>,
}

/// What the signer requires of a payout before it releases a share.
struct Policy {
    /// Network of the agreed payee's address; the PCZT must be for the same one.
    network: zcash_protocol_v12::consensus::NetworkType,
    /// Orchard receiver of the agreed payee.
    to: [u8; 43],
    /// At least this much must reach `to`.
    min: u64,
    /// When set, at most this much may reach `to`.
    max: Option<u64>,
    /// When set, every output that pays `to` must carry exactly this memo (ZIP 302 encoding).
    memo: Option<[u8; 512]>,
    /// Further payments that must each be made exactly: Orchard receiver and zat (e.g. a
    /// marketplace fee). Their outputs' ciphertexts must open like any paying output's.
    exact: Vec<([u8; 43], u64)>,
    /// Staged payout: what may go back to the escrow group itself as change.
    change: Option<ChangePolicy>,
}

/// How much change a staged payout must send back to the escrow.
#[derive(Clone, Copy, Debug, PartialEq)]
enum ChangeAmount {
    Exact(u64),
    Min(u64),
}

/// Change to the escrow group: only to an address of the group's internal (change) scope.
struct ChangePolicy {
    /// Internal-scope incoming viewing key of the escrow's Orchard FVK (Ironwood uses the same keys).
    internal: orchard::keys::IncomingViewingKey,
    /// External-scope incoming viewing key: payments must not go to the escrow's own address.
    external: orchard::keys::IncomingViewingKey,
    /// The FVK's spend validating key `ak`, which must be the FROST group verifying key.
    ak: [u8; 32],
    amount: ChangeAmount,
}

impl ChangePolicy {
    fn from_ufvk(ufvk: &str, amount: ChangeAmount) -> Result<Self> {
        use orchard::keys::Scope;
        use zcash_address::unified::{Container, Encoding, Fvk, Ufvk};
        let (_, u) =
            Ufvk::decode(ufvk.trim()).map_err(|e| eyre!("--change-to-group: not a UFVK: {e}"))?;
        let raw = u
            .items()
            .into_iter()
            .find_map(|f| match f {
                Fvk::Orchard(b) => Some(b),
                _ => None,
            })
            .ok_or_else(|| eyre!("--change-to-group: UFVK has no Orchard key"))?;
        let fvk = orchard::keys::FullViewingKey::from_bytes(&raw)
            .ok_or_else(|| eyre!("--change-to-group: invalid Orchard full viewing key"))?;
        let mut ak = [0u8; 32];
        ak.copy_from_slice(&raw[..32]);
        Ok(ChangePolicy {
            internal: fvk.to_ivk(Scope::Internal),
            external: fvk.to_ivk(Scope::External),
            ak,
            amount,
        })
    }

    /// Change goes only to an address that decrypts with the group's internal-scope IVK.
    fn is_change(&self, addr: &orchard::Address) -> bool {
        self.internal.diversifier_index(addr).is_some()
    }

    /// Any address of the group, either scope.
    fn is_group(&self, addr: &orchard::Address) -> bool {
        self.is_change(addr) || self.external.diversifier_index(addr).is_some()
    }

    /// The change UFVK must belong to the FROST group that signs.
    fn check_group_ak(&self, group_ak: &[u8]) -> Result<()> {
        if group_ak != self.ak {
            return Err(eyre!(
                "refusing: change UFVK has ak {}, not this FROST group's key {}",
                hex::encode(self.ak),
                hex::encode(group_ak)
            ));
        }
        Ok(())
    }
}

/// The result of checking a PCZT: its verified outputs, the fee it pays, and the sighash and
/// spend randomizers derived from the same parsed bytes.
#[derive(Serialize, Debug)]
struct Checked {
    outputs: Vec<VerifiedOutput>,
    fee: u64,
    actions: u64,
    /// Consensus branch id the transaction commits to, hex (`42e13092` is NU8).
    consensus_branch_id: String,
    /// Shielded sighash, hex, computed by the `pczt` Signer role from this PCZT.
    sighash: String,
    /// `alpha` of every real (non-zero-value) spend, hex: the spends the FROST group signs.
    alphas: Vec<String>,
    /// Block height after which the transaction can no longer be mined.
    expiry_height: u32,
}

/// ZIP 317's grace number of actions.
const GRACE_ACTIONS: u64 = 2;

/// ZIP 317 marginal fee per logical action for a transaction on consensus branch `branch_id`.
///
/// NU8 transactions pay 1,000 zat (ZIP 317 revision 2, ZIP 2009). On both public networks the
/// reduction height is below the NU8 activation height, so the branch id settles it and the signer
/// needs no chain height. For earlier branches this is the 5,000 zat that the pre-NU8 wallet
/// builds paid; those transactions can no longer be mined on mainnet or testnet, but regtest
/// (NU6.3) and the recorded pre-NU8 payouts still use it.
fn marginal_fee(branch_id: u32) -> u64 {
    use zcash_protocol_v12::consensus::BranchId;
    if branch_id == u32::from(BranchId::Nu8) {
        1_000
    } else {
        5_000
    }
}

/// ZIP 317 conventional fee for a transaction with `logical_actions` logical actions.
fn conventional_fee(marginal: u64, logical_actions: u64) -> u64 {
    marginal * logical_actions.max(GRACE_ACTIONS)
}

/// The ZIP 302 encoding of a text memo, as `zcash-devtool --memo` writes it.
fn text_memo(text: &str) -> Result<[u8; 512]> {
    use std::str::FromStr;
    use zcash_protocol::memo::Memo;
    let memo = Memo::from_str(text).map_err(|e| eyre!("bad memo: {e:?}"))?;
    Ok(*memo.encode().as_array())
}

fn memo_text(bytes: &[u8; 512]) -> Option<String> {
    use zcash_protocol::memo::{Memo, MemoBytes};
    match Memo::try_from(MemoBytes::from_bytes(bytes).ok()?).ok()? {
        Memo::Empty => Some(String::new()),
        Memo::Text(t) => Some(String::from(t)),
        _ => None,
    }
}

/// Open an output the way its recipient will and return the memo plaintext, or None if the
/// ciphertext does not open. The ephemeral secret key is re-derived from the note (rseed, rho)
/// whose fields `verify_note_commitment` has already bound to `cmx`, so no viewing key is
/// needed; recovery also re-checks the note against `cmx` and `epk`.
fn recover_memo<D>(
    domain: D,
    note: &orchard::Note,
    action: &orchard::pczt::Action,
) -> Option<[u8; 512]>
where
    D: zcash_note_encryption::Domain<Note = orchard::Note, Memo = [u8; 512]>,
    orchard::pczt::Action: zcash_note_encryption::ShieldedOutput<D>,
{
    let esk = D::derive_esk(note)?;
    let pk_d = D::get_pk_d(note);
    zcash_note_encryption::try_output_recovery_with_pkd_esk(&domain, pk_d, esk, action)
        .map(|(_, _, memo)| memo)
}

/// Open the output of `action` in `pool`'s note encryption domain.
fn open_output(pool: &str, action: &orchard::pczt::Action) -> Option<[u8; 512]> {
    use orchard::note_encryption::{IronwoodDomain, OrchardDomain};
    let o = action.output();
    let rho = Option::from(orchard::note::Rho::from_bytes(&action.spend().nullifier().to_bytes()))?;
    let note = Option::from(orchard::Note::from_parts(
        (*o.recipient())?,
        (*o.value())?,
        rho,
        (*o.rseed())?,
        *o.note_version(),
    ))?;
    // The domain follows the bundle's pool, never a field of the action.
    match pool {
        "orchard" => recover_memo(OrchardDomain::for_pczt_action(action), &note, action),
        "ironwood" => recover_memo(IronwoodDomain::for_pczt_action(action), &note, action),
        _ => None,
    }
}

/// Per-bundle counts for the fee rule.
struct BundleStats {
    pool: &'static str,
    actions: u64,
    spends: u64,
    paying: u64,
    value_balance: i64,
}

/// The fee a PCZT pays, if it is exactly ZIP 317's conventional fee for its actions.
///
/// The value balance of the shielded bundles is what leaves them, i.e. the fee (no transparent
/// or Sapling parts are accepted), and the sighash covers it. ZIP 317's fee grows with the
/// action count, so the count is capped too: a bundle needs at most one action per real spend
/// plus one per paying output (and the grace minimum); more would be padding that raises the fee.
fn fee_rule(stats: &[BundleStats], marginal: u64) -> Result<u64> {
    let fee: i64 = stats.iter().map(|s| s.value_balance).sum();
    let fee = u64::try_from(fee).map_err(|_| {
        eyre!(
            "PCZT moves {} zat into the shielded pools instead of paying a fee",
            fee.unsigned_abs()
        )
    })?;
    for s in stats {
        let enough = (s.spends + s.paying).max(GRACE_ACTIONS);
        if s.actions > enough {
            return Err(eyre!(
                "{} bundle has {} actions where {enough} are enough",
                s.pool,
                s.actions
            ));
        }
    }
    let actions: u64 = stats.iter().map(|s| s.actions).sum();
    let want = conventional_fee(marginal, actions);
    if fee != want {
        return Err(eyre!(
            "PCZT pays a fee of {fee} zat, not the ZIP 317 conventional fee of {want} zat for {actions} actions"
        ));
    }
    Ok(fee)
}

/// Parse a PCZT once and check everything the signer relies on, from those same bytes:
///
/// - every Orchard and Ironwood output opens against its `cmx` (recipient, value, rseed,
///   rho = the action's spend nullifier); none is skipped and the `user_address` label never decides who is paid;
/// - every output that carries value has a note ciphertext that opens, so the payee's wallet
///   will see the note, and an output to the payee carries the expected memo when one is given;
/// - the fee (the bundles' value balance) is exactly the ZIP 317 conventional fee for the
///   transaction's actions, and no bundle is padded with more actions than it needs;
/// - at least `min` reaches the payee and no value goes anywhere else;
/// - the shielded sighash, which `sign-pczt` then requires the signing package to carry.
fn check_pczt(pczt_bytes: &[u8], policy: &Policy) -> Result<Checked> {
    use ff::PrimeField;
    use pczt::roles::verifier::{OrchardError, Verifier};
    let pczt = pczt::Pczt::parse(pczt_bytes).map_err(|e| eyre!("cannot parse PCZT: {e:?}"))?;
    // V7 (NU8) adds an explicit fee, ZIP 233 burns and post-quantum outputs, none of which the
    // checks below read. V5 and V6 stay valid after NU8.
    let tx_version = *pczt.global().tx_version();
    if !matches!(tx_version, 5 | 6) {
        return Err(eyre!(
            "PCZT is a version {tx_version} transaction; this signer accepts 5 and 6"
        ));
    }
    let branch_id = *pczt.global().consensus_branch_id();
    if !pczt.transparent().inputs().is_empty() || !pczt.transparent().outputs().is_empty() {
        return Err(eyre!(
            "PCZT has transparent inputs or outputs, which this signer does not accept"
        ));
    }
    if !pczt.sapling().spends().is_empty() || !pczt.sapling().outputs().is_empty() {
        return Err(eyre!("PCZT has Sapling spends or outputs, which this signer does not accept"));
    }
    if *pczt.sapling().value_sum() != 0 {
        return Err(eyre!("PCZT has a Sapling value balance with no Sapling spends or outputs"));
    }
    let mut outs = Vec::new();
    let mut stats = Vec::new();
    let mut alphas = Vec::new();
    let mut check = |pool: &'static str,
                     bundle: &orchard::pczt::Bundle|
     -> Result<(), OrchardError<String>> {
        let err = |s: String| OrchardError::Custom(s);
        let (mut spends, mut paying) = (0u64, 0u64);
        for (i, action) in bundle.actions().iter().enumerate() {
            let o = action.output();
            o.verify_note_commitment(action.spend()).map_err(|e| {
                err(format!("{pool} action {i}: output does not open its note commitment: {e:?}"))
            })?;
            // verify_note_commitment requires both, so these are set from here on.
            let (Some(value), Some(recipient)) = (o.value(), o.recipient()) else {
                return Err(err(format!("{pool} action {i}: output value or recipient missing")));
            };
            let receiver = recipient.to_raw_address_bytes();
            let to_expected = receiver == policy.to;
            let exact_payment = policy.exact.iter().position(|(r, _)| *r == receiver);
            let to_group = !to_expected
                && exact_payment.is_none()
                && policy.change.as_ref().is_some_and(|c| c.is_change(recipient));
            // A zero-value output (padding) has a random ciphertext by design; one that
            // carries value must open, or its recipient's wallet never sees the note.
            let memo = if value.inner() > 0 {
                paying += 1;
                let memo = open_output(pool, action).ok_or_else(|| {
                        err(format!(
                            "{pool} action {i}: output pays {} zat in a note ciphertext its recipient cannot decrypt",
                            value.inner()
                        ))
                    })?;
                if let (true, Some(want)) = (to_expected, policy.memo.as_ref()) {
                    if &memo != want {
                        return Err(err(format!(
                            "{pool} action {i}: payout memo {:?} is not the expected memo {:?}",
                            memo_text(&memo).unwrap_or_else(|| "<not text>".into()),
                            memo_text(want).unwrap_or_default()
                        )));
                    }
                }
                memo_text(&memo)
            } else {
                None
            };
            // A spend whose value is not shown as zero counts as real (needing a signature).
            // Only real spends need a FROST signature; a zero-value (dummy) spend is signed by
            // the builder's dummy key, so its alpha is not listed.
            let real = action.spend().value().is_none_or(|v| v.inner() > 0);
            if real {
                spends += 1;
                if let Some(a) = action.spend().alpha() {
                    alphas.push(hex::encode(a.to_repr()));
                }
            }
            outs.push(VerifiedOutput {
                pool,
                action: i,
                value: value.inner(),
                receiver: hex::encode(receiver),
                to_expected,
                exact_payment,
                to_group,
                memo,
            });
        }
        let value_balance = i64::try_from(*bundle.value_sum())
            .map_err(|_| err(format!("{pool}: value balance out of range")))?;
        stats.push(BundleStats {
            pool,
            actions: bundle.actions().len() as u64,
            spends,
            paying,
            value_balance,
        });
        Ok(())
    };
    let show = |e: OrchardError<String>| match e {
        OrchardError::Custom(s) => eyre!(s),
        e => eyre!("{e:?}"),
    };
    let pczt = Verifier::new(pczt)
        .map_err(|e| eyre!("invalid PCZT: {e:?}"))?
        .with_orchard(|b| check("orchard", b))
        .map_err(show)?
        .with_ironwood(|b| check("ironwood", b))
        .map_err(show)?
        .finish();

    let fee = fee_rule(&stats, marginal_fee(branch_id))?;
    let actions: u64 = stats.iter().map(|s| s.actions).sum();

    // Payout policy, on the verified outputs. Exact payments first, so a missing or altered
    // marketplace fee is reported as such.
    for (k, (_, want)) in policy.exact.iter().enumerate() {
        let paid: u64 = outs.iter().filter(|o| o.exact_payment == Some(k)).map(|o| o.value).sum();
        if paid != *want {
            return Err(eyre!(
                "PCZT pays {paid} zat to the marketplace fee address, expected exactly {want}"
            ));
        }
    }
    let paid: u64 = outs.iter().filter(|o| o.to_expected).map(|o| o.value).sum();
    if paid < policy.min {
        return Err(eyre!(
            "PCZT pays {paid} zat to the agreed address, expected >= {}",
            policy.min
        ));
    }
    if let Some(max) = policy.max {
        if paid > max {
            return Err(eyre!("PCZT pays {paid} zat to the agreed address, expected <= {max}"));
        }
    }
    if outs
        .iter()
        .any(|o| !o.to_expected && o.exact_payment.is_none() && !o.to_group && o.value > 0)
    {
        return Err(eyre!("PCZT has outputs to other addresses"));
    }
    if let Some(c) = &policy.change {
        let change: u64 = outs.iter().filter(|o| o.to_group).map(|o| o.value).sum();
        match c.amount {
            ChangeAmount::Exact(want) if change != want => {
                return Err(eyre!(
                    "PCZT sends {change} zat of change to the escrow group, expected exactly {want}"
                ));
            }
            ChangeAmount::Min(want) if change < want => {
                return Err(eyre!(
                    "PCZT sends {change} zat of change to the escrow group, expected >= {want}"
                ));
            }
            _ => {}
        }
    }

    let expiry_height = *pczt.global().expiry_height();
    let sighash = pczt::roles::signer::Signer::new(pczt, policy.network)
        .and_then(|s| s.shielded_sighash())
        .map_err(|e| eyre!("cannot derive sighash: {e:?}"))?;
    Ok(Checked {
        outputs: outs,
        fee,
        actions,
        consensus_branch_id: format!("{branch_id:08x}"),
        sighash: hex::encode(sighash),
        alphas,
        expiry_height,
    })
}

/// The single-payee policy (tests; the CLI goes through `policy_with`).
#[cfg(test)]
fn policy(to: &str, min: u64, memo: Option<&str>) -> Result<Policy> {
    policy_with(to, min, None, memo, &[], None)
}

/// The policy with an upper bound for the payee and exact further payments (`<ua>:<zat>`).
fn policy_with(
    to: &str,
    min: u64,
    max: Option<u64>,
    memo: Option<&str>,
    exact: &[String],
    change: Option<ChangePolicy>,
) -> Result<Policy> {
    let network = address_network(to)?;
    let to = orchard_receiver(to)?;
    let mut parsed: Vec<([u8; 43], u64)> = Vec::new();
    for e in exact {
        let (ua, zat) =
            e.rsplit_once(':').ok_or_else(|| eyre!("--exact wants <address>:<zat>, got {e}"))?;
        let r = orchard_receiver(ua)?;
        let zat: u64 = zat.parse().map_err(|_| eyre!("--exact: bad amount in {e}"))?;
        if zat == 0 {
            return Err(eyre!("--exact: a zero payment has no output to check"));
        }
        if r == to || parsed.iter().any(|(p, _)| *p == r) {
            return Err(eyre!("payments name the same address twice"));
        }
        parsed.push((r, zat));
    }
    if max.is_some_and(|m| m < min) {
        return Err(eyre!("--max is below --min"));
    }
    if let Some(c) = &change {
        for r in std::iter::once(&to).chain(parsed.iter().map(|(r, _)| r)) {
            let addr = Option::from(orchard::Address::from_raw_address_bytes(r))
                .ok_or_else(|| eyre!("payment address has an invalid Orchard receiver"))?;
            if c.is_group(&addr) {
                return Err(eyre!(
                    "a payment names the escrow group's own address; only change may go there"
                ));
            }
        }
    }
    Ok(Policy {
        network,
        to,
        min,
        max,
        memo: memo.map(text_memo).transpose()?,
        exact: parsed,
        change,
    })
}

/// The change part of the policy from the CLI flags.
fn change_policy(
    ufvk: Option<&str>,
    exact: Option<u64>,
    min: Option<u64>,
) -> Result<Option<ChangePolicy>> {
    let Some(ufvk) = ufvk else { return Ok(None) };
    let amount = match (exact, min) {
        (Some(z), None) => ChangeAmount::Exact(z),
        (None, Some(z)) => ChangeAmount::Min(z),
        _ => {
            return Err(eyre!(
                "--change-to-group needs exactly one of --change-exact or --change-min"
            ))
        }
    };
    ChangePolicy::from_ufvk(ufvk, amount).map(Some)
}

/// Check a PCZT (see `check_pczt`) and sign its sighash, all from one byte buffer.
fn sign_pczt(
    pczt_bytes: &[u8],
    policy: &Policy,
    pkg: &rp::SigningPackage,
    nonces: &rp::round1::SigningNonces,
    key: &rp::keys::KeyPackage,
    randomizer_hex: &str,
) -> Result<(Checked, rp::round2::SignatureShare)> {
    if let Some(c) = &policy.change {
        let ak = key.verifying_key().serialize().map_err(|e| eyre!("{e:?}"))?;
        c.check_group_ak(&ak)?;
    }
    let checked = check_pczt(pczt_bytes, policy)?;
    let alpha = randomizer_hex.trim().to_ascii_lowercase();
    if !checked.alphas.contains(&alpha) {
        return Err(eyre!(
            "refusing to sign: randomizer {alpha} is not the alpha of any spend in this PCZT"
        ));
    }
    let sighash = hex::decode(&checked.sighash)?;
    let share = sign_share(pkg, nonces, key, randomizer(&alpha)?, &sighash)?;
    Ok((checked, share))
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Keygen { out, parties: names } => {
            check_parties(&names)?;
            let (shares, pubkeys) = rp::keys::generate_with_dealer(
                3,
                2,
                rp::keys::IdentifierList::Default,
                thread_rng(),
            )
            .map_err(|e| eyre!("{e:?}"))?;
            let mut parties = BTreeMap::new();
            for ((id, share), name) in shares.into_iter().zip(names.iter().map(String::as_str)) {
                // KeyPackage::try_from runs the VSS check of the share against its commitment.
                let key_package =
                    rp::keys::KeyPackage::try_from(share).map_err(|e| eyre!("{e:?}"))?;
                write_secret_json(
                    &out.join(format!("{name}.key.json")),
                    &PartyKey { party: name.into(), identifier: id, key_package },
                )?;
                parties.insert(name.to_string(), id);
            }
            write_json(
                &out.join("group.json"),
                &Group {
                    threshold: 2,
                    parties,
                    public_key_package: pubkeys,
                    dkg_transcript: None,
                    event_keys: None,
                },
            )?;
            println!("wrote 3 key packages and group.json to {}", out.display());
        }
        Cmd::DkgStart { order, party, parties, state, out, event_key } => {
            if state.exists() {
                return Err(eyre!("{} exists: one DKG per state file", state.display()));
            }
            let (st, r1) = dkg_start(&order, &party, parties, &load_event_key(&event_key)?)?;
            write_secret_json(&state, &st)?;
            write_json(&out, &r1)?;
            println!(
                "{party}: DKG started for order {order}; send {} to the other two parties",
                out.display()
            );
        }
        Cmd::DkgRound2 { state, round1, expect_key, out_dir } => {
            let mut st: DkgState = read_json(&state)?;
            let others = round1.iter().map(read_json).collect::<Result<Vec<DkgRound1>>>()?;
            let mut expect = BTreeMap::new();
            for e in &expect_key {
                let (p, k) =
                    e.split_once('=').ok_or_else(|| eyre!("--expect-key wants <party>=<hex>"))?;
                expect.insert(p.to_string(), k.to_string());
            }
            let msgs = dkg_round2(&mut st, others, &expect)?;
            replace_secret_json(&state, &st)?;
            for m in &msgs {
                let p = out_dir.join(format!("{}-to-{}.dkg2.json", m.from, m.to));
                write_json(&p, m)?;
                println!("{}: wrote {} (encrypted to {})", st.party, p.display(), m.to);
            }
        }
        Cmd::DkgFinish { state, round2, key_out, group_out } => {
            if key_out.exists() {
                return Err(eyre!(
                    "{} exists: refusing to overwrite a key share",
                    key_out.display()
                ));
            }
            let st: DkgState = read_json(&state)?;
            let msgs = round2.iter().map(read_json).collect::<Result<Vec<DkgRound2>>>()?;
            let (key, group) = dkg_finish(&st, msgs)?;
            let ak =
                group.public_key_package.verifying_key().serialize().map_err(|e| eyre!("{e:?}"))?;
            write_secret_json(&key_out, &key)?;
            write_json(&group_out, &group)?;
            let transcript = dkg_transcript(&st)?;
            // The state holds this party's secret polynomial; the key share replaces it.
            fs::remove_file(&state)?;
            println!(
                "{}",
                serde_json::json!({
                    "order": st.order, "party": st.party, "group_ak": hex::encode(ak), "transcript": transcript,
                    "key": key_out.display().to_string(), "group": group_out.display().to_string(),
                })
            );
        }
        Cmd::EscrowCheck { group, group_ak, ufvk, address, network } => {
            let ak = match (group, group_ak) {
                (Some(g), None) => {
                    let g: Group = read_json(&g)?;
                    g.public_key_package.verifying_key().serialize().map_err(|e| eyre!("{e:?}"))?
                }
                (None, Some(h)) => hex::decode(h.trim())?,
                _ => return Err(eyre!("give --group or --group-ak")),
            };
            let net = escrow_check(&ak, &ufvk, &address, &network)?;
            println!(
                "escrow OK ({net}): UFVK belongs to group key {}, address belongs to that UFVK",
                hex::encode(ak)
            );
        }
        Cmd::Ak { group } => {
            let g: Group = read_json(&group)?;
            let ak =
                g.public_key_package.verifying_key().serialize().map_err(|e| eyre!("{e:?}"))?;
            println!("{}", hex::encode(ak));
        }
        Cmd::Commit { key, nonces_out, commitments_out } => {
            let k: PartyKey = read_json(&key)?;
            let (nonces, commitments) =
                rp::round1::commit(k.key_package.signing_share(), &mut thread_rng());
            // Secret nonces: a new 0600 file (never an existing one) in a 0700 directory.
            if let Some(dir) = nonces_out.parent() {
                if dir.exists() {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
                }
            }
            write_secret_json(&nonces_out, &nonces)?;
            write_json(&commitments_out, &Commitment { identifier: k.identifier, commitments })?;
            println!("{} committed", k.party);
        }
        Cmd::Package { message, commitments, out } => {
            let msg = hex::decode(message.trim())?;
            let mut map = BTreeMap::new();
            for p in &commitments {
                let c: Commitment = read_json(p)?;
                map.insert(c.identifier, c.commitments);
            }
            if map.len() < 2 {
                return Err(eyre!("need commitments from 2 distinct parties"));
            }
            write_json(&out, &rp::SigningPackage::new(map, &msg))?;
        }
        Cmd::Sign { key, nonces, package, randomizer: r, expected_message, out } => {
            let k: PartyKey = read_json(&key)?;
            let n: rp::round1::SigningNonces = read_json(&nonces)?;
            // Nonces are single-use: remove them before anything else can reuse them.
            fs::remove_file(&nonces)?;
            let pkg: rp::SigningPackage = read_json(&package)?;
            let expected = hex::decode(expected_message.trim())?;
            let share = sign_share(&pkg, &n, &k.key_package, randomizer(&r)?, &expected)?;
            write_json(&out, &Share { identifier: k.identifier, share })?;
            println!("{} signed message {}", k.party, hex::encode(pkg.message()));
        }
        Cmd::PcztInfo { pczt } => {
            let bytes = fs::read(&pczt).wrap_err_with(|| format!("reading {}", pczt.display()))?;
            let p = pczt::Pczt::parse(&bytes).map_err(|e| eyre!("cannot parse PCZT: {e:?}"))?;
            let g = p.global();
            println!(
                "{}",
                serde_json::json!({
                    "tx_version": g.tx_version(),
                    "consensus_branch_id": format!("{:08x}", g.consensus_branch_id()),
                    "expiry_height": g.expiry_height(),
                })
            );
        }
        Cmd::Outputs {
            pczt,
            to,
            min,
            max,
            memo,
            exact,
            change_to_group,
            change_exact,
            change_min,
            group_ak,
            network,
        } => {
            check_network(network.as_deref(), &to, &exact, change_to_group.as_deref())?;
            let bytes = fs::read(&pczt).wrap_err_with(|| format!("reading {}", pczt.display()))?;
            let change = change_policy(change_to_group.as_deref(), change_exact, change_min)?;
            if let (Some(c), Some(ak)) = (&change, group_ak) {
                c.check_group_ak(&hex::decode(ak.trim())?)?;
            }
            let checked =
                check_pczt(&bytes, &policy_with(&to, min, max, memo.as_deref(), &exact, change)?)?;
            println!("{}", serde_json::to_string(&checked)?);
        }
        Cmd::SignPczt {
            pczt,
            to,
            min,
            max,
            memo,
            exact,
            change_to_group,
            change_exact,
            change_min,
            key,
            nonces,
            package,
            randomizer: r,
            out,
            network,
        } => {
            let k: PartyKey = read_json(&key)?;
            let n: rp::round1::SigningNonces = read_json(&nonces)?;
            // Nonces are single-use: remove them before anything else can reuse them.
            fs::remove_file(&nonces)?;
            check_network(network.as_deref(), &to, &exact, change_to_group.as_deref())?;
            let pkg: rp::SigningPackage = read_json(&package)?;
            // The only read of the PCZT: every check and the sighash come from these bytes.
            let bytes = fs::read(&pczt).wrap_err_with(|| format!("reading {}", pczt.display()))?;
            let (checked, share) = sign_pczt(
                &bytes,
                &policy_with(
                    &to,
                    min,
                    max,
                    memo.as_deref(),
                    &exact,
                    change_policy(change_to_group.as_deref(), change_exact, change_min)?,
                )?,
                &pkg,
                &n,
                &k.key_package,
                &r,
            )?;
            write_json(&out, &Share { identifier: k.identifier, share })?;
            println!("{}", serde_json::to_string(&checked)?);
        }
        Cmd::Aggregate { group, package, randomizer: r, shares } => {
            let g: Group = read_json(&group)?;
            let pkg: rp::SigningPackage = read_json(&package)?;
            let mut map = BTreeMap::new();
            for p in &shares {
                let s: Share = read_json(p)?;
                map.insert(s.identifier, s.share);
            }
            let params = rp::RandomizedParams::from_randomizer(
                g.public_key_package.verifying_key(),
                randomizer(&r)?,
            );
            let sig = rp::aggregate(&pkg, &map, &g.public_key_package, &params)
                .map_err(|e| eyre!("aggregate failed: {e:?}"))?;
            params
                .randomized_verifying_key()
                .verify(pkg.message(), &sig)
                .map_err(|e| eyre!("signature does not verify: {e:?}"))?;
            println!("{}", hex::encode(sig.serialize().map_err(|e| eyre!("{e:?}"))?));
        }
        Cmd::Disclose { tx, pczt, ufvk, network, to, pool, action, height, out } => {
            let tx_hex =
                fs::read_to_string(&tx).wrap_err_with(|| format!("reading {}", tx.display()))?;
            let pczt_bytes = pczt
                .as_ref()
                .map(|p| fs::read(p).wrap_err_with(|| format!("reading {}", p.display())))
                .transpose()?;
            let source = match (&pczt_bytes, &ufvk) {
                (Some(b), _) => disclosure::Source::Pczt(b),
                (None, Some(u)) => disclosure::Source::Ufvk(u),
                _ => return Err(eyre!("give --pczt or --ufvk")),
            };
            let target = disclosure::Target {
                network: &network,
                to: to.as_deref(),
                pool: pool.as_deref(),
                action,
                height,
            };
            let d = disclosure::disclose(&tx_hex, &source, &target)?;
            write_json(&out, &d)?;
            println!("{}", serde_json::to_string_pretty(&d)?);
        }
        Cmd::VerifyDisclosure { disclosure: path, tx, verdict } => {
            let d: disclosure::Disclosure = read_json(&path)?;
            let tx_hex =
                fs::read_to_string(&tx).wrap_err_with(|| format!("reading {}", tx.display()))?;
            let verdict = verdict
                .as_ref()
                .map(|p| fs::read(p).wrap_err_with(|| format!("reading {}", p.display())))
                .transpose()?;
            match disclosure::verify(&d, &tx_hex, verdict.as_deref()) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                Err(e) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({ "result": "FAIL", "reason": e.to_string() })
                        )?
                    );
                    std::process::exit(1);
                }
            }
        }
        Cmd::Reencode { value, network } => {
            use zcash_address::unified::{Address, Encoding, Ufvk};
            use zcash_protocol::consensus::NetworkType;
            let net = match network.as_str() {
                "main" => NetworkType::Main,
                "test" => NetworkType::Test,
                "regtest" => NetworkType::Regtest,
                _ => return Err(eyre!("unknown network")),
            };
            if let Ok((_, ufvk)) = Ufvk::decode(&value) {
                println!("{}", ufvk.encode(&net));
            } else if let Ok((_, ua)) = Address::decode(&value) {
                println!("{}", ua.encode(&net));
            } else {
                return Err(eyre!("not a unified address or UFVK"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- FROST round 2 is bound to the locally derived sighash ----

    struct Round {
        keys: BTreeMap<rp::Identifier, rp::keys::KeyPackage>,
        nonces: BTreeMap<rp::Identifier, rp::round1::SigningNonces>,
        pkg: rp::SigningPackage,
        randomizer: rp::Randomizer,
    }

    fn round(message: &[u8]) -> Round {
        let mut rng = thread_rng();
        let (shares, pubkeys) =
            rp::keys::generate_with_dealer(3, 2, rp::keys::IdentifierList::Default, &mut rng)
                .unwrap();
        let mut keys = BTreeMap::new();
        let mut nonces = BTreeMap::new();
        let mut commitments = BTreeMap::new();
        for (id, share) in shares.into_iter().take(2) {
            let kp = rp::keys::KeyPackage::try_from(share).unwrap();
            let (n, c) = rp::round1::commit(kp.signing_share(), &mut rng);
            nonces.insert(id, n);
            commitments.insert(id, c);
            keys.insert(id, kp);
        }
        let pkg = rp::SigningPackage::new(commitments, message);
        let params = rp::RandomizedParams::new(pubkeys.verifying_key(), &pkg, &mut rng).unwrap();
        Round { keys, nonces, pkg, randomizer: *params.randomizer() }
    }

    #[test]
    fn sign_refuses_package_whose_message_is_not_the_local_sighash() {
        let r = round(&[0xaa; 32]);
        for (id, kp) in &r.keys {
            let err = sign_share(&r.pkg, &r.nonces[id], kp, r.randomizer, &[0xbb; 32]).unwrap_err();
            assert!(err.to_string().contains("refusing to sign"), "{err}");
        }
    }

    #[test]
    fn sign_refuses_without_a_local_sighash() {
        let r = round(&[0xaa; 32]);
        let (id, kp) = r.keys.iter().next().unwrap();
        assert!(sign_share(&r.pkg, &r.nonces[id], kp, r.randomizer, &[]).is_err());
    }

    #[test]
    fn sign_accepts_package_with_the_local_sighash() {
        let r = round(&[0xaa; 32]);
        for (id, kp) in &r.keys {
            sign_share(&r.pkg, &r.nonces[id], kp, r.randomizer, &[0xaa; 32]).unwrap();
        }
    }

    // ---- PCZT checks: commitments, ciphertexts, memo, fee, payout policy, sighash ----

    /// A real regtest payout PCZT (zcash-devtool `pczt create-max` + `pczt prove`): two Ironwood
    /// actions, a zero-value dummy output and 99_990_000 zat to `PAYEE`.
    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/regtest-payout.proven.pczt");
    const PAYEE: &str = "uregtest1jfjdyhl4ac8q4qmgm3t3gws8n39axpp0x9vs2mnjwaa6eql6rxqd9uytf6mys68rlnx76kaghpp48g4kzrxeh0zq7q8qudyv9vd6t75v";
    const PAID: u64 = 99_990_000;
    const MEMO: &str = "zescrow release A-mvvmoke4";
    /// What ZF `zcash-sign sign` prints for this PCZT.
    const SIGHASH: &str = "bbcb9c7afe04005fc867693a91a666f54331e0c067a7d15f48918d6ef68ffc30";
    const ALPHA: &str = "79738e65791ba08f71f00a2bdc7c7629032b53298f6b7dee4e4b6db3480eb819";

    /// Testnet and mainnet payout PCZTs from the public runs, with spend-side wallet metadata
    /// (fvk, witness, ZIP 32 paths, spent-note fields) redacted. None of it is in the sighash.
    struct Real {
        name: &'static str,
        bytes: &'static [u8],
        to: &'static str,
        min: u64,
        memo: &'static str,
        sighash: &'static str,
        fee: u64,
        branch: &'static str,
    }
    const REAL: [Real; 4] = [
        Real { name: "regtest release", bytes: FIXTURE, to: PAYEE, min: 99_980_000, memo: MEMO, sighash: SIGHASH, fee: 10_000, branch: "37a5165b" },
        Real {
            name: "testnet release",
            bytes: include_bytes!("../tests/fixtures/testnet-release.proven.pczt"),
            to: "utest197jhccyr9h55qx8603krk2ju9zvgnjstuj2uy0x9fsrm9jntdmxrdccl9syffa93d9csf7wew6czml70mryudvetjttza7vuusqckzuz",
            min: 4_980_000,
            memo: "zescrow release A-mvvl31wk",
            sighash: "f9405b367d64ef6377bf3caa47e1fa0e22ae474f1177a013266f45cb896d2fa2",
            fee: 10_000,
            branch: "77190ad9",
        },
        Real {
            name: "mainnet verdict refund",
            bytes: include_bytes!("../tests/fixtures/mainnet-verdict.proven.pczt"),
            to: "u1k5ghdvwa530qnqgz7q35hqgg9t6x4lpryfss6xhv3dal0gfp7hrmnyzyt85cea2ld8pu3uxwfsd5fpj76q4z6es6gv5xae7ssc598mvs",
            min: 1_980_000,
            memo: "zescrow verdict 9132705bc154edf621ad0c7e8b2bbbfb",
            sighash: "f2d5fc610cd5e6e92b5e9bdc75b7adf19702028d2e3a0df388b6f3ad85784050",
            fee: 10_000,
            branch: "77190ad9",
        },
        // Mined on testnet at height 4,768,937, after NU8: tx b9179a46…5db5 (its txid is this
        // sighash byte-reversed). Same V6 format, NU8 branch id, 1,000 zat per action.
        Real {
            name: "testnet NU8 verdict refund",
            bytes: include_bytes!("../tests/fixtures/testnet-nu8-refund.proven.pczt"),
            to: "utest1zp4373naexyut5gppxx4cyw09mh8876qhq6cyn0rnemy85s68rddcqrnht7lyvlyxz7gc9vk8cvp0zl4gh0g9su80swr8yfepgcr9j90",
            min: 9_980_000,
            memo: "zescrow verdict 6e47718d32b10394b0f560b92b8c989a",
            sighash: "b55db076e609d5543af84a5aebea79808d4090be9bc1f1fc98452f7f469a17b9",
            fee: 2_000,
            branch: "42e13092",
        },
    ];
    /// Testnet run B: the payout the demo builds to show the arbiter refusing it. It pays the
    /// seller with an empty memo, while the verdict names the buyer and its own memo.
    const WRONG_PAYEE_PCZT: &[u8] =
        include_bytes!("../tests/fixtures/testnet-wrong-payee.proven.pczt");
    const TESTNET_SELLER: &str = "utest197jhccyr9h55qx8603krk2ju9zvgnjstuj2uy0x9fsrm9jntdmxrdccl9syffa93d9csf7wew6czml70mryudvetjttza7vuusqckzuz";
    const TESTNET_BUYER: &str = "utest1zp4373naexyut5gppxx4cyw09mh8876qhq6cyn0rnemy85s68rddcqrnht7lyvlyxz7gc9vk8cvp0zl4gh0g9su80swr8yfepgcr9j90";
    const TESTNET_B_MEMO: &str = "zescrow verdict a215a3336f9906500e3875ac33b57327";

    fn pol(to: &str, min: u64, memo: Option<&str>) -> Policy {
        policy(to, min, memo).unwrap()
    }
    fn any() -> Policy {
        pol(PAYEE, 0, None)
    }

    /// A unified address with a different Orchard receiver (the fixture's dummy output's).
    fn other_ua(outs: &[VerifiedOutput]) -> String {
        use zcash_address::unified::{Address, Encoding, Receiver};
        let dummy = outs.iter().find(|o| !o.to_expected).unwrap();
        let bytes: [u8; 43] = hex::decode(&dummy.receiver).unwrap().try_into().unwrap();
        Address::try_from_items(vec![Receiver::Orchard(bytes)])
            .unwrap()
            .encode(&zcash_protocol::consensus::NetworkType::Regtest)
    }

    fn redact(f: impl FnOnce(&mut pczt::roles::redactor::orchard::ActionRedactor<'_>)) -> Vec<u8> {
        let p = pczt::Pczt::parse(FIXTURE).unwrap();
        pczt::roles::redactor::Redactor::new(p)
            .unwrap()
            .redact_ironwood_with(|mut r| r.redact_action(1, |mut a| f(&mut a)))
            .finish()
            .serialize()
            .unwrap()
    }

    fn only(bytes: &[u8], needle: &[u8]) -> usize {
        let at: Vec<_> = bytes
            .windows(needle.len())
            .enumerate()
            .filter(|(_, w)| *w == needle)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "fixture layout changed");
        at[0]
    }

    #[test]
    fn real_payout_pczts_pass_every_check_and_match_zcash_sign_sighash() {
        for r in &REAL {
            let c = check_pczt(r.bytes, &pol(r.to, r.min, Some(r.memo)))
                .unwrap_or_else(|e| panic!("{}: {e}", r.name));
            assert_eq!(c.sighash, r.sighash, "{}", r.name);
            assert_eq!((c.fee, c.actions), (r.fee, 2), "{}", r.name);
            assert_eq!(c.consensus_branch_id, r.branch, "{}", r.name);
            let paid: Vec<_> = c.outputs.iter().filter(|o| o.to_expected).collect();
            assert_eq!(paid.len(), 1, "{}", r.name);
            assert_eq!(paid[0].memo.as_deref(), Some(r.memo), "{}", r.name);
            assert_eq!(paid[0].value, r.min + 20_000 - r.fee, "{}", r.name);
        }
    }

    #[test]
    fn outputs_of_an_honest_pczt_open_their_commitments() {
        let outs = check_pczt(FIXTURE, &any()).unwrap().outputs;
        assert_eq!(outs.len(), 2);
        let paid: Vec<_> = outs.iter().filter(|o| o.to_expected).collect();
        assert_eq!(paid.len(), 1);
        assert_eq!((paid[0].pool, paid[0].action, paid[0].value), ("ironwood", 1, PAID));
        let dummy = outs.iter().find(|o| !o.to_expected).unwrap();
        assert_eq!((dummy.value, dummy.memo.as_deref()), (0, None));
    }

    #[test]
    fn output_value_that_does_not_match_its_commitment_is_refused() {
        // Postcard encodes the paid output's `value: Some(99_990_000)` as 01 f0 f3 d6 2f;
        // 01 f1 f3 d6 2f is Some(99_990_001). The cmx is unchanged, so it no longer opens.
        let at = only(FIXTURE, &[0x01, 0xf0, 0xf3, 0xd6, 0x2f]);
        let mut bytes = FIXTURE.to_vec();
        bytes[at + 1] = 0xf1;
        let err = check_pczt(&bytes, &any()).unwrap_err().to_string();
        assert!(
            err.contains("ironwood action 1") && err.contains("InvalidExtractedNoteCommitment"),
            "{err}"
        );
    }

    #[test]
    fn output_without_value_is_refused_not_skipped() {
        let err = check_pczt(&redact(|a| a.clear_output_value()), &any()).unwrap_err().to_string();
        assert!(err.contains("ironwood action 1") && err.contains("MissingValue"), "{err}");
    }

    #[test]
    fn output_without_recipient_or_rseed_is_refused() {
        let e1 =
            check_pczt(&redact(|a| a.clear_output_recipient()), &any()).unwrap_err().to_string();
        assert!(e1.contains("MissingRecipient"), "{e1}");
        let e2 = check_pczt(&redact(|a| a.clear_output_rseed()), &any()).unwrap_err().to_string();
        assert!(e2.contains("MissingRandomSeed"), "{e2}");
    }

    /// The paying output's note ciphertext, as it sits in the serialized PCZT.
    fn paying_ciphertext() -> Vec<u8> {
        let p = pczt::Pczt::parse(FIXTURE).unwrap();
        let mut ct = Vec::new();
        pczt::roles::verifier::Verifier::new(p)
            .unwrap()
            .with_ironwood::<String, _>(|b| {
                ct = b.actions()[1].output().encrypted_note().enc_ciphertext.0.to_vec();
                Ok(())
            })
            .unwrap();
        ct
    }

    #[test]
    fn paying_output_whose_ciphertext_does_not_decrypt_is_refused() {
        // Commitment honest (recipient, value, rseed all open cmx), ciphertext not decryptable
        // by the payee: one flipped byte breaks the AEAD tag.
        let ct = paying_ciphertext();
        let at = only(FIXTURE, &ct[..64]);
        let mut bytes = FIXTURE.to_vec();
        bytes[at + 200] ^= 0x01;
        let err = check_pczt(&bytes, &any()).unwrap_err().to_string();
        assert!(err.contains("ironwood action 1") && err.contains("cannot decrypt"), "{err}");
    }

    #[test]
    fn payout_encrypted_with_another_memo_is_refused() {
        // The PCZT redactor can swap the note ciphertext for a memo plaintext, from which the
        // ciphertext is re-derived on parse: a payee-decryptable note with another memo.
        let other = text_memo("zescrow release someone-else").unwrap();
        let bytes = redact(|a| a.replace_enc_ciphertext_with_memo_plaintext(other));
        let c = check_pczt(&bytes, &pol(PAYEE, PAID, None)).unwrap();
        assert_eq!(c.outputs[1].memo.as_deref(), Some("zescrow release someone-else"));
        let err = check_pczt(&bytes, &pol(PAYEE, PAID, Some(MEMO))).unwrap_err().to_string();
        assert!(err.contains("is not the expected memo"), "{err}");
    }

    #[test]
    fn wrong_memo_is_refused() {
        // The honest fixture, but the signer expects a different verdict hash in the memo.
        let err = check_pczt(
            FIXTURE,
            &pol(PAYEE, PAID, Some("zescrow verdict 00000000000000000000000000000000")),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("is not the expected memo"), "{err}");
        // A real PCZT whose payout carries an empty memo where the verdict's memo is expected.
        let err = check_pczt(WRONG_PAYEE_PCZT, &pol(TESTNET_SELLER, 0, Some(TESTNET_B_MEMO)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("payout memo \"\" is not the expected memo"), "{err}");
        // And it pays nothing to the payee the verdict names.
        let err =
            check_pczt(WRONG_PAYEE_PCZT, &pol(TESTNET_BUYER, 9_980_000, Some(TESTNET_B_MEMO)))
                .unwrap_err()
                .to_string();
        assert!(err.contains("pays 0 zat"), "{err}");
    }

    #[test]
    fn excess_fee_is_refused() {
        // The Ironwood bundle's value_sum (10_000, positive) is postcard 90 4e 00; 98 75 00 is
        // 15_000: 5_000 zat more fee, taken out of what the payee would otherwise get.
        let at = only(FIXTURE, &[0x90, 0x4e, 0x00]);
        let mut bytes = FIXTURE.to_vec();
        bytes[at..at + 2].copy_from_slice(&[0x98, 0x75]);
        let err = check_pczt(&bytes, &any()).unwrap_err().to_string();
        assert!(
            err.contains("fee of 15000 zat, not the ZIP 317 conventional fee of 10000"),
            "{err}"
        );
    }

    fn stats(actions: u64, spends: u64, paying: u64, value_balance: i64) -> BundleStats {
        BundleStats { pool: "ironwood", actions, spends, paying, value_balance }
    }

    #[test]
    fn fee_rule_is_exactly_zip317() {
        assert_eq!(fee_rule(&[stats(2, 1, 1, 10_000)], 5_000).unwrap(), 10_000);
        assert_eq!(fee_rule(&[stats(3, 2, 1, 15_000)], 5_000).unwrap(), 15_000);
        assert!(fee_rule(&[stats(2, 1, 1, 10_001)], 5_000)
            .unwrap_err()
            .to_string()
            .contains("not the ZIP 317"));
        assert!(fee_rule(&[stats(2, 1, 1, 9_999)], 5_000)
            .unwrap_err()
            .to_string()
            .contains("not the ZIP 317"));
        assert!(fee_rule(&[stats(2, 1, 1, -10_000)], 5_000)
            .unwrap_err()
            .to_string()
            .contains("instead of paying a fee"));
        // Padding actions to justify a higher fee.
        assert!(fee_rule(&[stats(4, 1, 1, 20_000)], 5_000)
            .unwrap_err()
            .to_string()
            .contains("4 actions where 2 are enough"));
    }

    #[test]
    fn marginal_fee_follows_the_consensus_branch() {
        for (branch, want) in
            [(0x37a5_165b, 5_000), (0x7719_0ad9, 5_000), (0x42e1_3092, 1_000), (0xdead_beef, 5_000)]
        {
            assert_eq!(marginal_fee(branch), want, "{branch:08x}");
        }
        let nu8 = marginal_fee(0x42e1_3092);
        assert_eq!(fee_rule(&[stats(2, 1, 1, 2_000)], nu8).unwrap(), 2_000);
        assert_eq!(fee_rule(&[stats(3, 1, 2, 3_000)], nu8).unwrap(), 3_000);
        // The pre-NU8 fee is refused on NU8, as an overpaid fee is anywhere.
        assert!(fee_rule(&[stats(2, 1, 1, 10_000)], nu8)
            .unwrap_err()
            .to_string()
            .contains("not the ZIP 317 conventional fee of 2000"));
    }

    #[test]
    fn user_address_label_never_counts_as_payment() {
        let honest = check_pczt(FIXTURE, &any()).unwrap().outputs;
        let attacker = other_ua(&honest);
        // Relabel the paid output as going to `attacker`; the committed recipient is still PAYEE.
        let p = pczt::Pczt::parse(FIXTURE).unwrap();
        let relabeled = pczt::roles::updater::Updater::new(p)
            .unwrap()
            .update_ironwood_with(|mut u| {
                u.update_action_with(1, |mut a| {
                    a.set_output_user_address(attacker.clone());
                    Ok(())
                })
            })
            .unwrap()
            .finish()
            .serialize()
            .unwrap();
        let err = check_pczt(&relabeled, &pol(&attacker, 1, None)).unwrap_err().to_string();
        assert!(err.contains("pays 0 zat"), "label must not count as payment: {err}");
        // Paid to the right address but labelled as another one: pczt's Signer role refuses it.
        let err = check_pczt(&relabeled, &pol(PAYEE, PAID, None)).unwrap_err().to_string();
        assert!(err.contains("UserAddress"), "{err}");
    }

    #[test]
    fn underpayment_or_value_to_anyone_else_is_refused() {
        let err = check_pczt(FIXTURE, &pol(PAYEE, PAID + 1, None)).unwrap_err().to_string();
        assert!(err.contains("pays 99990000 zat"), "{err}");
        let other = other_ua(&check_pczt(FIXTURE, &any()).unwrap().outputs);
        let err = check_pczt(FIXTURE, &pol(&other, 0, None)).unwrap_err().to_string();
        assert!(err.contains("outputs to other addresses"), "{err}");
    }

    #[test]
    fn garbage_is_not_a_pczt() {
        assert!(check_pczt(b"not a pczt", &any()).is_err());
    }

    // ---- sign-pczt: one read, every check, the sighash from the same bytes ----

    #[test]
    fn sign_pczt_signs_an_honest_payout() {
        let r = round(&hex::decode(SIGHASH).unwrap());
        for (id, kp) in &r.keys {
            let (c, _) =
                sign_pczt(FIXTURE, &pol(PAYEE, PAID, Some(MEMO)), &r.pkg, &r.nonces[id], kp, ALPHA)
                    .unwrap();
            assert_eq!(c.sighash, SIGHASH);
        }
    }

    #[test]
    fn sign_pczt_refuses_a_package_for_another_message() {
        let r = round(&[0xaa; 32]);
        let (id, kp) = r.keys.iter().next().unwrap();
        let err =
            sign_pczt(FIXTURE, &any(), &r.pkg, &r.nonces[id], kp, ALPHA).unwrap_err().to_string();
        assert!(err.contains("not the locally derived sighash"), "{err}");
    }

    #[test]
    fn sign_pczt_refuses_a_randomizer_not_in_the_pczt() {
        let r = round(&hex::decode(SIGHASH).unwrap());
        let (id, kp) = r.keys.iter().next().unwrap();
        let alpha = hex::encode(r.randomizer.serialize());
        let err =
            sign_pczt(FIXTURE, &any(), &r.pkg, &r.nonces[id], kp, &alpha).unwrap_err().to_string();
        assert!(err.contains("not the alpha of any spend"), "{err}");
    }

    #[test]
    fn sign_pczt_refuses_before_signing_when_a_check_fails() {
        let r = round(&hex::decode(SIGHASH).unwrap());
        let (id, kp) = r.keys.iter().next().unwrap();
        let err = sign_pczt(
            FIXTURE,
            &pol(PAYEE, PAID, Some("zescrow release other")),
            &r.pkg,
            &r.nonces[id],
            kp,
            ALPHA,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("is not the expected memo"), "{err}");
    }

    // ---- marketplace fee: two paying outputs (seller + fee address), checked exactly ----

    /// Testnet run AF (24.11.2026, tx 939b8ec1…8564): 0.05 TAZ escrow, 250 bps fee. One spend,
    /// three Ironwood actions: 4_860_000 zat to the seller, 125_000 to the marketplace, fee 15_000.
    const FEE_RELEASE: &[u8] = include_bytes!("../tests/fixtures/testnet-fee-release.proven.pczt");
    /// Same escrow: a release paying everything to the seller, with no fee output (refused there).
    const FEE_MISSING: &[u8] = include_bytes!("../tests/fixtures/testnet-fee-missing.proven.pczt");
    const MARKETPLACE: &str = "utest1dpdrfv009asg0yh0vjmw7wptx0lx8dz4zzhj5yn6z5kzw08yge6922npfswvm06gzl2t4fzds00dzj5pcexeunqdnadpfq5cz56ykxct";
    const FEE_MEMO: &str = "zescrow release AF-mwurzoyy";
    const FEE_SIGHASH: &str = "6485ea427932807121919b8d42e054752c02987823b0961f57a80238c18e9b93";
    const FEE_ALPHA: &str = "f29a8aa6d1a33141b954ca12cf57685ac8bb07a8b3e36c33ba5efd2a5802de20";

    /// The policy the buyer and seller sign the AF release under: seller within the fee
    /// allowance of the rest, marketplace exactly 125_000.
    fn fee_pol(exact_zat: u64, memo: Option<&str>) -> Result<Policy> {
        policy_with(
            TESTNET_SELLER,
            4_855_000,
            Some(4_875_000),
            memo,
            &[format!("{MARKETPLACE}:{exact_zat}")],
            None,
        )
    }

    #[test]
    fn two_output_fee_payout_passes_every_check() {
        let c = check_pczt(FEE_RELEASE, &fee_pol(125_000, Some(FEE_MEMO)).unwrap()).unwrap();
        assert_eq!((c.fee, c.actions), (15_000, 3));
        assert_eq!(c.sighash, FEE_SIGHASH);
        assert!(c.alphas.contains(&FEE_ALPHA.to_string()));
        let seller: Vec<_> = c.outputs.iter().filter(|o| o.to_expected).collect();
        let fee: Vec<_> = c.outputs.iter().filter(|o| o.exact_payment == Some(0)).collect();
        assert_eq!(seller.len(), 1);
        assert_eq!((seller[0].value, seller[0].memo.as_deref()), (4_860_000, Some(FEE_MEMO)));
        assert_eq!(fee.len(), 1);
        assert_eq!(fee[0].value, 125_000);
        // The fee output's ciphertext opened too: the marketplace's wallet sees its note.
        assert_eq!(fee[0].memo.as_deref(), Some("zescrow release AF-mwurzoyy marketplace fee"));
    }

    #[test]
    fn missing_fee_output_is_refused() {
        let err =
            check_pczt(FEE_MISSING, &fee_pol(125_000, None).unwrap()).unwrap_err().to_string();
        assert!(
            err.contains("pays 0 zat to the marketplace fee address, expected exactly 125000"),
            "{err}"
        );
    }

    #[test]
    fn fee_output_with_another_amount_is_refused() {
        for want in [124_999, 125_001, 250_000] {
            let err = check_pczt(FEE_RELEASE, &fee_pol(want, Some(FEE_MEMO)).unwrap())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains(&format!(
                    "pays 125000 zat to the marketplace fee address, expected exactly {want}"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn fee_output_to_an_address_the_terms_do_not_name_is_refused() {
        // Policy naming the buyer as the fee address: the real fee output goes elsewhere.
        let p = policy_with(
            TESTNET_SELLER,
            4_855_000,
            Some(4_875_000),
            None,
            &[format!("{TESTNET_BUYER}:125000")],
            None,
        )
        .unwrap();
        let err = check_pczt(FEE_RELEASE, &p).unwrap_err().to_string();
        assert!(err.contains("pays 0 zat to the marketplace fee address"), "{err}");
        // Without any fee in the policy, the fee output is an output to another address.
        let p = policy_with(TESTNET_SELLER, 4_855_000, None, None, &[], None).unwrap();
        let err = check_pczt(FEE_RELEASE, &p).unwrap_err().to_string();
        assert!(err.contains("outputs to other addresses"), "{err}");
    }

    #[test]
    fn seller_output_above_its_maximum_is_refused() {
        let p = policy_with(
            TESTNET_SELLER,
            4_800_000,
            Some(4_859_999),
            None,
            &[format!("{MARKETPLACE}:125000")],
            None,
        )
        .unwrap();
        let err = check_pczt(FEE_RELEASE, &p).unwrap_err().to_string();
        assert!(err.contains("expected <= 4859999"), "{err}");
    }

    #[test]
    fn fee_policy_rejects_duplicate_or_malformed_payments() {
        assert!(policy_with(TESTNET_SELLER, 0, None, None, &[format!("{TESTNET_SELLER}:1")], None)
            .is_err());
        assert!(policy_with(
            TESTNET_SELLER,
            0,
            None,
            None,
            &[format!("{MARKETPLACE}:1"), format!("{MARKETPLACE}:2")],
            None,
        )
        .is_err());
        assert!(
            policy_with(TESTNET_SELLER, 0, None, None, &[MARKETPLACE.to_string()], None).is_err()
        );
        assert!(policy_with(TESTNET_SELLER, 0, None, None, &[format!("{MARKETPLACE}:0")], None)
            .is_err());
        assert!(policy_with(TESTNET_SELLER, 10, Some(9), None, &[], None).is_err());
    }

    #[test]
    fn sign_pczt_signs_the_fee_payout_and_refuses_without_the_fee() {
        let r = round(&hex::decode(FEE_SIGHASH).unwrap());
        let (id, kp) = r.keys.iter().next().unwrap();
        let pol = fee_pol(125_000, Some(FEE_MEMO)).unwrap();
        let (c, _) = sign_pczt(FEE_RELEASE, &pol, &r.pkg, &r.nonces[id], kp, FEE_ALPHA).unwrap();
        assert_eq!(c.sighash, FEE_SIGHASH);
        let err = sign_pczt(
            FEE_MISSING,
            &fee_pol(125_000, None).unwrap(),
            &r.pkg,
            &r.nonces[id],
            kp,
            FEE_ALPHA,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("marketplace fee address"), "{err}");
    }

    // ---- staged payouts: change only to the escrow group's own internal address ----

    /// A fresh Orchard key pair standing in for an escrow group: its FVK and UFVK (testnet).
    fn group_key(seed: u8) -> (orchard::keys::FullViewingKey, String) {
        use zcash_address::unified::{Encoding, Fvk, Ufvk};
        let sk = (0u8..=255)
            .find_map(|i| -> Option<orchard::keys::SpendingKey> {
                Option::from(orchard::keys::SpendingKey::from_bytes([seed ^ i; 32]))
            })
            .unwrap();
        let fvk = orchard::keys::FullViewingKey::from(&sk);
        let ufvk = Ufvk::try_from_items(vec![Fvk::Orchard(fvk.to_bytes())])
            .unwrap()
            .encode(&zcash_protocol::consensus::NetworkType::Test);
        (fvk, ufvk)
    }

    fn ua_of(addr: &orchard::Address) -> String {
        use zcash_address::unified::{Address, Encoding, Receiver};
        Address::try_from_items(vec![Receiver::Orchard(addr.to_raw_address_bytes())])
            .unwrap()
            .encode(&zcash_protocol::consensus::NetworkType::Test)
    }

    #[test]
    fn change_is_recognised_only_at_the_groups_internal_scope() {
        use orchard::keys::Scope;
        let (fvk, ufvk) = group_key(1);
        let (other, _) = group_key(2);
        let c = ChangePolicy::from_ufvk(&ufvk, ChangeAmount::Exact(1)).unwrap();
        for j in [0u32, 1, 7] {
            assert!(c.is_change(&fvk.address_at(j, Scope::Internal)), "internal {j}");
            // The group's own external address is not change: a stage may not "pay" the escrow.
            assert!(!c.is_change(&fvk.address_at(j, Scope::External)), "external {j}");
            assert!(c.is_group(&fvk.address_at(j, Scope::External)));
            // Another key's change address is not this group's change.
            assert!(!c.is_change(&other.address_at(j, Scope::Internal)), "other {j}");
            assert!(!c.is_group(&other.address_at(j, Scope::External)));
        }
    }

    #[test]
    fn change_ufvk_must_be_the_signing_groups_key() {
        let (fvk, ufvk) = group_key(3);
        let c = ChangePolicy::from_ufvk(&ufvk, ChangeAmount::Min(0)).unwrap();
        c.check_group_ak(&fvk.to_bytes()[..32]).unwrap();
        let err = c.check_group_ak(&[0x11; 32]).unwrap_err().to_string();
        assert!(err.contains("not this FROST group's key"), "{err}");
        assert!(ChangePolicy::from_ufvk("not-a-ufvk", ChangeAmount::Min(0)).is_err());
    }

    #[test]
    fn sign_pczt_refuses_a_change_key_of_another_group() {
        // The FROST round's group key is not the change UFVK's ak: refused before any PCZT check.
        let r = round(&hex::decode(FEE_SIGHASH).unwrap());
        let (id, kp) = r.keys.iter().next().unwrap();
        let (_, ufvk) = group_key(4);
        let mut pol = fee_pol(125_000, Some(FEE_MEMO)).unwrap();
        pol.change = Some(ChangePolicy::from_ufvk(&ufvk, ChangeAmount::Exact(0)).unwrap());
        let err = sign_pczt(FEE_RELEASE, &pol, &r.pkg, &r.nonces[id], kp, FEE_ALPHA)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not this FROST group's key"), "{err}");
    }

    #[test]
    fn change_policy_flags_and_payments_to_the_group_are_refused() {
        use orchard::keys::Scope;
        let (fvk, ufvk) = group_key(5);
        assert!(change_policy(Some(&ufvk), None, None).is_err());
        assert!(change_policy(Some(&ufvk), Some(1), Some(1)).is_err());
        assert!(change_policy(None, None, None).unwrap().is_none());
        // A payment (not change) to either of the group's own addresses is refused up front.
        for scope in [Scope::External, Scope::Internal] {
            let own = ua_of(&fvk.address_at(0u32, scope));
            let c = change_policy(Some(&ufvk), Some(0), None).unwrap();
            let err = policy_with(&own, 1, None, None, &[], c).err().unwrap().to_string();
            assert!(err.contains("escrow group's own address"), "{err}");
            let c = change_policy(Some(&ufvk), Some(0), None).unwrap();
            let err = policy_with(TESTNET_SELLER, 1, None, None, &[format!("{own}:5")], c)
                .err()
                .unwrap()
                .to_string();
            assert!(err.contains("escrow group's own address"), "{err}");
        }
    }

    #[test]
    fn change_amount_is_enforced_and_other_outputs_are_not_change() {
        // The AF payout has no change: the change policy holds with exactly 0 and fails a minimum.
        let (_, ufvk) = group_key(6);
        let with = |amount| {
            let mut p = fee_pol(125_000, Some(FEE_MEMO)).unwrap();
            p.change = Some(ChangePolicy::from_ufvk(&ufvk, amount).unwrap());
            p
        };
        let c = check_pczt(FEE_RELEASE, &with(ChangeAmount::Exact(0))).unwrap();
        assert!(c.outputs.iter().all(|o| !o.to_group));
        let err = check_pczt(FEE_RELEASE, &with(ChangeAmount::Min(1))).unwrap_err().to_string();
        assert!(err.contains("sends 0 zat of change to the escrow group, expected >= 1"), "{err}");
        let err = check_pczt(FEE_RELEASE, &with(ChangeAmount::Exact(10))).unwrap_err().to_string();
        assert!(err.contains("expected exactly 10"), "{err}");
        // A change policy does not make an unnamed recipient acceptable: the marketplace output
        // is not the group's change, so without its exact payment it is refused.
        let mut p = policy_with(TESTNET_SELLER, 4_855_000, None, None, &[], None).unwrap();
        p.change = Some(ChangePolicy::from_ufvk(&ufvk, ChangeAmount::Min(0)).unwrap());
        let err = check_pczt(FEE_RELEASE, &p).unwrap_err().to_string();
        assert!(err.contains("outputs to other addresses"), "{err}");
    }

    // ---- a real staged payout from public testnet (path M, stage 1) ----

    /// Stage 1 of testnet deal M-mwutpicz: seller 4_318_181, reserve 431_819 (surplus), change
    /// 280_000 back to the escrow's internal address, ZIP 317 fee 15_000 (3 actions).
    const STAGE: &[u8] = include_bytes!("../tests/fixtures/testnet-stage-change.proven.pczt");
    /// The same stage built with the remainder (275_000) paid to the marketplace's fee address
    /// instead of back to the escrow (one more output, so 20_000 fee).
    const STAGE_DIVERTED: &[u8] =
        include_bytes!("../tests/fixtures/testnet-stage-diverted.proven.pczt");
    const STAGE_UFVK: &str = "uviewtest10hzn9jvakhmy9g9cj20hk70nh9ag6c979qygzfz4szkw9t646s5r8xqztph20ktsyde65ryvmepeattend5e60r9g25xaezp4qt49dtsx97wzxnetnwvja2dfdppcs9mfwydjjgknng8axhmexcaufnewcs0pal42dq8768vq8ds2akn7qdceks0lm8sx";
    const STAGE_AK: &str = "ad137afd46427f569102c6345611e25398e6a8d44e92f256fb43ec36e7cde22f";
    const STAGE_RESERVE: &str = "utest103cv9dfmfqhkv8ptjlwmmyh84prafu3ktam8uva43sqckszt8jmdcafctrlx634sxaa2ucc5790t7q997juc2zje3ynxv6p7hqwvurq7";
    const STAGE_MEMO: &str = "zescrow stage c468cd78052dd02a5ca26f3d4a2c407d";
    const STAGE_SIGHASH: &str = "93f17ae3d01b83c6caf3de595f132d2b487e4b0189f68030784e18cb537762c2";

    fn stage_pol(ufvk: Option<&str>, amount: ChangeAmount) -> Policy {
        let change = ufvk.map(|u| ChangePolicy::from_ufvk(u, amount).unwrap());
        policy_with(
            TESTNET_SELLER,
            4_318_181,
            Some(4_318_181),
            Some(STAGE_MEMO),
            &[format!("{STAGE_RESERVE}:431819")],
            change,
        )
        .unwrap()
    }

    #[test]
    fn staged_payout_with_change_to_the_group_passes_every_check() {
        let c =
            check_pczt(STAGE, &stage_pol(Some(STAGE_UFVK), ChangeAmount::Exact(280_000))).unwrap();
        assert_eq!((c.fee, c.actions), (15_000, 3));
        assert_eq!(c.sighash, STAGE_SIGHASH);
        let change: Vec<_> = c.outputs.iter().filter(|o| o.to_group).collect();
        assert_eq!(change.len(), 1);
        assert_eq!(change[0].value, 280_000);
        // The change ciphertext opened too: the escrow's own wallet sees its change note.
        assert!(change[0].memo.is_some());
        let ufvk = ChangePolicy::from_ufvk(STAGE_UFVK, ChangeAmount::Min(0)).unwrap();
        ufvk.check_group_ak(&hex::decode(STAGE_AK).unwrap()).unwrap();
        check_pczt(STAGE, &stage_pol(Some(STAGE_UFVK), ChangeAmount::Min(280_000))).unwrap();
    }

    #[test]
    fn only_real_spends_alphas_are_listed() {
        // The stage fixture has 3 actions: one real spend of the escrow note and two dummy spends,
        // each with its own alpha. Only the real spend needs a FROST signature.
        let c =
            check_pczt(STAGE, &stage_pol(Some(STAGE_UFVK), ChangeAmount::Exact(280_000))).unwrap();
        assert_eq!(c.actions, 3);
        assert_eq!(c.alphas.len(), 1);
        assert!(c.expiry_height > 0);
    }

    #[test]
    fn staged_payout_change_amount_must_match() {
        for amount in
            [ChangeAmount::Exact(279_999), ChangeAmount::Exact(280_001), ChangeAmount::Min(280_001)]
        {
            let err =
                check_pczt(STAGE, &stage_pol(Some(STAGE_UFVK), amount)).unwrap_err().to_string();
            assert!(err.contains("sends 280000 zat of change to the escrow group"), "{err}");
        }
    }

    #[test]
    fn change_anywhere_but_the_signing_groups_internal_address_is_refused() {
        // No change policy: the escrow's own change output is an output to another address.
        let err = check_pczt(STAGE, &stage_pol(None, ChangeAmount::Exact(0))).unwrap_err();
        assert!(err.to_string().contains("outputs to other addresses"), "{err}");
        // Another group's UFVK: the same output is not its change.
        let (_, other) = group_key(7);
        let err =
            check_pczt(STAGE, &stage_pol(Some(&other), ChangeAmount::Exact(280_000))).unwrap_err();
        assert!(err.to_string().contains("outputs to other addresses"), "{err}");
        // The remainder paid to the marketplace instead of back to the escrow.
        let err =
            check_pczt(STAGE_DIVERTED, &stage_pol(Some(STAGE_UFVK), ChangeAmount::Exact(280_000)))
                .unwrap_err();
        assert!(err.to_string().contains("outputs to other addresses"), "{err}");
        // Even with the right UFVK, a signer whose FROST group is another one refuses.
        let r = round(&hex::decode(STAGE_SIGHASH).unwrap());
        let (id, kp) = r.keys.iter().next().unwrap();
        let alpha = check_pczt(STAGE, &stage_pol(Some(STAGE_UFVK), ChangeAmount::Exact(280_000)))
            .unwrap()
            .alphas[0]
            .clone();
        let err = sign_pczt(
            STAGE,
            &stage_pol(Some(STAGE_UFVK), ChangeAmount::Exact(280_000)),
            &r.pkg,
            &r.nonces[id],
            kp,
            &alpha,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not this FROST group's key"), "{err}");
    }

    // ---- DKG over files, round-2 packages encrypted to each party ----

    fn ek(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }
    fn expect_all() -> BTreeMap<String, String> {
        [("operator", 1u8), ("policy", 2), ("arbiter", 3)]
            .iter()
            .map(|(n, k)| (n.to_string(), hex::encode(ek(*k).verifying_key().to_bytes())))
            .collect()
    }
    fn key_of(n: &str) -> ed25519_dalek::SigningKey {
        ek(match n {
            "operator" => 1,
            "policy" => 2,
            _ => 3,
        })
    }

    fn dkg_all(order: &str) -> Vec<(PartyKey, Group, String)> {
        let names: Vec<String> =
            ["operator", "policy", "arbiter"].iter().map(|s| s.to_string()).collect();
        let mut states = Vec::new();
        let mut r1s = Vec::new();
        for n in &names {
            let (st, r1) = dkg_start(order, n, names.clone(), &key_of(n)).unwrap();
            states.push(st);
            r1s.push(r1);
        }
        let mut r2s = Vec::new();
        for st in states.iter_mut() {
            let others = r1s.iter().filter(|r| r.party != st.party).cloned().collect();
            r2s.extend(dkg_round2(st, others, &expect_all()).unwrap());
        }
        states
            .iter()
            .map(|st| {
                let mine = r2s
                    .iter()
                    .filter(|m| m.to == st.party)
                    .map(|m| serde_json::from_str(&serde_json::to_string(m).unwrap()).unwrap())
                    .collect();
                let (k, g) = dkg_finish(st, mine).unwrap();
                (k, g, dkg_transcript(st).unwrap())
            })
            .collect()
    }

    #[test]
    fn dkg_gives_every_party_the_same_group_and_any_two_shares_sign() {
        let out = dkg_all("OP-dkg-test");
        let ak = |g: &Group| g.public_key_package.verifying_key().serialize().unwrap();
        assert!(out.iter().all(|(_, g, t)| ak(g) == ak(&out[0].1) && *t == out[0].2));
        // Every party's group.json binds the same event keys, from the verified round-1 files.
        assert!(out.iter().all(|(_, g, _)| g.event_keys == Some(expect_all())));
        assert_eq!(
            out.iter().map(|(k, _, _)| k.party.as_str()).collect::<Vec<_>>(),
            ["operator", "policy", "arbiter"]
        );
        // Any two shares make a signature that verifies under the rerandomized group key.
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let msg = [0x42u8; 32];
            let mut rng = thread_rng();
            let mut nonces = BTreeMap::new();
            let mut comms = BTreeMap::new();
            for &i in &pair {
                let (n, c) = rp::round1::commit(out[i].0.key_package.signing_share(), &mut rng);
                nonces.insert(i, n);
                comms.insert(out[i].0.identifier, c);
            }
            let pkg = rp::SigningPackage::new(comms, &msg);
            let g = &out[0].1;
            let params =
                rp::RandomizedParams::new(g.public_key_package.verifying_key(), &pkg, &mut rng)
                    .unwrap();
            let mut shares = BTreeMap::new();
            for &i in &pair {
                let s = sign_share(
                    &pkg,
                    &nonces[&i],
                    &out[i].0.key_package,
                    *params.randomizer(),
                    &msg,
                )
                .unwrap();
                shares.insert(out[i].0.identifier, s);
            }
            let sig = rp::aggregate(&pkg, &shares, &g.public_key_package, &params).unwrap();
            params.randomized_verifying_key().verify(&msg, &sig).unwrap();
        }
    }

    #[test]
    fn dkg_refuses_files_for_another_order_or_a_tampered_share() {
        let names: Vec<String> =
            ["operator", "policy", "arbiter"].iter().map(|s| s.to_string()).collect();
        let (mut a, _) = dkg_start("OP-1", "operator", names.clone(), &key_of("operator")).unwrap();
        let (_, b1) = dkg_start("OP-2", "policy", names.clone(), &key_of("policy")).unwrap();
        let (_, c1) = dkg_start("OP-1", "arbiter", names.clone(), &key_of("arbiter")).unwrap();
        let err = dkg_round2(&mut a, vec![b1, c1], &expect_all()).err().unwrap();
        assert!(err.to_string().contains("not OP-1"), "{err}");

        // A round-2 file re-encrypted by someone else (valid age, wrong share) fails the VSS check.
        let (mut a, a1) =
            dkg_start("OP-3", "operator", names.clone(), &key_of("operator")).unwrap();
        let (mut b, b1) = dkg_start("OP-3", "policy", names.clone(), &key_of("policy")).unwrap();
        let (mut c, c1) = dkg_start("OP-3", "arbiter", names.clone(), &key_of("arbiter")).unwrap();
        let _ = dkg_round2(&mut a, vec![b1.clone(), c1.clone()], &expect_all()).unwrap();
        let from_b = dkg_round2(&mut b, vec![a1.clone(), c1.clone()], &expect_all()).unwrap();
        let from_c = dkg_round2(&mut c, vec![a1.clone(), b1.clone()], &expect_all()).unwrap();
        let to_a = |v: &Vec<DkgRound2>| {
            v.iter()
                .find(|m| m.to == "operator")
                .map(|m| DkgRound2 {
                    schema: m.schema.clone(),
                    order: m.order.clone(),
                    from: m.from.clone(),
                    to: m.to.clone(),
                    ciphertext: m.ciphertext.clone(),
                })
                .unwrap()
        };
        let mut forged = to_a(&from_c);
        forged.from = "policy".into(); // c's share presented as b's
        let err = dkg_finish(&a, vec![forged, to_a(&from_c)]).err().unwrap();
        assert!(
            err.to_string().contains("two round-2 files") || err.to_string().contains("DKG failed"),
            "{err}"
        );
        let mut wrong = to_a(&from_b);
        wrong.from = "arbiter".into();
        let mut right_c = to_a(&from_c);
        right_c.from = "policy".into();
        let err = dkg_finish(&a, vec![wrong, right_c]).err().unwrap();
        assert!(err.to_string().contains("DKG failed: the share from"), "{err}");
        // A round-2 file for someone else does not open.
        let for_c = from_b.iter().find(|m| m.to == "arbiter").unwrap();
        let mut redirected = DkgRound2 {
            schema: for_c.schema.clone(),
            order: for_c.order.clone(),
            from: "policy".into(),
            to: "operator".into(),
            ciphertext: for_c.ciphertext.clone(),
        };
        redirected.to = "operator".into();
        let err = dkg_finish(&a, vec![redirected, to_a(&from_c)]).err().unwrap();
        assert!(err.to_string().contains("cannot open"), "{err}");
    }

    #[test]
    fn dkg_round1_files_must_be_signed_by_the_expected_event_key() {
        let names: Vec<String> =
            ["operator", "policy", "arbiter"].iter().map(|s| s.to_string()).collect();
        let (mut a, _) =
            dkg_start("OP-sig", "operator", names.clone(), &key_of("operator")).unwrap();
        let (_, b1) = dkg_start("OP-sig", "policy", names.clone(), &key_of("policy")).unwrap();
        // Someone else's key signs the arbiter's round-1 file.
        let (_, c1) = dkg_start("OP-sig", "arbiter", names.clone(), &ek(9)).unwrap();
        let err = dkg_round2(&mut a, vec![b1.clone(), c1], &expect_all()).err().unwrap();
        assert!(err.to_string().contains("not the key you expect"), "{err}");
        // A changed file no longer verifies.
        let (mut a, _) =
            dkg_start("OP-sig", "operator", names.clone(), &key_of("operator")).unwrap();
        let (_, mut c1) =
            dkg_start("OP-sig", "arbiter", names.clone(), &key_of("arbiter")).unwrap();
        c1.recipient = b1.recipient.clone();
        let err = dkg_round2(&mut a, vec![b1, c1], &expect_all()).err().unwrap();
        assert!(err.to_string().contains("does not verify"), "{err}");
    }

    #[test]
    fn network_flag_refuses_addresses_of_another_network() {
        let to = "utest197jhccyr9h55qx8603krk2ju9zvgnjstuj2uy0x9fsrm9jntdmxrdccl9syffa93d9csf7wew6czml70mryudvetjttza7vuusqckzuz";
        check_network(Some("test"), to, &[], None).unwrap();
        let err = check_network(Some("main"), to, &[], None).unwrap_err();
        assert!(err.to_string().contains("not main"), "{err}");
        let err = check_network(Some("main"), to, &[format!("{to}:5")], None).unwrap_err();
        assert!(err.to_string().contains("not main"), "{err}");
    }

    #[test]
    fn escrow_check_binds_address_and_ufvk_to_the_group_key() {
        const UFVK: &str = "uviewtest10hzn9jvakhmy9g9cj20hk70nh9ag6c979qygzfz4szkw9t646s5r8xqztph20ktsyde65ryvmepeattend5e60r9g25xaezp4qt49dtsx97wzxnetnwvja2dfdppcs9mfwydjjgknng8axhmexcaufnewcs0pal42dq8768vq8ds2akn7qdceks0lm8sx";
        const AK: &str = "ad137afd46427f569102c6345611e25398e6a8d44e92f256fb43ec36e7cde22f";
        const ESCROW: &str = "utest10p9pflqy4kz3h5j0xkyh0pw7lems6anqdyurl98gqwydjsf9kxe8lkuel44fc7kmaaht2x4mqtpda3486gypk6vdl45r7uz8xgaqdgx8";
        const OTHER: &str = "utest103cv9dfmfqhkv8ptjlwmmyh84prafu3ktam8uva43sqckszt8jmdcafctrlx634sxaa2ucc5790t7q997juc2zje3ynxv6p7hqwvurq7";
        escrow_check(&hex::decode(AK).unwrap(), UFVK, ESCROW, "test").unwrap();
        let err = escrow_check(&hex::decode(AK).unwrap(), UFVK, OTHER, "test").unwrap_err();
        assert!(err.to_string().contains("not an address of this UFVK"), "{err}");
        let err = escrow_check(&hex::decode(AK).unwrap(), UFVK, ESCROW, "main").unwrap_err();
        assert!(err.to_string().contains("not main"), "{err}");
        // An address with an extra receiver (here: the same Orchard receiver plus a transparent one) is refused.
        {
            use zcash_address::unified::{Address, Container, Encoding, Receiver};
            use zcash_protocol::consensus::NetworkType;
            let (_, ua) = Address::decode(ESCROW).unwrap();
            let mut rs = ua.items();
            rs.push(Receiver::P2pkh([1u8; 20]));
            let two = Address::try_from_items(rs).unwrap().encode(&NetworkType::Test);
            let err = escrow_check(&hex::decode(AK).unwrap(), UFVK, &two, "test").unwrap_err();
            assert!(err.to_string().contains("exactly one receiver"), "{err}");
        }
        let err = escrow_check(&[7u8; 32], UFVK, ESCROW, "test").unwrap_err();
        assert!(err.to_string().contains("not this FROST group's key"), "{err}");
    }
}
