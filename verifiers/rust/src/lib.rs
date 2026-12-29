//! CryptoValid hash-chain verifier — independent, zero-dependency Rust implementation.
//! Verdict/fields identical to the Python reference and the JS/Swift verifiers on the
//! shared normative vectors. Air-gapped: SHA-256 and SHA3-256 are pure Rust in-crate. The feature
//! `composite` (built by ../rust-composite) adds the composite layer of SPEC §34 with the RustCrypto crates.
//!
//! Honest scope: proves integrity, prev_hash linkage and sequential idx. Ed25519
//! signature verification is intentionally OUT of this zero-dependency core (as in the
//! reference's stdlib verifier); verify signatures with the signer tool / a vetted
//! Ed25519 crate. This crate never proves the truth of the recorded facts.
#[cfg(feature = "composite")]
pub mod composite;
pub mod json;
pub mod keccak;
pub mod sha256;

use json::{canonical, Json, Parser};
use std::collections::BTreeMap;

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ATTEST: [&str; 8] = ["self_hash", "signature", "signer", "signature_pq", "signer_pq", "tsa_token", "signature_composite", "signer_composite"]; // the last two: SPEC v0.18 §34; // 0.12.0: ML-DSA-65 companion; 0.20.2: tsa_token (SPEC §3)
/// SPEC_EVIDENCE_FORMAT §2.1 (2026-10-10): the CLOSED entry schema (core + optional fields of §2), as verifier.py ENTRY_KEYS.
/// An entry with a top-level key outside it is a schema failure (its idx in `schema_failures_idx`) and the verdict is FAIL,
/// never a silent PASS (measured 2026-10-11 on this verifier: an extra top-level key with self_hash recomputed over it was
/// PASS with no trace). Keys inside `data` stay free (§4).
pub const ENTRY_KEYS: [&str; 12] = ["idx", "ts", "data", "prev_hash", "self_hash", "signature", "signer", "tsa_token", "signature_pq", "signer_pq",
    "signature_composite", "signer_composite"];

#[derive(Debug, PartialEq)]
pub struct VerifyResult {
    pub verdict: String,
    pub chain_integrity: bool,
    pub algorithm: String,
    pub entries: usize,
    pub hash_failures_idx: Vec<i64>,
    pub link_failures_idx: Vec<i64>,
    /// entries whose top level carries a key outside ENTRY_KEYS (SPEC §2.1)
    pub schema_failures_idx: Vec<i64>,
    /// lines that are not a JSON object; written in the receipt only when not zero (SPEC §17 rule 8)
    pub parse_errors: usize,
    /// positions of the entries whose `idx` is not that position (or not an integer); in the receipt when there is one
    pub idx_failures: Vec<usize>,
    /// 0.21.0 (SPEC v0.4 §5 step 5): entries carrying a signature field (signature, signer, signature_pq, signer_pq),
    /// which this verifier does not check; written in the receipt only when it is not zero
    pub signatures_not_checked: usize,
    /// SPEC v0.24 §37, over the entries (this verifier reads no tip): `not_checked` when one carries an ML-DSA layer it
    /// cannot check under a pinned key; None, and not in the receipt, when no entry carries a signature field
    pub pq_outcome: Option<&'static str>,
    /// SPEC §34: the composite layer, when an entry carries it or the caller pins its key
    #[cfg(feature = "composite")]
    pub composite: Option<composite::CompositeResult>,
}

/// SPEC v0.17 §2.1 (2026-12-06): the core fields of §2 in code-point order; an entry without one of them is a schema failure.
pub const CORE_KEYS: [&str; 5] = ["data", "idx", "prev_hash", "self_hash", "ts"];

/// The core fields the entry does not carry, in code-point order.
pub fn missing_fields(entry: &BTreeMap<String, Json>) -> Vec<&'static str> {
    CORE_KEYS.iter().copied().filter(|k| !entry.contains_key(*k)).collect()
}

/// SPEC v0.17 §2.1: the present core fields whose JSON type is not §2's (data an object, ts a string), code-point order.
pub fn bad_types(entry: &BTreeMap<String, Json>) -> Vec<&'static str> {
    let mut out = Vec::new();
    if matches!(entry.get("data"), Some(v) if !matches!(v, Json::Object(_))) {
        out.push("data");
    }
    if matches!(entry.get("ts"), Some(v) if !matches!(v, Json::Str(_))) {
        out.push("ts");
    }
    out
}

/// The entry's top-level keys outside ENTRY_KEYS, in code-point order (BTreeMap order = Python sorted()).
pub fn unknown_fields(entry: &BTreeMap<String, Json>) -> Vec<&str> {
    entry.keys().filter(|k| !ENTRY_KEYS.contains(&k.as_str())).map(|k| k.as_str()).collect()
}

fn canonical_payload(entry: &BTreeMap<String, Json>) -> Vec<u8> {
    let mut d = entry.clone();
    for k in ATTEST.iter() {
        d.remove(*k);
    }
    canonical(&Json::Object(d)).into_bytes()
}

fn hash_with(algo: &str, bytes: &[u8]) -> String {
    if algo == "sha3_256" {
        keccak::hex(bytes)
    } else {
        sha256::hex(bytes)
    }
}

fn get_str<'a>(e: &'a BTreeMap<String, Json>, k: &str) -> Option<&'a str> {
    match e.get(k) {
        Some(Json::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}
fn get_int(e: &BTreeMap<String, Json>, k: &str) -> Option<i64> {
    match e.get(k) {
        Some(Json::Int(n)) => Some(*n),
        _ => None,
    }
}

fn detect_algo(entries: &[BTreeMap<String, Json>]) -> Option<&'static str> {
    let e0 = entries.first()?;
    let sh = get_str(e0, "self_hash")?;
    let p = canonical_payload(e0);
    for a in ["sha256", "sha3_256"] {
        if hash_with(a, &p) == sh {
            return Some(if a == "sha256" { "sha256" } else { "sha3_256" });
        }
    }
    None
}

pub fn verify_ledger(text: &str, algo: Option<&str>) -> VerifyResult {
    verify_ledger_composite(text, algo, None)
}

/// `verify_ledger` with the key (base64 of 2049 bytes) the composite layer of every entry must verify with (SPEC §34).
/// Without the feature `composite` the layer is not verified: a pin is then a FAIL, never silence.
pub fn verify_ledger_composite(text: &str, algo: Option<&str>, composite_pin: Option<&str>) -> VerifyResult {
    let mut entries: Vec<BTreeMap<String, Json>> = Vec::new();
    let mut parse_errors = 0usize;
    for line in text.split('\n') {
        let t = line.trim_matches(|c| c == ' ' || c == '\t' || c == '\r'); // blank = ASCII space/tab/CR only (r5)
        if t.is_empty() {
            continue;
        }
        match Parser::parse(t) {
            Ok(Json::Object(o)) => entries.push(o),
            _ => parse_errors += 1,
        }
    }
    let use_algo = algo
        .map(|a| a.to_string())
        .unwrap_or_else(|| detect_algo(&entries).unwrap_or("sha256").to_string());

    let mut hash_failures = Vec::new();
    let mut link_failures = Vec::new();
    let mut schema_failures = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        // SPEC §2.1: closed entry schema — a key nobody defined is a failure, never silence
        // SPEC v0.17 §2.1 (2026-12-06): and every core field present (an entry without `ts` or `data` was PASS until then)
        if !unknown_fields(e).is_empty() || !missing_fields(e).is_empty() || !bad_types(e).is_empty() {
            schema_failures.push(get_int(e, "idx").unwrap_or(i as i64));
        }
    }
    for (i, e) in entries.iter().enumerate() {
        let idx = get_int(e, "idx").unwrap_or(i as i64);
        match get_str(e, "self_hash") {
            None => hash_failures.push(idx),
            Some(sh) => {
                if hash_with(&use_algo, &canonical_payload(e)) != sh {
                    hash_failures.push(idx);
                }
            }
        }
    }
    for (i, e) in entries.iter().enumerate() {
        let idx = get_int(e, "idx").unwrap_or(i as i64);
        let expected = if i > 0 {
            get_str(&entries[i - 1], "self_hash").unwrap_or("")
        } else {
            GENESIS
        };
        if get_str(e, "prev_hash") != Some(expected) {
            link_failures.push(idx);
        }
    }
    let idx_failures: Vec<usize> = (0..entries.len()).filter(|i| get_int(&entries[*i], "idx") != Some(*i as i64)).collect();
    // zero entries = nothing verified = FAIL (2026-09-11: all four verifiers said PASS on an empty file)
    let chain = hash_failures.is_empty() && link_failures.is_empty() && idx_failures.is_empty() && parse_errors == 0
        && schema_failures.is_empty() // SPEC §2.1
        && !entries.is_empty();

    let signatures_not_checked = entries
        .iter()
        .filter(|e| {
            let fields = ["signature", "signer", "signature_pq", "signer_pq", "signature_composite", "signer_composite"];
            fields[..if cfg!(feature = "composite") { 4 } else { 6 }]
                .iter()
                .any(|k| e.contains_key(*k))
        })
        .count();
    #[cfg(feature = "composite")]
    let composite = composite::verify_composite(&entries, composite_pin);
    #[cfg(feature = "composite")]
    let composite_ok = composite.failures.is_empty();
    #[cfg(not(feature = "composite"))]
    let composite_ok = composite_pin.is_none();
    let carries = |names: &[&str]| entries.iter().any(|e| names.iter().any(|k| e.contains_key(*k)));
    #[cfg(feature = "composite")]
    let composite_layer = match composite.status {
        "absent" => "none",
        _ if composite.failures.iter().any(|f| !f.ends_with("composite_unverifiable")) => "failed",
        "pinned" => "protected",
        _ => "not_checked",
    };
    #[cfg(not(feature = "composite"))]
    let composite_layer = if carries(&["signature_composite", "signer_composite"]) { "not_checked" } else { "none" };
    let pq_outcome = if composite_layer != "failed" && carries(&["signature_pq", "signer_pq"]) { "not_checked" } else { composite_layer };
    let signed = carries(&["signature", "signer", "signature_pq", "signer_pq", "signature_composite", "signer_composite"]);
    let pq_outcome = (signed || composite_pin.is_some()).then_some(pq_outcome);
    VerifyResult {
        verdict: if chain && composite_ok { "PASS" } else { "FAIL" }.into(),
        chain_integrity: chain,
        algorithm: use_algo,
        entries: entries.len(),
        hash_failures_idx: hash_failures,
        link_failures_idx: link_failures,
        schema_failures_idx: schema_failures,
        parse_errors,
        idx_failures,
        signatures_not_checked,
        pq_outcome,
        #[cfg(feature = "composite")]
        composite: (composite.status != "absent").then_some(composite),
    }
}

impl VerifyResult {
    /// Minimal JSON receipt (stable field order) for the CLI.
    pub fn to_json(&self) -> String {
        let idxs = |v: &Vec<i64>| {
            v.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let unread = if self.parse_errors > 0 { format!(",\"parse_errors\":{}", self.parse_errors) } else { String::new() }
            + &if self.idx_failures.is_empty() { String::new() } else { format!(",\"idx_failures\":{:?}", self.idx_failures) };
        let not_checked = if self.signatures_not_checked > 0 {
            format!(",\"signatures_not_checked\":{}", self.signatures_not_checked)
        } else {
            String::new()
        };
        let outcome = self.pq_outcome.map_or(String::new(), |o| format!("\"pq_outcome\":\"{o}\","));
        #[cfg(not(feature = "composite"))]
        let composite = "";
        // reasons and valid base64 only: nothing to escape
        #[cfg(feature = "composite")]
        let composite = self.composite.as_ref().map_or(String::new(), |c| {
            format!(
                "\"composite\":{{\"composite_failures\":{:?},\"composite_signers\":{:?},\"composite_status\":\"{}\",\"composite_verified\":{}}},",
                c.failures, c.signers.iter().collect::<Vec<_>>(), c.status, c.verified
            )
        });
        format!(
            "{{\"algorithm\":\"{}\",\"chain_integrity\":{},{}\"entries\":{},\"hash_failures_idx\":[{}],\"link_failures_idx\":[{}],{}\"schema_failures_idx\":[{}]{}{},\"verdict\":\"{}\"}}",
            self.algorithm, self.chain_integrity, composite, self.entries, idxs(&self.hash_failures_idx), idxs(&self.link_failures_idx), outcome, idxs(&self.schema_failures_idx), unread, not_checked, self.verdict
        )
    }
}
