//! SPEC v0.18 §34 (feature `composite`): signature_composite / signer_composite, RFC 10073 id-MLDSA65-ECDSA-P384-SHA512
//! over the UTF-8 bytes of self_hash with the empty application context. Verify is RFC 10073 §3.3: M' = Prefix || Label ||
//! len(ctx) || ctx || SHA512(M); ML-DSA-65 over M' with the Label as context, ECDSA P-384 with SHA-384 over M', valid only
//! together. The reasons are signer.py's.
use crate::json::Json;
use ml_dsa::{MlDsa65, Signature as PqSignature, VerifyingKey as PqKey};
use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

const LABEL: &[u8] = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512";
const PQ_PK: usize = 1952;
const PQ_SIG: usize = 3309;
const PK: usize = PQ_PK + 97;
const SIG_MAX: usize = PQ_SIG + 104;

#[derive(Debug, PartialEq)]
pub struct CompositeResult {
    pub status: &'static str,
    pub verified: usize,
    pub failures: Vec<String>,
    pub signers: BTreeSet<String>,
}

/// Standard base64 with padding (RFC 4648 §4), the canonical encoding only.
fn b64_strict(s: &str) -> Option<Vec<u8>> {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let body = s.strip_suffix("==").or_else(|| s.strip_suffix('=')).unwrap_or(s);
    if s.len() % 4 != 0 {
        return None;
    }
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() / 4 * 3), 0u32, 0u32);
    for c in body.bytes() {
        acc = (acc << 6 | ABC.iter().position(|a| *a == c)? as u32) & 0xFFFF;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (acc & ((1 << bits) - 1) == 0).then_some(out) // leftover bits that are not zero: another encoding of the same bytes
}

/// A pinned key: strict base64 of 2049 bytes.
pub fn is_composite_key(s: &str) -> bool {
    b64_strict(s).is_some_and(|b| b.len() == PK)
}

/// An Ecdsa-Sig-Value in DER (RFC 3279 §2.2.3), nothing after it, no negative number; at most 104 bytes, so every length
/// is one byte. A zero r or s is DER: ECDSA refuses it.
fn is_der_ecdsa(b: &[u8]) -> bool {
    if b.len() < 8 || b[0] != 0x30 || b[1] as usize != b.len() - 2 {
        return false;
    }
    let mut rest = &b[2..];
    for _ in 0..2 {
        let [0x02, n, int @ ..] = rest else { return false };
        let n = *n as usize;
        if n == 0 || n > int.len() || int[0] & 0x80 != 0 || (n > 1 && int[0] == 0 && int[1] & 0x80 == 0) {
            return false;
        }
        rest = &int[n..];
    }
    rest.is_empty()
}

/// Ok(None): absent and not asked for; Ok(Some(signer)): valid; Err: the reason.
fn check<'a>(e: &'a BTreeMap<String, Json>, pin: Option<&str>, required: bool) -> Result<Option<&'a str>, &'static str> {
    let (sig, pk) = match (e.get("signature_composite"), e.get("signer_composite")) {
        (None, None) if required => return Err("composite_missing"),
        (None, None) => return Ok(None),
        (Some(Json::Str(s)), Some(Json::Str(p))) => (s, p),
        _ => return Err("composite_partial"),
    };
    if pin.is_some_and(|p| p != pk) {
        return Err("composite_signer_mismatch");
    }
    let (Some(raw_pk), Some(raw_sig)) = (b64_strict(pk), b64_strict(sig)) else {
        return Err("malformed_composite_field");
    };
    if raw_pk.len() != PK || raw_sig.len() <= PQ_SIG || raw_sig.len() > SIG_MAX {
        return Err("malformed_composite_field");
    }
    let (pq_pk, ec_pk) = raw_pk.split_at(PQ_PK);
    let (pq_sig, ec_sig) = raw_sig.split_at(PQ_SIG);
    if matches!(e.get("signer_pq"), Some(Json::Str(s)) if b64_strict(s).as_deref() == Some(pq_pk)) {
        return Err("composite_key_reuse");
    }
    const MALFORMED: &str = "bad_composite_signature:MALFORMED_KEY_OR_SIGNATURE";
    const PQ_BAD: &str = "bad_composite_signature:MLDSA_SIGNATURE_INVALID";
    const EC_BAD: &str = "bad_composite_signature:TRADITIONAL_SIGNATURE_INVALID";
    if !is_der_ecdsa(ec_sig) {
        return Err(MALFORMED);
    }
    let ec = VerifyingKey::from_sec1_bytes(ec_pk).map_err(|_| MALFORMED)?;
    let pq = PqKey::<MlDsa65>::decode(&pq_pk.try_into().map_err(|_| MALFORMED)?);
    let Some(Json::Str(self_hash)) = e.get("self_hash") else { return Err(PQ_BAD) };
    let mut mp = b"CompositeAlgorithmSignatures2025".to_vec();
    mp.extend_from_slice(LABEL);
    mp.push(0);
    mp.extend_from_slice(&Sha512::digest(self_hash.as_bytes()));
    let s = PqSignature::<MlDsa65>::try_from(pq_sig).map_err(|_| PQ_BAD)?;
    if !pq.verify_with_context(&mp, LABEL, &s) {
        return Err(PQ_BAD);
    }
    let s = Signature::from_der(ec_sig).map_err(|_| EC_BAD)?; // DER already: r or s is zero or not below the order
    ec.verify(&mp, &s).map_err(|_| EC_BAD)?;
    Ok(Some(pk))
}

/// The layer on every entry (SPEC §34 rule 2), required when pinned or carried by any entry.
pub fn verify_composite(entries: &[BTreeMap<String, Json>], pin: Option<&str>) -> CompositeResult {
    let present = entries.iter().any(|e| e.contains_key("signature_composite") || e.contains_key("signer_composite"));
    let mut r = CompositeResult { status: "absent", verified: 0, failures: Vec::new(), signers: BTreeSet::new() };
    for (i, e) in entries.iter().enumerate() {
        match check(e, pin, present || pin.is_some()) {
            Ok(None) => {}
            Ok(Some(pk)) => {
                r.verified += 1;
                r.signers.insert(pk.to_string());
            }
            Err(why) => r.failures.push(format!("idx {i}: {why}")),
        }
    }
    r.status = match (r.failures.is_empty(), present, pin) {
        (false, ..) => "invalid",
        (true, _, Some(_)) => "pinned",
        (true, true, None) => "unpinned",
        (true, false, None) => "absent",
    };
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_canonical() {
        assert_eq!(b64_strict("AAH/").unwrap(), [0, 1, 255]);
        assert_eq!(b64_strict("/w==").unwrap(), [255]);
        assert_eq!(b64_strict("//8=").unwrap(), [255, 255]);
        for bad in ["/x==", "//9=", "/w=", "/w", "AAH_", "AA=A", "A===", "====", " AAH", "AAH/\n"] {
            assert!(b64_strict(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn der_is_strict() {
        let ok = |h: &[u8]| is_der_ecdsa(h);
        assert!(ok(&[0x30, 6, 2, 1, 1, 2, 1, 1]) && ok(&[0x30, 6, 2, 1, 0, 2, 1, 0]) && ok(&[0x30, 7, 2, 2, 0, 0x80, 2, 1, 1]));
        for bad in [&[][..], &[0x30, 0], &[0x30, 6, 2, 1, 1, 2, 1, 0x81], &[0x30, 7, 2, 2, 0, 1, 2, 1, 1], &[0x30, 6, 2, 1, 1, 2, 1, 1, 0],
                    &[0x30, 8, 2, 1, 1, 2, 1, 1, 5, 0], &[0x30, 0x81, 6, 2, 1, 1, 2, 1, 1], &[0x30, 6, 2, 0, 2, 2, 0, 1], &[0x30, 6, 2, 1, 1, 2, 2, 1]] {
            assert!(!ok(bad), "{bad:?}");
        }
    }
}
