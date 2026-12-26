# SPDX-License-Identifier: AGPL-3.0-or-later
"""
CryptoValid · ancoraggio ETEROGENEO — fault-independence VERA, non repliche same-chain.

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

Annichila la criticità W3 (adversarial review, 2026-08-19): N RPC di UNA chain sono repliche di una
sola fonte (~1.x testimoni) e NON proteggono da monocultura client / bug di protocollo / attacco alla
chain. La difesa reale è ancorare lo stesso digest su DOMINI DI GUASTO DISTINTI — sistemi di consenso/
fiducia indipendenti, dove la compromissione di uno NON tocca l'altro:

  · dominio "solana"   → consenso di una chain pubblica (verifica nativa, genesis-pin, N-of-M same-chain)
  · dominio "rfc3161"  → PKI di una TSA qualificata (eIDAS/QTSP, es. Izenpe) — fiducia ORTOGONALE alla chain
  · dominio "opentimestamps"/"bitcoin" → (estensione) un terzo dominio, ancora indipendente

Regola: si contano i DOMINI DISTINTI che attestano il digest; due attestazioni dello STESSO dominio contano
UNA (repliche, non testimoni). `min_domains>=2` rende l'indipendenza-di-guasto un requisito IMPONIBILE.

HONEST-SCOPE: prova che il digest è attestato da ≥N sistemi di fiducia INDIPENDENTI (un 51%/bug Solana non
tocca l'attestazione RFC3161, e viceversa). NON prova la veridicità del contenuto (resta W1, confine). I
verificatori di dominio sono iniettabili (`verifiers=`) per test ermetici. Stdlib only.
"""
import sys as _sys_0203
if __name__ == "__main__":   # 0.20.3: run as a command, never write the bytecode cache: CPython 3.9 and 3.11 write
    _sys_0203.dont_write_bytecode = True   # a .pyc with one raw write; cut by a file size limit, every later run died (13/10/2026)
    _L0210 = type(__loader__)   # 0.21.0: a .pyc already cut (CPython 3.9/3.11 installed one) is compiled from the source
    if _L0210.__name__ == "SourceFileLoader":   # instead of failing every later run (EOFError: marshal data too short)
        def _get_code_0210(self, fullname, _get_code=_L0210.get_code):
            try:
                return _get_code(self, fullname)
            except (EOFError, ValueError):
                path = self.get_filename(fullname)
                return self.source_to_code(self.get_data(path), path)
        _L0210.get_code = _get_code_0210
import json
import os
from collections import Counter
from typing import Callable, Dict, List, Optional, Tuple
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads


def _closed(att: Dict, members) -> None:
    """SPEC §17 rule 6: a misspelt `expected_signer` was dropped, and the anchor of anyone counted"""
    if set(att) - set(members) - {"domain"}:
        raise ValueError("a member outside " + ", ".join(members))


class NotEstablished(Exception):
    """SPEC §17 rule 7: the caller did not give the trust parameter the check needs"""


TRUST = {"solana": ("min_witnesses", "expected_signer", "rpcs"), "rfc3161": ("tsa_certs",)}   # the caller's, by domain


# SPEC §17 rule 7: how many attestations of one domain are checked. How many there are is the document's choice, and each
# is minutes of waiting (solana: 2 requests to every endpoint, 20 s each) or runs of openssl (rfc3161). The last ones of the
# document are checked: a renewal is appended, and the first anchors are the ones the endpoints no longer have. Attestations
# of one domain count once; an anchor renewed as cryptovalid_reanchor says (every 60 days) makes 6 in a year
MAX_PER_DOMAIN = 8
TIMEOUT = 20   # seconds for one answer of an endpoint, the default of verify_solana_anchor


def _threshold(v, whose: str) -> int:
    if type(v) is not int or v < 1:
        raise ValueError(f"min_witnesses of {whose}: an integer of at least 1")
    return v


def _check_trust(trust) -> Dict:
    trust = {} if trust is None else trust
    if not isinstance(trust, dict) or not all(isinstance(v, dict) and d in TRUST and set(v) <= set(TRUST[d])
                                              for d, v in trust.items()):
        raise ValueError(f"trust: an object with the members {TRUST}")
    if "min_witnesses" in trust.get("solana", {}):
        _threshold(trust["solana"]["min_witnesses"], "the caller")
    signer = trust.get("solana", {}).get("expected_signer", "x")
    if not isinstance(signer, str) or not signer:   # SPEC §17 rule 4: an empty pin is not "no pin"
        raise ValueError("trust: expected_signer is a string that is not empty")
    for d, name, types, what in (("solana", "rpcs", str, "strings"), ("rfc3161", "tsa_certs", (str, bytes, os.PathLike), "paths or bytes")):
        v = trust.get(d, {}).get(name, ["x"])   # a string in the place of the list was read one character at a time
        if not isinstance(v, (list, tuple)) or not v or not all(isinstance(x, types) and x for x in v):
            raise ValueError(f"trust: {name} is a list, not empty, of {what}, none empty")
    return trust


def _timeout(v) -> float:
    """seconds: the attestation can shorten the wait for an endpoint, never lengthen it (SPEC §17 rule 7)"""
    if type(v) not in (int, float) or not v > 0:   # NaN is not > 0
        raise ValueError("timeout of the attestation: a number of seconds above 0")
    return min(v, TIMEOUT)


def _verify_solana(att: Dict, digest_hex: str, trust: Dict) -> Tuple[bool, str]:
    _closed(att, ("signature", "rpcs", "timeout", "expected_signer", "min_witnesses"))
    from cryptovalid_solana import verify_solana_anchor, signer_to_check, DEFAULT_RPCS
    if "min_witnesses" not in trust:
        raise NotEstablished("the caller gave no min_witnesses")
    signer, note = signer_to_check(trust.get("expected_signer"), att.get("expected_signer"), "the attestation")
    notes = [note] if note else []
    if "rpcs" in att:
        notes.append("the endpoints named by the attestation were not used")
    r = verify_solana_anchor(att["signature"], digest_hex,
                             rpcs=trust.get("rpcs", DEFAULT_RPCS),
                             timeout=_timeout(att.get("timeout", TIMEOUT)),
                             expected_signer=signer,
                             min_witnesses=max(trust["min_witnesses"],
                                               _threshold(att.get("min_witnesses", 1), "the attestation")))
    return bool(r.get("ok")), "; ".join(notes)


def _octets(att: Dict, name: str) -> bytes:
    """bytes (library), or the one form SPEC §17 rule 7 gives them in JSON: what base64.b64encode writes"""
    import base64
    v = att[name]
    if isinstance(v, str):
        try:
            raw = base64.b64decode(v, validate=True)
        except ValueError:
            raw = b""
        if base64.b64encode(raw).decode() != v:
            raise ValueError(f"{name}: not strict base64")
        return raw
    if not isinstance(v, bytes):
        raise ValueError(f"{name}: neither bytes nor a base64 string")
    return v


def _verify_rfc3161(att: Dict, digest_hex: str, trust: Dict) -> Tuple[bool, str]:
    """SPEC §11 (v0.6): True only for a token `verified` against pinned certificates — `tsa_certs` of the caller (paths or
    bytes) when given, else the system CA bundle (/etc/ssl/certs/ca-certificates.crt; /etc/ssl/certs was the anchor `verify_with_openssl` used until 0.22.0). With
    `digest_data`, its hash under the token's algorithm must also be the digest. openssl that cannot be run here raises
    CheckNotRun, which the loop below lets through (exit 74), never a domain reported as failed."""
    import hashlib
    from cryptovalid_tsa import verify_token
    _closed(att, ("token_der", "tsa_certs", "digest_data"))
    token = _octets(att, "token_der")
    data = _octets(att, "digest_data") if "digest_data" in att else None
    digest = bytes.fromhex(digest_hex)
    bundle = "/etc/ssl/certs/ca-certificates.crt"
    pins = trust.get("tsa_certs") or ([bundle] if os.path.exists(bundle) else [])
    if not pins:
        raise NotEstablished("the caller gave no tsa_certs, and this machine has no CA bundle")
    note = "the certificates named by the attestation were not used" if "tsa_certs" in att else ""
    r = verify_token(token, digest, None, pins)
    if r["status"] != "verified":
        return False, note
    if data is not None:
        alg = r["tst_info"]["hash_algorithm"].replace("-", "_")
        return hashlib.new(alg, data).digest() == digest, note
    return True, note


# registro dei domini noti → verificatore nativo (attestazione, digest, trust del chiamante) → (ok, nota).
DOMAIN_VERIFIERS: Dict[str, Callable[[Dict, str, Dict], Tuple[bool, str]]] = {
    "solana": _verify_solana,
    "rfc3161": _verify_rfc3161,
}


def verify_heterogeneous_anchor(expected_sha3_hex: str, attestations: List[Dict],
                                min_domains: int = 2,
                                verifiers: Optional[Dict[str, Callable]] = None,
                                trust: Optional[Dict[str, Dict]] = None) -> Dict:
    """Verifica che `expected_sha3_hex` sia ancorato su ≥`min_domains` DOMINI DI GUASTO DISTINTI.
    Fail-closed. `attestations`: lista di dict, ognuno con 'domain' + i campi del dominio. Ritorna
    {ok, domains_verified, domains_required, distinct_domains, not_established, per_domain, honest_scope}.
    `trust` (SPEC §17 rule 7): what the caller trusts, {"solana": {"min_witnesses", "expected_signer"?, "rpcs"?},
    "rfc3161": {"tsa_certs"?}}; the attestation can only make it stricter. A verifier of the caller's own in
    `verifiers` is called as (attestation, digest) -> bool: `trust` does not reach it."""
    if type(min_domains) is not int or min_domains < 1:
        raise ValueError("min_domains: an integer of at least 1")
    if not isinstance(attestations, (list, tuple)):
        raise ValueError("attestations: a list of objects")
    trust = _check_trust(trust)
    vmap = verifiers or DOMAIN_VERIFIERS
    not_established = set()
    per_domain = []
    checked: Dict[str, int] = {}
    verified_domains = set()          # DOMINI distinti che hanno attestato (repliche stesso dominio = 1)
    seen_domains = set()
    total = Counter(a["domain"] for a in attestations if isinstance(a, dict) and isinstance(a.get("domain"), str))
    for att in attestations:
        dom = att.get("domain", "") if isinstance(att, dict) else None
        if not isinstance(dom, str):      # SPEC §17 rule 8: an entry of the report, never a traceback
            per_domain.append({"domain": None, "ok": False, "note": "not an object with a string domain"})
            continue
        seen_domains.add(dom)
        vfn = vmap.get(dom)
        if vfn is None:
            per_domain.append({"domain": dom, "ok": False, "note": "unknown domain"})
            continue
        native = vfn is DOMAIN_VERIFIERS.get(dom)
        checked[dom] = checked.get(dom, 0) + 1
        if native and total[dom] - checked[dom] >= MAX_PER_DOMAIN:     # the last ones are checked: a renewal is appended
            per_domain.append({"domain": dom, "ok": False,
                               "note": f"not checked: before the last {MAX_PER_DOMAIN} attestations of this domain, the ones that are checked"})
            continue
        try:
            if native:
                ok, note = vfn(att, expected_sha3_hex, trust.get(dom, {}))
            else:
                ok, note = bool(vfn(att, expected_sha3_hex)), ""
        except NotEstablished as e:
            not_established.add(dom)
            per_domain.append({"domain": dom, "ok": False, "note": f"not established: {e}"})
            continue
        except CheckNotRun:           # the check cannot be RUN here (0.20.3): exit 74, never a domain that failed
            raise
        except Exception as e:        # noqa: BLE001 — un dominio che erra non deve rompere gli altri
            per_domain.append({"domain": dom, "ok": False, "note": f"error: {str(e).splitlines()[0][:80]}"})
            continue
        per_domain.append({"domain": dom, "ok": ok, "note": note})
        if ok:
            verified_domains.add(dom)   # set → due 'solana' validi contano UNA volta
    not_established.update(d for d, n in checked.items() if n > MAX_PER_DOMAIN and d not in verified_domains
                           and vmap[d] is DOMAIN_VERIFIERS.get(d))
    distinct = len(verified_domains)
    ok = distinct >= min_domains
    return {
        "ok": ok,
        "digest": expected_sha3_hex,
        "domains_required": min_domains,
        "domains_verified": distinct,
        "verified_domains": sorted(verified_domains),
        "distinct_domains_attempted": len(seen_domains),
        "not_established": sorted(not_established),
        "per_domain": per_domain,
        "honest_scope": ("proves the attestation on >=N INDEPENDENT trust systems (an attack on one "
                         "domain does not reach another); replicas in the same domain count as ONE. It does NOT prove "
                         "that the content is true (boundary W1)."),
    }


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import CheckNotRun, Parser, emit, read_text_regular, receipt_cli
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import CheckNotRun, Parser, emit, read_text_regular, receipt_cli


@receipt_cli
def main(argv=None):
    import sys
    from cryptovalid_tsa import tsa_cert_arg
    p = Parser(prog="cryptovalid-heterogeneous",
                                description="Verify a HETEROGENEOUS anchor (at least N independent trust domains).")
    p.add_argument("digest_sha3_hex")
    p.add_argument("attestations_json", help="JSON file: list of attestations [{\"domain\": ...}, ...]; "
                   "token_der and digest_data of rfc3161 are strict base64")
    p.add_argument("--min-domains", type=int, default=2)
    p.add_argument("--min-witnesses", type=int, help="Solana endpoints that must agree; without it the solana domain is not "
                   "established (an attestation can only raise it)")
    p.add_argument("--signer", help="Solana: the public key that must have paid for the transaction")
    p.add_argument("--rpc", action="append", help="Solana: an endpoint to read, repeatable (default: those of cryptovalid_solana)")
    p.add_argument("--tsa-cert", action="append", metavar="PEM", type=tsa_cert_arg,
                   help="RFC 3161: a TSA certificate, or a CA above it, repeatable (default: the CA bundle of this machine)")
    a = p.parse_args(sys.argv[1:] if argv is None else argv)
    trust = {"solana": {k: v for k, v in (("min_witnesses", a.min_witnesses), ("expected_signer", a.signer), ("rpcs", a.rpc))
                        if v is not None}}
    if a.tsa_cert:
        trust["rfc3161"] = {"tsa_certs": a.tsa_cert}
    try:   # the caller's own error is exit 2, before the file is read
        verify_heterogeneous_anchor(a.digest_sha3_hex, [], a.min_domains, trust=trust)
    except ValueError as e:
        p.error(str(e))
    atts = json_loads(read_text_regular(a.attestations_json))   # SPEC §5 step 0: opened once without blocking
    try:
        r = verify_heterogeneous_anchor(a.digest_sha3_hex, atts, min_domains=a.min_domains, trust=trust)
    except ValueError as e:   # the file is not a list: not verified, exit 1 with the reason
        r = {"ok": False, "error": str(e)}
    emit(json.dumps(r, ensure_ascii=False, indent=1))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
