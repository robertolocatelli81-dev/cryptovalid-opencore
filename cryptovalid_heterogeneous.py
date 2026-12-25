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
from typing import Callable, Dict, List, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads


def _closed(att: Dict, members) -> None:
    """SPEC §17 rule 6: a misspelt `expected_signer` was dropped, and the anchor of anyone counted"""
    if set(att) - set(members) - {"domain"}:
        raise ValueError("a member outside " + ", ".join(members))


def _verify_solana(att: Dict, digest_hex: str) -> bool:
    _closed(att, ("signature", "rpcs", "timeout", "expected_signer", "min_witnesses"))
    from cryptovalid_solana import verify_solana_anchor, DEFAULT_RPCS
    r = verify_solana_anchor(att["signature"], digest_hex,
                             rpcs=att.get("rpcs", DEFAULT_RPCS),
                             timeout=att.get("timeout", 20),
                             expected_signer=att.get("expected_signer"),
                             min_witnesses=att.get("min_witnesses", 1))
    return bool(r.get("ok"))


def _verify_rfc3161(att: Dict, digest_hex: str) -> bool:
    """SPEC §11 (v0.6): True only for a token `verified` against pinned certificates — `att["tsa_certs"]` (paths or bytes)
    when given, else the system CA bundle (/etc/ssl/certs/ca-certificates.crt; /etc/ssl/certs was the anchor `verify_with_openssl` used until 0.22.0). With
    `digest_data`, its hash under the token's algorithm must also be the digest. openssl that cannot be run here raises
    CheckNotRun, which the loop below lets through (exit 74), never a domain reported as failed."""
    import hashlib
    import os
    from cryptovalid_tsa import verify_token
    _closed(att, ("token_der", "tsa_certs", "digest_data"))
    token = att["token_der"]                       # bytes (DER del token RFC3161)
    digest = bytes.fromhex(digest_hex)
    bundle = "/etc/ssl/certs/ca-certificates.crt"
    pins = att.get("tsa_certs") or ([bundle] if os.path.exists(bundle) else [])
    if not pins:
        return False
    r = verify_token(token, digest, None, pins)
    if r["status"] != "verified":
        return False
    if "digest_data" in att:
        alg = r["tst_info"]["hash_algorithm"].replace("-", "_")
        return hashlib.new(alg, att["digest_data"]).digest() == digest
    return True


# registro dei domini noti → verificatore nativo. Iniettabile nei test.
DOMAIN_VERIFIERS: Dict[str, Callable[[Dict, str], bool]] = {
    "solana": _verify_solana,
    "rfc3161": _verify_rfc3161,
}


def verify_heterogeneous_anchor(expected_sha3_hex: str, attestations: List[Dict],
                                min_domains: int = 2,
                                verifiers: Optional[Dict[str, Callable]] = None) -> Dict:
    """Verifica che `expected_sha3_hex` sia ancorato su ≥`min_domains` DOMINI DI GUASTO DISTINTI.
    Fail-closed. `attestations`: lista di dict, ognuno con 'domain' + i campi del dominio. Ritorna
    {ok, domains_verified, domains_required, distinct_domains, per_domain, honest_scope}."""
    vmap = verifiers or DOMAIN_VERIFIERS
    per_domain = []
    verified_domains = set()          # DOMINI distinti che hanno attestato (repliche stesso dominio = 1)
    seen_domains = set()
    for att in attestations:
        dom = att.get("domain", "")
        seen_domains.add(dom)
        vfn = vmap.get(dom)
        if vfn is None:
            per_domain.append({"domain": dom, "ok": False, "note": "unknown domain"})
            continue
        try:
            ok = bool(vfn(att, expected_sha3_hex))
        except CheckNotRun:           # the check cannot be RUN here (0.20.3): exit 74, never a domain that failed
            raise
        except Exception as e:        # noqa: BLE001 — un dominio che erra non deve rompere gli altri
            per_domain.append({"domain": dom, "ok": False, "note": f"error: {str(e).splitlines()[0][:80]}"})
            continue
        per_domain.append({"domain": dom, "ok": ok, "note": ""})
        if ok:
            verified_domains.add(dom)   # set → due 'solana' validi contano UNA volta
    distinct = len(verified_domains)
    ok = distinct >= min_domains
    return {
        "ok": ok,
        "digest": expected_sha3_hex,
        "domains_required": min_domains,
        "domains_verified": distinct,
        "verified_domains": sorted(verified_domains),
        "distinct_domains_attempted": len(seen_domains),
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
    p = Parser(prog="cryptovalid-heterogeneous",
                                description="Verify a HETEROGENEOUS anchor (at least N independent trust domains).")
    p.add_argument("digest_sha3_hex")
    p.add_argument("attestations_json", help="JSON file: list of attestations [{\"domain\": ...}, ...]")
    p.add_argument("--min-domains", type=int, default=2)
    a = p.parse_args(sys.argv[1:] if argv is None else argv)
    atts = json_loads(read_text_regular(a.attestations_json))   # SPEC §5 step 0: opened once without blocking
    r = verify_heterogeneous_anchor(a.digest_sha3_hex, atts, min_domains=a.min_domains)
    emit(json.dumps(r, ensure_ascii=False, indent=1))
    return 0 if r.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
