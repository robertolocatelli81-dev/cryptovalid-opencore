#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
CryptoValid Open Core — auditor-facing report (HTML always, PDF when WeasyPrint exists).

Status: EXPERIMENTAL. Outside the maintained core of cryptovalid-opencore (README, "Core and experimental
modules"): kept, installed and tested, no new scope is added here.

SPDX-License-Identifier: AGPL-3.0-or-later
Copyright (C) 2026 Roberto Locatelli

An ISO inspector or an EU regulator expects a formal document, not JSON on a terminal.
This module renders an evidence pack (built by evidence_pack.py) into a typographic
report: front page, global verification status, per-ledger detail, signer keys,
RFC 3161 / eIDAS anchoring, honest scope, and the exact vendor-free re-verify command.

Design rules (they ARE the security model of this layer):
  - READ-ONLY: the report never recomputes a verdict. Every light comes verbatim from
    `evidence_pack.verify_pack()` — the same independent, fail-closed checker an auditor
    runs by hand. If verify says invalid, the report is RED. No renderer-side "green".
  - The report is a RENDERING, not evidence. The authoritative artifacts remain
    MANIFEST.json + the ledgers; the report says so on its face and prints the
    re-verify command. Its own SHA-256 is returned for provenance, nothing more.
  - Zero new hard dependencies: HTML is pure stdlib. PDF uses WeasyPrint ONLY if it is
    already importable; otherwise the module degrades honestly (html_only note).
  - eIDAS/LOTL is a NETWORK check and therefore opt-in (--lotl). Three honest states:
    not checked (default) / qualified True / qualified False — never a fabricated green.

Usage:
  python3 cryptovalid_report.py <pack_dir> [--out report.pdf] [--html-only]
                                [--lotl] [--lotl-ms ES,IT] [--solana [--solana-signer KEY]] [--title "..."]
  python3 cryptovalid_report.py <pack_dir> --solana-digest   # digest to anchor on-chain

Second anchor (opt-in): a SOLANA_ANCHOR.json in the pack ({tx_signature, digest_sha3_hex,
expected_signer?}) declares a mainnet spl-memo tx; --solana verifies it on-chain
(read-only, N-of-M RPC via cryptovalid_solana). The digest is BOUND to the pack:
sha3_256(manifest_digest_sha256) — an unrelated tx cannot be passed off as this pack's.
"""
from __future__ import annotations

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
import base64
import hashlib
import html
import json
import re
import os
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional
try:   # SPEC §30: one nesting bound for every JSON text, on every Python
    from verifier import json_loads_bounded as json_loads, nonempty
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import json_loads_bounded as json_loads, nonempty

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import evidence_pack  # noqa: E402

REPORT_FORMAT = "cryptovalid-audit-report/1.0"

# ---------------------------------------------------------------- LOTL (opt-in)

def lotl_status(manifest: Dict, member_states: Optional[List[str]] = None,
                cache_path: Optional[str] = None) -> Dict:
    """Opt-in eIDAS check: is the pack's RFC 3161 token issued by a QUALIFIED TSP
    (EU Trusted Lists via LOTL)? Fail-honest: any problem -> checked with a note,
    never an invented verdict."""
    ts = manifest.get("rfc3161_timestamp", {})
    if not (ts.get("anchored") and ts.get("tsr_b64")):
        return {"checked": False, "qualified": None, "note": "no RFC 3161 token in pack"}
    try:
        import cryptovalid_lotl as lotl
        import cryptovalid_tsa as tsa
        fps, _coverage, herr = lotl.load_qualified_status(member_states=member_states,
                                                          cache_path=cache_path)
        raw = base64.b64decode(ts["tsr_b64"])
        # il pack conserva la RISPOSTA TimeStampResp; il token CMS è il suo 2° figlio
        try:
            kids = tsa._parse_seq_children(tsa._parse_seq_children(raw)[0][1])
            token = kids[1][2] if len(kids) > 1 else raw
        except Exception:  # noqa: BLE001 - già un token nudo, o forma inattesa
            token = raw
        got = lotl.token_cert_fingerprints(token)
        if not got:
            return {"checked": True, "qualified": None,
                    "note": "no certificate extractable from token (inconclusive)"}
        verdict, why = lotl.qualification(token, fps, herr)
        if verdict == "not_qualified" and why:   # SPEC v0.10 §11: the qualified statement of Regulation (EU) 2025/1929
            return {"checked": True, "qualified": False, "tsa": ts.get("tsa"), "reason": why,
                    "trusted_fingerprints": len(fps)}
        if why:   # 0.21.0: TS 119 615 PRO-4.3.4-03A
            return {"checked": True, "qualified": None, "tsa": ts.get("tsa"),
                    "note": f"inconclusive: the TSA's trusted-list history is an error ({why})"}
        return {"checked": True, "qualified": verdict == "qualified", "tsa": ts.get("tsa"),
                "trusted_fingerprints": len(fps)}
    except Exception as e:  # noqa: BLE001
        return {"checked": True, "qualified": None,
                "note": f"LOTL check failed: {type(e).__name__}: {str(e)[:80]}"}


# ------------------------------------------------------------- Solana (opt-in)

def solana_anchor_digest(manifest: Dict) -> str:
    """The pack's canonical Solana-memo digest: SHA3-256 over the ASCII hex of the
    manifest digest. Anyone can recompute it from MANIFEST.json alone — the anchor
    is BOUND to this pack, an unrelated (even valid) tx cannot be passed off as ours."""
    return hashlib.sha3_256((manifest.get("manifest_digest_sha256") or "").encode()).hexdigest()


def solana_status(pack_dir: str, manifest: Dict, check: bool = False, signer: Optional[str] = None) -> Dict:
    """`signer`: the public key the caller expects to have paid for the transaction (SPEC §17 rule 7). Opt-in second anchor: a SOLANA_ANCHOR.json in the pack
    ({tx_signature, digest_sha3_hex, expected_signer?}) declares a mainnet spl-memo tx.
    Four honest states: absent / recorded-not-checked (default, network is opt-in) /
    verified / failed. Binding first: a declared digest that does not derive from THIS
    manifest is a failure even before touching the network (fail-closed)."""
    path = os.path.join(pack_dir, "SOLANA_ANCHOR.json")
    if not os.path.exists(path):
        return {"present": False, "checked": False, "verified": None}
    try:   # SPEC §5 step 0: opened once without blocking
        a = json_loads(read_text_regular(path), object_pairs_hook=_reject_dup)   # a key twice is a refusal
    except (OSError, ValueError, RecursionError) as e:
        return {"present": True, "checked": False, "verified": False,
                "note": f"SOLANA_ANCHOR.json unreadable: {type(e).__name__}"}
    sig = a.get("tx_signature") if isinstance(a, dict) else None
    declared = a.get("digest_sha3_hex") if isinstance(a, dict) else None
    if not (isinstance(sig, str) and sig.isascii() and isinstance(declared, str)):
        return {"present": True, "checked": False, "verified": False,   # closed: a failure, never a traceback
                "note": "SOLANA_ANCHOR.json is not an object with an ASCII string tx_signature and a string "
                        "digest_sha3_hex"}
    declared = declared.strip().lower()
    md = manifest.get("manifest_digest_sha256")   # the rule of --solana-digest: nothing else is a digest to bind to
    if not (isinstance(md, str) and re.fullmatch(r"[0-9a-f]{64}", md)):   # a failure, never a traceback (a number, "", a lone surrogate)
        return {"present": True, "checked": False, "verified": False,
                "note": "MANIFEST.json has no manifest_digest_sha256 of 64 lowercase hex characters: the anchor cannot "
                        "be bound to it"}
    expected = solana_anchor_digest(manifest)
    if not sig or declared != expected:
        return {"present": True, "checked": False, "verified": False,
                "note": "declared digest is NOT bound to this pack's manifest digest "
                        "(expected sha3_256(manifest_digest_sha256))"}
    if not check:
        return {"present": True, "checked": False, "verified": None,
                "tx_signature": sig,
                "note": "anchor recorded; on-chain verification is a network check (--solana)"}
    try:
        import cryptovalid_solana as sol
        try:
            who, note = sol.signer_to_check(signer, a.get("expected_signer"), "the pack")
        except ValueError as e:
            return {"present": True, "checked": True, "verified": False, "tx_signature": sig, "note": str(e)}
        r = sol.verify_solana_anchor(sig, expected, expected_signer=who)
        out = {"present": True, "checked": True, "verified": bool(r.get("ok")),
               "tx_signature": sig, "onchain": r.get("onchain")}
        if note:
            out["note"] = note
        if not r.get("ok"):
            out["note"] = "; ".join(c["check"] for c in r.get("checks", [])
                                    if c.get("ok") is False) or "on-chain verification failed"
        return out
    except Exception as e:  # noqa: BLE001
        return {"present": True, "checked": True, "verified": None,
                "note": f"Solana check failed: {type(e).__name__}: {str(e)[:80]}"}


# ---------------------------------------------------------------- rendering

def _e(x) -> str:
    return html.escape(str(x if x is not None else "—"), quote=True)


def _short(h: Optional[str], n: int = 16) -> str:
    return f"{h[:n]}…" if isinstance(h, str) and len(h) > n else (h or "—")


_LIGHT = {True: ("PASS", "ok"), False: ("FAIL", "bad"), None: ("N/A", "na")}


def _badge(v, yes: str = "PASS", no: str = "FAIL", na: str = "N/A") -> str:
    # identità stretta: un futuro 1/0 non deve MAI dipingersi PASS/FAIL (review F2)
    txt, cls = _LIGHT[v if (v is True or v is False) else None]
    label = {("PASS", "ok"): yes, ("FAIL", "bad"): no, ("N/A", "na"): na}[(txt, cls)]
    return f'<span class="badge {cls}">{_e(label)}</span>'


_CSS = """
@page { size: A4; margin: 22mm 18mm 24mm 18mm;
  @bottom-center { content: "Page " counter(page) " of " counter(pages);
                   font: 8pt sans-serif; color: #6b7280; }
  @bottom-left { content: string(rid); font: 7pt monospace; color: #9ca3af; } }
* { box-sizing: border-box; }
body { font: 10.5pt/1.55 "DejaVu Sans", "Helvetica Neue", Arial, sans-serif;
       color: #111827; margin: 0; }
h1 { font-size: 21pt; margin: 0 0 2mm; letter-spacing: -.02em; }
h2 { font-size: 12.5pt; margin: 9mm 0 2.5mm; border-bottom: 1.5pt solid #111827;
     padding-bottom: 1.2mm; }
.mono { font-family: "DejaVu Sans Mono", Consolas, monospace; font-size: 8.4pt; }
.front { border-bottom: 3pt double #111827; padding-bottom: 5mm; margin-bottom: 6mm;
         string-set: rid attr(data-rid); }
.front .sub { color: #374151; font-size: 11pt; }
.kv { width: 100%; border-collapse: collapse; margin-top: 4mm; }
.kv td { padding: 1.2mm 2mm; vertical-align: top; border-bottom: .4pt solid #e5e7eb; }
.kv td:first-child { width: 34%; color: #6b7280; font-size: 9pt;
                     text-transform: uppercase; letter-spacing: .04em; }
.status { border: 1.6pt solid; border-radius: 2mm; padding: 4mm 5mm; margin: 4mm 0; }
.status.ok  { border-color: #1a7f37; background: #f0fdf4; }
.status.bad { border-color: #b91c1c; background: #fef2f2; }
.status .verdict { font-size: 15pt; font-weight: 700; }
.status.ok  .verdict { color: #1a7f37; }
.status.bad .verdict { color: #b91c1c; }
.badge { display: inline-block; padding: .4mm 2.2mm; border-radius: 1mm;
         font-size: 8.2pt; font-weight: 700; letter-spacing: .03em; white-space: nowrap; }
.badge.ok  { background: #dcfce7; color: #14532d; }
.badge.bad { background: #fee2e2; color: #7f1d1d; }
.badge.na  { background: #f3f4f6; color: #4b5563; }
table.grid { width: 100%; border-collapse: collapse; margin-top: 2mm; }
table.grid th { text-align: left; font-size: 8.6pt; text-transform: uppercase;
  letter-spacing: .05em; color: #374151; border-bottom: 1.2pt solid #111827;
  padding: 1.6mm 2mm; }
table.grid td { padding: 1.6mm 2mm; border-bottom: .4pt solid #e5e7eb;
                vertical-align: top; }
.note { background: #f9fafb; border-left: 2.5pt solid #9ca3af; padding: 2.5mm 4mm;
        color: #374151; font-size: 9.3pt; }
.cmd { background: #111827; color: #e5e7eb; padding: 3mm 4mm; border-radius: 1.5mm;
       font-family: "DejaVu Sans Mono", monospace; font-size: 8.6pt;
       white-space: pre-wrap; }
.small { font-size: 8.6pt; color: #6b7280; }
"""


def _token_badge(manifest: Dict, ts: Dict):
    """The RFC 3161 row when the pack's check passed (status granted, imprint = manifest digest; SPEC §10 `tsa_not_checked`).
    The token itself is checked by SPEC §11 (`cryptovalid_tsa.verify_token`), no TSA pinned here. review of 13/11/2026: until
    then the row said "VERIFIED — Token cryptographically verified" for a token whose signature was altered and for a
    token of a TSA made on the spot (measured on 0.22.0 and on e84d945)."""
    import cryptovalid_tsa as T
    try:
        tok = base64.b64decode(ts.get("tsr_b64") or "", validate=True)
        chk = T.verify_token(tok, bytes.fromhex(manifest.get("manifest_digest_sha256") or ""), "sha256")
    except Exception as e:  # noqa: BLE001 — openssl that cannot run here (CheckNotRun) or a value that is not base64
        return (_badge(None, na="IMPRINT BOUND, SIGNATURE NOT CHECKED"),
                f"Granted, imprint = the manifest digest; the token was not checked here ({type(e).__name__}: {str(e)[:80]}). "
                f"TSA: {ts.get('tsa')}")
    if chk["status"] == "verified":   # not reached: no TSA is pinned in this report
        return _badge(True, yes="VERIFIED"), f"Token verified against a pinned TSA certificate (SPEC §11). TSA: {ts.get('tsa')}"
    if chk["status"] == "signature_only":
        return (_badge(None, na="IMPRINT BOUND, TSA NOT PINNED"),
                f"Granted, imprint = the manifest digest; {T.SIGNATURE_ONLY_NOTE} (SPEC §11). TSA: {ts.get('tsa')}")
    if chk["status"] == "not_evaluated":
        return (_badge(None, na="IMPRINT BOUND, SIGNATURE NOT CHECKED"),
                f"Granted, imprint = the manifest digest; signature not checked (openssl absent). TSA: {ts.get('tsa')}")
    if chk["reason"] == "signer_certificate_absent":   # SPEC v0.11 §11 step 6: the signature was not evaluated
        return (_badge(None, na="IMPRINT BOUND, SIGNATURE NOT CHECKED"),
                f"Granted, imprint = the manifest digest; signature not checked: the token does not carry its signer "
                f"certificate (pin the TSA certificate). TSA: {ts.get('tsa')}")
    return (_badge(False, no="TOKEN INVALID"),
            f"Granted, imprint = the manifest digest, but the token does not pass SPEC §11: {chk['reason']} "
            f"({str(chk['detail'])[:120]}). TSA: {ts.get('tsa')}")


def render_html(manifest: Dict, verification: Dict, lotl: Dict,
                title: str = "Compliance Evidence — Audit Report",
                pack_dir: str = "", solana: Optional[Dict] = None) -> str:
    """Pure-stdlib rendering of verify_pack()'s verdict. Every status shown comes
    from `verification`/`lotl` — this function must stay verdict-free."""
    valid = bool(verification.get("valid"))
    rid = manifest.get("manifest_digest_sha256", "")
    rows = []
    for lr in verification.get("ledgers", []):
        meta = next((m for m in manifest.get("ledgers", [])
                     if m.get("file") == lr.get("file")), {})
        rows.append(
            "<tr><td class='mono'>{f}</td><td>{n}</td><td class='mono'>{h}</td>"
            "<td>{hp}</td><td>{sp}</td><td>{tr}</td></tr>".format(
                f=_e(lr.get("file")), n=_e(meta.get("entries")),
                h=_e(_short(meta.get("head_self_hash"))),
                hp=_badge(lr.get("hash_pass")),
                sp=_badge(lr.get("sig_pass")),
                tr=_badge(lr.get("untruncated"), yes="INTACT", no="TRUNCATED")))
    signers = manifest.get("signer_pubkeys", [])
    signers = signers if isinstance(signers, list) else [signers]   # shown as written, never a traceback
    signer_rows = "".join(f"<tr><td>{i+1}</td><td class='mono'>{_e(k)}</td></tr>"
                          for i, k in enumerate(signers)) or \
                  "<tr><td colspan='2' class='small'>none — unsigned ledgers</td></tr>"

    rfc = verification.get("rfc3161", {})
    ts = manifest.get("rfc3161_timestamp", {})
    if not rfc.get("claimed"):
        rfc_badge, rfc_note = _badge(None, na="NOT ANCHORED"), \
            "No RFC 3161 timestamp in this pack (optional; chain + signatures stand on their own)."
    elif rfc.get("verified") is True:
        rfc_badge, rfc_note = _token_badge(manifest, ts)
    elif rfc.get("verified") is None:
        rfc_badge, rfc_note = _badge(None, na="RECORDED, NOT VERIFIED"), \
            "Token recorded but not verifiable here (openssl absent)."
    else:
        rfc_badge, rfc_note = _badge(False, no="VERIFICATION FAILED"), \
            "Recorded token FAILED cryptographic verification."

    if not lotl.get("checked"):
        eidas_badge = _badge(None, na="NOT CHECKED")
        eidas_note = ("eIDAS qualification not checked (network check, opt-in via --lotl). "
                      "Absence of a check is not a verdict.")
    elif lotl.get("qualified") is True:
        eidas_badge = _badge(True, yes="QUALIFIED TSP")
        eidas_note = (f"TSA certificate matches the EU Trusted Lists (LOTL) — "
                      f"{lotl.get('trusted_fingerprints')} qualified fingerprints loaded.")
    elif lotl.get("qualified") is False:
        eidas_badge = _badge(False, no="NOT QUALIFIED")
        eidas_note = ("TSA certificate NOT found in the EU Trusted Lists: timestamp is "
                      "standard RFC 3161, not an eIDAS qualified timestamp.")
    else:
        eidas_badge = _badge(None, na="INCONCLUSIVE")
        eidas_note = lotl.get("note", "inconclusive")

    sol = solana or {"present": False, "checked": False, "verified": None}
    if not sol.get("present"):
        sol_badge, sol_note = _badge(None, na="NOT ANCHORED"), \
            "No Solana anchor in this pack (optional second anchor; RFC 3161 + signatures stand alone)."
    elif sol.get("verified") is True:
        oc = sol.get("onchain") or {}
        sol_badge = _badge(True, yes="VERIFIED")
        sol_note = (f"Mainnet tx {_short(sol.get('tx_signature'), 20)} finalized, memo digest bound to "
                    f"this manifest (slot {oc.get('slot')}, witnesses {oc.get('witnesses')}). "
                    "Proves existence+timestamp on a public chain, not the truth of the facts."
                    + (f" Not established: {sol['note']}." if sol.get("note") else ""))
    elif sol.get("verified") is False:
        sol_badge, sol_note = _badge(False, no="VERIFICATION FAILED"), \
            sol.get("note", "on-chain verification failed")
    elif sol.get("checked"):
        sol_badge, sol_note = _badge(None, na="INCONCLUSIVE"), sol.get("note", "inconclusive")
    else:
        sol_badge, sol_note = _badge(None, na="RECORDED, NOT VERIFIED"), \
            "Anchor recorded in the pack; on-chain verification is a network check (opt-in via --solana)."

    comp = [
        ("File digests match the manifest", verification.get("files_ok")),
        ("Manifest self-consistent (digest)", verification.get("manifest_ok")),
        ("Manifest authenticated (Ed25519)", verification.get("manifest_authenticated")
         if (manifest.get("manifest_signature") or verification.get("manifest_authenticated"))
         else None),
        ("All ledgers: hash chain + signatures + no truncation",
         verification.get("ledgers_ok")),
    ]
    comp_rows = "".join(f"<tr><td>{_e(k)}</td><td>{_badge(v, na='NOT PRESENT')}</td></tr>"
                        for k, v in comp)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{_e(title)}</title><style>{_CSS}</style></head><body>

<div class="front" data-rid="report {_e(_short(rid, 24))}">
  <h1>{_e(title)}</h1>
  <div class="sub">{_e(manifest.get("subject"))}</div>
  <table class="kv">
    <tr><td>Report ID (manifest digest, SHA-256)</td><td class="mono">{_e(rid)}</td></tr>
    <tr><td>Evidence pack created (UTC)</td><td>{_e(manifest.get("created_utc"))}</td></tr>
    <tr><td>Report generated (UTC)</td><td>{_e(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))}</td></tr>
    <tr><td>Pack format / report format</td>
        <td class="mono">{_e(manifest.get("pack_format"))} · {_e(REPORT_FORMAT)}</td></tr>
    <tr><td>Pack location at generation time</td><td class="mono">{_e(pack_dir)}</td></tr>
  </table>
</div>

<div class="status {'ok' if valid else 'bad'}">
  <div class="verdict">{'VALID — evidence verified' if valid else 'INVALID — verification FAILED'}</div>
  <div class="small">Verdict produced by the independent fail-closed checker
  (<span class="mono">evidence_pack.verify_pack</span>); this document only renders it.</div>
</div>

<h2>1 · Verification components</h2>
<table class="grid"><tr><th>Check</th><th>Result</th></tr>{comp_rows}</table>

<h2>2 · Ledger detail</h2>
<table class="grid">
<tr><th>File</th><th>Entries</th><th>Head hash</th><th>Hash chain</th>
<th>Signatures</th><th>Truncation</th></tr>
{''.join(rows) or "<tr><td colspan='6' class='small'>no ledgers listed</td></tr>"}
</table>

<h2>3 · Signer public keys (Ed25519)</h2>
<table class="grid"><tr><th>#</th><th>Public key (hex)</th></tr>{signer_rows}</table>

<h2>4 · Time anchoring</h2>
<table class="grid">
<tr><th>Anchor</th><th>Status</th><th>Detail</th></tr>
<tr><td>RFC 3161 timestamp</td><td>{rfc_badge}</td><td>{_e(rfc_note)}</td></tr>
<tr><td>eIDAS qualification (LOTL)</td><td>{eidas_badge}</td><td>{_e(eidas_note)}</td></tr>
<tr><td>Solana mainnet anchor</td><td>{sol_badge}</td><td>{_e(sol_note)}</td></tr>
</table>

<h2>5 · Honest scope</h2>
<div class="note">{_e(manifest.get("honest_scope", ""))}</div>

<h2>6 · Verify it yourself (vendor-free)</h2>
<p class="small">This report is a <b>rendering</b>, not the evidence. The authoritative
artifacts are <span class="mono">MANIFEST.json</span> and the ledger files. Any party can
re-verify with nothing but the open-source repository:</p>
<div class="cmd">python3 evidence_pack.py verify {_e(pack_dir or "&lt;pack-dir&gt;")}</div>
<p class="small">CryptoValid Open Core · AGPL-3.0 · trust replaced by verification.</p>

</body></html>"""


# ---------------------------------------------------------------- generation

def generate_report(pack_dir: str, out: Optional[str] = None, html_only: bool = False,
                    lotl: bool = False, lotl_ms: Optional[List[str]] = None,
                    solana: bool = False,
                    title: str = "Compliance Evidence — Audit Report", solana_signer: Optional[str] = None) -> Dict:
    """Verify the pack independently, render HTML (always), then PDF if WeasyPrint
    is importable and not html_only. Returns paths + the UNMODIFIED verdict."""
    try:   # SPEC §5 step 0: opened once without blocking (a FIFO here waited, 18/11/2026)
        manifest = json_loads(read_text_regular(os.path.join(pack_dir, "MANIFEST.json")), object_pairs_hook=_reject_dup)
        if not isinstance(manifest, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError, RecursionError) as e:
        # fail-closed E pulito: un auditor merita un errore leggibile, mai un traceback
        return {"valid": False, "html": None, "pdf": None,
                "error": f"MANIFEST.json unreadable: {type(e).__name__}: {os_error_text(e)[:120]}"}
    verification = evidence_pack.verify_pack(pack_dir)           # the ONLY verdict source
    lres = lotl_status(manifest, member_states=lotl_ms) if lotl else \
        {"checked": False, "qualified": None}
    sres = solana_status(pack_dir, manifest, check=solana, signer=solana_signer)

    doc = render_html(manifest, verification, lres, title=title,
                      pack_dir=os.path.abspath(pack_dir), solana=sres)
    # a lone surrogate (JSON "\ud800" in the manifest, an argument that is not UTF-8) has no UTF-8 bytes: shown escaped
    doc = doc.encode("utf-8", "backslashreplace").decode("utf-8")
    base = out or os.path.join(pack_dir, "report.pdf")
    html_path = os.path.splitext(base)[0] + ".html"
    write_output(html_path, doc)   # 0.20.3: whole (temporary + rename), or exit 74
    result = {"valid": verification["valid"], "html": html_path, "pdf": None,
              "report_sha256": hashlib.sha256(doc.encode()).hexdigest(),
              "eidas": lres, "solana": sres}
    if not html_only:
        try:
            from weasyprint import HTML  # optional, never a hard dependency
            write_output(base, HTML(string=doc, base_url=pack_dir).write_pdf())   # bytes, then whole at `base` (0.20.3)
            result["pdf"] = base
        except ImportError:
            result["note"] = ("WeasyPrint not installed — HTML report generated; "
                              "print it to PDF with any browser (pip install weasyprint)")
        except Exception as e:  # noqa: BLE001
            result["note"] = f"PDF rendering failed: {type(e).__name__}: {str(e)[:80]}"
    return result


try:   # 0.20.3: the one writer of every command (verifier.py): an outcome is written whole, or exit 74
    from verifier import os_error_text, Parser, _reject_dup, emit, read_text_regular, receipt_cli, write_output
except ImportError:   # python3 -m opencore.<module> from the parent directory
    from opencore.verifier import os_error_text, Parser, _reject_dup, emit, read_text_regular, receipt_cli, write_output


@receipt_cli
def main(argv: Optional[List[str]] = None) -> int:
    p = Parser(prog="cryptovalid-report",
                                description="Render an evidence pack as an auditor-facing report")
    p.add_argument("pack_dir")
    p.add_argument("--out", help="output PDF path (default: <pack>/report.pdf)")
    p.add_argument("--html-only", action="store_true")
    p.add_argument("--lotl", action="store_true",
                   help="opt-in NETWORK check: is the TSA eIDAS-qualified (EU LOTL)?")
    p.add_argument("--lotl-ms", type=nonempty, help="comma-separated member states (e.g. ES,IT)")
    p.add_argument("--solana", action="store_true",
                   help="opt-in NETWORK check: verify the pack's SOLANA_ANCHOR.json on mainnet")
    p.add_argument("--solana-signer", type=nonempty, metavar="KEY",
                   help="with --solana: the public key that must have paid for the transaction (the one the pack names "
                        "confirms no identity)")
    p.add_argument("--solana-digest", action="store_true",
                   help="print the sha3 digest to anchor on-chain for THIS pack, then exit "
                        "(memo format: sha3:<digest>)")
    p.add_argument("--title", default="Compliance Evidence — Audit Report")
    a = p.parse_args(sys.argv[1:] if argv is None else argv)
    if a.solana_signer and not a.solana:
        p.error("--solana-signer needs --solana")
    if a.lotl_ms and not a.lotl:
        p.error("--lotl-ms needs --lotl")
    if a.solana_digest:
        # a digest is printed only for a readable manifest that carries its own digest: never a memo for "" or a traceback
        try:
            man = json_loads(read_text_regular(os.path.join(a.pack_dir, "MANIFEST.json")),
                             object_pairs_hook=_reject_dup)   # a key twice is a refusal, as in verify_pack
        except (OSError, ValueError, RecursionError) as e:
            p.error(f"--solana-digest: MANIFEST.json cannot be read ({type(e).__name__})")
        md = man.get("manifest_digest_sha256") if isinstance(man, dict) else None
        if not (isinstance(md, str) and re.fullmatch(r"[0-9a-f]{64}", md)):
            p.error("--solana-digest: MANIFEST.json has no manifest_digest_sha256 of 64 lowercase hex characters")
        d = solana_anchor_digest(man)
        emit(json.dumps({"solana_memo": f"sha3:{d}", "digest_sha3_hex": d,
                          "binding": "sha3_256(manifest_digest_sha256)"}, indent=1))
        return 0
    r = generate_report(a.pack_dir, out=a.out, html_only=a.html_only, lotl=a.lotl,
                        lotl_ms=[s.strip() for s in a.lotl_ms.split(",")] if a.lotl_ms else None,  # classe-ok: C34 type=nonempty refuses the empty value at parse time
                        solana=a.solana, title=a.title, solana_signer=a.solana_signer)
    emit(json.dumps(r, indent=1))
    return 0 if r["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
