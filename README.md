<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Roberto Locatelli -->

# CryptoValid Open Core

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.22539578.svg)](https://doi.org/10.5281/zenodo.22539578)
[![verify-evidence](https://github.com/robertolocatelli81-dev/cryptovalid-opencore/actions/workflows/verify.yml/badge.svg)](https://github.com/robertolocatelli81-dev/cryptovalid-opencore/actions/workflows/verify.yml)
[![PyPI](https://img.shields.io/pypi/v/cryptovalid-opencore)](https://pypi.org/project/cryptovalid-opencore/)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

**Evidence files that a third party verifies offline, years later, without trusting whoever wrote them:**
hash-chained JSONL ledgers, Ed25519 (optionally + ML-DSA-65) signatures, a signed chain tip, RFC 3161 timestamps,
and verifiers in six languages that agree on the same conformance vectors.

## Try it in 30 seconds

On real public data shipped in this repository (NIST Randomness Beacon pulses, U.S. government work; RFC 3161 tokens of
public time-stamping services, see [NOTICE](NOTICE)), offline once installed and cloned; the third command needs
`openssl`:

```bash
pip install 'cryptovalid-opencore[sign]==0.35.0'
git clone --depth 1 https://github.com/robertolocatelli81-dev/cryptovalid-opencore && cd cryptovalid-opencore/spec/vectors/beacon/nist
cryptovalid-verify beacon ../payment_ledger.jsonl --entry 1 --pulse pulse_2030303.json --previous pulse_2030302.json --certificate certificate_5b6386e6ac8a993b.pem | python3 -c "import json,sys; r=json.load(sys.stdin); print(r['status'], r['bounds']['not_before'], r['entry']['payment'])"
cryptovalid-verify beacon ../payment_ledger.jsonl --entry 1 --pulse pulse_2030302.json --previous pulse_2030301.json --certificate certificate_5b6386e6ac8a993b.pem | python3 -c "import json,sys; r=json.load(sys.stdin); print(r['status'], r['reason'])"
cd ../../rfc3161 && python3 -c "import cryptovalid_tsa as T; d=bytes.fromhex('17d8b17f0f81486e20a5643d8c64e7491bd438b3c563d1fa8bd8d90560d5b2fd'); [print(f, T.verify_token(open(f+'.tsr','rb').read(), d, 'sha256', [f+'.signer.pem'])['status']) for f in ('freetsa','digicert','bosa_qualified')]"
```

Output (measured on 2026-11-23, Python 3.13, network off):

```
verified 2026-11-16T13:04:00.000Z {'payment_id': '7d1e9a40-2b6c-4f8e-a3d2-5c6b7a8e9f01', 'amount': '99.95', 'currency': 'EUR'}
invalid pulse_mismatch
freetsa verified
digicert verified
bosa_qualified verified
```

The first line: the ledger entry carrying a payment was put together after the NIST pulse of 13:04 UTC (against anyone
but the beacon's operator). The second: the same entry checked against an earlier pulse is refused. The last three: three
RFC 3161 tokens from public TSAs verify against the TSA certificate pinned by the caller.

## The problem

Regulated records have to outlive the system that wrote them, and the reader is often someone who has no reason to
trust that system:

- **Manufacturers under the EU Cyber Resilience Act** (Regulation (EU) 2024/2847) must keep the technical
  documentation at the disposal of market surveillance authorities for at least 10 years after the product is placed
  on the market, or for the support period if longer (Art. 13(13)); the Regulation applies from 11 December 2027, its
  reporting obligations (Art. 14) already from 11 September 2026 (Art. 71(2)).
  [omega-cra-evol](https://github.com/robertolocatelli81-dev/omega-cra-evol) (named cra-evidence until its 0.9.0) writes
  that evidence in this repository's ledger profile (see *What omega-cra-evol relies on*).
- **Providers of high-risk AI systems** must keep the logs their systems generate automatically (EU AI Act,
  Regulation (EU) 2024/1689, Art. 12(1)), to the extent the logs are under their control, for at least six months unless
  Union or national law provides otherwise (Art. 19); for Annex III systems those obligations apply from 2 December
  2027 (Art. 113 as amended by Regulation (EU) 2026/1744).
- **Auditors and supervisors** receive a log, a database export or a vendor dashboard and have to decide whether it
  was altered, truncated or re-written. A hash chain alone cannot tell a shorter prefix from the whole file; a
  vendor's database asks to be trusted.

This repository is the format and the tools to check it: one stdlib-only command replays a ledger and either reaches
the same hashes or names the entry where it breaks; a signed chain tip makes truncation and a re-written tail
visible; an evidence pack bundles ledgers, digests, signatures and an optional RFC 3161 token for an auditor.

## Demo (one minute, from a clone)

```bash
git clone https://github.com/robertolocatelli81-dev/cryptovalid-opencore && cd cryptovalid-opencore
python3 verifier.py --quiet examples/sample_ledger.jsonl            # PASS, exit 0
python3 verifier.py --quiet examples/sample_ledger_tampered.jsonl   # FAIL, exit 1: entry 1 was edited

pip install 'cryptography>=48'                                      # only signatures need it
python3 signer.py keygen log.key                                    # prints public_key_hex
cp examples/sample_ledger.jsonl ledger.jsonl
python3 cryptovalid_tip.py sign ledger.jsonl log.key                # writes ledger.jsonl.tip.json
python3 verifier.py --quiet --trusted-pubkey <public_key_hex> --require-tip ledger.jsonl   # PASS
head -n 2 ledger.jsonl > cut && mv cut ledger.jsonl                 # drop the last entry
python3 verifier.py --quiet --trusted-pubkey <public_key_hex> --require-tip ledger.jsonl   # FAIL, exit 1
```

Without `--quiet` the verifier prints a JSON receipt: the last run names `tail_truncated: file has 2 entries, the
signed tip commits to 3`, and every receipt carries a `scope` field that says what a bare chain cannot see.
Exit codes: 0 PASS, 1 FAIL, 2 usage, 74 the receipt could not be written whole (stdout or `--out` full, closed, or a
reader gone), whatever the verdict; 3, only with `--strict-pq`, the checks hold and the post-quantum layer is not verified under
a key you gave (SPEC §37).

## Windows and macOS

The same bytes get the same verdict on Linux, macOS and Windows (0.29.0; `test_platforms_20261124.py`). What a user
there should know:

- **Ledgers, packs and vectors are judged on their bytes.** Git for Windows checks text files out with CRLF line
  endings by default (`core.autocrlf=true`): a ledger or a pack kept in a Git repository on Windows then has other
  bytes and fails. This repository turns the conversion off (`.gitattributes`: `* -text`); do the same for your
  evidence (`*.jsonl -text`, or `* -text` in the folder that holds it).
- **Receipts are UTF-8 with LF line endings on every system**, also on a Windows pipe or file (until 0.29.0 they were
  written in the ANSI code page, cp1252, with CRLF; a reason outside it ended in exit 74). `PYTHONIOENCODING` still
  chooses another encoding.
- **Key files** (`keygen`) and WORM objects are the owner's alone: on Windows through the access list (one entry, the
  user, full control, nothing inherited; set with SetFileSecurityW before the first byte), since a mode there only sets the
  read-only attribute.
- **Locks between processes** (the witness state, the SCITT ledger) are byte-range locks on Windows, `flock` elsewhere.
- **The trusted-list cache** is `~/.cache/cryptovalid`, i.e. `%USERPROFILE%\.cache\cryptovalid` on Windows.
- **Known limit (ap2-evidence-pack, not this package):** `verify-evidence ap2` reads files that ap2-evidence-pack writes;
  that package writes them in text mode, so on Windows they get CRLF and their own digest does not match. The fix belongs
  to ap2-evidence-pack; until it is released, build AP2 evidence on Linux or macOS.
- **OpenSSL 3** is needed for the RFC 3161 token checks; on macOS `/usr/bin/openssl` is LibreSSL: put Homebrew's
  `openssl@3` first on `PATH`.

## Proofs

- **CI on every push and weekly** ([verify.yml](.github/workflows/verify.yml)): every `test_*.py` suite on Python 3.9
  to 3.14 on Linux and Windows, and on 3.9 and 3.14 on macOS (the author runs the versions between on a Mac before a
  release; a case the system cannot run is skipped with its reason),
  with and without `cryptography`, the conformance vectors, a real
  PKCS#11 token (SoftHSM2) signing a ledger end to end, a tampered ledger
  that must be refused, the declared dependency floors, and the verifiers in the other languages.
- **Verifiers in six languages, by the same author:** Python (`verifier.py`, the reference), JavaScript
  (`verifiers/js`), Go (`verifiers/go`, which also writes ledgers), Java (`verifiers/java/CvVerify.java`, JDK
  standard library only, Bouncy Castle optional for the composite layer), Rust (`verifiers/rust`, no external crates;
  `verifiers/rust-composite` adds the composite layer) and Swift (`verifiers/swift`,
  reduced scope: no chain tip, no ML-DSA). The differential oracle (`verifiers/differential_oracle.py`) runs Python,
  JS, Go, Rust and Java on the same hostile inputs in CI and fails on any disagreement it does not declare by name and
  exact pattern (`DECLARED_DIVERGENCE`: layers a verifier does not check, such as entry signatures without a pinned key,
  counted as not checked by Python and Rust and FAIL in the others, or the ML-DSA-65 layer of a tip, unchecked by JS,
  Rust and Swift).
- **Conformance vectors:** `spec/vectors/` holds 11 normative ledger vectors with their expected receipts;
  `python3 conformance.py` exits 0 only if the reference reproduces all 11 (`"conformant": true, "vectors": 11`).
  Signature vectors are in `spec/vectors/signatures/`. Implementing the format elsewhere means matching these.
- **Used downstream, measured in their CI:** omega-cra-evol runs a job (`interop-newest-cryptovalid`) that writes a
  ledger with a signed tip and requires the newest release of this package to verify it, and to fail it once
  truncated; ap2-evidence-pack runs a job (`downstream-cryptovalid`) that clones this repository and runs its AP2
  front-end suites against each new build. Both were green on their last runs (2026-11-04 and 2026-11-05).
- **Archived** on Zenodo, concept DOI [10.5281/zenodo.22539578](https://doi.org/10.5281/zenodo.22539578).

## Core and experimental modules

The maintained core is the evidence format and what omega-cra-evol relies on. Every other module at the top of the
repository stays in the repository and in the wheel, is still run by the same CI (every `test_*.py`;
`fundcert_crosssource.py` has no test of its own), and is marked **experimental** in its module docstring: no new
scope is added to it. On 2026-11-15 `cryptovalid_checkpoint.py` and `cryptovalid_merkle.py` moved from the experimental
modules to the core, so that they verify the checkpoints of static CT logs (SPEC §13) and read the tiles of C2SP tiled
logs (SPEC §14); until that date they carried the same "no new scope" mark. In 0.31.0 `cryptovalid_composite.py`
moved to the core in the same way, because it now signs the composite layer of an entry (SPEC §34).

| Core | What it is |
|---|---|
| `SPEC_EVIDENCE_FORMAT.md` §1-7, §9, §10, §13, §14 | ledger container, closed entry schema, canonical JSON and hashing, evidence payload conventions, verification algorithm, versioning, conformance, Merkle proofs, evidence-pack receipt, checkpoint signatures of static CT logs, tiles of C2SP tiled logs |
| `verifier.py` | stdlib-only reference verifier (SHA-256 / SHA3-256 chains, strict JSON profile, signed tip check) |
| `cryptovalid_tip.py`, `ed25519_order.py`, `cvo_nucleo/` | signed chain tip (`cryptovalid_tip/1`); refusal of small- and mixed-order Ed25519 keys and R, since 0.34.0 in every Ed25519 verification of this repository under a key the caller gives (SPEC §35), with the code of omega-nucleo-comune (0.11.0 since 0.35.0) copied unmodified into `cvo_nucleo/` |
| `signer.py`, `cryptovalid_kms.py` | per-entry Ed25519 (+ optional ML-DSA-65) signatures; keys in a PKCS#11 HSM, AWS KMS, Vault Transit or a Nitrokey NetHSM |
| `cryptovalid_composite.py` | composite ML-DSA signatures of RFC 10073: verification of ML-DSA-65 with Ed25519, ECDSA P-256 or P-384, and since 0.32.0 of ML-DSA-87 with ECDSA P-384 (SPEC §29); signing with `id-MLDSA65-ECDSA-P384-SHA512` for the composite layer of an entry (SPEC §34, since 0.31.0) |
| `cryptovalid_tsa.py` | RFC 3161 timestamp client and token check; since 0.34.0 no certificate whose key rule 6 of the common core refuses (an Ed25519 or Ed448 key off the subgroup, an RSA key that fails NIST SP 800-89 §5.3.3) is given to openssl, and no CRL is read under one; a token established only through a key outside the sizes of that rule on the day of the check (RSA under 1900 bits, under 3000 from 2029-01-01, secp256k1, DSA) is refused, INDETERMINATE / CRYPTO_CONSTRAINTS_FAILURE_NO_POE of ETSI EN 319 102-1 V1.4.1 §5.2.8.4.1 (SPEC v0.21 §11 steps 7 and 8) |
| `cryptovalid_net.py` | the one rule every module follows when it opens a URL: schemes closed per caller (https; plain http only where the caller allows it), a loopback endpoint never asked through a proxy (since 2026-11-15) |
| `cryptovalid_merkle.py` (SPEC §9, §14) | RFC 6962 inclusion and consistency proofs; the tiles of C2SP tiled logs (tlog-tiles, static-ct-api: hash tiles, partial tiles, data tiles, entry bundles) checked against a checkpoint (since 2026-11-15) |
| `cryptovalid_checkpoint.py` (SPEC §13) | C2SP checkpoints and signed notes: Ed25519, ECDSA, Ed25519 and ML-DSA-44 cosignatures, and the RFC 6962 signatures of static CT logs (type 0x05, since 2026-11-15) |
| `evidence_pack.py`, `verify_evidence.py` (`auto`, `pack`, `ledger`; `checkpoint`, `tiles`, `vkey-rfc6962` since 2026-11-15, `tlog-proof` since 0.35.0) | auditor bundle and the `cryptovalid-verify` front-end |
| `conformance.py`, `spec/vectors/`, `verifiers/` | conformance vectors and the JS, Go, Java, Rust and Swift verifiers |

| Experimental | Modules |
|---|---|
| AP2 / SD-JWT dispute evidence (front-end to ap2-evidence-pack) | `verify_evidence.py ap2`, MCP tool `verify_ap2_evidence` |
| MCP server | `cryptovalid_mcp.py` |
| Receipts, monitor, witnesses, SCITT, COSE receipts, JWS | `cryptovalid_receipt.py`, `cryptovalid_monitor.py`, `cryptovalid_witness.py`, `cryptovalid_scitt.py`, `cryptovalid_cose_receipts.py`, `cryptovalid_jws.py` |
| High-frequency ingestion | `cryptovalid_ingest.py`, `verify_evidence.py archive` |
| eIDAS: EU trusted list (LOTL), qualified-ledger self-assessment, QEAA | `cryptovalid_lotl.py`, `eidas_ledger_check.py`, `cryptovalid_qeas.py` |
| Anchoring and retention: Solana, OpenTimestamps, heterogeneous anchors, re-anchor, WORM, pruning probe | `cryptovalid_solana.py`, `committed_attestation.py`, `cryptovalid_heterogeneous.py`, `cryptovalid_reanchor.py`, `cryptovalid_worm.py`, `cryptovalid_pruning_probe.py` |
| Confidential attestations (CLDMA, Pedersen commitments) | `cldma_confidential.py`, `pedersen_commit.py`, `verify_evidence.py cldma` |
| Agent decision receipts of other formats (ACTA, APS up to -06, Cedulon, Vaara -12 only) | `cryptovalid_acta.py`, `cryptovalid_aps.py`, `cryptovalid_cedulon.py`, `cryptovalid_vaara_receipt.py` |
| Domain records: DORA incidents, IRS 1099-DA transactions, fund metrics, microfinance | `dora_incident.py`, `tx_evidence.py`, `fundcert_canonical.py`, `fundcert_crosssource.py`, `microfinance.py` |
| Payment entry profile `cryptovalid-payment/1` and a "not before" bound from the NIST Randomness Beacon 2.0 (SPEC §18, §19), since 0.26.0; from drand's chain `quicknet` too (§19 rule 16), since 0.32.0 | `cryptovalid_beacon.py`, `cryptovalid_drand.py`, `verify_evidence.py beacon` |
| Integrity metadata (W3C SRI, as SD-JWT VC `#integrity` claims) and HTTP digests (RFC 3230, RFC 9530), since 0.26.0 | `cryptovalid_sri.py`, `cryptovalid_httpdigest.py` |
| SLH-DSA (FIPS 205) archival anchors `omega-slhdsa-anchor-v2`, verification only (SPEC §24; the `slh` extra), since 0.29.0 | `cryptovalid_slhdsa.py` |
| DSSE envelopes with in-toto Statements (GitHub and Sigstore attestations), verification only (SPEC §25), since 0.29.0 | `cryptovalid_dsse.py` |
| Behavioural anomalies on the actor-resource graph of a ledger (heat kernel, shuffle null, max-T; read-only, candidates for investigation, never a verdict; the `anomaly` extra, numpy), since 0.30.0 (2026-12-06) | `cryptovalid_anomaly.py` |
| Auditor report (HTML/PDF) | `cryptovalid_report.py` |
| Regulatory profiles (SPEC §8) | `refresh_regulatory.py`, `spec/regulatory_profiles.json` |
| Development tooling | `mutation_runner.py` |

Each experimental module documents its use in its docstring; 20 of the 38 also print their usage with `--help` (counted
on 2026-12-06: the modules whose docstring says "Status: EXPERIMENTAL", each run with `--help`). The
release history is in [CHANGELOG.md](CHANGELOG.md).

### What omega-cra-evol relies on

Measured on `f18097e` (master, 2026-11-12, when the project was named cra-evidence; omega-cra-evol since 0.10.0): it declares no runtime dependency on this package
(`dependencies = []`) and writes the ledger and the tip itself. What it relies on is the profile:

- the ledger profile of SPEC §1-3 and §5 (canonical JSON, `prev_hash` / `self_hash`, strict JSON acceptance, the
  64 MiB line bound of the Go verifier);
- the signed chain tip `cryptovalid_tip/1`, byte-identical payload;
- `verifier.verify_ledger(path)` and `verifier.verify_ledger(path, trusted_pubkey_hex=…, require_tip=True)`, which
  its interop test calls (PASS on a ledger it wrote, FAIL once truncated);
- the parser and canonical encoder of `verifiers/go`, `verifiers/rust` and `verifiers/js`, which its own verifiers
  reuse (its THIRD_PARTY_NOTICES.md names them).

It does not use `regulatory_ref`, the regulatory profiles, Merkle proofs, ingestion or any experimental module.

## Signed evidence

```bash
python3 signer.py keygen  signer.key                          # Ed25519 seed, mode 0600
python3 signer.py sign    ledger.jsonl  ledger.signed.jsonl  signer.key
python3 verifier.py       ledger.signed.jsonl                 # hash chain still PASS (stdlib only)
python3 signer.py verify  ledger.signed.jsonl --pubkey <hex>  # signatures PASS against the pinned key
```

The signature covers each entry's `self_hash`; `signature` / `signer` (and `signature_pq` / `signer_pq`) are excluded
from the content hash, so a signed ledger still passes the hash verifier unchanged. `signer verify` re-derives
`self_hash` from the content, so the chain checked is content → `self_hash` → signature. Without `--pubkey` the
receipt says `classical_status: unpinned`: the signatures were checked against the key the ledger carries.

**Hybrid post-quantum (opt-in):** `keygen --pq` also writes an ML-DSA-65 key (FIPS 204, PKCS#8); `sign --pq-key`
(or `--pq-kms <AWS KMS key>`) signs every `self_hash` with both keys; `verify --pubkey <hex> --pq-pubkey <b64>`
requires both layers. The FIPS 204 context is empty, so the JDK, OpenSSL 3.5 and Go verify the same bytes. The
ML-DSA-65 layer of entries and tip is checked by Python, Go (≥ 1.27) and Java (JDK 24+); JS, Rust and Swift report it
as unchecked.

**Since 0.35.0 (SPEC §36, §37)** every signature this package writes with Ed25519 can carry an ML-DSA one beside it:
the pack manifest (`evidence_pack.py build --pq-sign-key`), ingestion archives, checkpoints (`cryptovalid_checkpoint.py sign
--mldsa44-key`, a C2SP ML-DSA-44 cosignature), SCITT statements and receipts, COSE receipts, JWS, and the tip of the Go writer
(`cvappend -pq-tipkey`). It is a precaution for records kept for years. The receipt of a signed object says in one
member what was checked: `pq_outcome` is `failed`, `not_checked`, `protected`, `partial` or `none`. A layer that is there
and was not verified under a key you gave is `not_checked`, with a warning on stderr; `--strict-pq` makes it, and `none`,
exit 3. Taking the layer off is seen only by who gives the key: give it.

**Composite layer (opt-in, SPEC §34):** `keygen --composite` also writes an `id-MLDSA65-ECDSA-P384-SHA512` key of
RFC 10073 (`<keyfile>.composite`); `sign --composite-key` adds `signature_composite` / `signer_composite` to every
entry, over the same `self_hash`; `verify --composite-pubkey <b64> --require-composite` requires a valid composite
signature on every entry by the pinned key. A composite key whose ML-DSA half is also the `signer_pq` key is refused
(`composite_key_reuse`). The layer is verified, with the same reasons, by Python, Go (≥ 1.27), JavaScript (Node ≥ 24.8),
Java with Bouncy Castle on the class path (`java -cp bcprov-jdk18on-1.87.jar verifiers/java/CvVerify.java`: the JDK's
ML-DSA takes no context) and Rust (`verifiers/rust-composite`, which uses the RustCrypto crates; `verifiers/rust` keeps no
external crate). Where the cryptography is missing it is reported as `unverifiable`, a FAIL when the key is pinned;
`verifier.py`, `verifiers/rust` and Swift count it as unchecked. The vectors are in `spec/vectors/composite/`.

**Keys in an HSM or KMS** (`cryptovalid_kms.py`): the signature is delegated to a backend where the key is not
exportable; the format and the verifier do not change.

```bash
export CRYPTOVALID_PIN=****    # PKCS#11 (SoftHSM2, YubiHSM 2, smartcard): PIN from the environment, never on argv
python3 cryptovalid_kms.py keygen-hsm --backend \
  "pkcs11:module=/usr/lib/softhsm/libsofthsm2.so;token=cryptovalid;key=evidence;pin=env:CRYPTOVALID_PIN"
python3 signer.py sign ledger.jsonl ledger.signed.jsonl --backend "pkcs11:module=...;token=...;key=evidence"
python3 signer.py sign ledger.jsonl out.jsonl --backend "awskms:key_id=alias/cryptovalid;region=eu-south-1"
python3 signer.py sign ledger.jsonl out.jsonl --backend "vault:url=https://vault:8200;key=cryptovalid"
```

In CI, PKCS#11 is tested end to end against a real SoftHSM2 token, AWS KMS against its API contract (`MessageType RAW`,
`ED25519_SHA_512`) with an injected client, and Vault Transit against a local stub. Outside CI, on 2026-11-08,
signatures were measured against SoftHSM2 2.6.1, real AWS KMS (eu-central-1) and a Vault 1.20 dev server (logs not in
this repository); an ML-DSA-65 key in AWS KMS was verified live in 0.13.0. The Nitrokey NetHSM backend (`nethsm:`) is
exercised by `test_kms.py` against Nitrokey's public demo instance when it is reachable (an integration bench, never
key custody).

## Evidence pack

```bash
python3 evidence_pack.py build  pack_dir/  ledger.signed.jsonl  --subject "audit CUST-001" --sign-key signer.key
python3 evidence_pack.py verify pack_dir/          # or: cryptovalid-verify pack pack_dir/
python3 evidence_pack.py verify pack_dir/ --tsa-cert tsa.pem   # also check the RFC 3161 token against a TSA you trust
```

The pack holds the ledgers (only files that have the form of one go in: SPEC §32), a MANIFEST with per-file SHA-256, per-ledger hash and signature verdicts, signer keys,
entry count and head hash, an optional RFC 3161 token, and a human `SUMMARY.md`. `verify` returns `valid: true` only
if every digest matches, the manifest is self-consistent, every ledger passes its chain and its signatures, and a
claimed RFC 3161 token is not refuted; with `--sign-key` the manifest is authenticated (`manifest_authenticated`) and
a truncated ledger fails. The receipt states per subject what was checked and how it came out (`admission`,
`states`: SPEC §10), so a refused manifest is told apart from tampering.

## Choosing what is checked

```bash
cryptovalid-verify --list-checks pack                  # every check of a command: id, norm, always or added by a profile
cryptovalid-verify --list-checks --format json
cryptovalid-verify pack pack_dir/ --profile bank.json  # add requirements: a pinned signer, a verified RFC 3161 token
```

```json
{"profile_format": "cryptovalid-verify-profile/1", "name": "bank audit 2026",
 "require": {"pack": {"manifest_signer": "<64 hex>", "tsa_certs": ["tsa-root.pem"]},
             "ledger": {"log_key": "<64 hex>", "ledger_id": "<64 hex>"}}}
```

The list is printed from the tables the code reads when it writes each layer of a receipt, so it cannot drift from what
runs. A profile can only add requirements: the checks of each command (chain, hashes, signatures, closed forms, as
`--list-checks` shows them) always run, and no member or option turns them off. An unknown member, a wrong type, `false`, a key written twice or a malformed file is
refused with the reason, exit 2. The receipt names the profile (`name`, the SHA-256 of its bytes and of each
certificate or CRL file it names, or `"default"`) and the state of each requirement; a requirement that cannot be
checked here leaves the result not valid. Members,
rules and the norm behind each one: SPEC §23.

## Checkpoints and tiles of transparency logs

```bash
cryptovalid-verify vkey-rfc6962 --name <origin> --key-b64 <key of the CT log list entry>   # vkey of a static CT log
cryptovalid-verify checkpoint checkpoint.txt --vkey <vkey>                                 # SPEC §13
cryptovalid-verify tlog-proof a.tlog-proof --leaf entry.bin --vkey <vkey> --witness-vkey <vkey>   # SPEC §38 (since 0.35.0)
cryptovalid-verify tiles log_dir/ --vkey <vkey> --profile static-ct-api                    # SPEC §14 (or tlog-tiles)
```

The same commands as `python3 cryptovalid_checkpoint.py verify|tiles|tlog-proof|vkey-rfc6962`, run by the same code. `auto` on a
checkpoint file or on a directory holding `tile/` names the command to run: it has no trusted key to verify them with.

## Guarantees and assumptions

What a PASS means, and what it does not:

- **Bare chain:** internally consistent, unmodified entries in order. It cannot see truncation or a suffix
  re-chained by someone with write access; the receipt's `scope` field says so.
- **Signed tip, with the trusted log key:** truncation, a rewritten tail and unsealed appends become named FAILs
  (`tail_truncated`, `tail_rewritten`, `unsealed_tail`). A holder of the log key can still truncate and re-sign
  (key custody belongs in an HSM/KMS); a rollback to an older genuine tip passes unless `--tip-not-before` is given or
  the tip is compared with a copy kept elsewhere; when one key signs several ledgers, `--expect-ledger-id` binds the
  tip to its chain. Without a trusted key the tip is not checked (`tip_untrusted`), never a PASS.
- **Expected ledger:** `--expect-ledger-id <self_hash of entry 0>` is compared with the file's entry 0 with or without
  a tip (`ledger_id_mismatch`), and `--tip-not-before` makes the tip required (SPEC §17, since 0.25.1: until 0.25.0 both
  were applied only when a trusted tip was checked, so without one another ledger was PASS).
- **Signatures:** prove which key sealed each entry; they count only against a key the relying party pins. A
  non-exportable key does not stop a compromised host from asking the HSM to sign; KMS policy, rotation and
  revocation are part of the perimeter.
- **Time:** entry timestamps come from the writer's clock. An RFC 3161 token proves the data existed at the TSA's
  time; the evidence pack checks the token's status and its binding to the manifest, and the TSA's signature only
  against a TSA certificate you pin (`evidence_pack.py verify DIR --tsa-cert PEM`: `time_anchor: verified`; without a
  pin `tsa_not_checked`; a token of another TSA is `tsa_unresolved` and, since SPEC §22 rule 7 (0.28.0), the pack is
  not valid, exit 1, as a pack without a token under a pin: until 0.27.0 it was not a failure). Revocation of the TSA certificate
  is not checked. Between an event and its anchor, a root-level attacker on the writer can re-write and re-seal.
- **Completeness:** an append-only log proves what it contains, never that everything that should have been recorded
  was.
- **Post-quantum:** Ed25519 and the RSA/ECDSA signatures of TSA tokens do not survive a quantum adversary; the
  ML-DSA-65 layer is opt-in and counts only when its key is pinned; a layer taken off together with its
  declaration leaves no trace, so `pq_outcome: none` is not a proof that there never was one.
- **What it is not:** not proof that the recorded facts are true, not an HSM, not a qualified trust service, not a
  conformity assessment or certification under any of the Regulations named above, and not legal advice.

The detailed threat analysis of each release is in [CHANGELOG.md](CHANGELOG.md); key handling is in
[docs/KEY_LIFECYCLE.md](docs/KEY_LIFECYCLE.md).

## Install (pip)

```bash
pip install cryptovalid-opencore
```

The hash-chain verifier needs only the standard library. Signing and signature verification (Ed25519, ECDSA,
ML-DSA-65, COSE, JWS, AP2) need `cryptography` (≥ 48: the floor where ML-DSA-65 works; measured with 48.0.0 and
50.0.x), installed with the `sign` extra:

```bash
pip install 'cryptovalid-opencore[sign]'
```

AP2 dispute evidence (experimental) needs the `ap2` extra (`'cryptovalid-opencore[ap2]'`), which installs
ap2-evidence-pack >= 1.16.0, < 2 from PyPI; without it `cryptovalid-verify ap2` is a refusal that names the extra
(exit 1). From 0.23.0, PyPI carries the wheel and sdist attached to the GitHub Release of the same version (the same bytes,
listed in its `SHA256SUMS`; earlier releases are on GitHub and the index below only). An index that links only those release files, with `#sha256=` fragments that pip verifies, is at
`https://robertolocatelli81-dev.github.io/pypi/` (`pip install --index-url … cryptovalid-opencore`). All documented `python3 <file>.py` commands also work from a clone.

### In a GitHub Actions workflow

```yaml
- uses: robertolocatelli81-dev/cryptovalid-opencore@v0.35.0
  with:
    args: auto evidence/
```

The action (`action.yml`, SPEC §27) downloads the wheel of that release, verifies its build provenance with
`gh attestation verify` (built by this repository's `release-build.yml` at the tag), installs it in a new virtual
environment and runs `cryptovalid-verify` with `args`; the step fails unless the verdict is valid (exit 0). With
`strict-pq: true` (default `false`) it also fails, exit 3, when the post-quantum outcome is not `protected`.

## Credits

Other people's work this repository uses, each under its own licence:

- **Test vectors copied here**, with their licence next to them: FiloSottile/sunlight (ISC) and FiloSottile/torchwood
  (BSD-3-Clause) in `testdata/interop/`; action-state-group/scitt-cose at commit e76bbfdf7a02 (Apache-2.0, with its
  NOTICE) in `spec/vectors/scitt-cose/`; NIST Randomness Beacon 2.0 pulses (U.S. government work, 17 U.S.C. §105) in
  `spec/vectors/beacon/nist/` (with the statement NIST asks for, `NIST-STATEMENT.txt`); tokens of public time-stamping
  services in `spec/vectors/rfc3161/`; RFC 3161 tokens committed in thebristolsound/birdbrain (MIT), esig/dss of the
  European Commission (LGPL-2.1) and dfandrich/fileviewinfo (MIT), licence text beside them, in
  `spec/vectors/rfc3161/third_party/`; the Cedar policy and the key-window, chain-link and embedded-key vectors of
  ScopeBlind/agent-governance-testvectors (Apache-2.0, licence text beside them) and receipts made with protect-mcp 0.29.0 (MIT) in `examples/acta/`;
  84 SLH-DSA sigVer cases of NIST ACVP-Server (NIST notice kept) in `spec/vectors/slhdsa/`; the KAT-39 MMR vectors of
  forestrie/protocol (MIT) in `spec/vectors/forestrie-mmr/` and the CLL proof vectors of
  action-state-group/agent-action-capsule (BSD-3-Clause) in `spec/vectors/aac-cll-mmr/` and its Ed25519 vectors in
  `spec/vectors/aac-cll-ed25519/`; the Ed25519 edge cases of C2SP/CCTV (BSD-3-Clause) in `spec/vectors/cctv-ed25519/`;
  the tlog-proof and the cosigned checkpoints of hupe1980/factlog (MIT or Apache-2.0) in `spec/vectors/factlog/`,
  each with its licence text;
  the text of RFC 10073 (IETF Trust and the document authors), in full and without modification, in
  `spec/vectors/rfc10073/`; two drand signatures from the tests of drand/tlock and drand/drand-client (MIT or
  Apache-2.0, licence texts beside them) in `spec/vectors/beacon/drand/`. See [NOTICE](NOTICE).
- **Code ported from the author's other projects** (Apache-2.0 unless named): the SLH-DSA anchor verification of
  pq-scitt (`cryptovalid_slhdsa.py`); the DSSE envelope verification of omega-evidence (`cryptovalid_dsse.py`).
  `action.yml` follows the action of omega-cra-evol (AGPL-3.0, same author). The DSSE specification's test vector
  (secure-systems-lab/dsse v1.0.2, Apache-2.0) is in `test_dsse_20261123.py`.
- **Data not shipped**: no ISO 4217 table; `tools/iso4217_table.py` builds the one you pin (`--currency-table`) from your
  own download of list one (SPEC §18 "Currencies").
- **Libraries that two verifiers use for the composite layer** (SPEC §34), not copied here: the RustCrypto crates `ml-dsa`,
  `p384` and `sha2` (Apache-2.0 or MIT) with the crates of `verifiers/rust-composite/Cargo.lock` (Apache-2.0 or MIT;
  `subtle` is BSD-3-Clause), and Bouncy Castle
  `bcprov-jdk18on` (Bouncy Castle Licence, MIT style).
- **Independent implementations used as oracles in the tests** (not part of the package): pycose 1.1.0 (BSD-3-Clause)
  with cbor2 5.4 (MIT) for COSE_Sign1; golang.org/x/mod v0.44.0 (BSD-3-Clause), github.com/transparency-dev/formats at
  v0.1.2-0.20260916152522-091ce41666c0 (Apache-2.0), filippo.io/sunlight and filippo.io/torchwood (ISC, BSD-3-Clause)
  and filippo.io/mldsa (BSD-3-Clause) for notes, checkpoints and tiles (`verifiers/note_oracle`, `verifiers/tile_oracle`);
  @veritasacta/verify 0.10.18 (Apache-2.0) for the Acta receipts; py_arkworks_bls12381 0.5.0 (MIT or Apache-2.0), run
  on 2026-12-11 against `cryptovalid_drand.py` (CHANGELOG 0.32.0).
- **Libraries and tools at run time**: OpenSSL (Apache-2.0) for RFC 3161 tokens and certificate chains; pyca/cryptography
  (Apache-2.0 or BSD-3-Clause); slh-dsa (colinxu2020/slhdsa, LGPL-3.0-or-later, the optional `slh` extra) for SLH-DSA.
- **Formats and prior art** cited where they are used: the deployed NIST Beacon 2.0 serialization, cross-checked with
  clcert/beacon-verifier (MIT, no code copied; SPEC §19); drand's specification and sources and RFC 9380 (SPEC §19 rule
  16); Tierion's Chainpoint and IACR ePrint 2019/644 (SPEC §19 rule 10); the RFCs, C2SP specifications, W3C and IETF
  drafts named with their versions in the SPEC.

## Licence, contact, citation

- **Licence:** AGPL-3.0-or-later, see [LICENSE](LICENSE). No commercial licence, paid pilot or support contract is
  offered at present: the project is free and open-source software, provided without warranty as the licence states.
- **Contributing:** reports and interoperability results are welcome; code contributions are not accepted at
  present ([CONTRIBUTING.md](CONTRIBUTING.md)). Who decides: [GOVERNANCE.md](GOVERNANCE.md). Help:
  [SUPPORT.md](SUPPORT.md). The declared API: [API.md](API.md).
- **Contact:** issues and [Discussions](https://github.com/robertolocatelli81-dev/cryptovalid-opencore/discussions)
  of this repository (interoperability reports and divergences found by your own verifier are welcome).
  Security reports, privately: [SECURITY.md](SECURITY.md).
- **Citation:** DOI [10.5281/zenodo.22539578](https://doi.org/10.5281/zenodo.22539578) (concept DOI: always the
  latest version).
- **Digital Public Good candidate** for SDG 16 (accountable institutions) and SDG 9 (open infrastructure): see
  [DPG_NOMINATION.md](DPG_NOMINATION.md).
- Author: Roberto Locatelli, 2026. Public interventions by his AI agent (Noûs) are signed as such.
- Changes: [CHANGELOG.md](CHANGELOG.md).
