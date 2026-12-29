<!-- SPDX-License-Identifier: Apache-2.0 -->
# Transparency vectors of factlog (C2SP tlog-proof, checkpoint, cosignatures)

Copied unchanged from `vectors/` of [hupe1980/factlog](https://github.com/hupe1980/factlog), a Rust program, at commit
`06512dcce0256735a73e3a7f31111c3522143445` (2026-12-29 11:17 UTC), fetched on 2026-12-29. The project is "MIT OR
Apache-2.0" (README, Cargo.toml, LICENSE-APACHE and LICENSE-MIT, read on 2026-12-29 at that commit), Copyright 2026 Frank
Hübner; taken here under the Apache License 2.0, whose text with that notice is `LICENSE` (its LICENSE-APACHE). The
project has no NOTICE file. `SHA256SUMS` lists the files here; `test_tlog_proof_20261229.py` checks it before any is used.

| file | what it is (from the project's `vectors/MANIFEST`) |
|---|---|
| `record-3.tlog-proof` | the c2sp.org/tlog-proof@v1 of record 3 (index 2) of a log of 6 records |
| `checkpoint.vkeys` | the two keys of the log, ML-DSA-44 (0x06) and Ed25519 (0x01) |
| `checkpoint.cosigned`, `cosigner.vkey` | its checkpoint cosigned by a factlog witness, and that witness's ML-DSA-44 key |
| `checkpoint.witnessed`, `witness.vkeys` | the same checkpoint cosigned, says the project, by an independent implementation with an ML-DSA-44 and an Ed25519 (0x04) key |
| `intact.leaves` | the leaf hash of every record and the root of the tree |

Not copied: the other files of `vectors/`, which are of factlog's own record format.
