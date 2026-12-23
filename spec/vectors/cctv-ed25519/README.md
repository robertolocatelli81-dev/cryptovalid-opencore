<!-- SPDX-License-Identifier: BSD-3-Clause -->
# Ed25519 edge-case vectors of C2SP/CCTV

`ed25519vectors.json` is copied unchanged from [C2SP/CCTV](https://github.com/C2SP/CCTV) at commit
`b88c4b206254ac543df240097e0f1fcc6a664821` (2026-11-01), path `ed25519/ed25519vectors.json`, fetched on 2026-12-23 (the
last commit that changed the file is `0fb2c3b5dc50437ce3272abcbec7567dde497047`, 2023-04-01). `LICENSE` is the
licence of that directory (BSD-3-Clause, Copyright 2019 Google LLC, Copyright 2022 Filippo Valsorda), read on
2026-12-23 at that commit and kept as it asks. `SHA256SUMS` lists the files here; `test_cctv_ed25519_20261223.py`
checks it before any case is used.

The file holds 914 signatures over the messages `ed25519vectors <n>`, each with the flags of what is unusual in A, R
and S, and no expected verdict. `test_cctv_ed25519_20261223.py` writes the two it asserts: RFC 8032 §5.1.3 and §5.1.7
(a case flagged `non_canonical_A` or `non_canonical_R` is refused) and SPEC §35 rule 1 (also `low_order_A`,
`low_order_R`, `low_order_component_A` and `low_order_residue` are refused; every other case is accepted).
