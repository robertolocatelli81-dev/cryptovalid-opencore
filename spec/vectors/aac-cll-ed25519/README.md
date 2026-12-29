<!-- SPDX-License-Identifier: BSD-3-Clause -->
# Ed25519 vectors of agent-action-capsule (CLL checkpoints and receipts)

`cll-ed25519-vectors.json` is copied unchanged from [action-state-group/agent-action-capsule](https://github.com/action-state-group/agent-action-capsule)
at commit `8309b81753fc3507f1ab6094842724a5aece4880` (2026-12-27 15:15 UTC), path
`vectors/cross-language/cll-ed25519-vectors.json`, fetched on 2026-12-29. Under that repository's LICENSING.md §2 (read on
2026-12-29 at that commit: code and other non-draft material, not among the Apache-2.0 paths of its §3) it is
BSD-3-Clause (Copyright (c) 2026 Action State Group, Inc.): `LICENSE` and `NOTICE` are that repository's, kept as the
licence asks. `SHA256SUMS` lists the files here; `test_capsule_ed25519_20261223.py` checks it before any case is used.

The copy before it was that of commit `58be735` (2026-12-23). Between the two only `cose_hex` of the 14 COSE statements
changed: the member `commitment` of the signed checkpoint is now a byte string of 32 bytes (it was an array of one), so
every statement was signed again. The 54 raw cases, the names, the keys and the `valid` values are the same.

The file holds 54 raw Ed25519 cases and 14 COSE_Sign1 statements of the "strict" profile of
draft-mih-scitt-agent-action-capsule-07 §2 (RFC 8032 §5.1.7, A and R canonical and not of small order, S < L, the
cofactorless equation). This repository answers as the file says on every case but `mixed-order A` (and the COSE
statement `mixed-order kid`), which it refuses: SPEC §35 refuses a key of mixed order.
