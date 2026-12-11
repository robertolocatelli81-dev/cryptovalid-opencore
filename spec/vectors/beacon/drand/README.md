<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# drand vectors (SPEC v0.19 §19 rule 16)

No terms of use for the rounds were found on 2026-12-11 on drand.love, on docs.drand.love or in the description of drand's HTTP API
(drand/drand-docs, `src/drand-api-v2.yaml`). So no file here was taken from the API. The two signatures come from the
tests of two drand repositories, whose licences (MIT or Apache-2.0, at the user's choice) allow copies; they are used
here under the MIT licence, whose texts are beside the files.

- `round_12040883.json`: round 12040883 of `quicknet`, in the form of `/v2/chains/<chain hash>/rounds/<round>`. The
  signature is the one of `TestDecryptText` in `tlock_test.go` of drand/tlock (commit 11afe7ed34ed88a603b71b953e6d743b193f85d2);
  the round number is in the header of the ciphertext of that test (`tlock 12040883 52db9ba7…`). The JSON was written here.
- `other_chain_round_38.json`: round 38 of the chain `walkthrough`, same scheme and another key: `round`, `randomness`,
  `signature` and the chain's `public_key` from `test/beacon-verification.test.ts` of drand/drand-client (commit
  a9c24d4c58e6bb90e198ed25c17fdaece65387ae). The JSON was written here.

`conformance.json` of the folder above has the cases made from the first file. The five hash-to-curve vectors of
`test_beacon_drand_20261211.py` are those of RFC 9380, Appendix J.9.1.

```
dbd55cf5d5fb2bee569ac97085470a362ea7082fe9324ac2e0cbcde4ef2939b5  round_12040883.json
2bc5a721bfb274275b3690a173c099d4cfc7d49121a4127b4cf1b71253132f2c  other_chain_round_38.json
99796f0e69dea23a84b8019ba066feaf321d19560f321841f987bdeab81cf6a5  LICENSE.tlock
508a77d2e7b51d98adeed32648ad124b7b30241a8e70b2e72c99f92d8e5874d1  LICENSE.drand-client
```
