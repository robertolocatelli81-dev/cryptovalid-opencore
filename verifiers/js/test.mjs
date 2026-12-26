// Professional test suite for the independent CryptoValid verifier.
// Runs the normative conformance vectors, positive+negative controls, an Ed25519
// signature round-trip, AND cross-checks every vector against the REFERENCE Python
// verifier (verifier.py at the repo root) as an independent oracle — so a bug that makes us
// wrongly agree with ourselves is caught by disagreement with the reference.
import { verifyLedger, conformance, jsonNestingDepth, hasLoneSurrogate, MAX_JSON_DEPTH, checkTip, tipPayload, parseInstant, readLedgerInput, LEDGER_TOO_LARGE, LEDGER_NOT_REGULAR, inputTooComplex, MAX_INPUT_LINES, MAX_JSON_TOKENS } from "./cvverify.mjs";
import { readFileSync, writeFileSync, mkdtempSync, openSync, closeSync, existsSync } from "node:fs";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const VDIR = join(HERE, "..", "..", "spec", "vectors");
const REF = join(HERE, "..", "..", "verifier.py");
let pass = 0, fail = 0;
const ok = (name, cond, extra = "") => { if (cond) pass++; else { fail++; console.log("FAIL", name, extra); } };

// 1) conformance against the normative vectors
const conf = conformance(VDIR);
ok("conformance: all normative vectors", conf.conformant, JSON.stringify(conf.results.filter((r) => !r.conform)));

// 2) cross-oracle: same verdict/chain_integrity as the reference Python verifier
for (const f of ["valid_sha256.jsonl", "valid_sha3_256.jsonl", "bad_idx.jsonl", "broken_link.jsonl", "tampered_content.jsonl", "canonical_unicode.jsonl"]) {
  const mine = verifyLedger(readFileSync(join(VDIR, f), "utf-8"));
  let ref;
  try { ref = JSON.parse(execFileSync("python3", [REF, join(VDIR, f)], { encoding: "utf-8" })); }
  catch (e) { ref = JSON.parse(e.stdout || "{}"); }   // verifier exits nonzero on FAIL
  ok(`oracle verdict ${f}`, mine.verdict === ref.verdict, `js=${mine.verdict} py=${ref.verdict}`);
  ok(`oracle chain ${f}`, mine.chain_integrity === ref.chain_integrity);
  ok(`oracle algo ${f}`, mine.algorithm === ref.algorithm_used, `js=${mine.algorithm} py=${ref.algorithm_used}`);
  ok(`oracle entries ${f}`, mine.entries === ref.entries_count, `js=${mine.entries} py=${ref.entries_count}`);
}

// 3) positive + negative controls (the bench must be able to FAIL)
const valid = readFileSync(join(VDIR, "valid_sha256.jsonl"), "utf-8");
ok("positive: valid ledger PASS", verifyLedger(valid).verdict === "PASS");
const lines = valid.trim().split("\n").map((l) => JSON.parse(l));
const tampered = [...lines]; tampered[1] = { ...tampered[1], data: { a: 999 } };
ok("negative: tampered content FAIL", verifyLedger(tampered.map((e) => JSON.stringify(e)).join("\n")).verdict === "FAIL");
const relinked = [...lines]; relinked[1] = { ...relinked[1], prev_hash: "0".repeat(64) };
ok("negative: broken link FAIL", verifyLedger(relinked.map((e) => JSON.stringify(e)).join("\n")).verdict === "FAIL");
const reidx = [...lines]; reidx[1] = { ...reidx[1], idx: 7 };
ok("negative: bad idx FAIL", verifyLedger(reidx.map((e) => JSON.stringify(e)).join("\n")).verdict === "FAIL");
ok("negative: wrong algo FAIL", verifyLedger(valid, { algo: "sha3_256" }).verdict === "FAIL");

// 4) Ed25519 signature round-trip (build a signed entry the way the reference does)
let publicKey, privateKey, signerHex, sig;
function newKey() {
  ({ publicKey, privateKey } = generateKeyPairSync("ed25519"));
  signerHex = Buffer.from(publicKey.export({ type: "spki", format: "der" }).subarray(-32)).toString("hex");
}
function canonHash(entry) {
  const d = {}; for (const k of Object.keys(entry).sort()) if (!["self_hash", "signature", "signer", "signature_pq", "signer_pq", "tsa_token"].includes(k)) d[k] = entry[k];
  // reuse the module's canonical by re-verifying a whole ledger below instead of duplicating here
  return d;
}
const base = { idx: 0, ts: "2026-09-02T00:00:00Z", data: { event: "signed" }, prev_hash: "0".repeat(64) };
// compute self_hash via the module itself: build unsigned, verify to learn the hash it expects
const unsignedLine = JSON.stringify(base);
const probe = verifyLedger(JSON.stringify({ ...base, self_hash: "x" }));   // FAIL, but tells us nothing; compute directly:
const canonical = JSON.stringify(Object.fromEntries(Object.keys(base).sort().map((k) => [k, base[k]])));
const selfHash = createHash("sha256").update(Buffer.from(
  "{" + Object.keys(base).sort().map((k) => JSON.stringify(k) + ":" + JSON.stringify(base[k])).join(",") + "}", "utf-8")).digest("hex");
// a key whose signature has a "+" or a "/": without one (about 1 key in 15) the URL-safe case of 4b was not a case and
// the count was 214 instead of 215
do { newKey(); sig = edSign(null, Buffer.from(selfHash, "utf-8"), privateKey).toString("base64"); } while (!/[+/]/.test(sig));
const signed = { ...base, self_hash: selfHash, signature: sig, signer: signerHex };
const rSig = verifyLedger(JSON.stringify(signed));
ok("signature: valid signed ledger PASS + all_verified", rSig.verdict === "PASS" && rSig.signatures && rSig.signatures.all_verified, JSON.stringify(rSig.signatures));
const badSig = { ...signed, signature: Buffer.from("x".repeat(64)).toString("base64") };
const rBad = verifyLedger(JSON.stringify(badSig));
ok("signature: forged signature not all_verified", rBad.signatures && !rBad.signatures.all_verified);
ok("signature: pubkey pin mismatch flagged", !verifyLedger(JSON.stringify(signed), { pubkey: "00".repeat(32) }).signatures.all_verified);
// 4a) SPEC §3 (12/10/2026, 0.20.2): tsa_token, an RFC 3161 token over self_hash, is outside the canonical form like the
//     signatures. Until 0.20.1 it was inside: attached after hashing it was a hash failure, hashed as content it passed.
{
  const rAtt = verifyLedger(JSON.stringify({ ...signed, tsa_token: "AAAA" }), { pubkey: signerHex });
  ok("tsa_token attached after hashing: PASS, signatures still verified", rAtt.verdict === "PASS" && rAtt.signatures.all_verified, JSON.stringify(rAtt));
  const withTsa = { ...base, tsa_token: "AAAA" };
  const hIn = createHash("sha256").update(Buffer.from("{" + Object.keys(withTsa).sort().map((k) => JSON.stringify(k) + ":" + JSON.stringify(withTsa[k])).join(",") + "}", "utf-8")).digest("hex");
  const rIn = verifyLedger(JSON.stringify({ ...withTsa, self_hash: hIn }));
  ok("tsa_token hashed as content: hash failure, FAIL", rIn.verdict === "FAIL", JSON.stringify(rIn));
}

// 4b) audit V1 #12 and A16 (30/09/2026): strict signature/signer decoding, as Python signer.py and Java; and with --pubkey a
//     signature layer that does not verify fails the run (verdict FAIL, exit 1), as Java -pubkey
{
  const pk = signerHex;
  const variants = {
    "junk chars in signature": sig.slice(0, 10) + "!\n " + sig.slice(10),
    "signature without padding": sig.replace(/=+$/, ""),
    "URL-safe alphabet": sig.replace(/\+/g, "-").replace(/\//g, "_"),
  };
  for (const [name, s] of Object.entries(variants)) {
    const r = verifyLedger(JSON.stringify({ ...signed, signature: s }));
    ok(`strict b64: ${name} not all_verified`, r.signatures && !r.signatures.all_verified && r.signatures.failures[0].reason === "malformed_signature_field");
  }
  for (const [name, sg] of Object.entries({ "signer upper-case": pk.toUpperCase(), "signer 65 hex": pk + "0", "signer with zz": pk.slice(0, 62) + "zz" })) {
    const r = verifyLedger(JSON.stringify({ ...signed, signer: sg }));
    ok(`strict signer: ${name} not all_verified`, r.signatures && !r.signatures.all_verified);
  }
  ok("pinned pubkey + valid signature: PASS", verifyLedger(JSON.stringify(signed), { pubkey: pk }).verdict === "PASS");
  const broken = verifyLedger(JSON.stringify(badSig), { pubkey: pk });
  ok("pinned pubkey + broken signature: verdict FAIL", broken.verdict === "FAIL" && broken.errors.some((e) => e.error.startsWith("signatures_failed")));
  ok("the independent receipt carries the FAIL too (NEMESIS JS6)", broken.independent_receipt_sha256 !== verifyLedger(JSON.stringify(signed)).independent_receipt_sha256);
  const { signature: _s, signer: _g, ...unsignedValid } = signed;   // a valid chain entry, no signature fields
  ok("control: unsigned valid entry PASSES without --pubkey", verifyLedger(JSON.stringify(unsignedValid)).verdict === "PASS");
  ok("pinned pubkey + no signature at all: verdict FAIL", verifyLedger(JSON.stringify(unsignedValid), { pubkey: pk }).verdict === "FAIL");
  // 0.21.0 (SPEC v0.4 §5 step 5): without a key a layer that does not verify is a FAIL too (until 0.20.3 PASS, reported)
  const nokey = verifyLedger(JSON.stringify(badSig));
  ok("no pubkey: broken signature FAIL, named", nokey.verdict === "FAIL" && !nokey.signatures.all_verified && nokey.chain_integrity === true
     && nokey.errors.some((e) => e.error.startsWith("signatures_failed: the signature layer the ledger carries")), JSON.stringify(nokey.errors));
}

// 5) robustness: never throws on garbage
for (const g of ["", "not json\n{}", "{}\n", "null\n", "[1,2]\n"]) {
  try { const r = verifyLedger(g); ok("robust: " + JSON.stringify(g).slice(0, 14), r.verdict === "FAIL" || r.verdict === "PASS"); }
  catch (e) { ok("robust: " + JSON.stringify(g).slice(0, 14), false, e.message); }
}


// Adversarial review: duplicate JSON keys must be rejected (hash malleability)
{
  const dup = '{"idx":0,"ts":"t","data":{"evil":1},"data":{"real":1},"prev_hash":"' + "0".repeat(64) + '","self_hash":"x"}';
  ok("dup-key rejected", verifyLedger(dup).verdict === "FAIL");
}

// 6) acceptance-profile pre-scans shared with Python and Go (verifiers/go/vectors.json, 14/09/2026)
{
  const vec = JSON.parse(readFileSync(join(HERE, "..", "go", "vectors.json"), "utf-8"));
  for (const r of vec.refuse) ok(`refuse: ${r.why}`, verifyLedger(r.text).verdict === "FAIL");
  ok("depth scanner ignores brackets in strings", jsonNestingDepth('{"a":"[[[["}') === 1);
  ok("depth 600 refused", verifyLedger('{"idx":0,"d":' + "[".repeat(600) + "]".repeat(600) + "}").verdict === "FAIL" && MAX_JSON_DEPTH === 512);
  ok("malformed escape is not labelled lone_surrogate", !hasLoneSurrogate('{"k":"\\uzzzz"}') && verifyLedger('{"k":"\\uzzzz"}').verdict === "FAIL");
  ok("lone surrogate scanner", hasLoneSurrogate('{"k":"\\ud800"}') && hasLoneSurrogate('{"k":"\\udc00"}') && !hasLoneSurrogate('{"k":"\\ud83d\\ude00"}') && !hasLoneSurrogate('{"k":"\\\\ud800"}'));
  const mk = (raw) => { const e = { idx: 0, ts: "t", prev_hash: "0".repeat(64), data: JSON.parse(raw) }; const d = { ...e }; e.self_hash = createHash("sha256").update(Buffer.from(canonRef(d))).digest("hex"); return e; };
  const canonRef = (o) => execFileSync("python3", ["-c", "import json,sys; print(json.dumps(json.load(sys.stdin), sort_keys=True, separators=(',',':')), end='')"], { input: JSON.stringify(o), encoding: "utf-8" });
  ok("valid pair still PASS", verifyLedger(JSON.stringify(mk('{"k":"\\ud83d\\ude00"}'))).verdict === "PASS");
  const lone = JSON.stringify(mk('{"k":"\\ud800"}'));   // JSON.stringify keeps \ud800 as an escape
  ok("lone surrogate ledger FAIL (was PASS before 14/09)", verifyLedger(lone).verdict === "FAIL");
}

// 7) signed chain tip (15/09/2026): the tail limit moves. Positive control first: the bare chain PASSES on a
//    truncated file; with the tip and the trusted key it is a named FAIL. Cross-language: a tip signed by the
//    Python reference must verify here (same signed bytes).
{
  const canonRef = (o) => execFileSync("python3", ["-c", "import json,sys; print(json.dumps(json.load(sys.stdin), sort_keys=True, separators=(',',':')), end='')"], { input: JSON.stringify(o), encoding: "utf-8" });
  const chain = []; let prev = "0".repeat(64);
  for (let i = 0; i < 6; i++) { const e = { idx: i, ts: "t", prev_hash: prev, data: { i } }; e.self_hash = createHash("sha256").update(Buffer.from(canonRef({ ...e }))).digest("hex"); prev = e.self_hash; chain.push(e); }
  const text = (n) => chain.slice(0, n).map((e) => JSON.stringify(e)).join("\n") + "\n";
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pkHex = publicKey.export({ type: "spki", format: "der" }).subarray(12).toString("hex");
  const sign = (entries, tip, ts, lid = chain[0].self_hash) => ({ kind: "cryptovalid_tip/1", entries, ledger_id: lid, tip_sha256: tip, ts, log_pubkey_hex: pkHex, signature_hex: edSign(null, tipPayload(entries, lid, tip, ts), privateKey).toString("hex") });
  const tip = sign(6, chain[5].self_hash, "2026-09-15T07:00:00+00:00");
  ok("tip payload bytes = Python oracle", tipPayload(3, "cd".repeat(32), "ab".repeat(32), "T").toString() === '{"entries":3,"kind":"cryptovalid_tip/1","ledger_id":"' + "cd".repeat(32) + '","tip_sha256":"' + "ab".repeat(32) + '","ts":"T"}');
  ok("tip: another ledger's tip named", verifyLedger(text(6), { tip: sign(6, chain[5].self_hash, "2026-09-15T07:00:00Z", "ef".repeat(32)), trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tip_of_another_ledger")));
  ok("tip: expected ledger id enforced", verifyLedger(text(6), { tip, trustedPubkey: pkHex, expectLedgerId: "ef".repeat(32) }).errors.some((e) => e.error.startsWith("ledger_id_mismatch")) && verifyLedger(text(6), { tip, trustedPubkey: pkHex, expectLedgerId: chain[0].self_hash }).verdict === "PASS");
  ok("tip: a trusted log key makes the tip required (SPEC §22 rule 1)", (() => { const r = verifyLedger(text(6), { trustedPubkey: pkHex }); return r.verdict === "FAIL" && r.tip === null && r.errors.some((e) => e.error.startsWith("tip_missing")); })() && verifyLedger(text(6), {}).verdict === "PASS");
  ok("tip: intact PASS trusted", (() => { const r = verifyLedger(text(6), { tip, trustedPubkey: pkHex }); return r.verdict === "PASS" && r.tip.ok && r.tip.trusted; })());
  ok("positive control: bare chain PASSES on truncated file", verifyLedger(text(5)).verdict === "PASS");
  ok("tip: truncation named", verifyLedger(text(5), { tip, trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tail_truncated")));
  ok("tip: unsealed append named", verifyLedger(text(6) + JSON.stringify({ ...chain[5], idx: 6, prev_hash: chain[5].self_hash }) + "\n", { tip, trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("unsealed_tail") || e.error.startsWith("hash")));
  ok("tip: rewritten tail named", verifyLedger(text(6), { tip: sign(6, "11".repeat(32), "2026-09-15T07:00:00Z"), trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tail_rewritten")));
  ok("tip: non-hex / quoted fields refused before signing", verifyLedger(text(6), { tip: { ...tip, ts: 'a"b' }, trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tip_invalid")));
  ok("tip: foreign key refused", verifyLedger(text(6), { tip, trustedPubkey: "22".repeat(32) }).errors.some((e) => e.error.startsWith("tip_invalid")));
  ok("tip: tampered field refused", verifyLedger(text(6), { tip: { ...tip, entries: 5 }, trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tip_invalid")));
  ok("tip: no trusted key → tip NOT checked, chain verdict only", (() => { const r = verifyLedger(text(6), { tip }); return r.verdict === "PASS" && r.tip.checked === false && r.tip.error.startsWith("tip_untrusted"); })());
  ok("tip: no trusted key + required → FAIL (never fail-open)", verifyLedger(text(5), { tip: sign(5, chain[4].self_hash, "2026-09-15T07:00:00Z"), requireTip: true }).verdict === "FAIL");
  ok("tip: not-before compares instants (Z / +00:00 / +02:00)", ["2026-09-15T07:00:00Z", "2026-09-15T07:00:00+00:00", "2026-09-15T09:00:00+02:00", "2026-09-15T06:59:59.5Z"].every((s) => verifyLedger(text(6), { tip, trustedPubkey: pkHex, tipNotBefore: s }).verdict === "PASS") && verifyLedger(text(6), { tip, trustedPubkey: pkHex, tipNotBefore: "2026-09-15T07:00:01Z" }).verdict === "FAIL");
  ok("tip: not-before follows the same profile (date-only / naive → bad_not_before)", ["2026-09-15", "2026-09-15T07:00:00", "x"].every((s) => verifyLedger(text(6), { tip, trustedPubkey: pkHex, tipNotBefore: s }).errors.some((e) => e.error.startsWith("bad_not_before"))));
  ok("tip: ASCII digits only (Arabic-Indic / fullwidth → tip_invalid)", ["٢٠٢٦-٠٩-١٥T10:00:00Z", "２０２６-０９-１５T１０:２５:００Z"].every((ts) => verifyLedger(text(6), { tip: sign(6, chain[5].self_hash, ts), trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tip_invalid"))));
  ok("tip: instant = integer pair, year-safe (no Date.UTC 1900+ quirk)", JSON.stringify(parseInstant("2026-09-15T10:00:00.0001Z")) === "[1789466400,100000]" && JSON.stringify(parseInstant("0050-06-15T12:00:00Z")) === "[-60574996800,0]");
  ok("tip: ordering at sub-ms / sub-µs / year<100 boundaries agrees with Python", [["2026-09-15T10:00:00.0001Z", "2026-09-15T10:00:00.0004Z", "FAIL"], ["2026-09-15T10:00:00.0000001Z", "2026-09-15T10:00:00.0000004Z", "FAIL"], ["2026-09-15T10:00:00.0000004Z", "2026-09-15T10:00:00.0000001Z", "PASS"], ["0050-06-15T12:00:00Z", "0100-01-01T00:00:00Z", "FAIL"]].every(([ts, nb, ex]) => verifyLedger(text(6), { tip: sign(6, chain[5].self_hash, ts), trustedPubkey: pkHex, tipNotBefore: nb }).verdict === ex));
  ok("tip: value-layer profile by hand (Feb 30, hour 24, year 0000, comma, 10-digit fraction, +24:00 → tip_invalid)", ["2026-02-30T10:25:00Z", "2026-09-15T24:00:00Z", "0000-01-01T00:00:00Z", "2026-09-15T10:25:00,5Z", "2026-09-15T10:25:00.1234567890Z", "2026-09-15T10:25:00+24:00", "2026-09-15T10:25:60Z"].every((ts) => verifyLedger(text(6), { tip: sign(6, chain[5].self_hash, ts), trustedPubkey: pkHex }).errors.some((e) => e.error.startsWith("tip_invalid"))) && ["2024-02-29T23:59:59Z", "2026-09-15T10:00:00.1234Z"].every((ts) => verifyLedger(text(6), { tip: sign(6, chain[5].self_hash, ts), trustedPubkey: pkHex }).verdict === "PASS"));
  ok("tip: required but missing", verifyLedger(text(6), { requireTip: true }).errors.some((e) => e.error.startsWith("tip_missing")));
  ok("tip: garbage document refused", verifyLedger(text(6), { tip: [1, 2], trustedPubkey: pkHex }).verdict === "FAIL");
  ok("tip: strict integer entries (Go agrees)", ["6", 6.5, true].every((b) => verifyLedger(text(6), { tip: { ...tip, entries: b }, trustedPubkey: pkHex }).errors.some((e) => e.error.includes("integer"))));
  ok("tip: rollback passes (declared) and is refused with tipNotBefore", verifyLedger(text(6), { tip, trustedPubkey: pkHex }).verdict === "PASS" && verifyLedger(text(6), { tip, trustedPubkey: pkHex, tipNotBefore: "2026-09-15T09:00:00+00:00" }).errors.some((e) => e.error.startsWith("tip_rolled_back")));
  // cross-language: Python signs, JS verifies (python cryptography needed)
  try {
    execFileSync("python3", ["-c", "import cryptography"]);
    const dir = mkdtempSync(join(tmpdir(), "cvtip-")); const led = join(dir, "l.jsonl"); const key = join(dir, "k");
    writeFileSync(led, text(6));
    const pk = JSON.parse(execFileSync("python3", ["-c", `import sys; sys.path.insert(0, ${JSON.stringify(join(HERE, "..", ".."))}); import signer, json; print(json.dumps(signer.keygen(${JSON.stringify(key)})))`], { encoding: "utf-8" })).public_key_hex;
    execFileSync("python3", [join(HERE, "..", "..", "cryptovalid_tip.py"), "sign", led, key]);
    const pyTip = JSON.parse(readFileSync(led + ".tip.json", "utf-8"));
    ok("cross: Python-signed tip verifies in JS", verifyLedger(text(6), { tip: pyTip, trustedPubkey: pk }).verdict === "PASS");
    ok("cross: JS sees truncation against the Python tip", verifyLedger(text(4), { tip: pyTip, trustedPubkey: pk }).errors.some((e) => e.error.startsWith("tail_truncated")));
    ok("cli: <ledger>.tip.json picked up + --require-tip", (() => { try { execFileSync("node", [join(HERE, "cvverify.mjs"), led, "--trusted-pubkey", pk, "--require-tip"], { stdio: "pipe" }); return true; } catch { return false; } })());
  } catch (e) { console.log("  (cross-language tip check skipped: " + e.message.split("\n")[0] + ")"); }
}

// NEMESIS 12/10/2026: the CLI refuses a leading BOM (the five others do) and an --algo outside the two profiles
{
  const dir = mkdtempSync(join(tmpdir(), "cvbom-"));
  const good = readFileSync(join(HERE, "..", "..", "spec", "vectors", "valid_sha256.jsonl"));
  const run = (args) => { try { execFileSync("node", [join(HERE, "cvverify.mjs"), ...args], { stdio: "pipe" }); return 0; } catch (e) { return e.status; } };
  const p0 = join(dir, "ok.jsonl"); writeFileSync(p0, good);
  ok("cli: control ledger PASS (exit 0)", run([p0]) === 0);
  for (const [name, bytes] of [["bom", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), good])], ["bom-blank", Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf, 0x0a]), good])]]) {
    const p = join(dir, name + ".jsonl"); writeFileSync(p, bytes);
    ok(`cli: ${name} at the start of the file is FAIL (exit 1)`, run([p]) === 1);
  }
  for (const a of ["foo", "SHA256", "sha3-256", "sha512"]) ok(`cli: --algo ${a} is a usage error (exit 2)`, run([p0, "--algo", a]) === 2);
  ok("cli: --algo sha3_256 still applies (FAIL on a SHA-256 ledger)", run([p0, "--algo", "sha3_256"]) === 1);
  // a receipt larger than a pipe buffer (64 KiB) arrives whole when read through an OS pipe. spawnSync gives the child a
  // socket pair whose buffer (~200 KiB) hid the bug for this receipt: `| cat` is the pipe a shell user has (NEMESIS B2
  // 12/10/2026: with process.exit() restored, the spawnSync form still passed and `| cat` read 65 536 bytes)
  {
    const big = join(dir, "big.jsonl"); const Z = "0".repeat(64);
    writeFileSync(big, Array.from({ length: 2000 }, (_, i) => `{"ts":${i},"v":${i}.5,"self_hash":"${Z}"}`).join("\n") + "\n");   // a float per line: one json_decode:float_forbidden error each
    const r = spawnSync("sh", ["-c", 'node "$0" "$1" | cat', join(HERE, "cvverify.mjs"), big], { encoding: "utf-8", maxBuffer: 1 << 28 });
    const st = spawnSync("node", [join(HERE, "cvverify.mjs"), big], { encoding: "utf-8", maxBuffer: 1 << 28 }).status;
    let parsed = null; try { parsed = JSON.parse(r.stdout); } catch { /* truncated */ }
    ok(`cli: a ${r.stdout.length}-byte receipt through \`| cat\` is whole JSON (exit 1)`, r.stdout.length > 65536 && parsed !== null && parsed.verdict === "FAIL" && st === 1);
  }
  // a signed tip with a leading BOM is unreadable, as in Python, Go and Java (it was stripped by the decoder: PASS here alone)
  {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const pkHex = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
    const lines = good.toString().split("\n").filter((x) => x.trim()).map((x) => JSON.parse(x));
    const ts = "2026-10-12T00:00:00Z", lid = lines[0].self_hash, last = lines[lines.length - 1].self_hash;
    const sig = edSign(null, tipPayload(lines.length, lid, last, ts), privateKey).toString("hex");
    const tip = JSON.stringify({ kind: "cryptovalid_tip/1", entries: lines.length, ledger_id: lid, tip_sha256: last, ts, log_pubkey_hex: pkHex, signature_hex: sig });
    for (const [name, pre, code] of [["tip-plain", "", 0], ["tip-bom", "\ufeff", 1]]) {
      const p = join(dir, name + ".jsonl"); writeFileSync(p, good); writeFileSync(p + ".tip.json", pre + tip);
      ok(`cli: ${name} with --trusted-pubkey --require-tip exits ${code}`, run([p, "--trusted-pubkey", pkHex, "--require-tip"]) === code);
    }
  }
  // whole-number floats (1.0, 1e0) hashed as the integer JSON.parse reads, and an integer past 2^53-1: FAIL with a receipt
  {
    const Z = "0".repeat(64);
    const line = (idxRaw, dataRaw, hashedData) => {
      const h = createHash("sha256").update(`{"data":${hashedData},"idx":0,"prev_hash":"${Z}","ts":"t"}`).digest("hex");
      return `{"idx":${idxRaw},"ts":"t","data":${dataRaw},"prev_hash":"${Z}","self_hash":"${h}"}\n`;
    };
    ok("float: control, integers PASS", verifyLedger(line("0", '{"a":1}', '{"a":1}')).verdict === "PASS");
    for (const [idx, data] of [["0.0", '{"a":1}'], ["0e0", '{"a":1}'], ["0", '{"a":1.0}'], ["0", '{"a":1e0}'], ["0", '{"a":10E-1}'], ["0", '{"a":[2.00]}']]) {
      const hashed = data.replace(/1\.0|1e0|10E-1/, "1").replace("2.00", "2");
      ok(`float: idx ${idx} data ${data} is FAIL`, verifyLedger(line(idx, data, hashed)).verdict === "FAIL");
    }
    ok("float: a dot inside a string is data, not a float", verifyLedger(line("0", '{"a":"1.0e5"}', '{"a":"1.0e5"}')).verdict === "PASS");
    // the string skip honours escapes: an escaped quote followed by 1.0 is still inside the string (a "[^"]*" skip FAILed it)
    ok("float: 1.0 after an escaped quote inside a string is data", verifyLedger(line("0", '{"a":"x\\"1.0\\""}', '{"a":"x\\"1.0\\""}')).verdict === "PASS");
    const r = spawnSync("node", [join(HERE, "cvverify.mjs"), (() => { const p = join(dir, "bigint.jsonl"); writeFileSync(p, line("9007199254740992", '{"a":1}', '{"a":1}')); return p; })()], { encoding: "utf-8" });
    let j = null; try { j = JSON.parse(r.stdout); } catch { /* no receipt */ }
    ok("bigint idx: FAIL with a receipt (exit 1), never an uncaught throw", r.status === 1 && j !== null && j.verdict === "FAIL");
  }
  // the float check is linear: an unterminated line of 100 000 escaped quotes (a regex skip of strings took 18 s on it)
  {
    const t0 = Date.now(); const r = verifyLedger('{"idx":0,"ts":"' + '\\"'.repeat(100000) + "\n"); const dt = Date.now() - t0;
    ok(`float scan: 100 000 escaped quotes, unterminated, FAIL in ${dt} ms (< 2000)`, r.verdict === "FAIL" && dt < 2000);
  }
  // 0.20.3: a receipt that is not written whole is exit 74 with a stderr line, whatever the verdict (it was 0/1 and silent:
  // console.log drops the error). /dev/full = ENOSPC; a pipe whose read end is closed before the start = EPIPE (python3
  // makes it: Node has no os.pipe). `>&-` is not tested: Node reopens fd 1 on /dev/null, the program cannot see it.
  {
    const cli = join(HERE, "cvverify.mjs");
    const bad = join(dir, "bad.jsonl"); writeFileSync(bad, readFileSync(join(VDIR, "broken_link.jsonl")));
    const notUtf8 = join(dir, "notutf8.jsonl"); writeFileSync(notUtf8, Buffer.from([0xff, 0x0a]));
    const cases = [["valid", [p0], 0], ["invalid", [bad], 1], ["not UTF-8", [notUtf8], 1], ["missing file", [join(dir, "nope.jsonl")], 2],
                   ["--conformance", ["--conformance", VDIR], 0]];
    const EPIPE_RUN = "import os,subprocess,sys\nr,w=os.pipe(); os.close(r)\nsys.exit(subprocess.run(sys.argv[1:], stdout=w).returncode)";
    for (const [name, args, code] of cases) {
      const f = spawnSync("node", [cli, ...args], { encoding: "utf-8", maxBuffer: 1 << 26 });
      let parsed = null; try { parsed = JSON.parse(f.stdout); } catch { /* none */ }
      ok(`receipt ${name}: written to a pipe, exit ${code}`, f.status === code && parsed !== null && !f.stderr.includes("receipt not written"), `status ${f.status}`);
      const full = openSync("/dev/full", "w");
      const d = spawnSync("node", [cli, ...args], { stdio: ["ignore", full, "pipe"], encoding: "utf-8" }); closeSync(full);
      ok(`receipt ${name}: /dev/full is exit 74 + stderr line`, d.status === 74 && d.stderr.startsWith("receipt not written: "), `status ${d.status} stderr ${JSON.stringify(d.stderr)}`);
      const e = spawnSync("python3", ["-c", EPIPE_RUN, "node", cli, ...args], { encoding: "utf-8" });
      ok(`receipt ${name}: reader gone (EPIPE) is exit 74 + stderr line`, e.status === 74 && e.stderr.startsWith("receipt not written: "), `status ${e.status} stderr ${JSON.stringify(e.stderr)}`);
      const full2 = openSync("/dev/full", "w");
      const b = spawnSync("node", [cli, ...args], { stdio: ["ignore", full2, full2] }); closeSync(full2);
      ok(`receipt ${name}: stdout and stderr on /dev/full is still exit 74`, b.status === 74, `status ${b.status}`);
      // a regular file that stops growing (bash `ulimit -f 1` = 1 024 bytes, 24 left): Node's stream wrote what fitted and the code
      // was the verdict's (0.20.3 before 13/10); now every byte or 74. The same file without the limit gets the whole receipt.
      const cut = join(dir, "cut.out"); writeFileSync(cut, "x".repeat(1000));
      const c = spawnSync("bash", ["-c", 'ulimit -f 1; exec node "$@" >>"$0"', cut, cli, ...args], { encoding: "utf-8" });
      ok(`receipt ${name}: a file size limit is exit 74 + stderr line`, c.status === 74 && c.stderr.startsWith("receipt not written: "), `status ${c.status} stderr ${JSON.stringify(c.stderr)}`);
      const whole = join(dir, "whole.out"); writeFileSync(whole, "");
      const w = spawnSync("sh", ["-c", 'exec node "$@" >>"$0"', whole, cli, ...args], { encoding: "utf-8" });
      ok(`receipt ${name}: a regular file gets the receipt whole, exit ${code}`, w.status === code && readFileSync(whole, "utf-8") === f.stdout, `status ${w.status}`);
    }
  }
  {   // SPEC §17 rule 9: --conformance takes one directory; a second one was dropped, exit 0
    const f = spawnSync("node", [join(HERE, "cvverify.mjs"), "--conformance", VDIR, "--conformance", "nowhere"], { encoding: "utf-8", maxBuffer: 1 << 26 });
    ok("--conformance given twice is a usage error", f.status === 2 && f.stdout === "" && f.stderr.startsWith("usage: "), `status ${f.status}`);
  }
  // review of 0.20.3, 13/10: the receipt ends with "\n" (console.log wrote one), on a pipe and on a regular file; write(2) taking 0
  // bytes on a regular file is 74, never a silent retry (an LD_PRELOAD shim built by cc; skipped without a C compiler)
  {
    const cli = join(HERE, "cvverify.mjs");
    const f = spawnSync("node", [cli, p0], { encoding: "utf-8" });
    ok("receipt ends with a newline (pipe)", f.status === 0 && f.stdout.endsWith("}\n"), JSON.stringify(f.stdout.slice(-4)));
    const reg = join(dir, "nl.out"); writeFileSync(reg, "");
    const g = spawnSync("sh", ["-c", 'exec node "$@" >"$0"', reg, cli, p0]);
    ok("receipt ends with a newline (regular file)", g.status === 0 && readFileSync(reg, "utf-8").endsWith("}\n"), `status ${g.status}`);
    const shimC = join(dir, "shim.c"), shimSo = join(dir, "shim.so");
    writeFileSync(shimC, "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <stdlib.h>\n#include <unistd.h>\nstatic int d0;\nssize_t write(int fd,const void*b,size_t n){static ssize_t(*r)(int,const void*,size_t);if(!r)r=dlsym(RTLD_NEXT,\"write\");\nif(fd==1&&n&&getenv(\"SHIM_W0\")&&!d0){d0=1;return 0;}\nreturn r(fd,b,n);}\n");
    const cc = process.platform === "linux" ? spawnSync("cc", ["-shared", "-fPIC", "-o", shimSo, shimC, "-ldl"]) : { status: 1 };
    if (cc.status === 0) {
      const z = spawnSync("sh", ["-c", 'exec node "$@" >"$0"', reg, cli, p0], { encoding: "utf-8", env: { ...process.env, LD_PRELOAD: shimSo, SHIM_W0: "1" } });
      ok("write(2) taking 0 bytes on a regular file is exit 74 + stderr line", z.status === 74 && z.stderr.startsWith("receipt not written: "), `status ${z.status} ${JSON.stringify(z.stderr)}`);
    } else {
      console.log("  (skipped: no C compiler for the write-0 shim)");
    }
  }
  ok("lib: unknown algo throws (as hash_with in verifier.py)",(() => { try { verifyLedger(good.toString(), { algo: "foo" }); return false; } catch (e) { return e.message.startsWith("unsupported_algo"); } })());
}

// 0.21.0: the signature-profile vectors (spec/vectors/signatures): verdict and failing entries with their reason, without a key;
// the normative block of steps 1-4 holds for each (chain_integrity true)
{
  const SDIR = join(VDIR, "signatures");
  const { readdirSync } = await import("node:fs");
  const files = readdirSync(SDIR).filter((x) => x.endsWith(".expected.json")).sort();
  ok("signature vectors present", files.length >= 21, String(files.length));
  for (const f of files) {
    const exp = JSON.parse(readFileSync(join(SDIR, f), "utf-8"));
    const r = verifyLedger(readFileSync(join(SDIR, exp.input), "utf-8"));
    const got = (r.signatures ? r.signatures.failures : []).map((x) => [x.idx, x.reason]);
    const want = exp.signature_profile.failures.map((x) => [x.idx, x.reason]);
    ok(`signature profile ${exp.input}`, r.verdict === exp.signature_profile.verdict && r.chain_integrity === exp.normative.chain_integrity
       && JSON.stringify(got) === JSON.stringify(want), JSON.stringify({ verdict: r.verdict, got }));
  }
  // ML-DSA-65 is not verified here: counted by name, the verdict is the Ed25519 layer's
  const hy = verifyLedger(readFileSync(join(SDIR, "signed_valid.jsonl"), "utf-8").split("\n").filter(Boolean)
    .map((l) => { const e = JSON.parse(l); e.signature_pq = "AAAA"; e.signer_pq = "AAAA"; return JSON.stringify(e); }).join("\n"));
  ok("pq_not_checked counts the ML-DSA layer", hy.verdict === "PASS" && hy.signatures.pq_not_checked === 3, JSON.stringify(hy.signatures));
  const none = verifyLedger(readFileSync(join(VDIR, "valid_sha256.jsonl"), "utf-8"));
  ok("no signature field: no signatures block (receipt of 0.20.3)", none.signatures === null && none.verdict === "PASS");
}

// SPEC v0.9 §17 (16/11/2026): the expected identity is compared without a tip; --tip-not-before makes the tip required;
// a malformed identity is the caller's error (until 0.25.0 the first two were PASS without a tip)
{
  const text = readFileSync(join(VDIR, "valid_sha256.jsonl"), "utf-8");
  const first = JSON.parse(text.split("\n")[0]).self_hash;
  const other = createHash("sha256").update("another ledger").digest("hex");
  const wrong = verifyLedger(text, { expectLedgerId: other });
  ok("§17 another ledger's id without a tip is FAIL", wrong.verdict === "FAIL" && JSON.stringify(wrong.errors).includes("ledger_id_mismatch"), JSON.stringify(wrong.errors));
  ok("§17 the right id without a tip is PASS", verifyLedger(text, { expectLedgerId: first }).verdict === "PASS");
  ok("§17 no entry with an expected id is ledger_id_mismatch", JSON.stringify(verifyLedger("", { expectLedgerId: first }).errors).includes("ledger_id_mismatch"));
  for (const bad of ["", first.toUpperCase(), " " + first, first + "\n", first.slice(0, 63), "ａ".repeat(64), 7]) {
    let threw = false;
    try { verifyLedger(text, { expectLedgerId: bad }); } catch (e) { threw = /expect_ledger_id/.test(e.message); }
    ok(`§17 malformed id refused ${JSON.stringify(bad)}`, threw);
  }
  for (const nb of ["2099-01-01T00:00:00Z", "2000-01-01T00:00:00Z", ""]) {
    const r = verifyLedger(text, { tipNotBefore: nb });
    ok(`§17 --tip-not-before ${JSON.stringify(nb)} without a tip is tip_missing`, r.verdict === "FAIL" && JSON.stringify(r.errors).includes("tip_missing"));
  }
  const ut = verifyLedger(text, { tip: { kind: "cryptovalid_tip/1" }, tipNotBefore: "2000-01-01T00:00:00Z" });
  ok("§17 --tip-not-before with an untrusted tip is tip_untrusted", ut.verdict === "FAIL" && JSON.stringify(ut.errors).includes("tip_untrusted"));
  // checkTip: an empty notBefore is a given value (bad_not_before), never "not given" — on a tip whose signature verifies
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pkHex = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const lines = text.split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const last = lines[lines.length - 1].self_hash;
  const ts = "2026-11-16T07:00:00Z";
  const sig = edSign(null, tipPayload(lines.length, first, last, ts), privateKey).toString("hex");
  const tdoc = { kind: "cryptovalid_tip/1", entries: lines.length, ledger_id: first, tip_sha256: last, ts, log_pubkey_hex: pkHex, signature_hex: sig };
  ok("§17 control: the signed tip verifies", checkTip(lines.length, last, tdoc, pkHex, null, first, first).ok === true);
  const e1 = checkTip(lines.length, last, tdoc, pkHex, "", first, null);
  ok("§17 checkTip with an empty notBefore is bad_not_before", e1.ok === false && /^bad_not_before/.test(e1.error), JSON.stringify(e1));
  const e2 = checkTip(lines.length, last, tdoc, pkHex, null, first, "");
  ok("§17 checkTip with an empty expected id is not a pass", e2.ok === false, JSON.stringify(e2));
}

// SPEC §22 rule 8: the ledger reader (a regular file is read at once; the FIFO cases are in test_ledger_input_20261122.py)
{
  const proc = "/proc/self/status";   // a regular file whose fstat says 0 bytes: the read itself is bounded
  if (existsSync(proc)) {
    let got = "no answer";
    readLedgerInput(proc, (f, b) => { got = f ? f.error : `read ${b.length} bytes`; }, 10000, 16);
    ok("rule 8: a file read past the bound after its fstat is input_too_large", got === LEDGER_TOO_LARGE, got);
    let whole = "no answer";
    readLedgerInput(proc, (f, b) => { whole = f ? f.error : "read"; });
    ok("rule 8 control: the same file within the bound is read", whole === "read", whole);
  }
  // at the bound exactly: read; one byte more: input_too_large (the fstat check, then the bounded read)
  const at = join(mkdtempSync(join(tmpdir(), "cvbound-")), "l.jsonl");
  writeFileSync(at, "x".repeat(16));
  let atBound = "no answer", past = "no answer";
  readLedgerInput(at, (f, b) => { atBound = f ? f.error : `read ${b.length}`; }, 10000, 16);
  readLedgerInput(at, (f, b) => { past = f ? f.error : `read ${b.length}`; }, 10000, 15);
  ok("rule 8: a file of exactly the bound is read", atBound === "read 16", atBound);
  ok("rule 8: a file one byte past the bound is input_too_large", past === LEDGER_TOO_LARGE, past);
  // judged on the fstat before a byte is read: a sysfs file says 4096 bytes and holds a few (Python's open_regular)
  const sys = "/sys/kernel/uevent_seqnum";
  if (existsSync(sys)) {
    let small = "no answer";
    readLedgerInput(sys, (f, b) => { small = f ? f.error : `read ${b.length}`; }, 10000, 100);
    ok("rule 8: a file whose fstat is past the bound is refused before it is read", small === LEDGER_TOO_LARGE, small);
  }
  // --conformance <dir>: a FIFO in the directory given is a vector not conformant, at once (it waited without end)
  const cdir = mkdtempSync(join(tmpdir(), "cvconf-"));
  writeFileSync(join(cdir, "a.expected.json"), JSON.stringify({ input: "a.jsonl", normative: {} }));
  const mk = spawnSync("mkfifo", [join(cdir, "a.jsonl")]);
  if (mk.status === 0) {
    const t0 = Date.now(); const c = conformance(cdir);
    ok("rule 8: a FIFO among the vectors is not conformant, without a wait", c.conformant === false && c.results.length === 1 && /^unreadable: /.test(c.results[0].error) && Date.now() - t0 < 5000, JSON.stringify(c));
  }
  // the same for a FIFO in the place of an *.expected.json (it was read the plain way: a wait without end)
  const edir = mkdtempSync(join(tmpdir(), "cvconf-"));
  if (spawnSync("mkfifo", [join(edir, "b.expected.json")]).status === 0) {
    const t0 = Date.now(); const c = conformance(edir);
    ok("rule 8: a FIFO as an expected.json is not conformant, without a wait", c.conformant === false && c.results.length === 1 && /^unreadable: /.test(c.results[0].error) && Date.now() - t0 < 5000, JSON.stringify(c));
  }
  // a FIFO of exactly the bound is read; one byte more is input_too_large (the reader has opened the FIFO, so the
  // writer below does not wait; its bytes are read when the event loop runs)
  const ff = join(edir, "l.fifo");
  if (spawnSync("mkfifo", [ff]).status === 0) {
    const viaFifo = (bytes, limit) => new Promise((res) => {
      readLedgerInput(ff, (f, b) => res(f ? f.error : `read ${b.length}`), 10000, limit);
      spawnSync("sh", ["-c", 'printf %s "$1" > "$0"', ff, "x".repeat(bytes)]);
    });
    const atF = await viaFifo(16, 16), pastF = await viaFifo(17, 16);
    ok("rule 8: a FIFO of exactly the bound is read", atF === "read 16", atF);
    ok("rule 8: a FIFO one byte past the bound is input_too_large", pastF === LEDGER_TOO_LARGE, pastF);
  }
  let dir = "no answer";
  readLedgerInput(HERE, (f) => { dir = f ? `${f.verdict} ${f.error}` : "read"; });
  ok("rule 8: a directory is not read", dir === `FAIL ${LEDGER_NOT_REGULAR}`, dir);
}

// SPEC §22 rule 9: lines first, then tokens ({ [ , : inside strings too), over the whole input, string or bytes
{
  const L = "0\n".repeat(MAX_INPUT_LINES), T = '"' + ",".repeat(MAX_JSON_TOKENS) + '"';
  ok("rule 9: lines at the bound", inputTooComplex(L) === null);
  ok("rule 9: one line more, no final LF", inputTooComplex(L + "0") === `input_too_large: more than ${MAX_INPUT_LINES} lines`);
  ok("rule 9: tokens at the bound", inputTooComplex(Buffer.from(T)) === null);
  ok("rule 9: one token more, in a string", inputTooComplex(Buffer.from(T + ",")) === `input_too_large: more than ${MAX_JSON_TOKENS} JSON tokens`);
  ok("rule 9: lines before tokens", inputTooComplex(",\n".repeat(MAX_INPUT_LINES + 1)) === `input_too_large: more than ${MAX_INPUT_LINES} lines`);
  const v = verifyLedger("\n".repeat(MAX_INPUT_LINES + 1));
  ok("rule 9: verifyLedger gives the reason alone", v.verdict === "FAIL" && v.errors.length === 1 && v.errors[0].error.endsWith(" lines"), JSON.stringify(v.errors));
  for (const c of "{[,:") ok(`rule 9: ${c} is a token`, inputTooComplex(c.repeat(MAX_JSON_TOKENS + 1)) !== null && inputTooComplex(c.repeat(MAX_JSON_TOKENS)) === null);
  ok("rule 9: a CR ends no line", inputTooComplex("\r".repeat(MAX_INPUT_LINES + 1)) === null);
  const d = mkdtempSync(join(tmpdir(), "cv-r9-"));
  writeFileSync(join(d, "x.jsonl"), "{}\n");
  writeFileSync(join(d, "x.expected.json"), JSON.stringify({ input: "x.jsonl", zz: ",".repeat(MAX_JSON_TOKENS) }));
  const c9 = conformance(d);
  ok("rule 9: an .expected.json of too many tokens is a vector not conformant", c9.conformant === false && c9.results[0].error === "unreadable: json_too_many_tokens", JSON.stringify(c9.results[0]).slice(0, 200));
}

// 0.32.0, SPEC §34: without ML-DSA (a Node below 24.8) the composite layer is "unverifiable", a failure when pinned
{
  const { verifyComposite, COMPOSITE_SUPPORTED } = await import("./cvverify.mjs");
  // Node 24.6 and 24.7 have ML-DSA without a context: verified there, the layer would be checked with the wrong context
  const [major, minor] = process.versions.node.split(".").map(Number);
  ok("composite: supported exactly from Node 24.8 (OpenSSL 3.5)", COMPOSITE_SUPPORTED === ((major > 24 || (major === 24 && minor >= 8)) && parseInt(process.versions.openssl, 10) * 10 + Number(process.versions.openssl.split(".")[1]) >= 35), `${process.version} ${COMPOSITE_SUPPORTED}`);
  const entries = readFileSync(join(HERE, "..", "..", "spec", "vectors", "composite", "valid.jsonl"), "utf-8").trim().split("\n").map((l) => JSON.parse(l));
  const free = verifyComposite(entries, null, false, false), pinned = verifyComposite(entries, entries[0].signer_composite, true, false);
  const text = entries.map((e) => JSON.stringify(e)).join("\n") + "\n", thrown = (o) => { try { verifyLedger(text, o); return ""; } catch (e) { return e.message; } };
  ok("composite: required without a key is refused by the library", thrown({ requireComposite: true }).startsWith("require_composite_without_key"));
  ok("composite: a key that is not 2049 bytes in strict base64 is refused by the library", thrown({ compositePubkey: "AAAA" }).startsWith("bad_expected_composite_key"));
  const bare = entries.map(({ signature_composite, signer_composite, ...rest }) => rest), asked = verifyComposite(bare, null, true);
  ok("composite: required and absent is composite_missing on every entry", asked.composite_status === "invalid" && asked.composite_failures.length === bare.length && asked.composite_failures[0] === "idx 0: composite_missing", JSON.stringify(asked));
  ok("composite, no ML-DSA: unverifiable, none verified", free.composite_status === "unverifiable" && free.composite_verified === 0, JSON.stringify(free));
  ok("composite, no ML-DSA, pinned: every entry fails", pinned.composite_status === "invalid" && pinned.composite_failures.length === entries.length, JSON.stringify(pinned));
}
// 0.34.0, SPEC v0.23 §17 rule 6: the options are closed. Until 0.33.1 a misspelt one was dropped and the verdict was PASS
{
  const thrown = (o) => { try { verifyLedger(valid, o); return null; } catch (e) { return e; } };
  const refused = (name, o) => { const e = thrown(o); ok(`options: ${name} is a TypeError`, e instanceof TypeError && /option/.test(e.message), String(e)); };
  const known = { algo: null, pubkey: null, tip: null, trustedPubkey: null, requireTip: false, tipNotBefore: null, expectLedgerId: null, compositePubkey: null, requireComposite: false };
  ok("options: every known one, none, {} and undefined still PASS", thrown(known) === null && [known, {}, undefined].every((o) => verifyLedger(valid, o).verdict === "PASS") && verifyLedger(valid).verdict === "PASS");
  ok("options: the right name is applied", verifyLedger(valid, { trustedPubkey: "0".repeat(64) }).verdict === "FAIL" && verifyLedger(valid, { requireTip: true }).verdict === "FAIL");
  const typos = new Set(["requireSignature", "trustedPubKey", "constructor", "", "0"]);
  for (const k of Object.keys(known)) for (const t of [k.toUpperCase(), k.toLowerCase(), k.slice(1), k + "s", ` ${k}`, k.replace(/([A-Z])/g, "_$1").toLowerCase()]) if (!(t in known)) typos.add(t);
  const passed = [...typos].filter((t) => !(thrown({ [t]: "x" }) instanceof TypeError) || !(thrown({ ...known, [t]: undefined }) instanceof TypeError));
  ok(`options: ${typos.size} other names are TypeErrors`, passed.length === 0, JSON.stringify(passed));
  refused("a __proto__ member of a parsed text", JSON.parse('{"__proto__": 1}'));
  refused("an inherited name", Object.create({ trustedPubKey: "x" }));
  refused("an inherited name that is not enumerable (a getter of a class)", new (class { get trustedPubKey() { return "x"; } })());
  refused("a symbol", { [Symbol("s")]: 1 });
  refused("a non-enumerable name", Object.defineProperty({}, "trustedPubKey", { value: "x" }));
  for (const o of [null, "sha256", 1, true, [], ["sha256"], () => 1]) refused(`${JSON.stringify(o) ?? "a function"} in the place of the options`, o);
  ok("options: the message names the option and the ones there are", /"trustedPubKey".*trustedPubkey/.test(String(thrown({ trustedPubKey: "SECRET" }))) && !/SECRET/.test(String(thrown({ trustedPubKey: "SECRET" }))));
}
{ // 0.34.0: the kept answers about the signer keys are bounded: a process that stays up kept one per key ever seen
  const set = Map.prototype.set; let max = 0;
  Map.prototype.set = function (k, v) { const out = set.call(this, k, v); if (/^[0-9a-f]{64}$/.test(k)) max = Math.max(max, this.size); return out; };
  const line = (i) => JSON.stringify({ idx: i, ts: "t", data: {}, prev_hash: "0".repeat(64), self_hash: "0".repeat(64), signature: Buffer.alloc(64).toString("base64"), signer: "02" + i.toString(16).padStart(60, "0") + "00" });
  let r; try { r = verifyLedger(Array.from({ length: 4200 }, (_, i) => line(i)).join("\n") + "\n"); } finally { Map.prototype.set = set; }
  ok("signer keys: 4200 distinct ones, at most 4096 kept", r.verdict === "FAIL" && max === 4096, String(max));
}
console.log(`\ncvverify test: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
