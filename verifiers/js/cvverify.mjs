// CryptoValid — independent hash-chain verifier (Node.js, zero external deps).
// Clean-room second implementation of the SPEC (opencore/verifier.py), written to
// AGREE BYTE-FOR-BYTE with the reference, so an auditor can re-check evidence with a
// different language/runtime — proving the format is vendor-neutral, not tool-locked.
//
//   node cvverify.mjs <ledger.jsonl> [--algo sha256|sha3_256] [--pubkey <hex>]
//   node cvverify.mjs --conformance <spec/vectors_dir>
//
// Verifies: canonical hash-chain (self_hash + prev_hash linkage + sequential idx),
// and — when present — Ed25519 signatures over self_hash. stdlib crypto only.
// Honest scope: proves integrity/linkage/signature, NOT the truth of recorded facts.
import { createHash, verify as edVerify, createPublicKey } from "node:crypto";
import { readdirSync, existsSync, fstatSync, statSync, writeSync, openSync, closeSync, readSync, constants as fsc } from "node:fs";
import net from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const GENESIS_PREV = "0".repeat(64);
const ALGOS = ["sha256", "sha3_256"];
const ATTEST = new Set(["self_hash", "signature", "signer", "signature_pq", "signer_pq", "tsa_token", "signature_composite", "signer_composite"]); // the last two: SPEC v0.18 §34; // 0.12.0: ML-DSA-65 companion fields; 0.20.2: tsa_token (SPEC §3)
// SPEC_EVIDENCE_FORMAT §2.1 (2026-10-10): the CLOSED entry schema (core + optional fields of §2), as verifier.py ENTRY_KEYS. A
// top-level key outside it is the named failure `unknown_field:<keys>` in `schema_failures`, never a silent PASS (measured
// 2026-10-11 on this verifier: an extra top-level key with self_hash recomputed over it was PASS with no trace). `data` stays free (§4).
export const ENTRY_KEYS = new Set(["idx", "ts", "data", "prev_hash", "self_hash", "signature", "signer", "tsa_token", "signature_pq", "signer_pq",
  "signature_composite", "signer_composite"]);
// the entry's top-level keys outside ENTRY_KEYS, sorted by code point (Python sorted()) — a LIST: the empty key "" is unknown too
// (the differential oracle caught the first version, which tested the joined string for truth and let `""` through silently)
export function unknownFields(entry) { return Object.keys(entry).filter((k) => !ENTRY_KEYS.has(k)).sort(cmp); }
// SPEC v0.17 §2.1 (2026-12-06): every core field present, in code-point order; one absent is `missing_field:<keys>`
export const CORE_KEYS = ["data", "idx", "prev_hash", "self_hash", "ts"];
export function missingFields(entry) { return CORE_KEYS.filter((k) => !Object.prototype.hasOwnProperty.call(entry, k)); }
// SPEC v0.17 §2.1: a present `data` is an object, a present `ts` a string; otherwise `bad_type:<keys>` (code-point order)
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
export function badTypes(entry) {
  const has = (k) => Object.prototype.hasOwnProperty.call(entry, k);
  return [["data", isObject], ["ts", (v) => typeof v === "string"]].filter(([k, ok]) => has(k) && !ok(entry[k])).map(([k]) => k);
}
const unknownReason = (u) => "unknown_field:" + [...u.join(",")].slice(0, 120).join("");   // cut to 120 code points like the reference

// --- canonical JSON: identical to Python json.dumps(sort_keys=True,
//     separators=(",",":"), ensure_ascii=True).
// one regex pass, not `out += ch` per character: 65 M appends made a rope V8 could not hold (a line of 65 MiB ended in
// "JavaScript heap out of memory", exit 134, no receipt; NEMESIS R3 22/11/2026)
const PY_ESC = { '"': '\\"', "\\": "\\\\", "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f" };
function pyEscape(s) {
  return '"' + s.replace(/["\\]|[^ -~]/g, (ch) => PY_ESC[ch] ?? "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0")) + '"';
}
const cmp = (a, b) => { const A = [...a], B = [...b]; for (let i = 0; i < Math.min(A.length, B.length); i++) { const d = A[i].codePointAt(0) - B[i].codePointAt(0); if (d) return d; } return A.length - B.length; };
function canon(v) {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") { if (!Number.isInteger(v) || !Number.isSafeInteger(v)) throw new Error("non-portable number (float or |int|>2^53-1)"); return String(v); }
  if (typeof v === "string") return pyEscape(v);
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (typeof v === "object") return "{" + Object.keys(v).sort(cmp).map((k) => pyEscape(k) + ":" + canon(v[k])).join(",") + "}";
  throw new Error("unserialisable " + typeof v);
}
function canonicalPayload(entry) {
  // Object.fromEntries keeps an own "__proto__" key (d[k] = … would invoke the setter and silently DROP it: an entry with
  // that key added and its self_hash untouched verified PASS here alone — found on cra-evidence 0.3.0, 20/09/2026)
  const d = Object.fromEntries(Object.entries(entry).filter(([k]) => !ATTEST.has(k)));
  return Buffer.from(canon(d), "utf-8");
}
function hashWith(algo, buf) { return createHash(algo === "sha3_256" ? "sha3-256" : "sha256").update(buf).digest("hex"); }

function detectAlgo(entries) {
  if (!entries.length || !("self_hash" in entries[0])) return null;
  let p; try { p = canonicalPayload(entries[0]); } catch (e) { return null; }
  for (const a of ALGOS) if (hashWith(a, p) === entries[0].self_hash) return a;
  return null;
}

// --- Ed25519 over the self_hash hex string bytes; signer = raw 32-byte pubkey hex
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
// strict decoding with b64Strict and HEX64 (defined below), as Python's signer._b64_strict and Java's b64Strict (audit V1 #12, 30/09/2026):
// Node's Buffer.from(s, "base64") skips junk characters and takes the URL alphabet and non-canonical padding bits
// 0.21.0: Ed25519 points of small and mixed order. Node's verify (OpenSSL) implements RFC 8032 5.1.7 with the cofactorless
// equation and accepted a key or an R of small order, a key of mixed order and a key with x = 0 and the sign bit set
// (measured 14/10/2026 on the 12 classes of novifinancial/ed25519-speccheck rebuilt on ledger entries); the x402 acceptance
// checker refuses all 12 (b37e471). The key must decode as RFC 8032 5.1.3 says, not be of small order ([8]A neutral) and
// lie in the subgroup of order L ([L]A neutral); R must decode and not be of small order (with A in the subgroup the
// cofactorless equation refuses an R of mixed order). One scalar multiplication per distinct key (cached), three doublings
// per R. BigInt, not constant time (public values only); the same checks as the Go, Java, Swift and Python code.
const ED_P = (1n << 255n) - 19n, ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const edm = (a) => ((a % ED_P) + ED_P) % ED_P;
const edPow = (b, e) => { let r = 1n; b = edm(b); while (e > 0n) { if (e & 1n) r = r * b % ED_P; b = b * b % ED_P; e >>= 1n; } return r; };
const ED_D = edm(-121665n * edPow(121666n, ED_P - 2n)), ED_I = edPow(2n, (ED_P - 1n) / 4n);
function edDecode(b) {   // RFC 8032 5.1.3; null when the 32 octets are not a point
  if (!b || b.length !== 32) return null;
  let n = 0n; for (let i = 31; i >= 0; i--) n = (n << 8n) | BigInt(b[i]);
  const x0 = n >> 255n, y = n & ((1n << 255n) - 1n);
  if (y >= ED_P) return null;
  const u = edm(y * y - 1n), v = edm(ED_D * y * y + 1n);
  let x = edm(u * edPow(v, 3n) % ED_P * edPow(u * edPow(v, 7n), (ED_P - 5n) / 8n));
  const vxx = edm(v * x * x);
  if (vxx === u) { /* root */ } else if (vxx === edm(-u)) x = edm(x * ED_I); else return null;
  if (x === 0n && x0 === 1n) return null;
  if ((x & 1n) !== x0) x = ED_P - x;
  return [x, y, 1n, edm(x * y)];
}
function edAdd(P, Q) {   // RFC 8032 5.1.4
  const a = edm((P[1] - P[0]) * (Q[1] - Q[0])), b = edm((P[1] + P[0]) * (Q[1] + Q[0]));
  const c = edm(P[3] * 2n * ED_D * Q[3]), d = edm(P[2] * 2n * Q[2]);
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [edm(e * f), edm(g * h), edm(f * g), edm(e * h)];
}
function edMulPt(k, P) { let R = [0n, 1n, 1n, 0n]; for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) { R = edAdd(R, R); if ((k >> i) & 1n) R = edAdd(R, P); } return R; }
const edNeutral = (P) => P[0] === 0n && edm(P[1] - P[2]) === 0n;
export function ed25519KeyProblem(pk) {
  const A = edDecode(pk);
  if (A === null) return "key_not_decodable";
  if (edNeutral(edMulPt(8n, A))) return "small_order_key";
  if (!edNeutral(edMulPt(ED_L, A))) return "mixed_order_key";
  return null;
}
export function ed25519RProblem(sig) {
  const R = sig && sig.length === 64 ? edDecode(sig.subarray(0, 32)) : null;
  if (R === null) return "r_not_decodable";
  return edNeutral(edMulPt(8n, R)) ? "small_order_r" : null;
}
const ED_KEY_CACHE = new Map();
function edStrict(pkBuf, msg, sigBuf) {   // null when it verifies, else the reason
  const hx = pkBuf.toString("hex");
  if (ED_KEY_CACHE.size >= 4096 && !ED_KEY_CACHE.has(hx)) ED_KEY_CACHE.clear();   // bounded for a process that stays up
  if (!ED_KEY_CACHE.has(hx)) ED_KEY_CACHE.set(hx, ed25519KeyProblem(pkBuf));
  const kp = ED_KEY_CACHE.get(hx); if (kp) return kp;
  const rp = ed25519RProblem(sigBuf); if (rp) return rp;
  const key = createPublicKey({ key: Buffer.concat([SPKI, pkBuf]), format: "der", type: "spki" });
  return edVerify(null, msg, key, sigBuf) ? null : "bad_signature";
}

function verifySig(entry, expectedPubHex) {
  const { signature, signer, self_hash } = entry;
  if (!signature || !signer || !self_hash) return { ok: false, reason: "missing signature/signer/self_hash" };
  if (expectedPubHex && signer !== expectedPubHex) return { ok: false, reason: "signer_mismatch" };
  const rawSig = b64Strict(signature, 64);
  if (rawSig === null || typeof signer !== "string" || !HEX64.test(signer)) return { ok: false, reason: "malformed_signature_field" };
  try {
    const why = edStrict(Buffer.from(signer, "hex"), Buffer.from(self_hash, "utf-8"), rawSig);
    return why === null ? { ok: true } : { ok: false, reason: why };
  } catch (e) { return { ok: false, reason: "verify_error" }; }
}

// SPEC v0.18 §34: signature_composite / signer_composite, RFC 10073 id-MLDSA65-ECDSA-P384-SHA512 over the UTF-8 bytes of
// self_hash with the empty application context. Verify is RFC 10073 §3.3: M' = Prefix || Label || len(ctx) || ctx ||
// SHA512(M); ML-DSA-65 over M' with the Label as context, ECDSA P-384 with SHA-384 over M', valid only together. The
// reasons are signer.py's. node:crypto has ML-DSA and its context from 24.8; an older Node says "unverifiable", never ok.
const COMPOSITE_LABEL = Buffer.from("COMPSIG-MLDSA65-ECDSA-P384-SHA512");
const COMPOSITE_HEAD = Buffer.concat([Buffer.from("CompositeAlgorithmSignatures2025"), COMPOSITE_LABEL, Buffer.from([0])]);
const MLDSA65_PK = 1952, MLDSA65_SIG = 3309, COMPOSITE_PK = MLDSA65_PK + 97, COMPOSITE_SIG_MAX = MLDSA65_SIG + 104;
const SPKI_MLDSA65 = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const SPKI_P384 = Buffer.from("3076301006072a8648ce3d020106052b81040022036200", "hex");
const spkiKey = (head, raw) => createPublicKey({ key: Buffer.concat([head, raw]), format: "der", type: "spki" });
export const COMPOSITE_SUPPORTED = (() => {
  try {
    const key = spkiKey(SPKI_MLDSA65, Buffer.alloc(MLDSA65_PK));
    if (key.asymmetricKeyType !== "ml-dsa-65") return false;
    // a Node with ML-DSA but without `context` ignores the member: one that reads it refuses a context that is not bytes
    try { edVerify(null, Buffer.alloc(1), { key, context: 1 }, Buffer.alloc(MLDSA65_SIG)); return false; }
    catch (e) { return e.code === "ERR_INVALID_ARG_TYPE"; }
  } catch { return false; }
})();

// an Ecdsa-Sig-Value in DER (RFC 3279 §2.2.3) with nothing after it and no negative number; at most 104 bytes, so every
// length is one byte. A zero r or s is DER: ECDSA refuses it.
export function isDerEcdsa(b) {
  if (b.length < 8 || b[0] !== 0x30 || b[1] !== b.length - 2) return false;
  let i = 2;
  for (let k = 0; k < 2; k++) {
    const n = b[i + 1];
    if (b[i] !== 0x02 || !(n >= 1) || i + 2 + n > b.length) return false;
    if (b[i + 2] & 0x80 || (n > 1 && b[i + 2] === 0 && !(b[i + 3] & 0x80))) return false;
    i += 2 + n;
  }
  return i === b.length;
}

function compositeProblem(entry, pin, required, supported) {   // null: absent and not asked for; "ok"; or the reason
  const has = (k) => Object.prototype.hasOwnProperty.call(entry, k);
  const a = has("signature_composite"), b = has("signer_composite");
  if (!a && !b) return required ? "composite_missing" : null;
  const sig = entry.signature_composite, pk = entry.signer_composite;
  if (!a || !b || typeof sig !== "string" || typeof pk !== "string") return "composite_partial";
  if (pin && pk !== pin) return "composite_signer_mismatch";
  const rawPk = b64Strict(pk, COMPOSITE_PK);
  const n = sig.length / 4 * 3 - (sig.endsWith("==") ? 2 : sig.endsWith("=") ? 1 : 0);
  const rawSig = n > MLDSA65_SIG && n <= COMPOSITE_SIG_MAX ? b64Strict(sig, n) : null;
  if (rawPk === null || rawSig === null) return "malformed_composite_field";
  const spq = b64Strict(entry.signer_pq, MLDSA65_PK);
  if (spq !== null && spq.equals(rawPk.subarray(0, MLDSA65_PK))) return "composite_key_reuse";
  if (!supported) return "composite_unverifiable";
  const bad = (stage) => "bad_composite_signature:" + stage;
  let pq, ec;
  try { pq = spkiKey(SPKI_MLDSA65, rawPk.subarray(0, MLDSA65_PK)); if (rawPk[MLDSA65_PK] === 4) ec = spkiKey(SPKI_P384, rawPk.subarray(MLDSA65_PK)); }
  catch { ec = undefined; }   // a point that is not on P-384
  if (ec === undefined || !isDerEcdsa(rawSig.subarray(MLDSA65_SIG))) return bad("MALFORMED_KEY_OR_SIGNATURE");
  // a self_hash that is not a string is no message: String(["ab"]) is "ab", and the signature over "ab" would verify
  if (typeof entry.self_hash !== "string") return bad("MLDSA_SIGNATURE_INVALID");
  const mp = Buffer.concat([COMPOSITE_HEAD, createHash("sha512").update(entry.self_hash, "utf-8").digest()]);
  if (!edVerify(null, mp, { key: pq, context: COMPOSITE_LABEL }, rawSig.subarray(0, MLDSA65_SIG))) return bad("MLDSA_SIGNATURE_INVALID");
  return edVerify("sha384", mp, ec, rawSig.subarray(MLDSA65_SIG)) ? "ok" : bad("TRADITIONAL_SIGNATURE_INVALID");
}

// the layer on every entry (SPEC §34 rule 2), required when pinned, asked for or carried by any entry: the members of signer.py's receipt
export function verifyComposite(entries, pin = null, require = false, supported = COMPOSITE_SUPPORTED) {
  const carries = (e) => ["signature_composite", "signer_composite"].some((k) => Object.prototype.hasOwnProperty.call(e, k));
  const pinned = Boolean(pin) || require, present = entries.some(carries), signers = new Set(), failures = [];
  let verified = 0, unverifiable = 0;
  entries.forEach((e, i) => {
    const why = compositeProblem(e, pin, pinned || present, supported);
    if (why === "ok") { verified++; signers.add(e.signer_composite); }
    else if (why === "composite_unverifiable" && !pinned) unverifiable++;
    else if (why !== null) failures.push(`idx ${i}: ${why}`);
  });
  const status = failures.length ? "invalid" : !present && !pinned ? "absent" : unverifiable ? "unverifiable" : pin ? "pinned" : "unpinned";
  return { composite_status: status, composite_verified: verified, composite_failures: failures, composite_signers: [...signers].sort() };
}

function hasDuplicateKeys(text) {
  const seen = []; let inStr = false, esc = false, expectKey = false, i = 0, curKey = null, readingKey = false;
  while (i < text.length) {
    const c = text[i++];
    if (inStr) {
      if (esc) {
        esc = false;
        if (readingKey) {
          if (c === "u") { const hex = text.substr(i, 4); i += 4; curKey += String.fromCharCode(parseInt(hex, 16)); }
          else curKey += ({ n: "\n", t: "\t", r: "\r", b: "\b", f: "\f", "/": "/", '"': '"' }[c] ?? c);
        }
      }
      else if (c === String.fromCharCode(92)) { esc = true; }
      else if (c === '"') { inStr = false; readingKey = false; }
      else if (readingKey) curKey += c;
      continue;
    }
    if (c === '"') { inStr = true; if (expectKey) { readingKey = true; curKey = ''; } continue; }
    if (c === '{') { seen.push(new Set()); expectKey = true; }
    else if (c === '}') { seen.pop(); expectKey = false; }
    else if (c === '[') { seen.push(null); expectKey = false; }
    else if (c === ']') { seen.pop(); expectKey = false; }
    else if (c === ':') {
      const set = seen.length ? seen[seen.length - 1] : null;
      if (curKey !== null && set) { if (set.has(curKey)) return true; set.add(curKey); }
      curKey = null; expectKey = false;
    } else if (c === ',') { expectKey = seen.length > 0 && seen[seen.length - 1] instanceof Set; }
  }
  return false;
}

// --- acceptance-profile pre-scans (linear, no parsing), same rules as verifier.py (14/09/2026):
//     nesting > MAX_JSON_DEPTH → json_too_deep; unpaired \uD800-\uDFFF escape → lone_surrogate.
export const MAX_JSON_DEPTH = 512;
export function jsonNestingDepth(text) {
  let depth = 0, max = 0, inStr = false, esc = false;
  for (const ch of text) {
    if (inStr) { if (esc) esc = false; else if (ch === "\\") esc = true; else if (ch === '"') inStr = false; }
    else if (ch === '"') inStr = true;
    else if (ch === "[" || ch === "{") { depth++; if (depth > max) max = depth; }
    else if (ch === "]" || ch === "}") depth--;
  }
  return max;
}
export function hasLoneSurrogate(text) {
  let i = 0; const n = text.length, hex = (s) => (/^[0-9a-fA-F]{4}$/.test(s) ? parseInt(s, 16) : NaN);
  while (i < n) {
    if (text[i] !== "\\") { i++; continue; }
    if (text[i + 1] === "u" && i + 5 < n) {
      const cp = hex(text.slice(i + 2, i + 6));
      if (Number.isNaN(cp)) { i += 2; continue; }   // malformed escape: the parser refuses it, not this rule
      if (cp >= 0xd800 && cp <= 0xdbff) {
        if (text.slice(i + 6, i + 8) !== "\\u") return true;
        const lo = hex(text.slice(i + 8, i + 12));
        if (!(lo >= 0xdc00 && lo <= 0xdfff)) return true;
        i += 12; continue;
      }
      if (cp >= 0xdc00 && cp <= 0xdfff) return true;
      i += 6; continue;
    }
    i += 2;
  }
  return false;
}

// Signed chain tip (15/09/2026, cryptovalid_tip.py / tip.go): same signed bytes in every language —
// {"entries":N,"kind":"cryptovalid_tip/1","ledger_id":"…","tip_sha256":"…","ts":"…"} (ledger_id = self_hash of entry 0,
// the chain's identity). With the tip and the TRUSTED log key,
// tail truncation / suffix rewrite / an unsealed append become named failures (a bare chain cannot see them).
export const TIP_KIND = "cryptovalid_tip/1";
// SPEC v0.14 §22 rule 2: the tip is a CLOSED object (as cryptovalid_tip.TIP_MEMBERS); another member is tip_invalid naming it
export const TIP_MEMBERS = new Set(["kind", "entries", "ledger_id", "tip_sha256", "ts", "log_pubkey_hex", "signature_hex", "signature_pq_hex", "log_pq_pubkey_b64"]);
export function tipPayload(entries, ledgerId, tipSha256, ts) {
  return Buffer.from(`{"entries":${entries},"kind":"${TIP_KIND}","ledger_id":"${ledgerId}","tip_sha256":"${tipSha256}","ts":"${ts}"}`, "utf-8");
}
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/, HEX6618 = /^[0-9a-f]{6618}$/;   // Ed25519 / ML-DSA-65 signatures, lowercase, no whitespace
const b64Strict = (s, n) => {   // strict standard base64 of exactly n bytes (canonical re-encoding), else null
  if (typeof s !== "string" || s.length !== Math.ceil(n / 3) * 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
  const raw = Buffer.from(s, "base64"); return raw.length === n && raw.toString("base64") === s ? raw : null;
};
// The ONE timestamp profile of the three checkers, validated by HAND (review of 15/09/2026: Date.parse
// silently rolled 2026-02-30 over to March, accepted hour 24 and year 0000; Date.UTC maps years 1-99 to 1900+y).
// Returns the instant as the integer pair [epoch seconds, nanoseconds] — compared as a pair in the three checkers
// (fraction precision differs in the three standard libraries) — or null when outside the profile.
export function parseInstant(s) {
  if (typeof s !== "string") return null;
  const m = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})$/.exec(s);
  if (!m) return null;
  const [y, mo, d, h, mi, sec] = m.slice(1, 7).map(Number);
  if (y < 1 || y > 9999 || mo < 1 || mo > 12 || h > 23 || mi > 59 || sec > 59) return null;
  const leap = (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
  const dim = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (d < 1 || d > dim) return null;
  let offSec = 0;
  if (m[8] !== "Z") { const oh = Number(m[8].slice(1, 3)), om = Number(m[8].slice(4, 6)); if (oh > 23 || om > 59) return null; offSec = (oh * 3600 + om * 60) * (m[8][0] === "-" ? -1 : 1); }
  const dt = new Date(0); dt.setUTCFullYear(y, mo - 1, d); dt.setUTCHours(h, mi, sec, 0);   // year-safe, no Date.UTC quirk
  const nanos = Number(((m[7] || "0") + "000000000").slice(0, 9));
  return [Math.floor(dt.getTime() / 1000) - offSec, nanos];
}
export function instantBefore(a, b) { return a[0] < b[0] || (a[0] === b[0] && a[1] < b[1]); }
// SPEC §22 rule 2, rows 1-3: a tip file that could not be read carries one of these texts (the same in the four verifiers)
export const TIP_UNREADABLE = Symbol("tip_unreadable");
export const TIP_UNREADABLE_FILE = "tip_unreadable: the tip file cannot be read";
export const TIP_UNREADABLE_JSON = "tip_unreadable: not a JSON text of the profile of SPEC §3";
export const TIP_UNREADABLE_OBJECT = "tip_unreadable: not a JSON object";
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
// SPEC §22 rule 2, row 1: a regular file of at most TIP_MAX_BYTES (verifier.py MAX_INPUT_BYTES), opened once without
// waiting for a writer (a FIFO, a device, a directory or a larger file is "cannot be read", as Python's read_regular)
export const TIP_MAX_BYTES = 256 * 1024 * 1024;
export function readTipFile(p) {
  const fd = openSync(p, fsc.O_RDONLY | (fsc.O_NONBLOCK ?? 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > TIP_MAX_BYTES) throw new Error("not a regular file of at most TIP_MAX_BYTES");
    const parts = []; let n = 0;
    for (;;) {   // bounded read: a file that grew past the bound after the fstat is refused too
      const chunk = Buffer.alloc(1 << 16);
      const r = readSync(fd, chunk, 0, chunk.length, null);
      if (r === 0) break;
      n += r; if (n > TIP_MAX_BYTES) throw new Error("not a regular file of at most TIP_MAX_BYTES");
      parts.push(r === chunk.length ? chunk : chunk.subarray(0, r));
    }
    return Buffer.concat(parts, n);
  } finally { closeSync(fd); }
}
// SPEC §22 rule 8 (§5 step 0 of verifier.py: open_ledger_input): the ledger path is opened once without waiting for a
// writer and judged on the open descriptor. A regular file of at most LEDGER_MAX_BYTES is read; a FIFO is read to its
// end through the event loop (it waits for a writer there, never in a system call), at most LEDGER_MAX_BYTES, and one
// that gives no byte and no end of file for FIFO_IDLE_SECONDS is a FAIL; anything else (a directory, a device) is not
// read. done(failure, bytes): failure is null, { verdict: "FAIL", error } (exit 1), or { verdict: "FILE_ERROR", error }
// (exit 2: absent, no permission, as before).
export const LEDGER_MAX_BYTES = 256 * 1024 * 1024;   // verifier.py MAX_INPUT_BYTES
export const FIFO_IDLE_SECONDS = 10;                  // verifier.py FIFO_IDLE_SECONDS
export const LEDGER_TOO_LARGE = `input_too_large: file exceeds ${LEDGER_MAX_BYTES} bytes`;
// SPEC §22 rule 9: what a ledger may hold, counted over the whole input before any line is parsed (verifier.py
// MAX_INPUT_LINES, MAX_JSON_TOKENS): a line ends at LF or at the end of the input; a token is { [ , : wherever it stands
export const MAX_INPUT_LINES = 1 << 20, MAX_JSON_TOKENS = 1 << 23;
function countInput(t) {   // [lines, tokens] of a string or of bytes: the counted characters are ASCII
  const str = typeof t === "string", at = (i) => (str ? t.charCodeAt(i) : t[i]);
  let lines = 0, tokens = 0;
  for (let i = 0; i < t.length; i++) { const c = at(i); if (c === 10) lines++; else if (c === 123 || c === 91 || c === 44 || c === 58) tokens++; }
  if (t.length && at(t.length - 1) !== 10) lines++;
  return [lines, tokens];
}
const countTokens = (t) => countInput(t)[1];
export function inputTooComplex(t) {
  const [lines, tokens] = countInput(t);
  if (lines > MAX_INPUT_LINES) return `input_too_large: more than ${MAX_INPUT_LINES} lines`;
  if (tokens > MAX_JSON_TOKENS) return `input_too_large: more than ${MAX_JSON_TOKENS} JSON tokens`;
  return null;
}
export const LEDGER_NOT_REGULAR = "unreadable: not a regular file";
export const LEDGER_FIFO_IDLE = `unreadable: FIFO idle for ${FIFO_IDLE_SECONDS} s`;
export function readLedgerInput(p, done, idleMs = FIFO_IDLE_SECONDS * 1000, limit = LEDGER_MAX_BYTES) {
  let fd;
  try { fd = openSync(p, fsc.O_RDONLY | (fsc.O_NONBLOCK ?? 0)); }
  catch (e) {
    // Windows cannot open a directory as a file (EISDIR, EPERM): a directory there is "not a regular file", as the
    // fstat says on POSIX (verifier.py's _open_input, 0.29.0)
    let dir = false;
    if (e.code === "EISDIR" || e.code === "EPERM") { try { dir = statSync(p).isDirectory(); } catch { dir = false; } }
    done(dir ? { verdict: "FAIL", error: LEDGER_NOT_REGULAR } : { verdict: "FILE_ERROR", error: e.code || e.message }, null);
    return;
  }
  let st;
  try { st = fstatSync(fd); } catch (e) { closeSync(fd); done({ verdict: "FILE_ERROR", error: e.code || e.message }, null); return; }
  if (st.isFile()) {
    let out = null, fail = null;
    try {
      if (st.size > limit) fail = { verdict: "FAIL", error: LEDGER_TOO_LARGE };
      else {
        const parts = []; let n = 0;
        for (;;) {   // bounded: a file that grew past the bound after the fstat is refused too
          const chunk = Buffer.alloc(1 << 16);
          const r = readSync(fd, chunk, 0, chunk.length, null);
          if (r === 0) break;
          n += r; if (n > limit) { fail = { verdict: "FAIL", error: LEDGER_TOO_LARGE }; break; }
          parts.push(r === chunk.length ? chunk : chunk.subarray(0, r));
        }
        if (!fail) out = Buffer.concat(parts, n);
      }
    } catch (e) { fail = { verdict: "FILE_ERROR", error: e.code || e.message }; }
    finally { closeSync(fd); }
    done(fail, out); return;
  }
  // the mode, not st.isFIFO(): on Windows Node answers false there for a named pipe too, whose mode is S_IFIFO
  if ((st.mode & 0o170000) !== 0o010000) { closeSync(fd); done({ verdict: "FAIL", error: LEDGER_NOT_REGULAR }, null); return; }
  if (process.platform === "win32") { readPipeWindows(fd, done, idleMs, limit); return; }
  // a FIFO: read on the descriptor opened above (O_NONBLOCK), polled every 10 ms: a byte is data; EAGAIN is a writer
  // there with nothing yet; 0 is the end once a writer was seen (a byte or an EAGAIN), and no writer yet before that, as
  // verifier.py's select tells them apart. The idle time counts from the last byte. Until 0.29.0 a net.Socket on the
  // descriptor: on macOS it never reported a byte nor the end (CI of f1e95d5: "FIFO idle" with a writer present).
  const parts = []; let n = 0, last = Date.now(), seen = false;
  const step = () => {
    let got = false;
    for (;;) {
      const b = Buffer.alloc(1 << 16);
      let r;
      try { r = readSync(fd, b, 0, b.length, null); }
      catch (e) {
        if (e.code === "EAGAIN" || e.code === "EWOULDBLOCK") { seen = true; break; }
        closeSync(fd); done({ verdict: "FILE_ERROR", error: e.code || e.message }, null); return;
      }
      if (r === 0) {
        if (seen) { closeSync(fd); done(null, Buffer.concat(parts, n)); return; }
        break;   // no writer has opened it yet
      }
      seen = true; got = true; last = Date.now(); n += r;
      if (n > limit) { closeSync(fd); done({ verdict: "FAIL", error: LEDGER_TOO_LARGE }, null); return; }
      parts.push(b.subarray(0, r));
    }
    if (Date.now() - last >= idleMs) { closeSync(fd); done({ verdict: "FAIL", error: LEDGER_FIFO_IDLE }, null); return; }
    // bytes came this round: ask again at once (a fast writer refills the pipe); none: 10 ms (a 257 MiB FIFO took
    // more than the test's minute at one 64 KiB pipe every 10 ms on macOS, CI run 45377477990)
    if (got) setImmediate(step); else setTimeout(step, 10);
  };
  setTimeout(step, 0);
}
// Windows' equivalent of the FIFO loop above: a named pipe has no O_NONBLOCK there and a readSync would wait without
// end. The descriptor is handed to a net.Socket, libuv's own pipe on Windows (a thread that reads it and is cancelled
// when the socket is destroyed): each byte resets a timer of idleMs, which ends with "FIFO idle" as on POSIX; the
// writer gone is the end. (An asynchronous fs.read was tried first: the read left waiting in the thread pool kept the
// process until the writer left, measured on Linux through a FIFO opened without O_NONBLOCK.)
function readPipeWindows(fd, done, idleMs, limit) {
  const parts = []; let n = 0, over = false, timer = null;
  let sock;
  try { sock = new net.Socket({ fd, readable: true, writable: false }); }
  catch (e) { closeSync(fd); done({ verdict: "FILE_ERROR", error: e.code || e.message }, null); return; }
  const end = (fail, out) => {
    if (over) return;
    over = true; clearTimeout(timer); sock.destroy();
    done(fail, out);
  };
  const arm = () => { clearTimeout(timer); timer = setTimeout(() => end({ verdict: "FAIL", error: LEDGER_FIFO_IDLE }, null), idleMs); };
  sock.on("data", (b) => {
    if (over) return;
    n += b.length;
    if (n > limit) { end({ verdict: "FAIL", error: LEDGER_TOO_LARGE }, null); return; }
    parts.push(b); arm();
  });
  sock.on("end", () => end(null, Buffer.concat(parts, n)));
  sock.on("error", (e) => end(e.code === "EOF" || e.code === "EPIPE" ? null : { verdict: "FILE_ERROR", error: e.code || e.message },
                              e.code === "EOF" || e.code === "EPIPE" ? Buffer.concat(parts, n) : null));
  arm();
}
export function checkTip(entriesCount, lastSelfHash, tip, trustedPubkeyHex = null, notBefore = null, firstSelfHash = null, expectLedgerId = null) {
  if (tip && tip[TIP_UNREADABLE]) return { ok: false, pq_protected: false, error: tip[TIP_UNREADABLE] };
  if (!tip || typeof tip !== "object" || Array.isArray(tip) || !own(tip, "kind") || tip.kind !== TIP_KIND) return { ok: false, pq_protected: false, error: "tip_invalid: not a cryptovalid_tip/1 document" };
  const unknownTip = Object.keys(tip).filter((k) => !TIP_MEMBERS.has(k)).sort(cmp);   // SPEC §22 rule 2: until 0.27.0 ignored, PASS
  if (unknownTip.length) return { ok: false, pq_protected: false, error: "tip_invalid: unknown_member:" + [...unknownTip.join(",")].slice(0, 120).join("") };
  for (const k of ["entries", "ledger_id", "tip_sha256", "ts", "signature_hex"]) if (!own(tip, k)) return { ok: false, pq_protected: false, error: `tip_invalid: tip missing field ${k}` };
  // strict types, same as Go's decoder: entries a non-negative integer, the rest strings
  if (typeof tip.entries !== "number" || !Number.isInteger(tip.entries) || tip.entries < 0) return { ok: false, pq_protected: false, error: "tip_invalid: tip entries must be a non-negative integer" };
  // SPEC §22 rule 2, rows 8-13: the order and the words of the table, as Python, Go and Java
  if (!["ledger_id", "tip_sha256", "ts", "signature_hex"].every((k) => typeof tip[k] === "string")
      || (own(tip, "log_pubkey_hex") && tip.log_pubkey_hex !== null && typeof tip.log_pubkey_hex !== "string")) return { ok: false, pq_protected: false, error: "tip_invalid: tip fields must be strings" };
  if (!HEX64.test(tip.ledger_id) || !HEX64.test(tip.tip_sha256)) return { ok: false, pq_protected: false, error: "tip_invalid: ledger_id / tip_sha256 must be 64 lowercase hex characters" };
  if (!HEX128.test(tip.signature_hex)) return { ok: false, pq_protected: false, error: "tip_invalid: signature_hex must be 128 lowercase hex characters" };
  // optional hybrid fields: when PRESENT they must be well-formed whoever checks them (same rule in Python/Go)
  if (own(tip, "signature_pq_hex") || own(tip, "log_pq_pubkey_b64")) {
    if (typeof tip.signature_pq_hex !== "string" || !HEX6618.test(tip.signature_pq_hex))
      return { ok: false, pq_protected: false, error: "tip_invalid: signature_pq_hex must be 6618 lowercase hex characters (ML-DSA-65)" };
    if (b64Strict(tip.log_pq_pubkey_b64, 1952) === null)
      return { ok: false, pq_protected: false, error: "tip_invalid: log_pq_pubkey_b64 must be strict base64 of a 1952-byte ML-DSA-65 public key" };
  }
  // ONE timestamp profile in the four checkers: RFC 3339 with seconds and a zone (Z or ±hh:mm)
  if (parseInstant(tip.ts) === null) return { ok: false, pq_protected: false, error: "tip_invalid: ts outside the profile YYYY-MM-DDThh:mm:ss[.fraction](Z|±hh:mm)" };
  // the key inside the tip proves nothing: without the trusted log key there is NO verification (never a
  // "PASS but untrusted" an automation reads as exit 0 — council 15/09)
  if (!trustedPubkeyHex) return { ok: false, pq_protected: false, trusted: false, error: "tip_untrusted: no trusted log key given (--trusted-pubkey); the key inside the tip cannot be trusted" };
  if (tip.log_pubkey_hex && tip.log_pubkey_hex !== trustedPubkeyHex) return { ok: false, pq_protected: false, error: "tip_invalid: tip log key differs from the trusted log key" };   // "" = absent, as in Python/Go
  let why = "bad_signature";
  try {
    why = edStrict(Buffer.from(trustedPubkeyHex, "hex"), tipPayload(Number(tip.entries), tip.ledger_id, tip.tip_sha256, tip.ts), Buffer.from(tip.signature_hex, "hex"));
  } catch (e) { why = "bad_signature"; }
  if (why !== null) return { ok: false, pq_protected: false, error: "tip_invalid: tip signature invalid" + (why === "bad_signature" ? "" : ` (${why})`) };   // 0.21.0: named
  const n = Number(tip.entries), trusted = Boolean(trustedPubkeyHex);
  if (expectLedgerId !== null && expectLedgerId !== undefined && tip.ledger_id !== expectLedgerId) return { ok: false, pq_protected: false, trusted, error: "ledger_id_mismatch: the tip belongs to a different ledger than the one you expect" };
  if (firstSelfHash !== null && entriesCount > 0 && tip.ledger_id !== firstSelfHash) return { ok: false, pq_protected: false, trusted, error: "tip_of_another_ledger: the tip's ledger_id is not this file's first self_hash" };
  // ROLLBACK (declared): an older genuine tip restored after a truncation passes; notBefore refuses older tips
  if (notBefore !== null && notBefore !== undefined) {   // instants, not strings (council 15/09): 'Z' / '+00:00' / other offsets of the same moment agree
    const a = parseInstant(tip.ts), b = parseInstant(notBefore);
    if (b === null) return { ok: false, pq_protected: false, trusted, error: "bad_not_before: --tip-not-before must be YYYY-MM-DDThh:mm:ss[.f](Z|±hh:mm)" };   // the verifier's error, not the tip's
    if (instantBefore(a, b)) return { ok: false, pq_protected: false, trusted, error: `tip_rolled_back: the tip is dated ${tip.ts}, before the required ${notBefore}` };
  }
  if (entriesCount < n) return { ok: false, pq_protected: false, trusted, error: `tail_truncated: file has ${entriesCount} entries, the signed tip commits to ${n}` };
  if (entriesCount > n) return { ok: false, pq_protected: false, trusted, error: `unsealed_tail: file has ${entriesCount} entries, the signed tip commits to ${n} (appended after the last signed head)` };
  if (lastSelfHash !== tip.tip_sha256) return { ok: false, pq_protected: false, trusted, error: "tail_rewritten: same entry count but the last self_hash differs from the signed tip" };
  // hybrid tip (0.12.0): this verifier has no ML-DSA-65 (Node 22 / OpenSSL 3.5): the post-quantum layer is NOT
  // checked here — null when present (unverified, declared), false when absent. Python and Go verify it.
  const pq_protected = typeof tip.signature_pq_hex === "string" && tip.signature_pq_hex ? null : false;
  return { ok: true, trusted, entries: n, tip_sha256: tip.tip_sha256, ts: tip.ts, pq_protected,
           pq_note: pq_protected === null ? "ML-DSA-65 signature present but NOT verified by this verifier (no ML-DSA in Node): use verifier.py / cvverify (Go) with --trusted-pq-pubkey" : "Ed25519-only tip (not quantum-resistant)" };
}

// A float LEXEME outside strings (a digit followed by ".", "e" or "E"), found by ONE linear scan that honours string escapes.
// It replaced a regex skip of strings (`"(?:[^"\\]|\\.)*"`) whose failed matches made an unterminated line of escaped
// quotes quadratic: 200 000 `\"` took 72 s (NEMESIS B2 12/10/2026). Inside an unterminated string nothing is a float: the
// line fails in JSON.parse.
export function hasFloatLexeme(t) {
  let inStr = false, esc = false;
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i);
    if (inStr) { if (esc) esc = false; else if (c === 92) esc = true; else if (c === 34) inStr = false; continue; }
    if (c === 34) { inStr = true; continue; }
    if (c >= 48 && c <= 57) { const d = t.charCodeAt(i + 1); if (d === 46 || d === 101 || d === 69) return true; }
  }
  return false;
}

// SPEC v0.23 §17 rule 6: an option this verifier does not have is the caller's error. Until 0.33.1 it was dropped, and a
// misspelt `trustedPubKey` answered PASS where `trustedPubkey` answers FAIL. Inherited names count: destructuring reads them.
const VERIFY_OPTIONS = ["algo", "pubkey", "tip", "trustedPubkey", "requireTip", "tipNotBefore", "expectLedgerId", "compositePubkey", "requireComposite"];
function knownOptions(opts, known) {
  if (opts === null || typeof opts !== "object") throw new TypeError("the options are an object");
  const names = Reflect.ownKeys(opts);
  for (const k in opts) names.push(k);
  // a getter of a class is inherited and not enumerable: the prototypes are read too, their `constructor` aside
  for (let o = Object.getPrototypeOf(opts); o !== null && o !== Object.prototype && o !== Array.prototype && o !== Function.prototype; o = Object.getPrototypeOf(o)) names.push(...Reflect.ownKeys(o).filter((k) => k !== "constructor"));
  for (const k of names) if (!known.includes(k)) throw new TypeError(`unknown option ${JSON.stringify(String(k).slice(0, 80))} (this verifier takes: ${known.join(", ")})`);
}

export function verifyLedger(text, opts = {}) {
  knownOptions(opts, VERIFY_OPTIONS);
  const { algo = null, pubkey = null, tip = null, trustedPubkey = null, tipNotBefore = null, expectLedgerId = null, compositePubkey = null, requireComposite = false } = opts;
  let { requireTip = false } = opts;
  const entries = [], errors = [];
  const tooMuch = inputTooComplex(text);
  if (tooMuch) return { verdict: "FAIL", chain_integrity: false, algorithm: null, entries: 0, hash_failures_idx: [], link_failures_idx: [],
    errors: [{ line: -1, error: tooMuch }], schema_failures: [], signatures: null, tip: null, verifier: "cvverify.mjs (independent, Node stdlib)" };
  text.split("\n").forEach((ln, i) => {
    if (!ln.replace(/[ \t\r]/g, "")) return;   // blank = ASCII space/tab/CR only (trim() took Unicode spaces) — r5
    let v;
    try {
      const d = jsonNestingDepth(ln); if (d > MAX_JSON_DEPTH) throw new Error(`json_too_deep: nesting ${d} exceeds ${MAX_JSON_DEPTH}`);
      if (hasLoneSurrogate(ln)) throw new Error("lone_surrogate");
      if (hasDuplicateKeys(ln)) throw new Error("duplicate_key");
      // a float LEXEME outside strings is out of profile even when its value is whole: JSON.parse reads 1.0 / 1e0 as the
      // integer 1, so a self_hash computed over 1 was PASS here alone (NEMESIS 12/10/2026, found on real files: idx 0.0, 1e0)
      if (hasFloatLexeme(ln)) throw new Error("float_forbidden");
      v = JSON.parse(ln);
      canon(v);   // |int| > 2^53-1 refused HERE, as a named line error (it used to throw later, uncaught: no receipt)
    } catch (e) { errors.push({ line: i, error: "json_decode:" + e.message }); return; }
    if (v && typeof v === "object" && !Array.isArray(v)) entries.push(v);
    else errors.push({ line: i, error: "not_a_json_object" });
  });
  if (algo !== null && !ALGOS.includes(algo)) throw new Error(`unsupported_algo:${algo}`);   // as hash_with in verifier.py
  const use = algo || detectAlgo(entries) || "sha256";
  // SPEC §2.1: closed entry schema — same shape and reason text as the reference's schema_failures
  const schemaFailures = [];
  entries.forEach((e, i) => {
    const u = unknownFields(e); if (u.length) schemaFailures.push({ idx: e.idx ?? i, reason: unknownReason(u) });
    const m = missingFields(e); if (m.length) schemaFailures.push({ idx: e.idx ?? i, reason: "missing_field:" + m.join(",") });
    const b = badTypes(e); if (b.length) schemaFailures.push({ idx: e.idx ?? i, reason: "bad_type:" + b.join(",") });
  });
  const hashFailures = [], linkFailures = [];
  entries.forEach((e, i) => {
    if (!("self_hash" in e)) { hashFailures.push({ idx: e.idx ?? i, reason: "missing_self_hash" }); return; }
    let h; try { h = hashWith(use, canonicalPayload(e)); }
    catch (err) { hashFailures.push({ idx: e.idx ?? i, reason: "non_canonicalisable:" + err.message }); return; }
    if (h !== e.self_hash) hashFailures.push({ idx: e.idx ?? i, reason: "hash_mismatch" });
  });
  entries.forEach((e, i) => {
    const expected = i > 0 ? entries[i - 1].self_hash : GENESIS_PREV;
    if (e.prev_hash !== expected) linkFailures.push({ idx: e.idx ?? i, expected_prev: expected, actual_prev: e.prev_hash });
  });
  let idxOk = true;
  entries.forEach((e, i) => { if (e.idx !== i) { idxOk = false; errors.push({ line: i, error: `idx_mismatch: expected ${i}, got ${Object.prototype.hasOwnProperty.call(e, "idx") ? JSON.stringify(e.idx) : "(missing)"}` }); } });
  // zero entries = nothing verified = FAIL (2026-09-11: all four verifiers said PASS on an empty file)
  if (entries.length === 0) errors.push({ line: 0, error: "empty_ledger: zero entries, nothing to verify" });
  // SPEC v0.9 §17 rule 1 (16/11/2026): the ledger identity is entry 0's self_hash, readable without a tip, so the expected
  // identity is compared in every branch (until 0.25.0 only inside the tip check: without a tip another ledger was PASS)
  if (expectLedgerId !== null && expectLedgerId !== undefined) {
    if (!(typeof expectLedgerId === "string" && /^[0-9a-f]{64}$/.test(expectLedgerId))) throw new Error("expect_ledger_id: 64 lowercase hex characters, the self_hash of entry 0");
    if (!entries.length || entries[0].self_hash !== expectLedgerId) errors.push({ line: 0, error: "ledger_id_mismatch: entry 0's self_hash is not the ledger id you expect (--expect-ledger-id)" + (entries.length ? "" : "; the file has no entry") });
  }
  // SPEC v0.9 §17 rule 2: the oldest acceptable tip is a requirement on a tip, which it makes required
  if (tipNotBefore !== null && tipNotBefore !== undefined) requireTip = true;
  // SPEC v0.14 §22 rule 1: the trusted log key makes the tip required too (until 0.27.0 without a tip: PASS)
  if (trustedPubkey) requireTip = true;
  // signed chain tip: `tip` is the parsed document (or null); the CLI loads <ledger>.tip.json when present
  let tipCheck = null;
  if (tip !== null && !trustedPubkey) {
    // a tip is there but no trusted key: NOT checked; the verdict is the bare chain's, FAIL if required
    tipCheck = { ok: false, checked: false, error: "tip_untrusted: a signed tip is present but no trusted log key was given (--trusted-pubkey); the tail limit applies in full" };
    if (requireTip) errors.push({ line: entries.length, error: tipCheck.error });
  } else if (tip !== null) {
    const last = entries.length ? String(entries[entries.length - 1].self_hash ?? "") : "0".repeat(64);
    const first = entries.length ? String(entries[0].self_hash ?? "") : "0".repeat(64);
    tipCheck = { ...checkTip(entries.length, last, tip, trustedPubkey, tipNotBefore, first, expectLedgerId), checked: true };
    if (!tipCheck.ok) errors.push({ line: entries.length, error: tipCheck.error });
  } else if (requireTip) errors.push({ line: entries.length, error: "tip_missing: a signed chain tip is required and none was found" });
  const chainIntegrity = hashFailures.length === 0 && linkFailures.length === 0 && idxOk && errors.length === 0 && schemaFailures.length === 0;   // SPEC §2.1

  let signatures = null;
  // 0.21.0 (SPEC v0.4 §5 step 5, signature profile): the layer is any of the four signature fields in any entry (until 0.20.3
  // a truthy "signature"); a layer that does not verify is a FAIL with or without a key (until 0.20.3 only with --pubkey)
  const SIG_FIELDS = ["signature", "signer", "signature_pq", "signer_pq", "signature_composite", "signer_composite"];
  const has = (e, k) => e !== null && typeof e === "object" && Object.prototype.hasOwnProperty.call(e, k);
  const layer = entries.some((e) => SIG_FIELDS.some((k) => has(e, k)));
  if (layer || pubkey) {
    const failures = []; let verified = 0; const signers = new Set();
    entries.forEach((e, i) => { const r = verifySig(e, pubkey); if (r.ok) { verified++; signers.add(e.signer); } else failures.push({ idx: e.idx ?? i, reason: r.reason }); });
    signatures = { all_verified: failures.length === 0 && entries.length > 0, verified, failures, signers: [...signers] };
    // ML-DSA-65 is not verified here (Node has no ML-DSA): said, by count, when the ledger carries it
    const pq = entries.filter((e) => has(e, "signature_pq") || has(e, "signer_pq")).length;
    if (pq > 0) signatures.pq_not_checked = pq;
  }
  // with --pubkey the caller PINNED the signer: a signature layer that does not verify fails the run, as in Java -pubkey
  // (audit V1 A16, 30/09/2026: before, a broken signature gave all_verified false but verdict PASS, exit 0)
  const pinnedSigFail = Boolean(pubkey) && !(signatures && signatures.all_verified);
  if (pinnedSigFail) errors.push({ error: "signatures_failed: the pinned signature layer does not verify" });
  const layerSigFail = !pubkey && layer && !(signatures && signatures.all_verified);
  if (layerSigFail) errors.push({ error: "signatures_failed: the signature layer the ledger carries does not verify (no key pinned)" });
  // SPEC §34 rule 2, as the Go verifier: a layer that does not verify fails the run; one this Node cannot verify is
  // "unverifiable", and fails it only when the caller pinned the key
  if (requireComposite && !compositePubkey) throw new Error("require_composite_without_key: --require-composite needs --composite-pubkey");
  if (compositePubkey && b64Strict(compositePubkey, COMPOSITE_PK) === null) throw new Error("bad_expected_composite_key: strict base64 of 2049 bytes");
  const composite = verifyComposite(entries, compositePubkey, requireComposite);
  const compositeFail = composite.composite_failures.length > 0;
  if (compositeFail) errors.push({ error: `composite_failed: the composite layer does not verify (${composite.composite_status})` });
  // SPEC v0.24 §37: no ML-DSA-65 key can be pinned here, so an ML-DSA layer that is carried is not_checked, never protected
  const pqLayers = [];
  if (entries.some((e) => has(e, "signature_pq") || has(e, "signer_pq")) || (tip !== null && typeof tip === "object" && (own(tip, "signature_pq_hex") || own(tip, "log_pq_pubkey_b64")))) pqLayers.push("not_checked");
  if (composite.composite_status !== "absent") pqLayers.push(composite.composite_failures.some((f) => !f.endsWith("composite_unverifiable")) ? "failed" : composite.composite_status === "pinned" ? "protected" : "not_checked");
  const pq_outcome = ["failed", "not_checked", "protected"].find((x) => pqLayers.includes(x)) ?? "none";
  const verdictPass = chainIntegrity && !pinnedSigFail && !layerSigFail && !compositeFail;
  const receiptPayload = Buffer.from(canon({ algorithm: use, chain_integrity: chainIntegrity, entries: entries.length,
    hash_failures_idx: hashFailures.map((f) => f.idx), link_failures_idx: linkFailures.map((f) => f.idx),
    verdict: verdictPass ? "PASS" : "FAIL" }), "utf-8");
  return {
    verdict: verdictPass ? "PASS" : "FAIL", chain_integrity: chainIntegrity, algorithm: use,
    entries: entries.length, hash_failures_idx: hashFailures.map((f) => f.idx), link_failures_idx: linkFailures.map((f) => f.idx),
    errors, schema_failures: schemaFailures, signatures, ...(composite.composite_status === "absent" ? {} : { composite }), tip: tipCheck, ...(layer || tip !== null || compositePubkey ? { pq_outcome } : {}), verifier: "cvverify.mjs (independent, Node stdlib)",
    independent_receipt_sha256: createHash("sha256").update(receiptPayload).digest("hex"), // this impl's own fingerprint, NOT the reference receipt
  };
}

export function conformance(dir) {
  let conformant = true; const results = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".expected.json")).sort()) {
    // SPEC §22 rule 8: each file of the directory given is a regular file of at most TIP_MAX_BYTES, opened without
    // waiting (readTipFile); until 2026-11-22 a FIFO there waited without end. One that is not is a vector not conformant.
    let exp, raw;
    try { const b = readTipFile(join(dir, f)); if (countTokens(b) > MAX_JSON_TOKENS) throw new Error("json_too_many_tokens"); exp = JSON.parse(b.toString("utf-8")); raw = readTipFile(join(dir, exp.input)).toString("utf-8"); }
    catch (e) { conformant = false; results.push({ vector: f, conform: false, error: "unreadable: " + (e.code || e.message) }); continue; }
    const got = verifyLedger(raw);
    const keys = ["verdict", "chain_integrity", "algorithm", "entries", "hash_failures_idx", "link_failures_idx"];
    const n = exp.normative;
    const ok = keys.every((k) => JSON.stringify(got[k]) === JSON.stringify(n[k]));
    if (!ok) conformant = false;
    results.push({ vector: exp.input, conform: ok, ...(ok ? {} : { expected: n, got }) });
  }
  return { conformant, vectors: results.length, results };
}

// 0.20.3: the receipt is written with process.stdout.write and the exit code is set only in its callback, after the bytes
// were taken: on an error (ENOSPC on a full disk, EPIPE when the reader is gone) the code is 74 (sysexits EX_IOERR) and
// stderr gets one line, whatever the verdict. console.log drops that error, and the exit code was the verdict's (0/1/2).
// Never process.exit() here: exit() right after a write to a PIPE dropped every byte past 64 KiB (NEMESIS 12/10/2026); the
// process ends when stdout has drained. With stdout closed (`>&-`) Node reopens fd 1 on /dev/null: that write succeeds.
const EX_IOERR = 74;
function emitReceipt(obj, code) {
  let failed = false;
  const fail = (e) => {
    if (failed) return;
    failed = true;
    process.exitCode = EX_IOERR;
    // stderr full or closed too: its error arrives as an 'error' event (an uncaught exception, exit 1, without a listener)
    process.stderr.on("error", () => { process.exitCode = EX_IOERR; });
    try { process.stderr.write(`receipt not written: ${(e && (e.code || e.message)) || e}\n`); } catch { /* the code says it */ }
  };
  const text = JSON.stringify(obj, null, 1) + "\n";
  // a REGULAR file: Node's stream does ONE writeSync there and drops the rest after a short write (`ulimit -f`: the
  // verdict's code with the receipt cut, measured 13/10/2026 on 0.20.3's first commit); written here, every byte, in a
  // loop, and EFBIG / ENOSPC is 74 (the writer of cra-evidence 0.5.1)
  let regular = false;
  try { regular = fstatSync(1).isFile(); } catch { regular = false; }
  if (regular) {
    const buf = Buffer.from(text, "utf8");
    try {
      for (let off = 0; off < buf.length;) {
        const n = writeSync(1, buf, off, buf.length - off);
        if (n <= 0) throw new Error("short write");
        off += n;
      }
      process.exitCode = code;
    } catch (e) { fail(e); }
    return;
  }
  process.exitCode = EX_IOERR;   // until the callback says every byte was taken
  process.stdout.on("error", fail);
  try {
    process.stdout.write(text, (err) => { if (err) fail(err); else if (!failed) process.exitCode = code; });
  } catch (e) { fail(e); }
}

function main(argv) {
if (argv[0] === "--conformance") {
  if (argv.length > 2) { console.error("usage: node cvverify.mjs --conformance <vectors_dir>"); process.exit(2); }   // one directory: a second one was not looked at
  const r = conformance(argv[1]);
  emitReceipt(r, r.conformant ? 0 : 1);
} else if (argv[0]) {
  // one grammar (21/09/2026, found on cra-evidence: an unknown flag, a value flag without a value or with "", a second positional
  // were silently taken as the ledger path and the constraint the operator asked for vanished): usage error, exit 2, no verdict
  const VALUE_FLAGS = new Set(["--algo", "--pubkey", "--tip", "--trusted-pubkey", "--tip-not-before", "--expect-ledger-id", "--composite-pubkey"]);
  const usage = () => { console.error("usage: node cvverify.mjs <ledger.jsonl> [--algo A] [--pubkey hex] [--tip f] [--trusted-pubkey hex] [--require-tip] [--tip-not-before iso] [--expect-ledger-id hex] [--composite-pubkey b64 [--require-composite]] [--strict-pq] | --conformance <vectors_dir>"); process.exit(2); };
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--require-tip" || a === "--require-composite" || a === "--strict-pq") { opts[a] = true; continue; }
    if (VALUE_FLAGS.has(a)) { const v = argv[i + 1]; if (v === undefined || v === "" || v.startsWith("-") || Object.prototype.hasOwnProperty.call(opts, a)) usage(); opts[a] = v; i++; continue; }   // given twice: usage (the first value would be dropped, SPEC v0.9 §17)
    usage();   // unknown flag, --flag=value form, or a second positional
  }
  if (argv[0].startsWith("-")) usage();
  const algo = opts["--algo"] ?? null;
  if (algo !== null && !ALGOS.includes(algo)) usage();   // only the two profiles (argparse choices in the reference): "foo" was hashed as SHA-256 and reported as "algorithm": "foo"
  const pubkey = opts["--pubkey"] ?? null;
  const trustedPubkey = opts["--trusted-pubkey"] ?? null;
  const requireTip = Boolean(opts["--require-tip"]);
  const tipNotBefore = opts["--tip-not-before"] ?? null;
  const expectLedgerId = opts["--expect-ledger-id"] ?? null;
  if (expectLedgerId !== null && !/^[0-9a-f]{64}$/.test(expectLedgerId)) usage();   // SPEC v0.9 §17: can match no ledger
  const compositePubkey = opts["--composite-pubkey"] ?? null, requireComposite = Boolean(opts["--require-composite"]);
  if (requireComposite && compositePubkey === null) usage();   // a layer verified against the key inside the ledger is self-declared
  if (compositePubkey !== null && b64Strict(compositePubkey, COMPOSITE_PK) === null) usage();
  readLedgerInput(argv[0], (fail, bytes) => {
    if (fail) { emitReceipt(fail, fail.verdict === "FAIL" ? 1 : 2); return; }
    const tooMuch = inputTooComplex(bytes);   // before the text is decoded, as verifier.py counts before it parses
    if (tooMuch) { emitReceipt({ verdict: "FAIL", error: tooMuch }, 1); return; }
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }   // strict: one invalid byte is a broken ledger (FAIL), never U+FFFD; ignoreBOM: a leading BOM stays in the text and is refused like in the five others (it was stripped: PASS, NEMESIS 12/10/2026)
    catch (e) { emitReceipt({ verdict: "FAIL", error: "ledger is not valid UTF-8" }, 1); return; }
    // tip: --tip <file>, else <ledger>.tip.json if present; an unreadable/malformed tip is a failure, never silence
    let tip = null;
    const tipPath = opts["--tip"] !== undefined ? opts["--tip"] : (existsSync(argv[0] + ".tip.json") ? argv[0] + ".tip.json" : null);
    if (tipPath !== null) {
      // the tip is a SIGNED document: the same strict profile as the entries (r5: Java was strict, JS lax); SPEC §22 rule 2,
      // rows 1-3: one text for each way it cannot be read, the same in the four verifiers
      let bytesTip = null;
      try { bytesTip = readTipFile(tipPath); } catch (e) { tip = { [TIP_UNREADABLE]: TIP_UNREADABLE_FILE }; }
      if (bytesTip !== null) {
        try {
          if (countTokens(bytesTip) > MAX_JSON_TOKENS) throw new Error("json_too_many_tokens");   // SPEC §22 rule 9, before it is parsed
          const raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytesTip);
          const d = jsonNestingDepth(raw); if (d > MAX_JSON_DEPTH) throw new Error("json_too_deep");
          if (hasLoneSurrogate(raw)) throw new Error("lone_surrogate");
          if (hasDuplicateKeys(raw)) throw new Error("duplicate_key");
          if (hasFloatLexeme(raw)) throw new Error("float_forbidden");
          tip = JSON.parse(raw);
          canon(tip);   // an integer beyond ±(2^53-1) is outside the profile, as in an entry
          if (!tip || typeof tip !== "object" || Array.isArray(tip)) tip = { [TIP_UNREADABLE]: TIP_UNREADABLE_OBJECT };
        } catch (e) { tip = { [TIP_UNREADABLE]: TIP_UNREADABLE_JSON }; }
      }
    }
    const r = verifyLedger(text, { algo, pubkey, tip, trustedPubkey, requireTip, tipNotBefore, expectLedgerId, compositePubkey, requireComposite });
    if (r.pq_outcome === "not_checked") console.error("warning: post-quantum layer not checked: no trusted ML-DSA key verified it here (pq_outcome not_checked, SPEC 37); --strict-pq gives exit 3");
    emitReceipt(r, r.verdict !== "PASS" ? 1 : opts["--strict-pq"] && r.pq_outcome !== "protected" ? 3 : 0);   // SPEC §37 rule 3; exit code after the write is drained (see emitReceipt)
  });
} else {
  console.error("usage: node cvverify.mjs <ledger.jsonl> [--algo A] [--pubkey hex] [--tip f] [--trusted-pubkey hex] [--require-tip] [--tip-not-before iso] [--expect-ledger-id hex] [--composite-pubkey b64 [--require-composite]] [--strict-pq] | --conformance <vectors_dir>");
  process.exit(2);
}
}

// run the CLI only when executed directly, never on import (library discipline)
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) main(process.argv.slice(2));
