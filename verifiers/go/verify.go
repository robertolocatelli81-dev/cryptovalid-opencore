// SPDX-License-Identifier: AGPL-3.0-or-later
package cryptovalid

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync/atomic"
)

const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Verdict mirrors verifier.py's receipt for the fields any auditor reads.
type Verdict struct {
	Verdict             string    `json:"verdict"` // PASS | FAIL
	Algo                string    `json:"algo,omitempty"`
	Entries             int       `json:"entries_count"`
	HashRecomputePassed bool      `json:"hash_recompute_passed"`
	LinkPassed          bool      `json:"link_passed"`
	Failures            []string  `json:"failures"`
	FirstSelfHash       string    `json:"first_self_hash,omitempty"` // the chain's identity (ledger_id of its tip)
	LastSelfHash        string    `json:"last_self_hash,omitempty"`
	Tip                 *TipCheck `json:"tip,omitempty"` // nil = no signed tip checked (the tail limit applies in full)
	// Signatures (0.13.0): per-entry Ed25519 + ML-DSA-65 attestation, reported when the ledger carries signatures
	// or a key was given; with a caller-given key a failing layer makes the verdict FAIL (never report-only)
	Signatures *SignatureCheck `json:"signatures,omitempty"`
	// Composite (SPEC v0.18 §34): the composite layer, reported when an entry carries it or the caller pins / requires it
	Composite *CompositeCheck `json:"composite,omitempty"`
	// PQOutcome (SPEC v0.24 §37): failed | not_checked | protected | none, over the layers of the entries and of the tip;
	// absent when no entry carries a signature field, there is no tip and no post-quantum key was given
	PQOutcome string    `json:"pq_outcome,omitempty"`
	Scope     string    `json:"scope"`
	objects   []*Object // the parsed entries, in order (nil where a line did not parse), for VerifySignatures
	refused   bool      // SPEC §22 rule 9: the input holds too much; the reason is alone, nothing else is checked
}

// TipCheck is the outcome of comparing the snapshot with a signed chain tip (tip.go).
type TipCheck struct {
	OK      bool   `json:"ok"`
	Checked bool   `json:"checked"` // false = a tip was there but could not be checked (no trusted key)
	Why     string `json:"why"`
	Trusted bool   `json:"trusted"`
	Path    string `json:"tip_path,omitempty"`
	// post-quantum layer: true only when the ML-DSA-65 signature verified against the trusted PQ key;
	// false when absent/invalid/unchecked (never a silent green), with the reason in PQWhy
	PQProtected *bool  `json:"pq_protected"` // nil = present but unchecked (no trusted PQ key): the Python tri-state
	PQWhy       string `json:"pq_why,omitempty"`
}

const scope = "single-snapshot check of the cryptovalid profile (SPEC_EVIDENCE_FORMAT §3-4): self_hash recompute, " +
	"prev_hash linkage, sequential idx, genesis. Does NOT see a truncated tail (chain still valid) unless a " +
	"signed chain tip is checked (tip.go / cvverify -tip): then only a holder of the log key can truncate " +
	"and re-sign. Entry signatures are not verified here."

// MaxLineBytes bounds one line the Go WRITER takes (cvappend's stdin, the last line Append reads). The verifier reads
// a line up to maxInputBytes, as verifier.py, JS and Java do: a valid line of 65 MiB was FAIL `token too long` here
// alone (NEMESIS R3, 22/11/2026).
const MaxLineBytes = 64 << 20

// SPEC §22 rule 9: what a ledger may hold, counted over the whole input before a line is parsed (verifier.py
// MAX_INPUT_LINES, MAX_JSON_TOKENS): a line ends at LF or at the end of the input; a token is { [ , : wherever it stands.
const (
	MaxInputLines = 1 << 20
	MaxJSONTokens = 1 << 23
)

func countTokens(b []byte) int {
	return bytes.Count(b, []byte("{")) + bytes.Count(b, []byte("[")) + bytes.Count(b, []byte(",")) + bytes.Count(b, []byte(":"))
}

// EntryKeys is the CLOSED entry schema of SPEC_EVIDENCE_FORMAT §2.1 (2026-10-10): the core fields plus the optional
// fields of §2, exactly as verifier.py ENTRY_KEYS. A top-level key outside it is the named failure
// `unknown_field:<keys>`, never a silent PASS (measured 2026-10-11 on this verifier: an entry written with an extra
// top-level key, self_hash recomputed over it, was PASS with no trace). Keys inside `data` stay free (§4).
var EntryKeys = map[string]bool{"idx": true, "ts": true, "data": true, "prev_hash": true, "self_hash": true,
	"signature": true, "signer": true, "tsa_token": true, "signature_pq": true, "signer_pq": true,
	"signature_composite": true, "signer_composite": true} // the last two: SPEC v0.18 §34

// UnknownFields returns the entry's top-level keys outside EntryKeys, sorted by code point (UTF-8 byte order), the
// order Python's sorted() gives — so the failure text is identical in every verifier.
func UnknownFields(e *Object) []string {
	var out []string
	for _, k := range e.Keys {
		if !EntryKeys[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// CoreKeys are the core fields of SPEC §2 in code-point order: since SPEC v0.17 §2.1 (2026-12-06) each one is present in
// every entry, and an absent one is the named failure `missing_field:<keys>` (an entry without `ts` or `data`, self_hash
// recomputed, was PASS here until then).
var CoreKeys = []string{"data", "idx", "prev_hash", "self_hash", "ts"}

// MissingFields returns the core fields the entry does not carry, in code-point order.
func MissingFields(e *Object) []string {
	var out []string
	for _, k := range CoreKeys {
		if _, ok := e.Vals[k]; !ok {
			out = append(out, k)
		}
	}
	return out
}

// BadTypes returns the present core fields whose JSON type is not SPEC §2's (data an object, ts a string), in code-point
// order: since SPEC v0.17 §2.1 the named failure `bad_type:<keys>`.
func BadTypes(e *Object) []string {
	var out []string
	if v, ok := e.Vals["data"]; ok {
		if _, isObj := v.(*Object); !isObj {
			out = append(out, "data")
		}
	}
	if v, ok := e.Vals["ts"]; ok {
		if _, isStr := v.(string); !isStr {
			out = append(out, "ts")
		}
	}
	return out
}

// truncRunes cuts s to at most n code points, as the reference's `[:120]` slice does on a Python str.
func truncRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// scanLinesOnce is bufio.ScanLines that does not search the same bytes twice. bufio.ScanLines looks for "\n" from the
// start of the pending line at each call, and a FIFO gives 64 KiB per read: 257 MiB with no line feed cost about 4 000
// passes over a growing buffer, 56.6 s against 0.4 s for verifier.py (measured 2026-11-24; a test's 60 s limit failed
// once under load). The offset searched so far is kept until a line is returned.
// scanSearchedBytes counts the bytes scanLinesOnce has searched (its test checks it is linear, by count, not by time)
var scanSearchedBytes int64

func scanLinesOnce() bufio.SplitFunc {
	searched := 0
	return func(data []byte, atEOF bool) (int, []byte, error) {
		atomic.AddInt64(&scanSearchedBytes, int64(len(data)-searched))
		if i := bytes.IndexByte(data[searched:], '\n'); i >= 0 {
			j := searched + i
			searched = 0
			return j + 1, dropCR(data[:j]), nil
		}
		searched = len(data)
		if atEOF && len(data) > 0 {
			searched = 0
			return len(data), dropCR(data), nil
		}
		return 0, nil, nil
	}
}

func dropCR(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\r' {
		return b[:len(b)-1]
	}
	return b
}

// VerifyLedger reads JSONL in STREAMING (one entry in memory at a time — council 14/09: a multi-GB ledger must
// not be loaded whole) and recomputes the chain. Fail-closed: any unparsable line is a failure; a scanner
// error (line too long, I/O) is a failure, not a silent stop.
func VerifyLedger(r io.Reader) Verdict {
	v := Verdict{Failures: []string{}, Scope: scope}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), maxInputBytes+1) // +1: bufio refuses a token as long as its whole buffer
	sc.Split(scanLinesOnce())
	hashOK, linkOK := true, true
	prev := Genesis
	line, i := 0, 0
	lines, tokens := 0, 0
	for sc.Scan() {
		raw := sc.Bytes()
		lines++
		tokens += countTokens(raw)
		if lines > MaxInputLines || tokens > MaxJSONTokens {
			continue // past a bound nothing more is parsed; the rest is only counted
		}
		line++
		if isBlankLine(raw) { // only ASCII space/tab/CR count as blank (TrimSpace took Unicode spaces) — r5
			continue
		}
		val, err := Parse(raw)
		if err != nil {
			v.Failures = append(v.Failures, fmt.Sprintf("line %d: %v", line, err))
			hashOK = false
			v.objects = append(v.objects, nil)
			i++
			continue
		}
		e, ok := val.(*Object)
		if !ok {
			v.Failures = append(v.Failures, fmt.Sprintf("line %d: entry is not an object", line))
			hashOK = false
			v.objects = append(v.objects, nil)
			i++
			continue
		}
		v.objects = append(v.objects, e)
		if unk := UnknownFields(e); len(unk) != 0 { // SPEC §2.1: closed entry schema — named, never silent
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: unknown_field:%s", i, truncRunes(strings.Join(unk, ","), 120)))
		}
		if miss := MissingFields(e); len(miss) != 0 { // SPEC v0.17 §2.1: a core field absent — named, never silent
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: missing_field:%s", i, strings.Join(miss, ",")))
		}
		if bad := BadTypes(e); len(bad) != 0 { // SPEC v0.17 §2.1: data an object, ts a string
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: bad_type:%s", i, strings.Join(bad, ",")))
		}
		if v.Algo == "" { // profile auto-detection on the first PARSABLE entry (a garbage first line must not desynchronise it)
			if p0, err := Payload(e); err == nil {
				for _, a := range Algos {
					h, _ := Hash(a, p0)
					if s, _ := e.Vals["self_hash"].(string); s == h {
						v.Algo = a
					}
				}
			}
			if v.Algo == "" {
				// no early return (r5): like the Python reference, fall back to sha256, record the failure and keep
				// going, so the receipt still carries every later check (idx/link) and the tip block
				v.Failures = append(v.Failures, fmt.Sprintf("entry %d: self_hash matches no supported profile", i))
				hashOK = false
				v.Algo = "sha256"
			}
		}
		idx, _ := e.Vals["idx"].(json.Number)
		if idx.String() != fmt.Sprint(i) {
			linkOK = false
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: idx %q not sequential", i, idx.String()))
		}
		self, isStr := e.Vals["self_hash"].(string)
		if !isStr || len(self) != 64 { // reported HERE, not as a link failure on the next entry (round 1)
			hashOK = false
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: self_hash missing or not a 64-hex string", i))
		}
		payload, err := Payload(e)
		if err != nil {
			hashOK = false
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: %v", i, err))
		} else if h, _ := Hash(v.Algo, payload); isStr && self != h {
			hashOK = false
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: self_hash mismatch", i))
		}
		if p, _ := e.Vals["prev_hash"].(string); p != prev {
			linkOK = false
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: prev_hash does not link", i))
		}
		if i == 0 {
			v.FirstSelfHash = self
		}
		prev = self
		i++
	}
	if err := sc.Err(); err != nil {
		v.Failures = append(v.Failures, "read: "+err.Error())
		hashOK = false
	} else if lines > MaxInputLines {
		return Verdict{Verdict: "FAIL", Failures: []string{fmt.Sprintf("input_too_large: more than %d lines", MaxInputLines)}, Scope: scope, refused: true}
	} else if tokens > MaxJSONTokens {
		return Verdict{Verdict: "FAIL", Failures: []string{fmt.Sprintf("input_too_large: more than %d JSON tokens", MaxJSONTokens)}, Scope: scope, refused: true}
	}
	v.Entries = i
	v.LastSelfHash = prev
	if i == 0 {
		// zero entries = nothing verified = FAIL, same rule and message as Python/JS (2026-09-11); the Go
		// reference said "EMPTY" until 15/09/2026 — an undeclared divergence caught by adding Go to the oracle
		v.Failures = append(v.Failures, "line 0: empty_ledger: zero entries, nothing to verify")
		hashOK = false
	}
	v.HashRecomputePassed, v.LinkPassed = hashOK, linkOK
	if hashOK && linkOK && len(v.Failures) == 0 {
		v.Verdict = "PASS"
	} else {
		v.Verdict = "FAIL"
	}
	return v
}

// VerifyLedgerWithTip verifies the file and, when a tip is given (path "" = `<ledger>.tip.json` if present),
// compares the snapshot with the signed chain tip: truncation, suffix rewrite and unsealed appends become named
// failures. requireTip: a missing tip is a failure.
func VerifyLedgerWithTip(ledgerPath, tipPath, trustedPubkeyHex string, requireTip bool, tipNotBefore, expectLedgerID string) Verdict {
	return VerifyLedgerWithTipPQ(ledgerPath, tipPath, trustedPubkeyHex, "", requireTip, tipNotBefore, expectLedgerID)
}

// VerifyLedgerWithTipPQ is VerifyLedgerWithTip plus the trusted ML-DSA-65 key: when given, a tip without a valid
// post-quantum signature is a FAIL (pq_missing / invalid); when empty, the PQ layer is reported as not protected.
func VerifyLedgerWithTipPQ(ledgerPath, tipPath, trustedPubkeyHex, trustedPQPubkeyB64 string, requireTip bool, tipNotBefore, expectLedgerID string) Verdict {
	return VerifyLedgerFull(ledgerPath, tipPath, trustedPubkeyHex, trustedPQPubkeyB64, "", "", false, requireTip, tipNotBefore, expectLedgerID)
}

// VerifyLedgerFull adds the per-entry signature layer: `pubkeyHex` / `pqPubkeyB64` pin the entry signers (the same
// rules as signer.py: a PQ key needs the Ed25519 key and REQUIRES the layer; `requirePQ` needs the PQ key).
// Signatures are verified whenever the ledger carries them or a key was given; with a caller-given key a
// failing layer is a FAIL (signatures_failed), never a silent PASS.
func VerifyLedgerFull(ledgerPath, tipPath, trustedPubkeyHex, trustedPQPubkeyB64, pubkeyHex, pqPubkeyB64 string, requirePQ, requireTip bool, tipNotBefore, expectLedgerID string) Verdict {
	return VerifyLedgerFullComposite(ledgerPath, tipPath, trustedPubkeyHex, trustedPQPubkeyB64, pubkeyHex, pqPubkeyB64, requirePQ, requireTip, tipNotBefore, expectLedgerID, "", false)
}

// VerifyLedgerFullComposite is VerifyLedgerFull with the composite layer of SPEC v0.18 §34: `compositePubkeyB64` pins its
// key (base64 of 2049 bytes), `requireComposite` (which needs the pin) requires it on every entry.
func VerifyLedgerFullComposite(ledgerPath, tipPath, trustedPubkeyHex, trustedPQPubkeyB64, pubkeyHex, pqPubkeyB64 string, requirePQ, requireTip bool, tipNotBefore, expectLedgerID, compositePubkeyB64 string, requireComposite bool) (v Verdict) {
	// SPEC §22 rule 8: opened once without waiting (a FIFO with no writer waited without end until 2026-11-22), a
	// regular file or a FIFO of at most 256 MiB, idle 10 s at most; a directory or a device is not read
	f, err := openInput(ledgerPath, maxInputBytes, true)
	if err != nil {
		var tl *inputTooLarge
		if errors.Is(err, errNotRegular) || errors.As(err, &tl) {
			return Verdict{Verdict: "FAIL", Failures: []string{err.Error()}, Scope: scope}
		}
		return Verdict{Verdict: "FAIL", Failures: []string{"open: " + err.Error()}, Scope: scope}
	}
	defer f.Close()
	v = VerifyLedger(f)
	// what the scanner left (it stops at a line longer than maxInputBytes, from a reader without the bound) is read to the end as verifier.py reads the
	// whole input before it parses: past the bound, or a FIFO idle, is the reason alone (nothing verified)
	io.Copy(io.Discard, f)
	if f.reason != nil {
		return Verdict{Verdict: "FAIL", Failures: []string{f.reason.Error()}, Scope: scope}
	}
	if v.refused { // SPEC §22 rule 9: the reason alone, as the bytes of rule 8 (until NEMESIS 22/11/2026 the id, the tip and the keys asked for added theirs)
		return v
	}
	// SPEC v0.9 §17 rule 1 (16/11/2026): the ledger identity is entry 0's self_hash, readable without a tip, so the expected
	// identity is compared in every branch (until 0.25.0 only inside CheckTip: without a tip another ledger was PASS)
	if expectLedgerID != "" && (v.Entries == 0 || v.FirstSelfHash != expectLedgerID) {
		v.Verdict = "FAIL"
		why := "ledger_id_mismatch: entry 0's self_hash is not the ledger id you expect (-expect-ledger-id)"
		if v.Entries == 0 {
			why += "; the file has no entry"
		}
		v.Failures = append(v.Failures, why)
	}
	if requirePQ && pqPubkeyB64 == "" {
		v.Verdict = "FAIL"
		v.Failures = append(v.Failures, "require_pq_without_key: -require-pq needs -pq-pubkey (a post-quantum layer verified against the key inside the ledger is self-declared)")
		return v
	}
	if pqPubkeyB64 != "" && pubkeyHex == "" {
		v.Verdict = "FAIL"
		v.Failures = append(v.Failures, "pq_key_without_ed25519_key: -pq-pubkey needs -pubkey (hybrid means both keys are pinned)")
		return v
	}
	if requireComposite && compositePubkeyB64 == "" {
		v.Verdict = "FAIL"
		v.Failures = append(v.Failures, "require_composite_without_key: -require-composite needs -composite-pubkey (a layer verified against the key inside the ledger is self-declared)")
		return v
	}
	if compositePubkeyB64 != "" && decodeB64Strict(compositePubkeyB64, compositePKLen) == nil {
		v.Verdict = "FAIL"
		v.Failures = append(v.Failures, "bad_expected_composite_key: -composite-pubkey must be strict base64 of a 2049-byte composite public key")
		return v
	}
	// 0.21.0 (SPEC v0.4 §5 step 5, signature profile): the layer is any of the four signature fields in any entry
	// (until 0.20.3 only "signature" opened it, and without a key a layer that does not verify was reported, verdict PASS)
	hasSig := false
	var tipLayer string
	defer func() {
		if hasSig || v.Tip != nil || pqPubkeyB64 != "" || trustedPQPubkeyB64 != "" || compositePubkeyB64 != "" {
			v.PQOutcome = pqOutcome(entriesPQLayer(v.objects, v.Signatures, pqPubkeyB64 != ""), compositePQLayer(v.Composite), tipLayer)
		}
	}()
	for _, o := range v.objects {
		if o != nil {
			for _, k := range []string{"signature", "signer", "signature_pq", "signer_pq", "signature_composite", "signer_composite"} {
				if _, ok := o.Vals[k]; ok {
					hasSig = true
				}
			}
		}
	}
	if hasSig || pubkeyHex != "" || pqPubkeyB64 != "" {
		sc := VerifySignatures(v.objects, pubkeyHex, pqPubkeyB64, requirePQ)
		v.Signatures = &sc
		if (pubkeyHex != "" || pqPubkeyB64 != "") && (!sc.OK || (pqPubkeyB64 != "" && (sc.PQProtected == nil || !*sc.PQProtected))) {
			v.Verdict = "FAIL"
			v.Failures = append(v.Failures, "signatures_failed: the pinned signature layer does not verify ("+sc.PQStatus+")")
		} else if pubkeyHex == "" && pqPubkeyB64 == "" && !sc.OK {
			v.Verdict = "FAIL"
			v.Failures = append(v.Failures, "signatures_failed: the signature layer the ledger carries does not verify (no key pinned)")
		}
	}
	if hasSig || compositePubkeyB64 != "" {
		cc := VerifyComposite(v.objects, compositePubkeyB64, requireComposite)
		if cc.Status != "absent" {
			v.Composite = &cc
		}
		if len(cc.Failures) > 0 || ((requireComposite || compositePubkeyB64 != "") && cc.Status == "unverifiable") {
			v.Verdict = "FAIL"
			v.Failures = append(v.Failures, "composite_failed: the composite layer does not verify ("+cc.Status+")")
		}
	}
	if tipPath == "" {
		if _, err := os.Stat(TipPath(ledgerPath)); err == nil {
			tipPath = TipPath(ledgerPath)
		}
	}
	if tipNotBefore != "" {
		// SPEC v0.9 §17 rule 2: the oldest acceptable tip is a requirement on a tip, which it makes required (until 0.25.0
		// it was read only inside CheckTip: without a tip, PASS)
		requireTip = true
	}
	if trustedPubkeyHex != "" {
		// SPEC v0.14 §22 rule 1: the trusted log key is a requirement on a tip too (until 0.27.0 without a tip: PASS)
		requireTip = true
	}
	if trustedPQPubkeyB64 != "" {
		// a trusted post-quantum key is a REQUIREMENT: it implies a required tip and needs the trusted log key
		// (council 15/09: PQ key alone returned before CheckTipPQ → PASS, a fail-open)
		requireTip = true
		if trustedPubkeyHex == "" {
			v.Verdict = "FAIL"
			v.Failures = append(v.Failures, "pq_key_without_log_key: -trusted-pq-pubkey needs -trusted-pubkey (the post-quantum layer sits on top of the Ed25519 tip, never instead of it)")
			return v
		}
	}
	var t *Tip
	var tipErr error
	if tipPath != "" {
		t, tipErr = LoadTip(tipPath)
	}
	tipLayer = tipPQLayer(t, nil, trustedPQPubkeyB64 != "") // before the tip is checked; again after it
	if tipPath == "" {
		if requireTip {
			v.Verdict = "FAIL"
			v.Failures = append(v.Failures, "tip_missing: a signed chain tip is required and none was found")
		}
		return v
	}
	tc := &TipCheck{Path: tipPath}
	if trustedPubkeyHex == "" {
		// a tip is there but no trusted key: NOT checked; the verdict is the bare chain's, FAIL if required
		tc.Why = "tip_untrusted: a signed tip is present but no trusted log key was given (-trusted-pubkey); the tail limit applies in full"
		v.Tip = tc
		if requireTip {
			v.Verdict = "FAIL"
			v.Failures = append(v.Failures, fmt.Sprintf("entry %d: %s", v.Entries, tc.Why))
		}
		return v
	}
	if tipErr != nil {
		tc.Why = tipErr.Error()
		f := false // unreadable tip: not protected (the Python reference says false here too)
		tc.PQProtected = &f
	} else {
		first := v.FirstSelfHash
		if v.Entries == 0 {
			first = Genesis
		}
		tc.OK, tc.Why, tc.Trusted = CheckTip(v.Entries, first, v.LastSelfHash, t, trustedPubkeyHex, tipNotBefore, expectLedgerID)
		tc.Checked = true
		if tc.OK {
			tc.PQProtected, tc.PQWhy = CheckTipPQ(t, trustedPQPubkeyB64)
		} else {
			f := false // hybrid = BOTH hold: a broken classical tip is never "post-quantum protected"
			tc.PQProtected, tc.PQWhy = &f, "classical tip check failed first"
		}
		if trustedPQPubkeyB64 != "" && (tc.PQProtected == nil || !*tc.PQProtected) {
			tc.OK = false
			tc.Why = tc.Why + "; " + tc.PQWhy
		}
	}
	v.Tip = tc
	tipLayer = tipPQLayer(t, tc, trustedPQPubkeyB64 != "")
	if !tc.OK {
		v.Verdict = "FAIL"
		v.Failures = append(v.Failures, fmt.Sprintf("entry %d: %s", v.Entries, tc.Why))
	}
	return v
}

// pqOutcome is SPEC §37 rule 1: the outcome of the whole from the one of each layer ("" = nothing carried there).
func pqOutcome(layers ...string) string {
	out := "none"
	for _, worst := range []string{"protected", "not_checked", "failed"} {
		for _, l := range layers {
			if l == worst {
				out = worst
			}
		}
	}
	return out
}

func carriesAny(entries []*Object, names ...string) bool {
	for _, o := range entries {
		for _, k := range names {
			if o != nil {
				if _, ok := o.Vals[k]; ok {
					return true
				}
			}
		}
	}
	return false
}

// entriesPQLayer: the layer signature_pq / signer_pq of the entries.
func entriesPQLayer(entries []*Object, sc *SignatureCheck, pinned bool) string {
	carried := carriesAny(entries, "signature_pq", "signer_pq")
	switch {
	case sc != nil && sc.PQStatus == "protected":
		return "protected"
	case sc != nil && (sc.PQStatus == "missing" || sc.PQStatus == "invalid" || sc.PQStatus == "classical_broken"):
		return "failed"
	case carried: // unpinned, unverifiable, partial, or an entry refused before its ML-DSA check
		return "not_checked"
	case pinned:
		return "failed"
	}
	return ""
}

func compositePQLayer(c *CompositeCheck) string {
	if c == nil {
		return ""
	}
	for _, x := range c.Failures {
		if !strings.HasSuffix(x, "composite_unverifiable") {
			return "failed"
		}
	}
	if c.Status == "pinned" {
		return "protected"
	}
	return "not_checked"
}

// tipPQLayer: the ML-DSA-65 layer of the tip, as verifier.py _tip_pq_layer.
func tipPQLayer(t *Tip, tc *TipCheck, pinned bool) string {
	carried := t != nil && t.PQFieldsPresent
	switch {
	case tc != nil && tc.PQProtected != nil && *tc.PQProtected:
		return "protected"
	case !pinned && carried:
		return "not_checked"
	case !pinned:
		return ""
	case !carried || (tc != nil && strings.Contains(tc.PQWhy, "post-quantum") && !strings.Contains(tc.PQWhy, "pq_unverifiable")):
		return "failed"
	}
	return "not_checked"
}

// isBlankLine: nothing but ASCII space / tab / CR (the profile's blank-line rule, identical in the five verifiers).
func isBlankLine(raw []byte) bool {
	for _, c := range raw {
		if c != ' ' && c != '\t' && c != '\r' {
			return false
		}
	}
	return true
}
