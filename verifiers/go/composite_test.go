package cryptovalid

// SPEC v0.18 §34: the vectors of spec/vectors/composite, written by signer.py (make_vectors.py): this verifier returns
// the verdict and the reasons of signer.py on each, under the vector's pin and requirement.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type compositeVector struct {
	Input     string `json:"input"`
	Pin       string `json:"pin"`
	Require   bool   `json:"require"`
	Composite struct {
		Verdict  string `json:"verdict"`
		Status   string `json:"status"`
		Failures []struct {
			Idx    int    `json:"idx"`
			Reason string `json:"reason"`
		} `json:"failures"`
	} `json:"composite"`
}

func TestCompositeVectors(t *testing.T) {
	if !PQSupported {
		t.Skip("crypto/mldsa needs Go 1.27")
	}
	dir := filepath.Join("..", "..", "spec", "vectors", "composite")
	files, _ := filepath.Glob(filepath.Join(dir, "*.expected.json"))
	if len(files) < 19 {
		t.Fatalf("composite vectors: %d files", len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v compositeVector
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		got := VerifyLedgerFullComposite(filepath.Join(dir, v.Input), "", "", "", "", "", false, false, "", "", v.Pin, v.Require)
		want := []string{}
		for _, x := range v.Composite.Failures {
			want = append(want, fmt.Sprintf("idx %d: %s", x.Idx, x.Reason))
		}
		have := []string{}
		if got.Composite != nil {
			have = append(have, got.Composite.Failures...)
		}
		sort.Strings(want)
		sort.Strings(have)
		layerVerdict := "PASS"
		if len(have) > 0 {
			layerVerdict = "FAIL"
		}
		if layerVerdict != v.Composite.Verdict || strings.Join(want, "|") != strings.Join(have, "|") {
			t.Errorf("%s: %s %v, want %s %v", v.Input, layerVerdict, have, v.Composite.Verdict, want)
		}
		if v.Composite.Verdict == "FAIL" && got.Verdict != "FAIL" {
			t.Errorf("%s: the layer fails and the verdict is %s", v.Input, got.Verdict)
		}
		if v.Composite.Verdict == "PASS" && got.Verdict != "PASS" {
			t.Errorf("%s: the layer passes and the verdict is %s %v", v.Input, got.Verdict, got.Failures)
		}
		status := "absent" // not reported
		if got.Composite != nil {
			status = got.Composite.Status
		}
		if status != v.Composite.Status {
			t.Errorf("%s: status %s, want %s", v.Input, status, v.Composite.Status)
		}
	}
}

func TestCompositeDEROnly(t *testing.T) {
	// a long-form length, a superfluous zero and a trailing byte are not DER; the minimal SEQUENCE{1, 1} is
	for _, bad := range [][]byte{{0x30, 0x81, 0x06, 2, 1, 1, 2, 1, 1}, {0x30, 0x07, 2, 2, 0, 1, 2, 1, 1}, {0x30, 0x06, 2, 1, 1, 2, 1, 1, 0}} {
		if r, _ := derECDSA(bad); r != nil {
			t.Errorf("%x accepted as DER", bad)
		}
	}
	if r, _ := derECDSA([]byte{0x30, 0x06, 2, 1, 1, 2, 1, 1}); r == nil {
		t.Error("minimal DER refused")
	}
}

// The cases the review of 2026-12-08 found without a test, derived from valid.jsonl (no new signature is needed): the
// reasons are the ones test_composite_closed_20261208.py asks of signer.py for the same changes.
func TestCompositeClosed(t *testing.T) {
	if !PQSupported {
		t.Skip("crypto/mldsa needs Go 1.27")
	}
	dir := filepath.Join("..", "..", "spec", "vectors", "composite")
	raw, err := os.ReadFile(filepath.Join(dir, "valid.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var exp compositeVector
	if b, err := os.ReadFile(filepath.Join(dir, "valid_pinned.expected.json")); err != nil || json.Unmarshal(b, &exp) != nil || exp.Pin == "" {
		t.Fatal("valid_pinned.expected.json: no pin")
	}
	load := func() []map[string]any {
		var es []map[string]any
		for _, ln := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			var e map[string]any
			if err := json.Unmarshal([]byte(ln), &e); err != nil {
				t.Fatal(err)
			}
			es = append(es, e)
		}
		return es
	}
	sig := func(es []map[string]any, i int) []byte {
		b, err := base64.StdEncoding.DecodeString(es[i]["signature_composite"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b64 := base64.StdEncoding.EncodeToString
	strip := func(es []map[string]any) {
		for _, e := range es {
			delete(e, "signature_composite")
			delete(e, "signer_composite")
		}
	}
	missingPartial := []string{"idx 0: composite_missing", "idx 1: composite_partial", "idx 2: composite_missing"}
	cases := []struct {
		name    string
		change  func(es []map[string]any)
		pin     string
		status  string // "" when the layer is not reported
		verdict string
		want    []string
	}{
		{"valid", nil, "", "unpinned", "PASS", nil},
		{"valid, pinned", nil, exp.Pin, "pinned", "PASS", nil},
		{"absent", strip, "", "", "PASS", nil},
		{"absent, the pin alone requires the layer", strip, exp.Pin, "invalid", "FAIL",
			[]string{"idx 0: composite_missing", "idx 1: composite_missing", "idx 2: composite_missing"}},
		{"no signature field at all, the pin requires the layer", func(es []map[string]any) {
			strip(es)
			for _, e := range es {
				delete(e, "signature")
				delete(e, "signer")
			}
		}, exp.Pin, "invalid", "FAIL", []string{"idx 0: composite_missing", "idx 1: composite_missing", "idx 2: composite_missing"}},
		{"the composite fields alone open the signature layer", func(es []map[string]any) {
			for _, e := range es {
				delete(e, "signature")
				delete(e, "signer")
			}
		}, "", "unpinned", "FAIL", nil},
		{"null is a field present", func(es []map[string]any) { es[1]["signature_composite"], es[1]["signer_composite"] = nil, nil }, "",
			"invalid", "FAIL", []string{"idx 1: composite_partial"}},
		{"one null field opens the layer", func(es []map[string]any) { strip(es); es[1]["signature_composite"] = nil }, "",
			"invalid", "FAIL", missingPartial},
		{"one field on one entry opens the layer", func(es []map[string]any) {
			k := es[1]["signer_composite"]
			strip(es)
			es[1]["signer_composite"] = k
		}, "", "invalid", "FAIL", missingPartial},
		{"a zero r does not verify", func(es []map[string]any) {
			s := sig(es, 1)
			der := s[3309:]
			sInt := der[4+int(der[3]):]
			es[1]["signature_composite"] = b64(append(append(append([]byte{}, s[:3309]...), 0x30, byte(3+len(sInt)), 2, 1, 0), sInt...))
		}, "", "invalid", "FAIL", []string{"idx 1: bad_composite_signature:TRADITIONAL_SIGNATURE_INVALID"}},
		{"the ML-DSA half alone", func(es []map[string]any) { es[1]["signature_composite"] = b64(sig(es, 1)[:3309]) }, "",
			"invalid", "FAIL", []string{"idx 1: malformed_composite_field"}},
		{"one byte past the longest DER", func(es []map[string]any) {
			es[1]["signature_composite"] = b64(append(append([]byte{}, sig(es, 1)[:3309]...), bytes.Repeat([]byte{0x30}, 105)...))
		}, "", "invalid", "FAIL", []string{"idx 1: malformed_composite_field"}},
		{"104 bytes that are not DER", func(es []map[string]any) {
			es[1]["signature_composite"] = b64(append(append([]byte{}, sig(es, 1)[:3309]...), bytes.Repeat([]byte{0x30}, 104)...))
		}, "", "invalid", "FAIL", []string{"idx 1: bad_composite_signature:MALFORMED_KEY_OR_SIGNATURE"}},
		{"other trailing bits in the base64", func(es []map[string]any) {
			const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
			for i := range es { // the first entry whose signature ends in padding
				s := es[i]["signature_composite"].(string)
				if !strings.HasSuffix(s, "=") {
					continue
				}
				k := len(strings.TrimRight(s, "=")) - 1
				es[i]["signature_composite"] = s[:k] + string(alphabet[strings.IndexByte(alphabet, s[k])^1]) + s[k+1:]
				return
			}
			t.Fatal("no signature of valid.jsonl ends in padding")
		}, "", "invalid", "FAIL", nil},
	}
	for _, c := range cases {
		es := load()
		if c.change != nil {
			c.change(es)
		}
		var out []byte
		for _, e := range es {
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			out = append(append(out, b...), '\n')
		}
		p := filepath.Join(t.TempDir(), "l.jsonl")
		if err := os.WriteFile(p, out, 0o600); err != nil {
			t.Fatal(err)
		}
		got := VerifyLedgerFullComposite(p, "", "", "", "", "", false, false, "", "", c.pin, false)
		if got.Verdict != c.verdict {
			t.Errorf("%s: verdict %s, want %s (%v)", c.name, got.Verdict, c.verdict, got.Failures)
		}
		if c.status == "" {
			if got.Composite != nil {
				t.Errorf("%s: a layer that is not there is reported: %+v", c.name, *got.Composite)
			}
			continue
		}
		if got.Composite == nil {
			t.Errorf("%s: the layer is not reported", c.name)
			continue
		}
		if got.Composite.Status != c.status {
			t.Errorf("%s: status %s, want %s", c.name, got.Composite.Status, c.status)
		}
		if c.verdict == "PASS" && (got.Composite.Verified != len(es) || len(got.Composite.Signers) != 1) {
			t.Errorf("%s: verified %d of %d, signers %d", c.name, got.Composite.Verified, len(es), len(got.Composite.Signers))
		}
		if c.want != nil && strings.Join(got.Composite.Failures, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s: %v, want %v", c.name, got.Composite.Failures, c.want)
		}
		if c.status == "unpinned" && c.verdict == "FAIL" { // the Ed25519 layer is what fails
			if len(got.Signatures.Failures) != len(es) || len(got.Composite.Failures) != 0 {
				t.Errorf("%s: signatures %v, composite %v", c.name, got.Signatures.Failures, got.Composite.Failures)
			}
			continue
		}
		if c.want == nil && c.verdict == "FAIL" && (len(got.Composite.Failures) != 1 || !strings.HasSuffix(got.Composite.Failures[0], ": malformed_composite_field")) {
			t.Errorf("%s: %v, want one malformed_composite_field", c.name, got.Composite.Failures)
		}
	}
	valid := filepath.Join(dir, "valid.jsonl")
	for _, c := range []struct {
		pin     string
		require bool
		want    string
	}{{"", true, "require_composite_without_key"}, {"AAAA", false, "bad_expected_composite_key"}, {exp.Pin[:len(exp.Pin)-4], true, "bad_expected_composite_key"}} {
		got := VerifyLedgerFullComposite(valid, "", "", "", "", "", false, false, "", "", c.pin, c.require)
		if got.Verdict != "FAIL" || len(got.Failures) != 1 || !strings.HasPrefix(got.Failures[0], c.want+":") {
			t.Errorf("pin %.8q require %v: %s %v, want FAIL %s", c.pin, c.require, got.Verdict, got.Failures, c.want)
		}
	}
}
