package cryptovalid

import (
	"os"
	"strings"
	"testing"
	"time"
)

// SPEC v0.17 §2.1: `data` is a JSON object. Append refuses another JSON type and writes nothing: on 93998b0 it wrote the
// entry and VerifyLedger then failed the ledger with bad_type:data.
func TestAppendRefusesDataThatIsNotAnObject(t *testing.T) {
	ts := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	for name, data := range map[string]any{"list": []any{1}, "string": "x", "null": nil, "number": 5, "bool": true} {
		p := t.TempDir() + "/l.jsonl"
		_, err := Append(p, ts, data, "sha256")
		if err == nil || !strings.Contains(err.Error(), "not a JSON object") {
			t.Errorf("%s: Append must refuse it, got %v", name, err)
		}
		if b, _ := os.ReadFile(p); len(b) != 0 {
			t.Errorf("%s: something was written: %q", name, b)
		}
	}
	p := t.TempDir() + "/l.jsonl"
	if _, err := Append(p, ts, map[string]any{}, "sha256"); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if v := VerifyLedger(f); v.Verdict != "PASS" {
		t.Errorf("an empty object is data: %+v", v)
	}
}
