//go:build go1.27

package cryptovalid

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func pqKeyFile(t *testing.T, dir, name string, params mldsa.Parameters) string {
	t.Helper()
	k, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(base64.StdEncoding.EncodeToString(der)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// SPEC §36 rule 8: a hybrid tip written here holds under both keys, and pq_outcome says what was checked.
func TestHybridTipWritten(t *testing.T) {
	dir := t.TempDir()
	pub, key, _ := ed25519.GenerateKey(nil)
	pq, err := LoadPQTipKey(pqKeyFile(t, dir, "k.pq", mldsa.MLDSA65()))
	if err != nil {
		t.Fatal(err)
	}
	other, err := LoadPQTipKey(pqKeyFile(t, dir, "o.pq", mldsa.MLDSA65()))
	if err != nil {
		t.Fatal(err)
	}
	p, pk := filepath.Join(dir, "l.jsonl"), hex.EncodeToString(pub)
	if _, err := AppendSignedPQ(p, time.Now(), map[string]any{"a": 1}, "sha256", key, pq); err != nil {
		t.Fatal(err)
	}
	check := func(pin, verdict, outcome string) {
		t.Helper()
		v := VerifyLedgerFull(p, "", pk, pin, "", "", false, false, "", "")
		if v.Verdict != verdict || v.PQOutcome != outcome {
			t.Fatalf("got %s %s, want %s %s: %v", v.Verdict, v.PQOutcome, verdict, outcome, v.Failures)
		}
	}
	check(pq.PublicB64, "PASS", "protected")
	check("", "PASS", "not_checked")
	check(other.PublicB64, "FAIL", "failed")
	if _, err := SignTip(p, key, time.Now()); err != nil { // the layer taken off
		t.Fatal(err)
	}
	check(pq.PublicB64, "FAIL", "failed")
	check("", "PASS", "none")
	for _, bad := range []string{pqKeyFile(t, dir, "44.pq", mldsa.MLDSA44()), p, filepath.Join(dir, "absent")} {
		if _, err := LoadPQTipKey(bad); err == nil {
			t.Fatalf("%s taken as an ML-DSA-65 key", filepath.Base(bad))
		}
	}
}
