package noecho

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHide(t *testing.T) {
	body := "Umd2iCLuYk1I/OFexcp5y9YCy39MIVelFlVpkfIu+Me173sY0f9BxZNw77CFhlHU" // invented, not a key in use
	seed := strings.Repeat("0123456789abcdef", 4)
	for name, a := range map[string]string{
		"pem":     "-----BEGIN PRI" + "VATE KEY-----\n" + body + "\n-----END PRI" + "VATE KEY-----",
		"option":  "-tip=-----BEGIN PRI" + "VATE KEY-----\n" + body + "\n-----END PRI" + "VATE KEY-----",
		"base64":  body,
		"lines":   body[:32] + "\r\n" + body[32:],
		"seed":    seed,
		"in 8s":   seed[:8] + " " + seed[8:16] + " " + seed[16:40] + " " + seed[40:],
		"-x=seed": "-x=" + seed,
		"16":      "-----BEGIN PRI" + "VATE KEY-----\n" + body[:16] + "\n" + body[16:32] + "\n" + body[32:48] + "\n" + body[48:] + "\n-----END PRI" + "VATE KEY-----",
		"-x=lit":  `-x=-----BEGIN PRI` + `VATE KEY-----\n` + body + `\n-----END PRI` + `VATE KEY-----`,
		"0x, 0x":  strings.Repeat("0xab, ", 31) + "0xcd",
		"--seed":  "--" + seed,
		"jwk":     `{"kty":"OKP","d":"` + body[:43] + `"}`,
		"no \\n":  "-----BEGIN PRI" + "VATE KEY-----" + body + "-----END PRI" + "VATE KEY-----",
		"lit \\n": `-----BEGIN PRI` + `VATE KEY-----\n` + body + `\n-----END PRI` + `VATE KEY-----`,
		"pairs":   "priv:\n    " + strings.Repeat("ab:", 15) + "\n    " + strings.Repeat("cd:", 16) + "ef",
	} {
		for _, text := range []string{a, fmt.Sprintf("open %q: no such file", a), strings.ReplaceAll(a, "\n", `\x0a`)} {
			got := Hide(text, "led.jsonl", a)
			if strings.Contains(got, body[:16]) || strings.Contains(got, body[44:]) || strings.Contains(got, seed[:8]) || strings.Contains(got, "ab:ab") || strings.Contains(got, "0xab, 0xab") || strings.Contains(got, "cd:cd") || !strings.Contains(got, NotRepeated) {
				t.Errorf("%s: %q", name, got)
			}
		}
		if got := Hide(a, "led.jsonl"); got != a { // control: hidden only because it is an argument
			t.Errorf("%s: changed without the argument: %q", name, got)
		}
	}
	if got := Hide("flag provided but not defined: -"+body, "--"+body+"="); strings.Contains(got, body[:20]) {
		t.Errorf("a key as the name of an option: %q", got)
	}
	t.Chdir(t.TempDir())
	if err := os.WriteFile(strings.Repeat("aB", 25), nil, 0o600); err != nil { // a file there under a name of that shape
		t.Fatal(err)
	}
	folder := t.TempDir()
	for _, key := range []string{seed, body, seed[:8] + " " + seed[8:16] + " " + seed[16:40] + " " + seed[40:]} { // after the name of a file, in a folder that exists
		for _, gap := range []string{" ", "\n", ",", ":", ";"} {
			a := filepath.Join(folder, "name.json") + gap + key
			if got := Hide("open "+a, a); strings.Contains(got, key[:8]) || strings.Contains(got, key[len(key)-8:]) {
				t.Errorf("a key after a name: %q", got)
			}
		}
	}
	there := filepath.Join(folder, strings.Repeat("n", 50))
	long := filepath.Join(folder, "AcmeCorporation", "AuditYear2026", "SecondQuarter", "FinalVersion")
	if err := os.MkdirAll(long, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"absent.jsonl", "/no/such/folder/" + strings.Repeat("n", 50) + ".jsonl", there, filepath.Join(long, "My Report, v2.json"), "2026-12-31T00:00:00Z", strings.Repeat("nN", 25) + ".jsonl", "./" + strings.Repeat("nN", 25), strings.Repeat("aB", 25),
		"Compliance evidence of the third quarter of 2026 for Acme and its ledger",
		"/data/ledgers/of/two/thousand/twentysix/acme/main", "my reports of the third quarter of twenty twentysix/ledger"} {
		if got := Hide(a, a); got != a {
			t.Errorf("a path changed: %q", got)
		}
	}
}
