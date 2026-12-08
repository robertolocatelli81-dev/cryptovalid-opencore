package main

// 0.20.3: a receipt that is not written whole is exit 74 (EX_IOERR) with one stderr line, whatever the verdict. The test
// binary re-runs itself as the CLI (CVVERIFY_AS_CLI=1), so the real main() writes to a real fd: /dev/full (ENOSPC) and a
// pipe whose read end is closed before the start (EPIPE; on 0.20.2 the process died of SIGPIPE, on /dev/full it exited
// with the verdict's code and no receipt). `>&-` is not tested: Go reopens fd 1 on /dev/null, the program cannot see it.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	cv "github.com/robertolocatelli81-dev/cryptovalid-opencore/verifiers/go"
)

func TestMain(m *testing.M) {
	if os.Getenv("CVVERIFY_AS_CLI") == "1" {
		os.Args = append([]string{"cvverify"}, strings.Split(os.Getenv("CVVERIFY_ARGS"), "\n")...)
		main()
		return
	}
	os.Exit(m.Run())
}

func repoFile(t *testing.T, rel string) string {
	_, here, _, _ := runtime.Caller(0)
	p := filepath.Join(filepath.Dir(here), "..", "..", "..", "..", rel)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("missing %s: %v", p, err)
	}
	return p
}

func cli(args []string, stdout *os.File) (int, string, []byte) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "CVVERIFY_AS_CLI=1", "CVVERIFY_ARGS="+strings.Join(args, "\n"))
	var errb, outb bytes.Buffer
	cmd.Stderr = &errb
	if stdout != nil {
		cmd.Stdout = stdout
	} else {
		cmd.Stdout = &outb
	}
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode() // -1 when killed by a signal (SIGPIPE on 0.20.2)
	} else if err != nil {
		code = -2
	}
	return code, errb.String(), outb.Bytes()
}

func TestReceiptNotWrittenIsExit74(t *testing.T) {
	cases := []struct {
		name string
		args []string
		code int
	}{
		{"valid", []string{repoFile(t, "examples/sample_ledger.jsonl")}, 0},
		{"invalid", []string{repoFile(t, "examples/sample_ledger_tampered.jsonl")}, 1},
	}
	for _, c := range cases {
		code, stderr, out := cli(c.args, nil)
		var r map[string]any
		if code != c.code || json.Unmarshal(out, &r) != nil || strings.Contains(stderr, "receipt not written") {
			t.Errorf("%s control: exit %d (want %d), receipt %q, stderr %q", c.name, code, c.code, out, stderr)
		}
		full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		code, stderr, _ = cli(c.args, full)
		full.Close()
		if code != 74 || !strings.HasPrefix(stderr, "receipt not written: ") {
			t.Errorf("%s on /dev/full: exit %d, stderr %q (want 74 + a line)", c.name, code, stderr)
		}
		r2, w2, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		r2.Close()
		code, stderr, _ = cli(c.args, w2)
		w2.Close()
		if code != 74 || !strings.HasPrefix(stderr, "receipt not written: ") {
			t.Errorf("%s with the reader gone: exit %d, stderr %q (want 74 + a line)", c.name, code, stderr)
		}
	}
}

func TestIsPipeName(t *testing.T) {
	for path, want := range map[string]bool{`\\.\pipe\x`: true, `\\.\PIPE\x`: true, `//./pipe/x`: true, `\\.\pipexx`: false,
		`\\.\NUL`: false, `C:\pipe\x`: false, "ledger.jsonl": false} {
		if isPipeName(path) != want {
			t.Errorf("isPipeName(%q) = %v", path, !want)
		}
	}
}

// SPEC v0.18 §34 from the command line: the pin and the requirement reach the verifier (a flag that is parsed and not
// passed left every vector green: review of 2026-12-08).
func TestCompositeFlags(t *testing.T) {
	var exp struct {
		Pin string `json:"pin"`
	}
	raw, err := os.ReadFile(repoFile(t, "spec/vectors/composite/valid_pinned.expected.json"))
	if err != nil || json.Unmarshal(raw, &exp) != nil || exp.Pin == "" {
		t.Fatal("valid_pinned.expected.json: no pin")
	}
	valid, foreign := repoFile(t, "spec/vectors/composite/valid.jsonl"), repoFile(t, "spec/vectors/composite/foreign_unpinned.jsonl")
	absent := repoFile(t, "spec/vectors/composite/absent.jsonl")
	cases := []struct {
		name string
		args []string
		code int
		want string // a failure the receipt names, "" for none
	}{
		{"require without the pin", []string{"-require-composite", valid}, 1, "require_composite_without_key"},
		{"a pin that is not a key", []string{"-composite-pubkey", "AAAA", valid}, 1, "bad_expected_composite_key"},
		{"no layer, the pin", []string{"-composite-pubkey", exp.Pin, absent}, 1, "composite_failed"},
		{"no layer, no pin", []string{absent}, 0, ""},
	}
	if cv.PQSupported { // below Go 1.27 the layer is not verified: these need it
		cases = append(cases, []struct {
			name string
			args []string
			code int
			want string
		}{
			{"pinned and required", []string{"-composite-pubkey", exp.Pin, "-require-composite", valid}, 0, ""},
			{"another key, unpinned", []string{foreign}, 0, ""},
			{"another key, pinned", []string{"-composite-pubkey", exp.Pin, foreign}, 1, "composite_failed"},
		}...)
	}
	for _, c := range cases {
		code, stderr, out := cli(c.args, nil)
		var r struct {
			Verdict  string   `json:"verdict"`
			Failures []string `json:"failures"`
		}
		if json.Unmarshal(out, &r) != nil {
			t.Errorf("%s: no receipt (exit %d, stderr %q)", c.name, code, stderr)
			continue
		}
		named := c.want == ""
		for _, f := range r.Failures {
			named = named || strings.HasPrefix(f, c.want+":")
		}
		if code != c.code || (r.Verdict == "PASS") != (c.code == 0) || !named {
			t.Errorf("%s: exit %d, verdict %s, failures %v (want exit %d, %q)", c.name, code, r.Verdict, r.Failures, c.code, c.want)
		}
	}
}
