// cvverify — Go verifier for cryptovalid ledgers. Exit 0 = PASS, 1 = FAIL (an empty ledger is FAIL too), 2 = usage,
// 3 = with -strict-pq, the checks hold and the post-quantum outcome is not `protected` (SPEC §37),
// 74 = the receipt was not written whole (stdout full or a reader gone; 0.20.3), whatever the verdict.
// With a signed chain tip (-tip, or <ledger>.tip.json next to the file) truncation / suffix rewrite / unsealed
// appends are named failures; -trusted-pubkey <hex> is the log key the relying party trusts and makes the tip required
// (SPEC §22 rule 1); -require-tip makes a missing tip a failure.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	cv "github.com/robertolocatelli81-dev/cryptovalid-opencore/verifiers/go"
	"github.com/robertolocatelli81-dev/cryptovalid-opencore/verifiers/go/internal/noecho"
)

// onceString: a value flag given twice is a usage error, exit 2 (flag keeps the last value, so the first expectation would be
// accepted and dropped: SPEC v0.9 §17, NEMESIS 16/11/2026)
type once struct {
	v   string
	set bool
}

func (o *once) String() string { return o.v }
func (o *once) Set(s string) error {
	if o.set {
		return fmt.Errorf("given twice (a second value would silently replace the first)")
	}
	o.v, o.set = s, true
	return nil
}

func onceString(name, usage string) *string {
	o := &once{}
	flag.Var(o, name, usage)
	return &o.v
}

func main() {
	// a reader that is gone must be an EPIPE error the program sees, not a SIGPIPE death (exit 141, no message: 0.20.2)
	signal.Ignore(syscall.SIGPIPE)
	tip := onceString("tip", "signed chain tip to check (default: <ledger>.tip.json if present)")
	pk := onceString("trusted-pubkey", "log key (hex) the tip must be signed with; makes the tip required (SPEC §22 rule 1)")
	req := flag.Bool("require-tip", false, "FAIL when no signed tip is available")
	nb := onceString("tip-not-before", "refuse a tip dated before this ISO-8601 instant (rollback)")
	lid := onceString("expect-ledger-id", "the chain identity (self_hash of entry 0) you expect")
	pq := onceString("trusted-pq-pubkey", "ML-DSA-65 log key (base64) a hybrid tip must also be signed with (FAIL if missing/invalid)")
	epk := onceString("pubkey", "Ed25519 key (hex) every ENTRY signature must be by (signed ledgers)")
	epq := onceString("pq-pubkey", "ML-DSA-65 key (base64) every ENTRY must also be signed with: requires the layer (needs -pubkey)")
	rpq := flag.Bool("require-pq", false, "FAIL unless every entry carries a valid ML-DSA-65 signature by -pq-pubkey")
	ecp := onceString("composite-pubkey", "composite key (base64, 2049 bytes) of the composite layer every entry must carry (SPEC §34)")
	rcp := flag.Bool("require-composite", false, "FAIL unless every entry carries a valid composite signature by -composite-pubkey")
	strictPQ := flag.Bool("strict-pq", false, "exit 3 when the checks hold but the post-quantum outcome is not protected: a layer not checked under a trusted key, or none (SPEC §37)")
	flag.Usage = func() {
		fmt.Fprintln(noecho.Stderr, "usage: cvverify [-tip f] [-trusted-pubkey hex] [-require-tip] [-tip-not-before iso] [-expect-ledger-id hex] [-strict-pq] <ledger.jsonl>")
	}
	flag.CommandLine.SetOutput(noecho.Stderr) // the errors of package flag repeat the argument (SPEC §32 rule 5)
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	flag.Visit(func(f *flag.Flag) { // a value flag given with "" (or a flag as its value) would silently mean "not given": usage error (21/09/2026, one grammar in the four)
		if v := f.Value.String(); v == "" || strings.HasPrefix(v, "-") { // boolean flags print "true": never caught here
			fmt.Fprintf(noecho.Stderr, "usage: -%s needs a value (got %q)\n", f.Name, v)
			os.Exit(2)
		}
	})
	if *lid != "" && !cv.ValidLedgerID(*lid) { // SPEC v0.9 §17: a value that can match no ledger is a usage error
		fmt.Fprintf(noecho.Stderr, "usage: -expect-ledger-id needs 64 lowercase hex characters, the self_hash of entry 0 (the value given is not repeated)\n")
		os.Exit(2)
	}
	// a Windows named pipe is not looked at before it is opened: os.Stat opens it, which takes one of its instances
	pipe := runtime.GOOS == "windows" && isPipeName(flag.Arg(0))
	if !pipe {
		if _, err := os.Stat(flag.Arg(0)); err != nil {
			fmt.Fprintln(noecho.Stderr, err)
			os.Exit(2)
		}
	}
	v := cv.VerifyLedgerFullComposite(flag.Arg(0), *tip, *pk, *pq, *epk, *epq, *rpq, *req, *nb, *lid, *ecp, *rcp)
	if pipe && len(v.Failures) == 1 && strings.HasPrefix(v.Failures[0], "open: ") { // absent, as os.Stat says of a file
		fmt.Fprintln(noecho.Stderr, v.Failures[0])
		os.Exit(2)
	}
	out, _ := json.MarshalIndent(v, "", " ")
	// 0.20.3: fmt.Println's error was dropped, so a full disk exited with the verdict's code and no receipt. os.Stdout is
	// unbuffered: Write returning nil means every byte was taken.
	if _, err := os.Stdout.WriteString(noecho.Hide(string(out), *tip) + "\n"); err != nil {
		fmt.Fprintf(noecho.Stderr, "receipt not written: %v\n", err)
		os.Exit(74) // sysexits EX_IOERR
	}
	if v.PQOutcome == "not_checked" { // SPEC §37 rules 2 to 4
		fmt.Fprintln(noecho.Stderr, "warning: post-quantum layer not checked: no trusted ML-DSA key verified it here (pq_outcome not_checked, SPEC 37); give the key, or -strict-pq to exit 3")
	}
	if v.Verdict == "PASS" && *strictPQ && v.PQOutcome != "protected" {
		fmt.Fprintln(noecho.Stderr, "-strict-pq: the checks hold and the post-quantum outcome is not protected: exit 3")
		os.Exit(3)
	}
	if v.Verdict == "PASS" {
		os.Exit(0)
	}
	os.Exit(1)
}

// isPipeName: a path under \\.\pipe\, where Windows has its named pipes
func isPipeName(path string) bool {
	return strings.HasPrefix(strings.ToLower(strings.ReplaceAll(path, "/", `\`)), `\\.\pipe\`)
}
