// cvappend — append one JSON object (stdin) to a cryptovalid ledger; prints the self_hash. Exit 0 done, 1 append refused
// (data not admissible, a torn last line, a lock or read error), 2 usage or data, 74 (0.20.3) = the line could not be
// written whole (truncated back: nothing recorded), or the -tipkey tip could not be written (the entry is appended), or
// the entry is appended but its self_hash could not be printed (stdout full or a reader gone).
// -tipkey <seed.hex>: also sign the chain tip (<ledger>.tip.json) under the same lock (tip.go). -pq-tipkey <file>: with an
// ML-DSA-65 key too (hybrid tip, Go >= 1.27).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	cv "github.com/robertolocatelli81-dev/cryptovalid-opencore/verifiers/go"
	"github.com/robertolocatelli81-dev/cryptovalid-opencore/verifiers/go/internal/noecho"
)

// onceString: a value flag given twice is a usage error, exit 2 (flag keeps the last value, so the tip was signed with the
// second key: SPEC §17 rule 9); the same as in cvverify
type once struct {
	v   string
	set bool
}

func (o *once) String() string { return o.v }
func (o *once) Set(s string) error {
	if o.set {
		return errors.New("given twice (a second value would silently replace the first)")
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
	signal.Ignore(syscall.SIGPIPE) // a reader that is gone is an EPIPE error, not a silent SIGPIPE death
	tipkey := onceString("tipkey", "Ed25519 seed (hex file): sign the chain tip after the append")
	pqTipkey := onceString("pq-tipkey", "ML-DSA-65 key (file of signer.py keygen --pq): sign the tip with it too (needs -tipkey)")
	flag.Usage = func() {
		fmt.Fprintln(noecho.Stderr, "usage: cvappend [-tipkey seed.hex [-pq-tipkey key.pq]] <ledger.jsonl> [RFC3339-ts] < data.json")
	}
	flag.CommandLine.SetOutput(noecho.Stderr) // the errors of package flag repeat the argument (SPEC §32 rule 5)
	flag.Parse()
	if flag.NArg() < 1 || flag.NArg() > 2 {
		flag.Usage()
		os.Exit(2)
	}
	flag.Visit(func(f *flag.Flag) { // SPEC §17 rule 9: -tipkey "" (an unset variable) appended without signing the tip, exit 0
		if f.Value.String() == "" {
			fmt.Fprintf(noecho.Stderr, "usage: -%s needs a value\n", f.Name)
			os.Exit(2)
		}
	})
	if *pqTipkey != "" && *tipkey == "" { // hybrid means both: an ML-DSA signature alone is no tip
		fmt.Fprintln(noecho.Stderr, "usage: -pq-tipkey needs -tipkey")
		os.Exit(2)
	}
	ts := time.Now()
	if flag.NArg() > 1 {
		t, err := time.Parse(time.RFC3339, flag.Arg(1))
		if err != nil {
			fmt.Fprintln(noecho.Stderr, err)
			os.Exit(2)
		}
		ts = t
	}
	// the data becomes one line of the ledger: never read more than a line may hold (stdin without end, `< /dev/zero`,
	// was read until no memory was left: the same class as the key file of SPEC §22 rule 8)
	raw, _ := io.ReadAll(io.LimitReader(os.Stdin, cv.MaxLineBytes+1))
	if int64(len(raw)) > cv.MaxLineBytes {
		fmt.Fprintf(noecho.Stderr, "data: input_too_large: more than %d bytes\n", cv.MaxLineBytes)
		os.Exit(2)
	}
	var data any
	dec := json.NewDecoder(bytesReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&data); err != nil {
		fmt.Fprintln(noecho.Stderr, "data:", err)
		os.Exit(2)
	}
	if _, err := dec.Token(); err != io.EOF { // `{"a":1}{"b":2}`: the second value was dropped, exit 0
		fmt.Fprintln(noecho.Stderr, "data: more than one JSON value")
		os.Exit(2)
	}
	var h string
	var err error
	if *tipkey != "" {
		key, kerr := cv.LoadTipKey(*tipkey)
		if kerr != nil {
			fmt.Fprintln(noecho.Stderr, kerr)
			os.Exit(2)
		}
		var pqKey *cv.PQTipKey
		if *pqTipkey != "" {
			if pqKey, kerr = cv.LoadPQTipKey(*pqTipkey); kerr != nil {
				fmt.Fprintln(noecho.Stderr, kerr)
				os.Exit(2)
			}
		}
		h, err = cv.AppendSignedPQ(flag.Arg(0), ts, data, "sha256", key, pqKey)
	} else {
		h, err = cv.Append(flag.Arg(0), ts, data, "sha256")
	}
	var nw *cv.NotWrittenError
	if errors.As(err, &nw) { // 0.20.3: the line (truncated back) or the signed tip was not written whole: 74
		fmt.Fprintf(noecho.Stderr, "receipt not written: %v\n", err)
		os.Exit(74) // sysexits EX_IOERR
	}
	if err != nil {
		fmt.Fprintln(noecho.Stderr, err)
		os.Exit(1)
	}
	if _, err := fmt.Fprintln(os.Stdout, h); err != nil {
		fmt.Fprintf(noecho.Stderr, "receipt not written: %v (the entry is appended)\n", err)
		os.Exit(74) // sysexits EX_IOERR
	}
}
