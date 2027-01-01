// Package noecho keeps a private key typed in the place of an argument out of what a command writes (SPEC §32 rule 5).
package noecho

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// NotRepeated is the text of verifier.py for the same case.
const NotRepeated = "<long value, not repeated>"

var (
	digits = regexp.MustCompile(`^[0-9A-Za-z+/=_-]{43,}$`)
	hex    = regexp.MustCompile(`^[0-9A-Fa-f]{43,}$`)
	run    = regexp.MustCompile(`[0-9A-Za-z+/=_-]{43,}`)
	groups = regexp.MustCompile(`[0-9A-Fa-f]+(?:\s+[0-9A-Fa-f]+)+`)
	beside = regexp.MustCompile(`[^\p{L}\p{N}_.+=~-]`)                                         // what can part a key from the name before it
	pairs  = regexp.MustCompile(`\b(?:0x)?[0-9A-Fa-f]{2}(?:[:,\s]+(?:0x)?[0-9A-Fa-f]{2}){31}`) // openssl pkey -text
)

// isKey: a PEM; 43 or more hexadecimal or base64 digits, alone, in lines of one length or inside other text (a JWK); hexadecimal
// digits in any groups. A path that exists is a path, and one name in a folder that does (a key can follow a name); a run with a "." before it, or an extension, a name.
func isKey(arg string) bool {
	if strings.Contains(arg, "-----BEGIN") || pairs.MatchString(arg) {
		return true
	}
	if _, err := os.Lstat(arg); err == nil {
		return false
	}
	if d := filepath.Dir(arg); strings.Trim(d, "./") != "" {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			if arg = filepath.Base(arg); !beside.MatchString(arg) { // the names of the folder are no key
				return false
			}
		}
	}
	for _, at := range run.FindAllStringIndex(arg, -1) {
		name := at[0] > 0 && arg[at[0]-1] == '.' || at[1]+1 < len(arg) && arg[at[1]] == '.' && digit(arg[at[1]+1])
		if !name && !onePath(arg[at[0]:at[1]]) {
			return true
		}
	}
	for _, g := range groups.FindAllString(arg, -1) {
		if hex.MatchString(strings.Join(strings.Fields(g), "")) {
			return true
		}
	}
	f := strings.Fields(arg)
	all := strings.Join(f, "")
	if !digits.MatchString(all) || onePath(all) {
		return false
	}
	if !hex.MatchString(all) {
		for i, x := range f {
			if len(x) != len(f[0]) && (i < len(f)-1 || len(x) > len(f[0])) {
				return false
			}
		}
	}
	return true
}

func digit(c byte) bool {
	return strings.IndexByte("+/=_-", c) >= 0 || c|32 >= 'a' && c|32 <= 'z' || c >= '0' && c <= '9'
}

// onePath: /all/lower/case
func onePath(s string) bool {
	return strings.Contains(s, "/") && (strings.ToLower(s) == s || strings.ToUpper(s) == s)
}

// Hide returns s without each of args that has the shape of a private key; s itself when none has.
func Hide(s string, args ...string) string {
	for _, arg := range args {
		given := []string{arg}
		if strings.HasPrefix(arg, "-") { // -option=value, and a key as the name of an option: package flag repeats it without its "-"
			_, v, _ := strings.Cut(arg, "=")
			given = append(given, v, strings.TrimRight(strings.TrimLeft(arg, "-"), "="))
		}
		for _, a := range given {
			if !isKey(a) {
				continue
			}
			q := strconv.Quote(a)
			s = strings.ReplaceAll(strings.ReplaceAll(s, a, NotRepeated), q[1:len(q)-1], NotRepeated)
			for _, x := range strings.FieldsFunc(a, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`"'\`, r) }) {
				if len(x) >= 8 { // package time quotes a line feed in its own way
					s = strings.ReplaceAll(s, x, NotRepeated)
				}
			}
		}
	}
	return s
}

// Stderr is standard error without the keys of the command line.
var Stderr io.Writer = stderr{}

type stderr struct{}

func (stderr) Write(p []byte) (int, error) {
	if _, err := os.Stderr.WriteString(Hide(string(p), os.Args[1:]...)); err != nil {
		return 0, err
	}
	return len(p), nil
}
