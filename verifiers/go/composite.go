package cryptovalid

// The composite layer of a ledger entry (SPEC v0.18 §34): signature_composite / signer_composite, RFC 10073
// id-MLDSA65-ECDSA-P384-SHA512 over the UTF-8 bytes of self_hash with the empty application context. Verify is RFC 10073
// §3.3: M' = Prefix || Label || len(ctx) || ctx || SHA512(M); ML-DSA-65 over M' with the Label as context (crypto/mldsa,
// Go >= 1.27), ECDSA P-384 with SHA-384 over M', the signature in DER only; valid if and only if both are. The reasons are
// signer.py's (_composite_problem), so the two receipts name the same failures.

import (
	"bytes"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"math/big"
	"sort"
)

const (
	compositePKLen  = 1952 + 97
	compositeSigMax = 3309 + 104 // an ECDSA P-384 signature in DER is at most 104 bytes
	compositeLabel  = "COMPSIG-MLDSA65-ECDSA-P384-SHA512"
	compositePrefix = "CompositeAlgorithmSignatures2025"
)

// CompositeCheck is the outcome of the layer, the members of signer.py's receipt.
type CompositeCheck struct {
	Status   string   `json:"composite_status"`
	Verified int      `json:"composite_verified"`
	Failures []string `json:"composite_failures"`
	Signers  []string `json:"composite_signers"`
}

func compositeMPrime(msg []byte) []byte {
	h := sha512.Sum512(msg)
	out := append([]byte(compositePrefix+compositeLabel), 0) // len(ctx) = 0
	return append(out, h[:]...)
}

// derECDSA returns r, s of an Ecdsa-Sig-Value in DER (RFC 3279 §2.2.3), nothing after it; nil when it is not one: DER
// is the one encoding that re-encodes to the same bytes (a long-form length or a superfluous zero does not). A zero r
// or s is DER and is left to ecdsa.Verify, which refuses it (TRADITIONAL_SIGNATURE_INVALID, as signer.py); a negative
// one is not a signature value.
func derECDSA(sig []byte) (*big.Int, *big.Int) {
	var v struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &v)
	if err != nil || len(rest) != 0 || v.R == nil || v.S == nil || v.R.Sign() < 0 || v.S.Sign() < 0 {
		return nil, nil
	}
	if again, err := asn1.Marshal(v); err != nil || !bytes.Equal(again, sig) {
		return nil, nil
	}
	return v.R, v.S
}

func decodeB64StrictUpTo(s string, lo, hi int) []byte {
	if len(s) == 0 || len(s)%4 != 0 || len(s) > ((hi+2)/3)*4 {
		return nil
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) < lo || len(raw) > hi || base64.StdEncoding.EncodeToString(raw) != s {
		return nil
	}
	return raw
}

// compositeProblem is signer.py _composite_problem: "" when the layer is absent and not required, "ok", or the reason.
func compositeProblem(e *Object, pin string, required bool) string {
	sigV, hasSig := e.Vals["signature_composite"]
	pkV, hasPk := e.Vals["signer_composite"]
	if !hasSig && !hasPk {
		if required {
			return "composite_missing"
		}
		return ""
	}
	sig, ok1 := sigV.(string)
	pk, ok2 := pkV.(string)
	if !hasSig || !hasPk || !ok1 || !ok2 {
		return "composite_partial"
	}
	if pin != "" && pk != pin {
		return "composite_signer_mismatch"
	}
	rawPk, rawSig := decodeB64Strict(pk, compositePKLen), decodeB64StrictUpTo(sig, 3310, compositeSigMax)
	if rawPk == nil || rawSig == nil {
		return "malformed_composite_field"
	}
	if spq, ok := e.Vals["signer_pq"].(string); ok {
		if raw := decodeB64Strict(spq, 1952); raw != nil && string(raw) == string(rawPk[:1952]) {
			return "composite_key_reuse"
		}
	}
	if !PQSupported {
		return "composite_unverifiable"
	}
	sh, _ := e.Vals["self_hash"].(string)
	r, s := derECDSA(rawSig[3309:])
	if r == nil {
		return "bad_composite_signature:MALFORMED_KEY_OR_SIGNATURE"
	}
	if stage := compositeVerifyRaw(rawPk, compositeMPrime([]byte(sh)), rawSig[:3309], r, s); stage != "" {
		return "bad_composite_signature:" + stage
	}
	return "ok"
}

// VerifyComposite checks the layer on every entry (SPEC §34 rule 2): required when pinned, asked for, or carried by any entry.
func VerifyComposite(entries []*Object, pin string, require bool) CompositeCheck {
	c := CompositeCheck{Failures: []string{}, Signers: []string{}}
	pinned := require || pin != ""
	present := false
	for _, e := range entries {
		if e != nil {
			_, a := e.Vals["signature_composite"]
			_, b := e.Vals["signer_composite"]
			present = present || a || b
		}
	}
	signers, unverifiable := map[string]bool{}, 0
	for i, e := range entries {
		if e == nil {
			continue // a line that did not parse fails in the chain and in the Ed25519 layer already
		}
		why := compositeProblem(e, pin, pinned || present)
		switch {
		case why == "ok":
			c.Verified++
			signers[e.Vals["signer_composite"].(string)] = true
		case why == "composite_unverifiable" && !pinned:
			unverifiable++
		case why != "":
			c.Failures = append(c.Failures, fmt.Sprintf("idx %d: %s", i, why))
		}
	}
	for k := range signers {
		c.Signers = append(c.Signers, k)
	}
	sort.Strings(c.Signers)
	switch {
	case len(c.Failures) > 0:
		c.Status = "invalid"
	case !present && !pinned:
		c.Status = "absent"
	case unverifiable > 0:
		c.Status = "unverifiable"
	case pin != "":
		c.Status = "pinned"
	default:
		c.Status = "unpinned"
	}
	return c
}
