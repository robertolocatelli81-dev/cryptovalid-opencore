//go:build go1.27

package cryptovalid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha512"
	"math/big"
)

// mldsaVerifyRaw: pure ML-DSA-65 with the empty context over msg (Go >= 1.27, standard library).
func mldsaVerifyRaw(pkRaw, msg, sig []byte) bool {
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pkRaw)
	if err != nil {
		return false
	}
	return mldsa.Verify(pub, msg, sig, nil) == nil
}

// compositeVerifyRaw checks the two components of an id-MLDSA65-ECDSA-P384-SHA512 signature over M' (SPEC §34, RFC 10073
// §3.3): "" when both hold, else the stage name of cryptovalid_composite.verify. The key's point must be on P-384.
func compositeVerifyRaw(pk, mp, mldsaSig []byte, r, s *big.Int) string {
	ecPub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), pk[1952:])
	mpub, err2 := mldsa.NewPublicKey(mldsa.MLDSA65(), pk[:1952])
	if err != nil || err2 != nil {
		return "MALFORMED_KEY_OR_SIGNATURE"
	}
	if mldsa.Verify(mpub, mp, mldsaSig, &mldsa.Options{Context: compositeLabel}) != nil {
		return "MLDSA_SIGNATURE_INVALID"
	}
	h := sha512.Sum384(mp)
	if !ecdsa.Verify(ecPub, h[:], r, s) {
		return "TRADITIONAL_SIGNATURE_INVALID"
	}
	return ""
}
