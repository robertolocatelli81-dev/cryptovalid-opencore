//go:build !go1.27

package cryptovalid

import "math/big"

// No crypto/mldsa before Go 1.27: never called (PQSupported is false), kept so the package builds.
func mldsaVerifyRaw(pkRaw, msg, sig []byte) bool { return false }

// No crypto/mldsa before Go 1.27: never called (PQSupported is false, the layer is composite_unverifiable).
func compositeVerifyRaw(pk, mp, mldsaSig []byte, r, s *big.Int) string { return "BACKEND_MISSING" }
