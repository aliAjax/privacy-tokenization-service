package crypto

import (
	"crypto/subtle"
	"encoding/base64"
)

func EqualEncoded(a, b string) bool {
	x, e1 := base64.RawURLEncoding.DecodeString(a)
	y, e2 := base64.RawURLEncoding.DecodeString(b)
	if e1 != nil || e2 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(x, y) == 1
}
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
