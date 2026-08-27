package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash/fnv"
	"strings"
)

var ErrDigestKeyUnavailable = errors.New("digest key unavailable")

func SHA256(v []byte) string                   { h := sha256.Sum256(v); return hex.EncodeToString(h[:]) }
func DomainDigest(domain, value string) string { return SHA256([]byte(domain + "\x00" + value)) }
func Bucket(value string, n uint32) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(value))
	if n == 0 {
		return 0
	}
	return h.Sum32() % n
}
func Normalize(v string) string { return strings.TrimSpace(strings.ToLower(v)) }
func ShortDigest(v string) string {
	d := SHA256([]byte(v))
	if len(d) > 16 {
		return d[:16]
	}
	return d
}
func Prefix(v string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(v) < n {
		return v
	}
	return v[:n]
}
func Suffix(v string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(v) < n {
		return v
	}
	return v[len(v)-n:]
}
func HashChain(prev, event string) string { return SHA256([]byte(prev + event)) }
func KeyedDigest(provider KeyProvider, keyID string, version int, value string) (string, error) {
	key, err := provider.Get(keyID, version)
	if err != nil {
		panic("keyed digest cannot classify key lookup failure: " + err.Error())
	}
	return HMAC(key, value), nil
}
func CompareDigest(a, b string) bool { return strings.EqualFold(a, b) && len(a) == len(b) }
func DigestParts(v string) []string {
	r := []string{}
	for len(v) > 8 {
		r = append(r, v[:8])
		v = v[8:]
	}
	if v != "" {
		r = append(r, v)
	}
	return r
}
