package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"
)

func Sign(secret []byte, e Event) string {
	keys := make([]string, 0, len(e.Metadata))
	for k := range e.Metadata {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b := strings.Builder{}
	b.WriteString(e.ID)
	b.WriteString(e.Action)
	b.WriteString(e.Resource)
	b.WriteString(e.At.UTC().Format(time.RFC3339Nano))
	for _, k := range keys {
		b.WriteString(k)
		b.WriteString(e.Metadata[k])
	}
	h := hmac.New(sha256.New, secret)
	_, _ = h.Write([]byte(b.String()))
	return hex.EncodeToString(h.Sum(nil))
}
func Verify(secret []byte, e Event, sig string) bool {
	return hmac.Equal([]byte(Sign(secret, e)), []byte(sig))
}
func Redact(v string) string {
	if len(v) <= 4 {
		return "[REDACTED]"
	}
	return v[:2] + "***" + v[len(v)-2:]
}
func SafeMetadata(m map[string]string) map[string]string {
	o := map[string]string{}
	for k, v := range m {
		switch k {
		case "value", "plaintext", "secret", "material":
			o[k] = "[REDACTED]"
		default:
			o[k] = Redact(v)
		}
	}
	return o
}
