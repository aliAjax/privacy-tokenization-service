package domain

import (
	"fmt"
	"regexp"
	"strings"
)

var prefixes = []string{"ten", "ns", "pol", "prof", "key", "tok", "dtr", "job", "inc"}

func MakeID(prefix string, n int) string {
	if n < 1 {
		n = 1
	}
	return fmt.Sprintf("%s_%08d", prefix, n)
}
func IsKnownPrefix(v string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(v, p+"_") {
			return true
		}
	}
	return false
}
func SafeResource(v string) bool { return regexp.MustCompile(`^[a-z0-9_-]{3,80}$`).MatchString(v) }
func Canonical(v string) string  { return strings.ToLower(strings.TrimSpace(v)) }
func SplitID(v string) (string, string) {
	p := strings.SplitN(v, "_", 2)
	if len(p) != 2 {
		return v, ""
	}
	return p[0], p[1]
}
func JoinID(a, b string) string { return Canonical(a) + "_" + Canonical(b) }
func BatchID(n int) string      { return MakeID("job", n) }
func IncidentID(n int) string   { return MakeID("inc", n) }
func TokenID(n int) string      { return MakeID("tok", n) }
func RequestID(n int) string    { return MakeID("dtr", n) }
func PolicyID(n int) string     { return MakeID("pol", n) }
func NamespaceID(n int) string  { return MakeID("ns", n) }
