package policy

import (
	"example.com/privacy-tokenization-service/internal/domain"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type Rule struct {
	Name      string
	Pattern   *regexp.Regexp
	Required  bool
	MaxLength int
}

func DefaultRules() []Rule {
	return []Rule{{Name: "nonempty", Pattern: regexp.MustCompile(`.+`), Required: true}, {Name: "ascii", Pattern: regexp.MustCompile(`^[\\x00-\\x7F]+$`)}, {Name: "no-control", Pattern: regexp.MustCompile(`^[^\\x00-\\x1F]+$`)}}
}
func CheckRules(v string, rules []Rule) error {
	for _, r := range rules {
		if r.Required && v == "" {
			return fmt.Errorf("rule %s failed", r.Name)
		}
		if r.MaxLength > 0 && len(v) > r.MaxLength {
			return fmt.Errorf("rule %s length", r.Name)
		}
		if r.Pattern != nil && !r.Pattern.MatchString(v) {
			return fmt.Errorf("rule %s failed", r.Name)
		}
	}
	return nil
}
func PurposeAllowed(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "support", "fraud_review", "migration", "break_glass":
		return true
	}
	return false
}
func Expired(at time.Time) bool { return !at.IsZero() && time.Now().After(at) }
func ValidatePolicy(p domain.TokenPolicy) error {
	if p.Name == "" || p.NamespaceID == "" || p.KeyID == "" {
		return domain.ErrInvalid
	}
	if p.MaxTTL < 0 {
		return domain.ErrInvalid
	}
	return nil
}
func RequiresApproval(p domain.TokenPolicy) bool { return p.Reversible && p.RequirePurpose }
