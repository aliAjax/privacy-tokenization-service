package policy

import (
	"example.com/privacy-tokenization-service/internal/domain"
	"strings"
)

var AllowedPurposes = map[string]bool{"support": true, "fraud_review": true, "migration": true, "break_glass": true}

func ValidatePurpose(v string) error {
	if !AllowedPurposes[strings.ToLower(strings.TrimSpace(v))] {
		return domain.ErrUnauthorized
	}
	return nil
}
