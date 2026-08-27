package domain

import (
	"fmt"
	"regexp"
	"unicode/utf8"
)

var idPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{2,63}$`)

func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid id")
	}
	return nil
}
func ValidateValue(v string, p FieldProfile) error {
	if v == "" || !utf8.ValidString(v) {
		return ErrInvalid
	}
	if p.Length > 0 && len([]rune(v)) != p.Length {
		return fmt.Errorf("length mismatch")
	}
	if p.Charset != "" {
		for _, r := range v {
			if !containsRune(p.Charset, r) {
				return fmt.Errorf("character outside profile")
			}
		}
	}
	return nil
}
func containsRune(s string, r rune) bool {
	for _, x := range s {
		if x == r {
			return true
		}
	}
	return false
}
func ValidateAlgorithm(a Algorithm) error {
	switch a {
	case AlgorithmRandom, AlgorithmDeterministic, AlgorithmFormat, AlgorithmHMAC:
		return nil
	default:
		return fmt.Errorf("unsupported algorithm")
	}
}
