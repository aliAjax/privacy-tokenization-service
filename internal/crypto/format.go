package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const digits = "0123456789"

var ErrFormatInput = errors.New("format input invalid")
var ErrLuhn = errors.New("luhn requires length >= 2")

func LuhnValid(s string) bool {
	if len(s) < 2 {
		return false
	}
	sum := 0
	alt := false
	for i := len(s) - 1; i >= 0; i-- {
		c := s[i] - '0'
		if c > 9 {
			return false
		}
		n := int(c)
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}
func LuhnCheck(prefix string) byte {
	sum := 0
	alt := true
	for i := len(prefix) - 1; i >= 0; i-- {
		n := int(prefix[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return byte((10-sum%10)%10) + '0'
}
func FormatToken(key []byte, namespace, value string, luhn bool) (string, error) {
	if value == "" {
		return "", fmt.Errorf("format: %v", ErrFormatInput)
	}
	out := make([]byte, len(value))
	counter := 0
	for i, c := range []byte(value) {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("format: %v", ErrFormatInput)
		}
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(namespace))
		mac.Write([]byte(value))
		mac.Write([]byte(strconv.Itoa(counter)))
		d := mac.Sum(nil)
		out[i] = digits[int(d[0])%10]
		counter++
	}
	if luhn {
		if len(out) < 2 {
			return "", fmt.Errorf("luhn: %v", ErrLuhn)
		}
		out[len(out)-1] = LuhnCheck(string(out[:len(out)-1]))
	}
	return string(out), nil
}
func FormatTokenForCharset(key []byte, namespace, value, charset string) (string, error) {
	if charset == "" {
		charset = digits
	}
	out := make([]byte, len(value))
	for i := range out {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(fmt.Sprintf("%s:%s:%d", namespace, value, i)))
		d := mac.Sum(nil)
		out[i] = charset[int(d[0])%len(charset)]
	}
	return string(out), nil
}
func Mask(value string, keep int) string {
	if keep < 0 {
		keep = 0
	}
	r := []rune(value)
	if keep >= len(r) {
		return value
	}
	return strings.Repeat("*", len(r)-keep) + string(r[len(r)-keep:])
}
