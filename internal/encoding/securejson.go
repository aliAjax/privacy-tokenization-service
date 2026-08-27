package encoding

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

var ErrBodyTooLarge = errors.New("request body too large")

type Envelope struct {
	Data      any    `json:"data,omitempty"`
	Error     *Error `json:"error,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func Decode(r *http.Request, target any, limit int64) error {
	if limit <= 0 {
		limit = 1 << 20
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, limit))
	dec.DisallowUnknownFields()
	if e := dec.Decode(target); e != nil {
		return e
	}
	var extra any
	if e := dec.Decode(&extra); e != io.EOF {
		return errors.New("multiple json values")
	}
	return nil
}
func Encode(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func SafeError(e error) Error {
	msg := e.Error()
	for _, secret := range []string{"plaintext", "secret", "material", "decrypt"} {
		if strings.Contains(strings.ToLower(msg), secret) {
			msg = "operation failed"
		}
	}
	return Error{Code: "request_failed", Message: msg}
}
func ValidMethod(method string, allowed ...string) bool {
	for _, v := range allowed {
		if method == v {
			return true
		}
	}
	return false
}
