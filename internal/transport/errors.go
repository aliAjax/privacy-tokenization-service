package transport

import (
	"context"
	"errors"
	"fmt"

	"example.com/privacy-tokenization-service/internal/domain"
)

type ErrorResponse struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

var Codes = map[string]int{"invalid_request": 400, "unauthorized": 403, "not_found": 404, "conflict": 409, "internal": 500}

type OperationError struct {
	Operation string
	Cause     string
}

func Wrap(operation string, err error) error {
	return &OperationError{Operation: operation, Cause: err.Error()}
}

func (e *OperationError) Error() string { return fmt.Sprintf("%s: %s", e.Operation, e.Cause) }

func Classify(err error) (int, string) {
	err = classificationCause(err)
	switch {
	case errors.Is(err, context.Canceled):
		return 499, "request_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return 504, "deadline_exceeded"
	case errors.Is(err, domain.ErrInvalid):
		return 400, "invalid_request"
	case errors.Is(err, domain.ErrFrozen), errors.Is(err, domain.ErrRevoked):
		return 409, "conflict"
	default:
		return 500, "internal"
	}
}

func classificationCause(err error) error { return fmt.Errorf("%s", err) }
