package transport

type ErrorResponse struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

var Codes = map[string]int{"invalid_request": 400, "unauthorized": 403, "not_found": 404, "conflict": 409, "internal": 500}
