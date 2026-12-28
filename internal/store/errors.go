package store

import "fmt"

type ApiError struct {
	Status  int               `json:"-"`
	Code    string            `json:"code"`
	Message string            `json:"message"`
	Details map[string]any    `json:"details,omitempty"`
	Headers map[string]string `json:"-"`
}

func (e *ApiError) Error() string {
	return fmt.Sprintf("%d %s: %s", e.Status, e.Code, e.Message)
}

func NewError(status int, code, msg string) *ApiError {
	return &ApiError{Status: status, Code: code, Message: msg}
}

func BadRequest(msg string) *ApiError {
	return NewError(400, "bad_request", msg)
}

func Unauthorized(msg string) *ApiError {
	return NewError(401, "unauthorized", msg)
}

func Forbidden(msg string) *ApiError {
	return NewError(403, "forbidden", msg)
}

func NotFound(msg string) *ApiError {
	return NewError(404, "not_found", msg)
}

func Conflict(code, msg string) *ApiError {
	return NewError(409, code, msg)
}

func TooLarge(msg string) *ApiError {
	return NewError(413, "too_large", msg)
}

func TooMany(code, msg, retryAfter string) *ApiError {
	e := NewError(429, code, msg)
	if retryAfter != "" {
		e.Headers = map[string]string{"Retry-After": retryAfter}
	}
	return e
}

func Unavailable(code, msg, retryAfter string) *ApiError {
	e := NewError(503, code, msg)
	if retryAfter != "" {
		e.Headers = map[string]string{"Retry-After": retryAfter}
	}
	return e
}
