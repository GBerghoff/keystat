// Package exitcode defines CLI exit codes and coded errors.
package exitcode

import (
	"errors"
	"fmt"
)

const (
	// OK indicates a healthy instance/cluster or successful operation.
	OK = 0
	// Warning indicates non-critical doctor warnings or config/keyspace drift.
	Warning = 1
	// Critical indicates a failed cluster, OOM risk, or critical server error.
	Critical = 2
	// Connection indicates a TCP, socket, timeout, TLS, or RESP framing error.
	Connection = 3
	// Auth indicates a NOAUTH, WRONGPASS, or NOPERM ACL failure.
	Auth = 4
	// BadRequest indicates invalid CLI flags, command syntax errors, or blocked writes.
	BadRequest = 5
)

// CodedError pairs a semantic exit code with an error message and underlying cause.
type CodedError struct {
	Code    int
	Message string
	Err     error
}

// Error implements the error interface.
func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	switch {
	case e.Message != "" && e.Err != nil:
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	case e.Message != "":
		return e.Message
	case e.Err != nil:
		return e.Err.Error()
	default:
		return ""
	}
}

// Unwrap returns the underlying error for errors.Is and errors.As.
func (e *CodedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// New constructs a CodedError with the given exit code, message, and underlying cause.
func New(code int, msg string, err error) *CodedError {
	return &CodedError{
		Code:    code,
		Message: msg,
		Err:     err,
	}
}

// CodeOf extracts the exit code from err, returning OK for nil and Warning for uncoded errors.
func CodeOf(err error) int {
	if err == nil {
		return OK
	}
	var ce *CodedError
	if errors.As(err, &ce) && ce != nil {
		return ce.Code
	}
	return Warning
}
