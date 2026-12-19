package exitcode

import (
	"errors"
	"testing"
)

func TestCodedErrorAndCodeOf(t *testing.T) {
	if got := CodeOf(nil); got != OK {
		t.Fatalf("CodeOf(nil) = %d, want %d", got, OK)
	}
	plain := errors.New("boom")
	if got := CodeOf(plain); got != Warning {
		t.Fatalf("CodeOf(plain) = %d, want %d", got, Warning)
	}

	ce := New(Auth, "authentication failed", plain)
	if got := CodeOf(ce); got != Auth {
		t.Fatalf("CodeOf(ce) = %d, want %d", got, Auth)
	}
	if !errors.Is(ce, plain) {
		t.Fatal("expected errors.Is to match wrapped error")
	}
	if ce.Error() != "authentication failed: boom" {
		t.Fatalf("unexpected Error(): %q", ce.Error())
	}

	msgOnly := New(BadRequest, "blocked in read-only mode", nil)
	if msgOnly.Error() != "blocked in read-only mode" {
		t.Fatalf("unexpected msgOnly Error(): %q", msgOnly.Error())
	}

	errOnly := New(Connection, "", plain)
	if errOnly.Error() != "boom" {
		t.Fatalf("unexpected errOnly Error(): %q", errOnly.Error())
	}

	var nilErr *CodedError
	if nilErr.Error() != "" || nilErr.Unwrap() != nil {
		t.Fatal("expected nil CodedError methods to return zero values")
	}
}
