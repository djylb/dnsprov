package dnsprov

import (
	"fmt"
	"strings"
	"time"
)

// Kind says what a failed call means for the one who repeats it.
type Kind string

// Kinds.
const (
	// KindAuth means that the credentials are wrong or expired.
	KindAuth Kind = "auth"
	// KindPermission means that the credentials lack a right.
	KindPermission Kind = "permission"
	// KindRate means that there were too many requests; see Error.RetryAfter.
	KindRate Kind = "rate"
	// KindZone means that these credentials reach no such zone.
	KindZone Kind = "zone"
	// KindRefused means that the provider does not accept the change as it is.
	KindRefused Kind = "refused"
	// KindReadOnly marks an attempt to change a protected record.
	KindReadOnly Kind = "read_only"
	// KindUnavailable means that no usable answer came. The change may have been made.
	KindUnavailable Kind = "unavailable"
)

// Error is a failed call. It never contains a secret of the executor.
type Error struct {
	// Problem distinguishes plan, quota and custom_origin refusals.
	Problem string
	err     error // the cause below HTTP, for errors.Is
	// Message are the provider's own words, or what is known without them.
	Message string
	// Code is the provider's name of the error.
	Code   string
	Method string
	Kind   Kind
	// Status is the HTTP status, 0 without an answer.
	Status int
	// Right is what is missing for KindPermission, as the provider's page
	// names it.
	Right string
	// RetryAfter is how long to wait, always set for KindRate. Until then
	// the executor answers by itself.
	RetryAfter time.Duration
}

func (e *Error) Error() string {
	var b strings.Builder
	b.WriteString(e.Method)
	if e.Code != "" {
		b.WriteString(": " + e.Code)
	}
	if e.Message != "" {
		b.WriteString(": " + e.Message)
	}
	if e.Right != "" {
		b.WriteString("; missing: " + e.Right)
	}
	if e.Status >= 300 {
		_, _ = fmt.Fprintf(&b, " (HTTP %d)", e.Status)
	}
	return b.String()
}

func (e *Error) Unwrap() error { return e.err }
