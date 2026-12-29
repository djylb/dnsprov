package dnsprov

import (
	"context"
	"time"
)

// Hostname is an external name served through a zone. Verification contains
// absolute DNS names. Poll by ID as further records can appear after creation.
type Hostname struct {
	ID, Name, Status, Certificate string
	Expires                       time.Time
	Verification                  []Record
}

// Origin is the default server for a zone and its suggested CNAME target.
// An empty Name means that no default has been configured.
type Origin struct {
	Name   string `json:"origin"`
	Status string `json:"status"`
	Target string `json:"-"`
}

// HostnamePage counts all names, including those managed by other clients.
// Limit is zero for an unbounded or unknown quota. Next is zero at the end.
type HostnamePage struct {
	Names              []Hostname
	Total, Limit, Next int
}

// CustomHostnames is the optional API of a proxy zone. Pages start at one.
// An empty origin on creation uses the default. Persist the returned ID and
// delete only by that ID, never by matching the name in a listing.
type CustomHostnames interface {
	ListHostnames(ctx context.Context, zone string, page int) (HostnamePage, error)
	CreateHostname(ctx context.Context, zone, name, origin string) (Hostname, error)
	GetHostname(ctx context.Context, zone, id string) (Hostname, error)
	DeleteHostname(ctx context.Context, zone, id string) error
	DefaultOrigin(ctx context.Context, zone string) (Origin, error)
	SetDefaultOrigin(ctx context.Context, zone, name string) error
	DeleteDefaultOrigin(ctx context.Context, zone string) error
}

// Hostnames returns the optional API, or nil for a DNS-only executor.
func Hostnames(e Executor) CustomHostnames {
	if w, ok := e.(*zoneWriter); ok {
		h, _ := w.api.(CustomHostnames)
		return h
	}
	h, _ := e.(CustomHostnames)
	return h
}
