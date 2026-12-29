// Package dnsprov writes records at DNS providers.
//
// Every provider is a Method: its description, with which a program builds
// the choice of providers and the form for the credentials, and an Executor
// that reads and writes records. A new provider is one file, which registers the
// description and puts the provider's API into terms of list and apply. What
// a record set is, which values change and in which order is decided once.
//
// The executors do not repeat calls. A failed call returns an *Error that
// says whether repeating it can help. After a rate limit an executor makes no
// request until the time that the provider asked for has passed, so a program
// opens one executor for a credential and keeps it.
package dnsprov

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Executor reads and changes the records of one zone at a time. Records are
// relative to the zone ("@" is the zone itself); a zone may end in a dot.
//
// GetRecords lists the zone. SetRecords makes the given records the only
// members of their record sets and leaves every other set alone.
// AppendRecords adds values to their sets. DeleteRecords removes the given
// values; an empty type or value stands for every one, a TTL is not compared
// because a provider may have raised it, and a value that is not there is no
// error.
//
// New values are written before old ones go, or both in one step where the
// provider can, so that a change cut short leaves the name answered. Two
// changes have a gap: a new TTL of several values at Vultr and a new CNAME
// target at Spaceship. A set that is already as asked for is not written.
//
// Records that not everybody gets (paused, for some networks only, with a
// routing policy) are the user's: they are neither returned nor changed.
//
// Zones, names and hosts are in ASCII (A-labels); others are refused.
//
// Together with an error, SetRecords, AppendRecords and DeleteRecords return
// what now stands in the record sets of the call, or nil if that could not be
// read.
type Executor interface {
	GetRecords(ctx context.Context, zone string) ([]Record, error)
	SetRecords(ctx context.Context, zone string, recs []Record) ([]Record, error)
	AppendRecords(ctx context.Context, zone string, recs []Record) ([]Record, error)
	DeleteRecords(ctx context.Context, zone string, recs []Record) ([]Record, error)
	// GetName returns the records of one name, for most providers without
	// listing the zone.
	GetName(ctx context.Context, zone, name string) ([]Record, error)
	// Inspect finds out what the credential can do, for "" without a zone. It
	// changes nothing. An error means that the provider did not answer or
	// did not accept the credential; a missing right is a result.
	Inspect(ctx context.Context, zone string) (*Inspection, error)
}

// Record is one value of a record set.
type Record struct {
	// Name is relative to the zone, "@" for the zone itself. A name with a
	// final dot must be the zone itself or a name within it.
	Name string
	Type string
	// Data is the value as in a zone file, but for TXT the text itself,
	// without quotes and escapes. Hosts are full names.
	Data string
	// Proxied is whether the provider answers with addresses of its own and
	// passes the traffic on, where Ability.Proxies says that it can. In
	// returned records it is Yes or No, elsewhere "". One proxied address
	// hides all A and AAAA records of its name. In given records "" keeps
	// that: a new value is proxied where the name is hidden, and so are the
	// values that stay when the proxied one goes, also with DeleteRecords. Yes
	// and No hold for the whole set, except that AppendRecords does not change
	// the values already there. The provider chooses the TTL of a proxied
	// record.
	Proxied Answer
	// Flatten asks for addresses in place of a CNAME where Ability.Flatten
	// is true. Yes enables it, No disables it and "" keeps the setting.
	// A proxied CNAME is always flattened. AppendRecords leaves existing
	// values alone.
	Flatten Answer
	// ManagedBy names the product responsible for the record, if known.
	ManagedBy string
	TTL       time.Duration
	// ReadOnly records are listed for inspection and conflict detection only.
	ReadOnly bool
	// ProxyOnly records cannot work without the proxy.
	ProxyOnly bool
	// AsWritten is set in returned records and ignored in given ones:
	// everybody who asks gets this value. It is false where the provider
	// answers with something else on purpose (a proxied record, a flattened
	// CNAME or one at the zone itself, answers that depend on who asks), so that a
	// DNS query does not tell whether the record is in effect.
	AsWritten bool
}

// Config is what an executor gets from the program. Only Params is needed
// where a provider has one way to sign in.
type Config struct {
	// HTTP makes the requests; nil is http.DefaultClient. Its redirect policy
	// is not used: an API that redirects is an error, so that credentials go
	// to no other host.
	HTTP *http.Client
	// UserAgent is sent with every request; "" is the library's own.
	UserAgent string
	// Now supplies the time for signatures, token expiry and rate limits; nil is time.Now.
	Now func() time.Time
	// Rand is the source of nonces; nil is crypto/rand.Reader.
	Rand io.Reader
	// Way is the name of the way to sign in; "" is the first one.
	Way string
	// Params are the values by the names of Way.Params, secrets included.
	Params map[string]string
}

// Format keeps the secrets out of a dump of c.
func (Config) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "dnsprov.Config") }

var methods []Method

// register adds a provider. It is called once, when the program starts, from
// the file of the provider.
func register(m Method) {
	methods = append(methods, m)
}

// Methods returns independent copies of the providers sorted by English title.
func Methods() []Method {
	out := make([]Method, len(methods))
	for i := range methods {
		out[i] = cloneMethod(methods[i])
	}
	slices.SortFunc(out, func(a, b Method) int {
		return cmp.Compare(strings.ToLower(a.Title["en"]), strings.ToLower(b.Title["en"]))
	})
	return out
}

// Find returns a copy of the method called name.
func Find(name string) (Method, bool) {
	i := slices.IndexFunc(methods, func(m Method) bool { return m.Name == name })
	if i < 0 {
		return Method{}, false
	}
	return cloneMethod(methods[i]), true
}

// Open returns the executor of m, a value of Methods or Find, or what Check
// says about the parameters. It makes no request.
func (m *Method) Open(c Config) (Executor, error) {
	if err := m.Check(c.Way, c.Params); err != nil {
		return nil, err
	}
	way, _ := m.Way(c.Way)
	cl := newClient(m.Name, &way, &c)
	return &zoneWriter{method: *m, way: way, api: m.open(cl), client: cl, turn: make(chan struct{}, 1)}, nil
}

// commonTypes are written by nearly every provider; allTypes by those that
// also know service bindings.
var (
	commonTypes = []string{"A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "CAA"}
	allTypes    = append(slices.Clone(commonTypes), "HTTPS", "SVCB")
)
