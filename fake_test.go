package dnsprov

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testZone = "example.com"
	// sentinel is the value of every secret, which must appear nowhere.
	sentinel = "SENTINEL-4e50-c0ffee-do-not-print"
)

func noSentinel(t *testing.T, what string, args ...any) {
	t.Helper()
	for _, a := range args {
		if s := fmt.Sprintf("%v %+v %#v", a, a, a); strings.Contains(s, sentinel) {
			t.Errorf("%s: %s", what, strings.ReplaceAll(s, sentinel, "<SENTINEL>"))
		}
	}
}

// row is a record of a fake provider in the provider's own notation.
type row struct {
	name, typ, value         string // name relative, "@" for the zone
	line                     string // "" is the default line
	id, ttl, prio            int
	paused, proxied, flatten bool
	weight                   int
}

// fakeZone is the state behind every fake provider.
type fakeZone struct {
	// most is how many entries the server gives at most in a page.
	most int
	rows []row
	last int
	// writes counts changed records.
	writes int
	// failAfter refuses every write after that many, when set.
	failAfter int
	// minTTL refuses lower ones.
	minTTL int
	calls  []string
	// without are the rights the credential lacks.
	without []act
}

func (z *fakeZone) add(rows ...row) {
	for _, r := range rows {
		z.last++
		r.id = z.last
		z.rows = append(z.rows, r)
	}
}

func (z *fakeZone) index(id string) int {
	return slices.IndexFunc(z.rows, func(r row) bool { return strconv.Itoa(r.id) == id })
}

// refusal is what a provider answers to a change it does not make.
func (z *fakeZone) refusal(r row) string {
	switch {
	case z.failAfter > 0 && z.writes >= z.failAfter:
		return "no more changes today"
	case r.ttl < z.minTTL:
		return "ttl too low"
	case slices.ContainsFunc(z.rows, func(o row) bool {
		return o.id != r.id && o.name == r.name && o.typ == r.typ && o.value == r.value && o.prio == r.prio && o.line == r.line
	}):
		return "record exists"
	}
	return ""
}

func (z *fakeZone) create(r row) string {
	if why := z.refusal(r); why != "" {
		return why
	}
	z.writes++
	z.add(r)
	return ""
}

func (z *fakeZone) update(id string, change func(*row)) string {
	i := z.index(id)
	if i < 0 {
		return "no such record"
	}
	r := z.rows[i]
	change(&r)
	if why := z.refusal(r); why != "" {
		return why
	}
	z.writes++
	z.rows[i] = r
	return ""
}

func (z *fakeZone) remove(id string) string {
	i := z.index(id)
	if i < 0 {
		return "no such record"
	}
	if z.failAfter > 0 && z.writes >= z.failAfter {
		return "no more changes today"
	}
	z.writes++
	z.rows = slices.Delete(z.rows, i, i+1)
	return ""
}

// number is the priority as many APIs have it.
func (r *row) number() *uint16 {
	n, _ := numbersHost(strconv.Itoa(r.prio))
	return &n[0]
}

// ours is the row's place in the set that everybody gets.
func (r *row) ours(name, typ string) bool {
	return r.name == name && r.typ == typ && r.line == "" && !r.paused
}

// set replaces a whole record set that everybody gets, or leaves it.
func (z *fakeZone) set(name, typ string, rows ...row) string {
	gone := slices.DeleteFunc(slices.Clone(z.rows), func(o row) bool { return !o.ours(name, typ) })
	for i := range rows {
		rows[i].name, rows[i].typ = name, typ
	}
	return z.replace(gone, rows)
}

// rowSet is a record set as the APIs of whole sets show it.
type rowSet struct {
	rows []row
	id   string
}

// sets groups the rows in the order of their names, as Route 53 has it:
// label by label from the right.
func (z *fakeZone) sets() []rowSet {
	var out []rowSet
	for _, r := range z.rows {
		id := setOrder(r.name, r.typ) + fmt.Sprintf("%x", " "+r.line+strconv.FormatBool(r.paused))
		i := slices.IndexFunc(out, func(s rowSet) bool { return s.id == id })
		if i < 0 {
			i = len(out)
			out = append(out, rowSet{id: id})
		}
		out[i].rows = append(out[i].rows, r)
	}
	slices.SortFunc(out, func(a, b rowSet) int { return strings.Compare(a.id, b.id) })
	return out
}

// at are the rows of a set.
func (z *fakeZone) at(name, typ string) []row {
	var out []row
	for _, o := range z.rows {
		if o.name == name && o.typ == typ {
			out = append(out, o)
		}
	}
	return out
}

// replace puts rows in place of others, or changes nothing.
func (z *fakeZone) replace(gone, come []row) string {
	if z.failAfter > 0 && z.writes+max(len(come), 1) > z.failAfter {
		return "no more changes today"
	}
	before, writes := slices.Clone(z.rows), z.writes
	z.rows = slices.DeleteFunc(z.rows, func(o row) bool { return slices.Contains(gone, o) })
	if len(come) == 0 {
		z.writes++
	}
	for _, r := range come {
		if why := z.create(r); why != "" {
			z.rows, z.writes = before, writes
			return why
		}
	}
	return ""
}

// setOrder sorts like the names and types.
func setOrder(name, typ string) string {
	labels := strings.Split(absName(name, testZone), ".")
	slices.Reverse(labels)
	return fmt.Sprintf("%x", strings.Join(labels, ".")+". "+typ)
}

// actOf sorts the actions of APIs that name them.
func actOf(action string) act {
	switch {
	case strings.HasSuffix(action, "Domains"), strings.HasSuffix(action, "DomainList"), action == "ListZones":
		return actList
	case strings.HasPrefix(action, "Describe"), strings.HasPrefix(action, "List"):
		return actRead
	}
	return actWrite
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// dump is the served state, one "name type value ttl" per record, sorted.
func (z *fakeZone) dump() []string {
	out := make([]string, 0, len(z.rows))
	for _, r := range z.rows {
		s := fmt.Sprintf("%s %s %s %d", r.name, r.typ, r.value, r.ttl)
		if r.prio > 0 {
			s = fmt.Sprintf("%s %s %d %s %d", r.name, r.typ, r.prio, r.value, r.ttl)
		}
		if r.line != "" {
			s += " line=" + r.line
		}
		if r.paused {
			s += " paused"
		}
		if r.proxied {
			s += " proxied"
		}
		if r.weight > 0 {
			s += " weight=" + strconv.Itoa(r.weight)
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

// page cuts a list.
func page(rows []row, start, size int) []row {
	start = min(start, len(rows))
	return rows[start:min(start+size, len(rows))]
}

// denial is an answer without the API: the ways credentials and limits fail.
type denial string

const (
	denyWrong   denial = "wrong"
	denyExpired denial = "expired"
	denyRate    denial = "rate"
	denyRight   denial = "right"  // the credential is good and lacks one
	denyOutage  denial = "outage" // an HTML page from something in between
)

// fake is a provider's API over a fakeZone. deny writes the provider's own
// answer; echo is text it repeats from the request, as some do.
type fake struct {
	method string
	way    string
	params map[string]string
	serve  func(z *fakeZone, w http.ResponseWriter, r *http.Request)
	deny   func(w http.ResponseWriter, d denial, echo string)
	// act is what a request needs the right for.
	act func(r *http.Request) act
	// pageSize is what the executor asks for.
	pageSize int
	// planTTL is the lowest TTL of the fake's plan.
	planTTL int
	// retryAfter: the provider says how long to wait.
	retryAfter bool
	// quoted: TXT values are held as character strings.
	quoted bool
	// guess: only trying tells whether the credential may write.
	guess bool
	// atomic: a refused change leaves nothing done.
	atomic bool
	// sets: the API pages through record sets, not values.
	sets bool
	// wordless: errors have no code.
	wordless bool
	// noText has the characters that texts cannot have.
	noText string
	// coarse: a TTL of 600 is not possible. Only TestTTL keeps the limits.
	coarse bool
	// flat: all records have one TTL, which only TestTTL sees.
	flat bool
	// lines: there are paused records and records for some networks only.
	lines bool
}

func (f *fake) txt(s string) string {
	if f.quoted {
		return `"` + s + `"`
	}
	return s
}

type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }

// handler answers in memory, so that the tests can run in a synctest bubble.
func handler(h http.HandlerFunc) http.RoundTripper {
	return transport(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, fmt.Errorf("fake: %w", err)
		}
		rec := httptest.NewRecorder()
		h(rec, r)
		return rec.Result(), nil
	})
}

func (f *fake) open(t *testing.T, rt http.RoundTripper) *zoneWriter {
	t.Helper()
	m, ok := Find(f.method)
	if !ok {
		t.Fatalf("no method %s", f.method)
	}
	c := Config{
		HTTP: &http.Client{Transport: rt}, Rand: rand.NewChaCha8([32]byte{1}),
		Now:    func() time.Time { return time.Unix(1_800_000_000, 0) },
		Params: maps.Clone(f.params), Way: f.way,
	}
	if c.Params == nil {
		c.Params = make(map[string]string)
	}
	way, _ := m.Way(f.way)
	for _, p := range way.Params {
		if p.Secret && c.Params[p.Name] == "" {
			c.Params[p.Name] = sentinel
		}
	}
	noSentinel(t, "config", c, &c)
	e, err := m.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	w, ok := e.(*zoneWriter)
	if !ok {
		t.Fatalf("%T", e)
	}
	return w
}

// zone opens an executor over a new fake zone.
func (f *fake) zone(t *testing.T) (*zoneWriter, *fakeZone) {
	t.Helper()
	z := &fakeZone{minTTL: 60, last: 1000}
	e := f.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if slices.Contains(z.without, f.act(r)) {
			f.deny(w, denyRight, sentinel)
			return
		}
		if z.most > 0 {
			shortPages(r, z.most)
		}
		f.serve(z, w, r)
	}))
	if f.coarse {
		e.method.Can.MinTTL, e.method.ttls = 60, nil
	}
	if f.flat {
		e.method.Can.MaxTTL = 1 << 30
		e.api = flat{e.api}
	}
	return e, z
}

// shortPages lets r ask for no more than most entries, as a server does
// that has a limit of its own.
func shortPages(r *http.Request, most int) {
	q := r.URL.Query()
	for _, name := range []string{"per_page", "perPage", "page_size", "PageSize", "limit", "maxitems", "take"} {
		if q.Has(name) {
			q.Set(name, strconv.Itoa(min(atoi(q.Get(name)), most)))
		}
	}
	r.URL.RawQuery = q.Encode()
}

// flat is an api with one TTL that pretends to have another one.
type flat struct{ api }

func (f flat) list(ctx context.Context, zone, name string) ([]entry, error) {
	all, err := f.api.list(ctx, zone, name)
	for i := range all {
		all[i].rr.TTL = 10 * time.Minute
	}
	return all, err
}

func (f *fake) denying(t *testing.T, d denial) *zoneWriter {
	t.Helper()
	return f.open(t, handler(func(w http.ResponseWriter, _ *http.Request) {
		if d == denyOutage {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, "<html>"+sentinel+"</html>")
			return
		}
		f.deny(w, d, sentinel)
	}))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func relative(full string) string {
	if full == testZone {
		return "@"
	}
	return strings.TrimSuffix(full, "."+testZone)
}

var fakes = []*fake{cloudflareFake, alidnsFake, tencentFake, route53Fake, godaddyFake, digitaloceanFake, huaweicloudFake, volcengineFake, hetznerFake, gcloudFake, azureFake, ovhFake, gandiFake, vultrFake, linodeFake, namesiloFake, ionosFake, namedotcomFake, cloudnsFake, dynv6Fake, netcupFake, spaceshipFake}
