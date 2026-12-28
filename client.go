package dnsprov

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxAnswer bounds the memory one answer takes: the largest page any
	// provider here returns (3000 records) stays well below it.
	maxAnswer = 16 << 20
	// maxMessage is how much of the provider's words is kept, as they are
	// stored with the state of a destination.
	maxMessage = 1024
)

// client sends the requests of one executor and turns every failure into an
// *Error without secrets.
type client struct {
	http   *http.Client
	now    func() time.Time
	rand   io.Reader
	params map[string]string // with the defaults, secrets included
	method string
	way    string
	agent  string
	// rest is the latest retry deadline across concurrent calls.
	rest atomic.Pointer[time.Time]
	// token is the access token that was got last.
	token atomic.Pointer[bearer]
	// hide replaces secrets and tokens.
	hide    atomic.Pointer[strings.Replacer]
	secrets []string
	tokens  []string // the last ones, as late answers may repeat them
	mu      sync.Mutex
}

func newClient(method string, w *Way, c *Config) *client {
	hc := *cmp.Or(c.HTTP, http.DefaultClient)
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cl := &client{method: method, way: w.Name, http: &hc, now: c.Now, rand: cmp.Or(c.Rand, rand.Reader), params: w.values(c.Params), agent: cmp.Or(c.UserAgent, "dnsprov")}
	if cl.now == nil {
		cl.now = time.Now
	}
	cl.conceal()
	for i := range w.Params {
		if w.Params[i].Secret {
			cl.conceal(cl.params[w.Params[i].Name])
		}
	}
	return cl
}

// conceal keeps further values out of every error.
func (c *client) conceal(values ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.secrets = append(c.secrets, values...)
	c.concealAll()
}

// concealToken does so for an access token until some later ones came.
func (c *client) concealToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tokens = append(c.tokens, token)
	c.tokens = c.tokens[max(len(c.tokens)-4, 0):]
	c.concealAll()
}

func (c *client) concealAll() {
	var pairs []string
	for _, v := range slices.Concat(c.secrets, c.tokens) {
		if v != "" {
			pairs = append(pairs, v, "***", url.QueryEscape(v), "***", url.PathEscape(v), "***")
		}
	}
	c.hide.Store(strings.NewReplacer(pairs...))
}

// Format keeps the secrets out of a dump of the executor.
func (c *client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "dnsprov."+c.method) }

func (c *client) fail(e *Error) *Error {
	e.Method = c.method
	hide := c.hide.Load()
	e.Message = strings.ToValidUTF8(hide.Replace(e.Message), "")
	if len(e.Message) > maxMessage {
		e.Message = strings.ToValidUTF8(e.Message[:maxMessage], "")
	}
	e.Code = hide.Replace(e.Code)
	return e
}

// refuse reports a change that is not sent.
func (c *client) refuse(format string, args ...any) *Error {
	return c.fail(&Error{Kind: KindRefused, Message: fmt.Sprintf(format, args...)})
}

// noText refuses a text with one of chars, which the provider would refuse or
// give back as something else.
func (c *client) noText(rr Record, chars string) error {
	if rr.Type == "TXT" && strings.ContainsAny(rr.Data, chars) {
		return c.refuse("texts cannot have any of %s here", chars)
	}
	return nil
}

// pause waits within ctx.
func (c *client) pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return c.lost(ctx.Err())
	case <-t.C:
		return nil
	}
}

// delay keeps a late rate-limit response from shortening an existing wait.
func (c *client) delay(d time.Duration) {
	until := c.now().Add(d)
	for old := c.rest.Load(); old == nil || old.Before(until); old = c.rest.Load() {
		if c.rest.CompareAndSwap(old, &until) {
			return
		}
	}
}

// rested reports the time remaining before the next request.
func (c *client) rested() error {
	until := c.rest.Load()
	if until == nil {
		return nil
	}
	if wait := until.Sub(c.now()); wait > 0 {
		return c.fail(&Error{Kind: KindRate, RetryAfter: wait, Message: "the provider has asked to wait"})
	}
	return nil
}

func (c *client) notASCII(s string) error {
	return c.refuse("%q is not in ASCII: names have to be given as A-labels (xn--…)", s)
}

func (c *client) noZone(zone string) *Error {
	return c.fail(&Error{Kind: KindZone, Message: "no zone " + zone + " for these credentials"})
}

// request is one API call; a non-nil body is sent as it is.
type request struct {
	header http.Header
	method string
	url    string
	body   []byte
}

// answer is a complete answer of any status.
type answer struct {
	header http.Header
	body   []byte
	status int
}

func (c *client) do(ctx context.Context, r request) (answer, error) {
	req, err := http.NewRequestWithContext(ctx, r.method, r.url, bytes.NewReader(r.body))
	if err != nil {
		return answer{}, c.lost(err)
	}
	if r.header != nil {
		req.Header = r.header
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.agent)
	resp, err := c.http.Do(req)
	if err != nil {
		return answer{}, c.lost(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil {
		return answer{}, c.lost(err)
	}
	if len(body) > maxAnswer {
		return answer{}, c.fail(&Error{Kind: KindUnavailable, Status: resp.StatusCode, Message: "answer too long"})
	}
	return answer{status: resp.StatusCode, header: resp.Header, body: body}, nil
}

// lost is a call without an answer. The URL is left out: some providers
// take credentials in the query.
func (c *client) lost(err error) *Error {
	if u, ok := errors.AsType[*url.Error](err); ok {
		err = u.Err
	}
	return c.fail(&Error{Kind: KindUnavailable, Message: err.Error(), err: hidden(err)})
}

// hidden keeps of a cause only what callers compare with.
func hidden(err error) error {
	for _, known := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, known) {
			return known
		}
	}
	return nil
}

// failed is an answer that is an error, judged by its status. A provider
// that says more in its code corrects the kind.
func (c *client) failed(a answer, code, message string) *Error {
	e := &Error{Status: a.status, Code: code, Message: message, Kind: KindRefused}
	switch {
	case a.status == http.StatusUnauthorized:
		e.Kind = KindAuth
		c.token.Store(nil) // the next call gets a new one
	case a.status == http.StatusForbidden:
		e.Kind = KindPermission
	case a.status == http.StatusTooManyRequests:
		e.Kind = KindRate
	case a.status >= 500, a.status >= 300 && a.status < 400:
		e.Kind = KindUnavailable
	}
	e.RetryAfter = retryAfter(a.header.Get("Retry-After"), c.now())
	if message == "" {
		e.Message = http.StatusText(a.status)
	}
	return c.fail(e)
}

// encode writes the body of a request.
func (c *client) encode(in any) ([]byte, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, c.lost(err)
	}
	return b, nil
}

// unexpected is an answer that says success and is not what the API describes.
func (c *client) unexpected(a answer) *Error {
	return c.fail(&Error{Kind: KindUnavailable, Status: a.status, Message: "answer is not of the expected form"})
}

// decode reads the JSON of an answer. A page that is something else (a
// proxy, an outage) is reported by its status, never by its text.
func (c *client) decode(a answer, into any) error { return c.decodeAs(json.Unmarshal, a, into) }

func (c *client) decodeAs(unmarshal func([]byte, any) error, a answer, into any) error {
	if err := unmarshal(a.body, into); err != nil {
		if a.status >= 300 {
			return c.failed(a, "", "")
		}
		return c.unexpected(a)
	}
	return nil
}

// json makes a call with JSON both ways; in and out may be nil. An answer
// that is an error is returned for the caller to read.
func (c *client) json(ctx context.Context, method, to string, h http.Header, in, out any) (answer, error) {
	r := request{method: method, url: to, header: h}
	if in != nil {
		var err error
		if r.body, err = c.encode(in); err != nil {
			return answer{}, err
		}
		h.Set("Content-Type", "application/json")
	}
	a, err := c.do(ctx, r)
	if err == nil && a.status < 300 && out != nil {
		err = c.decode(a, out)
	}
	return a, err
}

// word is written as a number or as a text.
type word string

func (w *word) UnmarshalJSON(b []byte) error {
	if string(b) != "null" {
		*w = word(bytes.Trim(b, `"`))
	}
	return nil
}

// zoneMissing is for APIs that address the zone by its name: nothing found
// there means no zone.
func zoneMissing(err error) error {
	if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusNotFound {
		e.Kind = KindZone
	}
	return err
}

// givenZone is the zone's id from the parameter called param, for credentials
// that lack only the right to look it up.
func (c *client) givenZone(err error, param, right string) (string, error) {
	if kindOf(err) == KindPermission && c.params[param] != "" {
		return c.params[param], nil
	}
	return "", lacking(err, right)
}

// lacking names the right that a call needed, where that is not the one of
// the whole operation.
func lacking(err error, right string) error {
	if e, ok := errors.AsType[*Error](err); ok && e.Kind == KindPermission {
		e.Right = right
	}
	return err
}

// retryAfter reads both forms of the header (RFC 9110 §10.2.3).
func retryAfter(v string, now time.Time) time.Duration {
	if s, err := strconv.ParseUint(v, 10, 31); err == nil {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}
