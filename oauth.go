package dnsprov

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// bearer is an access token that was got for the credentials.
type bearer struct {
	until time.Time
	value string
}

// bearer returns the access token of this executor, or gets a new one from
// the token service at to. Calls at the same time may both get one, which
// does no harm.
func (c *client) bearer(ctx context.Context, to string, form func() (url.Values, error)) (string, error) {
	if t := c.token.Load(); t != nil && c.now().Before(t.until) {
		return t.value, nil
	}
	q, err := form()
	if err != nil {
		return "", err
	}
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	a, err := c.do(ctx, request{method: http.MethodPost, url: to, header: h, body: []byte(q.Encode())})
	if err != nil {
		return "", err
	}
	if a.status >= 300 {
		e := c.unauthorized(a)
		if a.status == http.StatusBadRequest || a.status == http.StatusUnauthorized {
			e.Kind = KindAuth
		}
		return "", e
	}
	var body struct {
		Token string `json:"access_token"`
		Life  int64  `json:"expires_in"`
	}
	if err := c.decode(a, &body); err != nil {
		return "", err
	}
	// A minute less, so that it does not end on the way.
	t := &bearer{value: body.Token, until: c.now().Add(time.Duration(body.Life)*time.Second - time.Minute)}
	c.concealToken(t.value)
	c.token.Store(t)
	return t.value, nil
}

// unauthorized reads the errors of token services and of the APIs behind
// them: "error" is a word in the first and an object in the second.
func (c *client) unauthorized(a answer) *Error {
	var bad struct {
		Error       json.RawMessage `json:"error"`
		Description string          `json:"error_description"`
	}
	var word string
	var object struct {
		Code    json.RawMessage `json:"code"`
		Status  string          `json:"status"`
		Message string          `json:"message"`
		Errors  []struct {
			Reason string `json:"reason"`
		} `json:"errors"`
	}
	switch {
	case json.Unmarshal(a.body, &bad) != nil:
		return c.failed(a, "", "")
	case json.Unmarshal(bad.Error, &word) == nil:
		return c.failed(a, word, bad.Description)
	case json.Unmarshal(bad.Error, &object) != nil:
		return c.failed(a, "", "")
	}
	switch {
	case len(object.Errors) > 0:
		word = object.Errors[0].Reason
	case json.Unmarshal(object.Code, &word) != nil:
		word = object.Status
	}
	e := c.failed(a, word, object.Message)
	switch word { // with status 403
	case "rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded":
		e.Kind = KindRate
	}
	return e
}
