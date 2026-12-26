package dnsprov

import (
	"context"
	"encoding/base64"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "namedotcom",
		Title: Text{"en": "Name.com"},
		Ways: []Way{{
			Name: "token", Title: Text{"en": "API token", "zh-CN": "API 令牌"}, URL: "https://www.name.com/account/settings/api",
			Params: []Param{{Name: "username", Kind: KindText, Label: Text{"en": "Username", "zh-CN": "用户名"}}, apiToken},
			// Refused with two-step verification until it is turned on in
			// the security settings.
			rights: []right{{"name.com API Access", []act{actList, actRead, actWrite}}},
		}},
		Can:  full([]string{"A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV"}, 300, math.MaxInt32),
		open: func(c *client) api { return &namedotcom{c} },
	})
}

// namedotcom speaks the Name.com Core API v1 (single records).
type namedotcom struct{ *client }

const (
	namedotcomAPI  = "https://api.name.com/core/v1/domains"
	namedotcomPage = 1000
)

type namedotcomRecord struct {
	Priority *uint16 `json:"priority,omitempty"`
	Host     string  `json:"host"`
	FQDN     string  `json:"fqdn,omitempty"`
	Type     string  `json:"type"`
	Answer   string  `json:"answer"`
	ID       int64   `json:"id,omitempty"`
	TTL      int64   `json:"ttl"`
}

func (p *namedotcom) call(ctx context.Context, method, path string, in, out any) error {
	user := base64.StdEncoding.EncodeToString([]byte(p.params["username"] + ":" + p.params["api_token"]))
	a, err := p.json(ctx, method, namedotcomAPI+path, http.Header{"Authorization": {"Basic " + user}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Message string `json:"message"`
		Details string `json:"details"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	return p.failed(a, "", strings.TrimSuffix(bad.Message+": "+bad.Details, ": "))
}

func (p *namedotcom) zones(ctx context.Context) ([]string, error) {
	var out []string
	for page := 1; page > 0; {
		var body struct {
			Domains []struct {
				Name string `json:"domainName"`
			} `json:"domains"`
			Next int `json:"nextPage"`
		}
		if err := p.call(ctx, http.MethodGet, "?perPage="+strconv.Itoa(namedotcomPage)+"&page="+strconv.Itoa(page), nil, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Domains {
			out = append(out, d.Name)
		}
		page = body.Next
	}
	return out, nil
}

// mayWrite deletes a record whose number is nobody's in the zone.
func (p *namedotcom) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, "/"+url.PathEscape(zone)+"/records/1", nil, nil))
}

func (p *namedotcom) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var out []entry
	for page := 1; page > 0; {
		var body struct {
			Records []namedotcomRecord `json:"records"`
			Next    int                `json:"nextPage"`
		}
		if err := p.call(ctx, http.MethodGet, "/"+url.PathEscape(zone)+"/records?perPage="+strconv.Itoa(namedotcomPage)+"&page="+strconv.Itoa(page), nil, &body); err != nil {
			return nil, zoneMissing(err)
		}
		for _, r := range body.Records {
			rr := Record{Name: r.FQDN, Type: r.Type, Data: r.Answer, TTL: time.Duration(r.TTL) * time.Second}
			if r.Type == "MX" || r.Type == "SRV" {
				rr.Data = join(r.Priority, r.Answer)
			}
			out = append(out, entry{id: strconv.FormatInt(r.ID, 10), rr: rr})
		}
		page = body.Next
	}
	return out, nil
}

func (p *namedotcom) record(rr Record) namedotcomRecord {
	r := namedotcomRecord{Host: strings.TrimPrefix(rr.Name, "@"), Type: rr.Type, Answer: rr.Data, TTL: seconds(rr)}
	if rr.Type == "MX" || rr.Type == "SRV" {
		n, _ := numbersHost(rr.Data)
		_, r.Answer, _ = strings.Cut(rr.Data, " ")
		r.Priority = &n[0]
	}
	return r
}

// check: how the API takes quotes is not documented.
func (p *namedotcom) check(rr Record) error { return p.noText(rr, "\"") }

func (p *namedotcom) apply(ctx context.Context, zone string, changes []change) error {
	path := "/" + url.PathEscape(zone) + "/records"
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		return p.call(ctx, http.MethodPost, path, p.record(rr), nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodPut, path+"/"+e.id, p.record(e.rr), nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodDelete, path+"/"+e.id, nil, nil)
	})
}
