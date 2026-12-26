package dnsprov

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "godaddy",
		Title: Text{"en": "GoDaddy"},
		Ways: keyWay("https://developer.godaddy.com/keys", []Param{
			{Name: "api_key", Kind: KindText, Label: Text{"en": "Key"}, Hint: Text{"en": "Of the production environment", "zh-CN": "生产环境（Production）的密钥"}},
			{Name: "api_secret", Kind: KindText, Secret: true, Label: Text{"en": "Secret"}},
		}, right{"Domains API access (accounts with 10 or more domains)", []act{actList, actRead, actWrite}}),
		Can:  full([]string{"A", "AAAA", "CNAME", "TXT", "MX", "NS", "CAA"}, 600, 604800),
		open: func(c *client) api { return &godaddy{c} },
	})
}

// godaddy speaks GoDaddy's Domains API v1 (whole record sets).
//
// SRV records are left alone: they keep the service apart from the name, a
// set of theirs is replaced by the name alone, and the API does not say what
// then happens to the other services there.
type godaddy struct{ *client }

const (
	godaddyAPI  = "https://api.godaddy.com/v1/domains"
	godaddyPage = 500
)

type godaddyRecord struct {
	Priority *uint16 `json:"priority,omitempty"`
	Type     string  `json:"type,omitempty"`
	Name     string  `json:"name,omitempty"`
	Data     string  `json:"data"`
	TTL      int64   `json:"ttl"`
}

func (p *godaddy) call(ctx context.Context, method, path string, in, out any) error {
	h := http.Header{"Authorization": {"sso-key " + p.params["api_key"] + ":" + p.params["api_secret"]}}
	a, err := p.json(ctx, method, godaddyAPI+path, h, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Code          string `json:"code"`
		Message       string `json:"message"`
		RetryAfterSec int64  `json:"retryAfterSec"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	e := p.failed(a, bad.Code, bad.Message)
	if bad.RetryAfterSec > 0 {
		e.RetryAfter = time.Duration(bad.RetryAfterSec) * time.Second
	}
	if a.status == http.StatusNotFound || bad.Code == "UNKNOWN_DOMAIN" {
		e.Kind = KindZone
	}
	return e
}

func (p *godaddy) zones(ctx context.Context) ([]string, error) {
	const size = 1000
	var out []string
	for {
		q := url.Values{"statuses": {"ACTIVE"}, "limit": {strconv.Itoa(size)}}
		if len(out) > 0 {
			q.Set("marker", out[len(out)-1])
		}
		var domains []struct {
			Domain string `json:"domain"`
		}
		if err := p.call(ctx, http.MethodGet, "?"+q.Encode(), nil, &domains); err != nil {
			return nil, err
		}
		for _, d := range domains {
			out = append(out, d.Domain)
		}
		if len(domains) == 0 {
			return out, nil
		}
	}
}

// mayWrite sets an address that is none. The refusal does not prove the
// right: which of the two is looked at first is not documented.
func (p *godaddy) mayWrite(ctx context.Context, zone string) error {
	none := []godaddyRecord{{Data: "none", TTL: seconds(Record{TTL: planFloor})}}
	return p.call(ctx, http.MethodPut, "/"+url.PathEscape(zone)+"/records/A/_dnsprov", none, nil)
}

// list reads the zone: one name can only be asked for type by type, and 60
// requests a minute are allowed. offset is the number of the page, whatever
// the API's description says.
func (p *godaddy) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var out []entry
	for page := 1; ; page++ {
		var recs []godaddyRecord
		err := p.call(ctx, http.MethodGet, "/"+url.PathEscape(zone)+"/records?limit="+strconv.Itoa(godaddyPage)+"&offset="+strconv.Itoa(page), nil, &recs)
		if e, ok := errors.AsType[*Error](err); ok && page > 1 && e.Status == http.StatusUnprocessableEntity {
			return out, nil // the page after the last one
		}
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			rr := Record{Name: r.Name, Type: r.Type, Data: r.Data, TTL: time.Duration(r.TTL) * time.Second}
			switch r.Type {
			case "CNAME", "NS":
				rr.Data = hostIn(r.Data, zone)
			case "MX":
				rr.Data = join(r.Priority, hostIn(r.Data, zone))
			}
			out = append(out, entry{rr: rr})
		}
		if len(recs) == 0 { // a page may be shorter than asked for
			return out, nil
		}
	}
}

func (p *godaddy) apply(ctx context.Context, zone string, changes []change) error {
	for _, c := range changes {
		path := "/" + url.PathEscape(zone) + "/records/" + c.typ + "/" + url.PathEscape(c.name)
		if len(c.want) == 0 {
			if err := p.call(ctx, http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			continue
		}
		var set []godaddyRecord
		for _, e := range c.want {
			rr := e.rr
			r := godaddyRecord{Data: rr.Data, TTL: seconds(rr)}
			switch c.typ {
			case "CNAME", "NS":
				r.Data = strings.TrimSuffix(rr.Data, ".")
			case "MX":
				n, host := numbersHost(rr.Data)
				r.Priority, r.Data = &n[0], strings.TrimSuffix(host, ".")
			}
			set = append(set, r)
		}
		if err := p.call(ctx, http.MethodPut, path, set, nil); err != nil {
			return err
		}
	}
	return nil
}
