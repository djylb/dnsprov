package dnsprov

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "ionos",
		Title: Text{"en": "IONOS"},
		Ways: tokenWay("https://developer.hosting.ionos.com/keys", []Param{{
			Name: "api_key", Kind: KindText, Secret: true, Pattern: `[^.\s]+\.[^.\s]+`,
			Label: Text{"en": "API key", "zh-CN": "API 密钥"}, Hint: Text{"en": "Public prefix, a dot, and the secret", "zh-CN": "公开前缀 + 点 + 密钥"},
		}}, right{"DNS", []act{actList, actRead, actWrite}}),
		Can: full(commonTypes, 60, math.MaxInt32),
		open: func(c *client) api {
			_, secret, _ := strings.Cut(c.params["api_key"], ".")
			c.conceal(secret)
			return &ionos{c}
		},
	})
}

// ionos speaks the DNS API v1 of IONOS hosting (single records), which is
// not that of the IONOS cloud.
type ionos struct{ *client }

const ionosAPI = "https://api.hosting.ionos.com/dns/v1/zones"

type ionosRecord struct {
	Prio     *uint16 `json:"prio,omitempty"`
	ID       string  `json:"id,omitempty"`
	Name     string  `json:"name,omitempty"`
	Type     string  `json:"type,omitempty"`
	Content  string  `json:"content"`
	TTL      int64   `json:"ttl"`
	Disabled bool    `json:"disabled"`
}

func (p *ionos) call(ctx context.Context, method, path string, in, out any) error {
	a, err := p.json(ctx, method, ionosAPI+path, http.Header{"X-Api-Key": {p.params["api_key"]}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad []struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	if len(bad) == 0 {
		return p.failed(a, "", "")
	}
	return p.failed(a, bad[0].Code, bad[0].Message)
}

type ionosZone struct {
	ID      string        `json:"id"`
	Name    string        `json:"name"`
	Records []ionosRecord `json:"records"`
}

func (p *ionos) zones(ctx context.Context) ([]string, error) {
	var all []ionosZone
	err := p.call(ctx, http.MethodGet, "", nil, &all)
	out := make([]string, len(all))
	for i := range all {
		out[i] = all[i].Name
	}
	return out, err
}

func (p *ionos) zonePath(ctx context.Context, zone string) (string, error) {
	var all []ionosZone
	if err := p.call(ctx, http.MethodGet, "", nil, &all); err != nil {
		return "", err
	}
	for _, z := range all {
		if canonZone(z.Name) == zone {
			return "/" + url.PathEscape(z.ID), nil
		}
	}
	return "", p.noZone(zone)
}

// mayWrite deletes a record that is not there.
func (p *ionos) mayWrite(ctx context.Context, zone string) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	return asked(p.call(ctx, http.MethodDelete, path+"/records/"+nobody, nil, nil))
}

func (p *ionos) list(ctx context.Context, zone, _ string) ([]entry, error) {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return nil, err
	}
	var own ionosZone
	if err := p.call(ctx, http.MethodGet, path, nil, &own); err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(own.Records))
	for _, r := range own.Records {
		if r.Disabled {
			continue
		}
		rr := Record{Name: strings.TrimSuffix(r.Name, ".") + ".", Type: r.Type, Data: r.Content, TTL: time.Duration(r.TTL) * time.Second}
		switch r.Type {
		case "TXT":
			rr.Data = unquote(r.Content)
		case "MX":
			rr.Data = join(r.Prio, r.Content)
		case "SRV":
			if len(strings.Fields(r.Content)) == 3 {
				rr.Data = join(r.Prio, r.Content)
			}
		}
		out = append(out, entry{id: r.ID, rr: rr})
	}
	return out, nil
}

// check: how the API would escape them is not documented.
func (p *ionos) check(rr Record) error { return p.noText(rr, "\"\\") }

func ionosFrom(rr Record) *ionosRecord {
	r := &ionosRecord{Content: rr.Data, TTL: seconds(rr)}
	switch rr.Type {
	case "CNAME", "NS":
		r.Content = strings.TrimSuffix(rr.Data, ".")
	case "MX", "SRV":
		n, _ := numbersHost(rr.Data)
		_, rest, _ := strings.Cut(rr.Data, " ")
		r.Prio, r.Content = &n[0], strings.TrimSuffix(rest, ".")
	}
	return r
}

func (p *ionos) apply(ctx context.Context, zone string, changes []change) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	path += "/records"
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		r := ionosFrom(rr)
		r.Name, r.Type = absName(rr.Name, zone), rr.Type
		return p.call(ctx, http.MethodPost, path, []*ionosRecord{r}, nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodPut, path+"/"+url.PathEscape(e.id), ionosFrom(e.rr), nil)
	}, func(ctx context.Context, e entry) error {
		// Some records go together with others.
		return asked(p.call(ctx, http.MethodDelete, path+"/"+url.PathEscape(e.id), nil, nil))
	})
}
