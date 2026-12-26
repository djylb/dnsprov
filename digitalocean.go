package dnsprov

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "digitalocean",
		Title: Text{"en": "DigitalOcean"},
		Ways: tokenWay("https://cloud.digitalocean.com/account/api/tokens", []Param{apiToken},
			right{"domain:read", []act{actList, actRead}}, right{"domain:create", []act{actWrite}},
			right{"domain:update", []act{actWrite}}, right{"domain:delete", []act{actWrite}}),
		Can:  full(commonTypes, 30, math.MaxInt32),
		open: func(c *client) api { return &digitalocean{c} },
	})
}

// digitalocean speaks the DigitalOcean API v2 (single records). A CAA value
// has to be sent with a final dot and is returned without one.
type digitalocean struct{ *client }

const (
	digitaloceanAPI  = "https://api.digitalocean.com/v2/domains"
	digitaloceanPage = 200
)

type digitaloceanRecord struct {
	Priority *uint16 `json:"priority,omitempty"`
	Port     *uint16 `json:"port,omitempty"`
	Weight   *uint16 `json:"weight,omitempty"`
	Flags    *uint8  `json:"flags,omitempty"`
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Data     string  `json:"data"`
	Tag      string  `json:"tag,omitempty"`
	ID       int64   `json:"id,omitempty"`
	TTL      int64   `json:"ttl"`
}

func (p *digitalocean) call(ctx context.Context, method, path string, in, out any) error {
	a, err := p.json(ctx, method, digitaloceanAPI+path, http.Header{"Authorization": {"Bearer " + p.params["api_token"]}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		ID      string `json:"id"`
		Message string `json:"message"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	return p.failed(a, bad.ID, bad.Message)
}

func (p *digitalocean) zones(ctx context.Context) ([]string, error) {
	var out []string
	for page := 1; ; page++ {
		var body struct {
			Domains []struct {
				Name string `json:"name"`
			} `json:"domains"`
			Meta struct {
				Total int `json:"total"`
			} `json:"meta"`
		}
		if err := p.call(ctx, http.MethodGet, "?per_page="+strconv.Itoa(digitaloceanPage)+"&page="+strconv.Itoa(page), nil, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Domains {
			out = append(out, d.Name)
		}
		if len(out) >= body.Meta.Total || len(body.Domains) == 0 {
			return out, nil
		}
	}
}

// mayWrite deletes a record whose number is nobody's in the zone.
func (p *digitalocean) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, "/"+url.PathEscape(zone)+"/records/1", nil, nil))
}

func (p *digitalocean) list(ctx context.Context, zone, name string) ([]entry, error) {
	q := url.Values{"per_page": {strconv.Itoa(digitaloceanPage)}}
	if name != "" {
		q.Set("name", absName(name, zone))
	}
	var out []entry
	for page := 1; ; page++ {
		q.Set("page", strconv.Itoa(page))
		var body struct {
			Records []digitaloceanRecord `json:"domain_records"`
			Meta    struct {
				Total int `json:"total"`
			} `json:"meta"`
		}
		if err := p.call(ctx, http.MethodGet, "/"+url.PathEscape(zone)+"/records?"+q.Encode(), nil, &body); err != nil {
			return nil, zoneMissing(err)
		}
		for i := range body.Records {
			r := &body.Records[i]
			rr := Record{Name: r.Name, Type: r.Type, Data: r.Data, TTL: time.Duration(r.TTL) * time.Second}
			switch r.Type {
			case "CNAME", "NS":
				rr.Data = hostIn(r.Data, zone)
			case "MX":
				rr.Data = join(r.Priority, hostIn(r.Data, zone))
			case "SRV":
				rr.Data = join(r.Priority, join(r.Weight, join(r.Port, hostIn(r.Data, zone))))
			case "CAA":
				var flags uint8
				if r.Flags != nil {
					flags = *r.Flags
				}
				rr.Data = joinCAA(flags, r.Tag, strings.TrimSuffix(r.Data, "."))
			}
			out = append(out, entry{id: strconv.FormatInt(r.ID, 10), rr: rr})
		}
		if len(out) >= body.Meta.Total || len(body.Records) == 0 {
			return out, nil
		}
	}
}

func (p *digitalocean) record(rr Record) digitaloceanRecord {
	r := digitaloceanRecord{Type: rr.Type, Name: rr.Name, Data: rr.Data, TTL: seconds(rr)}
	switch rr.Type {
	case "MX":
		n, host := numbersHost(rr.Data)
		r.Priority, r.Data = &n[0], host
	case "SRV":
		n, host := numbersHost(rr.Data)
		r.Priority, r.Weight, r.Port, r.Data = &n[0], &n[1], &n[2], host
	case "CAA":
		flags, tag, value, _ := splitCAA(rr.Data)
		r.Flags, r.Tag, r.Data = &flags, tag, value+"."
	}
	return r
}

// check: how the API takes backslashes is not documented.
func (p *digitalocean) check(rr Record) error { return p.noText(rr, "\\") }

func (p *digitalocean) apply(ctx context.Context, zone string, changes []change) error {
	path := "/" + url.PathEscape(zone) + "/records"
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		return p.call(ctx, http.MethodPost, path, p.record(rr), nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodPut, path+"/"+e.id, p.record(e.rr), nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodDelete, path+"/"+e.id, nil, nil)
	})
}
