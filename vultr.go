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
		Name:  "vultr",
		Title: Text{"en": "Vultr"},
		Ways:  tokenWay("https://my.vultr.com/settings/#settingsapi", []Param{{Name: "api_key", Kind: KindText, Secret: true, Label: Text{"en": "API key", "zh-CN": "API 密钥"}}}, right{"Manage DNS", []act{actList, actRead, actWrite}}),
		Can:   full(commonTypes, 60, math.MaxInt32),
		open:  func(c *client) api { return &vultr{c} },
	})
}

// vultr speaks the Vultr API v2 (single records).
type vultr struct{ *client }

const (
	vultrAPI  = "https://api.vultr.com/v2/domains"
	vultrPage = 500
)

type vultrRecord struct {
	Priority *uint16 `json:"priority,omitempty"`
	ID       string  `json:"id,omitempty"`
	Type     string  `json:"type,omitempty"`
	Name     string  `json:"name"`
	Data     string  `json:"data"`
	TTL      int64   `json:"ttl"`
}

type vultrMeta struct {
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

func (p *vultr) call(ctx context.Context, method, path string, in, out any) error {
	a, err := p.json(ctx, method, vultrAPI+path, http.Header{"Authorization": {"Bearer " + p.params["api_key"]}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Error string `json:"error"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	return p.failed(a, "", bad.Error)
}

func (p *vultr) zones(ctx context.Context) ([]string, error) {
	var out []string
	q := url.Values{"per_page": {strconv.Itoa(vultrPage)}}
	for {
		var body struct {
			Domains []struct {
				Name string `json:"domain"`
			} `json:"domains"`
			Meta vultrMeta `json:"meta"`
		}
		if err := p.call(ctx, http.MethodGet, "?"+q.Encode(), nil, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Domains {
			out = append(out, d.Name)
		}
		if body.Meta.Links.Next == "" {
			return out, nil
		}
		q.Set("cursor", body.Meta.Links.Next)
	}
}

// nobody is an id that no record has.
const nobody = "00000000-0000-0000-0000-000000000000"

// mayWrite deletes a record that is not there.
func (p *vultr) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, "/"+url.PathEscape(zone)+"/records/"+nobody, nil, nil))
}

func (p *vultr) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var out []entry
	q := url.Values{"per_page": {strconv.Itoa(vultrPage)}}
	for {
		var body struct {
			Records []vultrRecord `json:"records"`
			Meta    vultrMeta     `json:"meta"`
		}
		if err := p.call(ctx, http.MethodGet, "/"+url.PathEscape(zone)+"/records?"+q.Encode(), nil, &body); err != nil {
			return nil, zoneMissing(err)
		}
		for _, r := range body.Records {
			rr := Record{Name: r.Name, Type: r.Type, Data: r.Data, TTL: time.Duration(r.TTL) * time.Second}
			switch r.Type {
			case "TXT": // in quotes, without any escape
				rr.Data = strings.TrimSuffix(strings.TrimPrefix(r.Data, `"`), `"`)
			case "MX", "SRV":
				rr.Data = join(r.Priority, r.Data)
			}
			out = append(out, entry{id: r.ID, rr: rr})
		}
		if body.Meta.Links.Next == "" {
			return out, nil
		}
		q.Set("cursor", body.Meta.Links.Next)
	}
}

func (p *vultr) record(rr Record) vultrRecord {
	r := vultrRecord{Name: strings.TrimPrefix(rr.Name, "@"), Data: rr.Data, TTL: seconds(rr)}
	switch rr.Type {
	case "CNAME", "NS":
		r.Data = strings.TrimSuffix(rr.Data, ".")
	case "TXT":
		r.Data = `"` + rr.Data + `"`
	case "MX", "SRV":
		n, _ := numbersHost(rr.Data)
		_, rest, _ := strings.Cut(rr.Data, " ")
		r.Priority = &n[0]
		if r.Data = strings.TrimSuffix(rest, "."); r.Data == "" || strings.HasSuffix(r.Data, " ") {
			r.Data = rest // no host at all
		}
	}
	return r
}

func (p *vultr) check(rr Record) error { return p.noText(rr, "\"") }

func (p *vultr) apply(ctx context.Context, zone string, changes []change) error {
	path := "/" + url.PathEscape(zone) + "/records"
	for i := range changes {
		changes[i].oneTTL()
	}
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		r := p.record(rr)
		r.Type = rr.Type
		return p.call(ctx, http.MethodPost, path, r, nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodPatch, path+"/"+e.id, p.record(e.rr), nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodDelete, path+"/"+e.id, nil, nil)
	})
}

// oneTTL is for APIs that refuse records of one set with different TTLs, also
// for a moment: when the TTL changes, one record stays and gets it, after the
// others went and before they come again.
func (c *change) oneTTL() {
	if len(c.have) < 2 || len(c.want) == 0 || seconds(c.have[0].rr) == seconds(c.want[0].rr) {
		return
	}
	c.first, c.remove = c.have[1:], nil
	keep := c.have[0]
	keep.rr = c.want[0].rr
	c.update, c.create = []entry{keep}, nil
	for _, e := range c.want[1:] {
		c.create = append(c.create, e.rr)
	}
}
