package dnsprov

import (
	"cmp"
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "dynv6",
		Title: Text{"en": "dynv6"},
		Ways: []Way{{
			Name: "token", Title: Text{"en": "HTTP token", "zh-CN": "HTTP 令牌"}, URL: "https://dynv6.com/keys",
			Params: []Param{{Name: "api_token", Kind: KindText, Secret: true, Label: Text{"en": "HTTP token", "zh-CN": "HTTP 令牌"}}},
			rights: []right{{"HTTP token for this zone", []act{actList, actRead, actWrite}}},
		}},
		Can:  full([]string{"A", "AAAA", "CNAME", "TXT", "MX", "SRV", "CAA"}, dynv6TTL, dynv6TTL),
		open: func(c *client) api { return &dynv6{c} },
	})
}

// dynv6 speaks the dynv6 REST API v2 (single records).
type dynv6 struct{ *client }

const (
	dynv6API = "https://dynv6.com/api/v2/zones"
	// dynv6TTL is that of all records; the API does not know TTLs.
	dynv6TTL = 60
)

type dynv6Record struct {
	Priority *uint16 `json:"priority,omitempty"`
	Weight   *uint16 `json:"weight,omitempty"`
	Port     *uint16 `json:"port,omitempty"`
	Flags    *uint8  `json:"flags,omitempty"`
	Type     string  `json:"type,omitempty"`
	Name     string  `json:"name"`
	Data     string  `json:"data"`
	Expanded string  `json:"expandedData,omitempty"`
	Tag      string  `json:"tag,omitempty"`
	ID       int64   `json:"id,omitempty"`
}

type dynv6Zone struct {
	Name string `json:"name"`
	IPv4 string `json:"ipv4address"`
	IPv6 string `json:"ipv6prefix"`
	ID   int64  `json:"id"`
}

func (p *dynv6) call(ctx context.Context, method, path string, in, out any) error {
	a, err := p.json(ctx, method, dynv6API+path, http.Header{"Authorization": {"Bearer " + p.params["api_token"]}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Error struct {
			Name    string `json:"name"`
			Message string `json:"message"`
			Fields  []struct {
				Name    string `json:"name"`
				Message string `json:"message"`
			} `json:"fields"`
		} `json:"error"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	for _, f := range bad.Error.Fields {
		bad.Error.Message += "; " + f.Name + ": " + f.Message
	}
	return p.failed(a, bad.Error.Name, bad.Error.Message)
}

func (p *dynv6) zones(ctx context.Context) ([]string, error) {
	var all []dynv6Zone
	err := p.call(ctx, http.MethodGet, "", nil, &all)
	out := make([]string, len(all))
	for i := range all {
		out[i] = all[i].Name
	}
	return out, err
}

func (p *dynv6) zone(ctx context.Context, zone string) (*dynv6Zone, string, error) {
	var own dynv6Zone
	if err := p.call(ctx, http.MethodGet, "/by-name/"+url.PathEscape(zone), nil, &own); err != nil {
		return nil, "", zoneMissing(err)
	}
	return &own, "/" + strconv.FormatInt(own.ID, 10) + "/records", nil
}

// mayWrite deletes a record that is not there.
func (p *dynv6) mayWrite(ctx context.Context, zone string) error {
	_, path, err := p.zone(ctx, zone)
	if err != nil {
		return err
	}
	return asked(p.call(ctx, http.MethodDelete, path+"/0", nil, nil))
}

func (p *dynv6) list(ctx context.Context, zone, _ string) ([]entry, error) {
	own, path, err := p.zone(ctx, zone)
	if err != nil {
		return nil, err
	}
	var all []dynv6Record
	if err := p.call(ctx, http.MethodGet, path, nil, &all); err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(all)+2)
	for i := range all {
		r := &all[i]
		data := cmp.Or(r.Expanded, r.Data)
		switch r.Type {
		case "CNAME":
			data = inZone(data, zone)
		case "MX":
			data = join(r.Priority, inZone(data, zone))
		case "SRV":
			data = join(r.Priority, join(r.Weight, join(r.Port, inZone(data, zone))))
		case "CAA":
			var flags uint8
			if r.Flags != nil {
				flags = *r.Flags
			}
			data = joinCAA(flags, r.Tag, data)
		}
		out = append(out, entry{id: strconv.FormatInt(r.ID, 10), rr: Record{Name: r.Name, Type: r.Type, Data: data, TTL: dynv6TTL * time.Second}})
	}
	// The addresses of the zone itself are no records and are set by the
	// user's router.
	for typ, ip := range map[string]string{"A": own.IPv4, "AAAA": own.IPv6} {
		if ip != "" {
			out = append(out, entry{foreign: true, rr: Record{Name: "@", Type: typ, Data: ip, TTL: dynv6TTL * time.Second}})
		}
	}
	return out, nil
}

func (p *dynv6) record(rr Record) *dynv6Record {
	r := &dynv6Record{Name: strings.TrimPrefix(rr.Name, "@"), Data: rr.Data}
	n, host := numbersHost(rr.Data)
	switch rr.Type {
	case "MX":
		r.Priority, r.Data = &n[0], host
	case "SRV":
		r.Priority, r.Weight, r.Port, r.Data = &n[0], &n[1], &n[2], host
	case "CAA":
		flags, tag, value, _ := splitCAA(rr.Data)
		r.Flags, r.Tag, r.Data = &flags, tag, value
	}
	return r
}

func (p *dynv6) apply(ctx context.Context, zone string, changes []change) error {
	_, path, err := p.zone(ctx, zone)
	if err != nil {
		return err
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
