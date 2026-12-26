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
		Name:  "linode",
		Title: Text{"en": "Linode (Akamai)"},
		Ways: []Way{{
			Name: "token", Title: Text{"en": "Personal access token"}, URL: "https://cloud.linode.com/profile/tokens",
			Params: []Param{{Name: "api_token", Kind: KindText, Secret: true, Label: Text{"en": "Personal access token"}}},
			rights: []right{{"Domains: Read Only", []act{actList, actRead}}, {"Domains: Read/Write", []act{actWrite}}},
		}},
		Can:  full(commonTypes, 300, 2419200),
		ttls: []int64{300, 3600, 7200, 14400, 28800, 57600, 86400, 172800, 345600, 604800, 1209600, 2419200},
		open: func(c *client) api { return &linode{c} },
	})
}

// linode speaks the Linode API v4 (single records).
type linode struct{ *client }

const (
	linodeAPI  = "https://api.linode.com/v4/domains"
	linodePage = 500
	// linodeTTL is that of zones without their own.
	linodeTTL = 86400
)

type linodeRecord struct {
	Priority *uint16 `json:"priority,omitempty"`
	Weight   *uint16 `json:"weight,omitempty"`
	Port     *uint16 `json:"port,omitempty"`
	Type     string  `json:"type,omitempty"`
	Name     string  `json:"name"`
	Target   string  `json:"target"`
	Service  string  `json:"service,omitempty"`
	Protocol string  `json:"protocol,omitempty"`
	Tag      string  `json:"tag,omitempty"`
	ID       int64   `json:"id,omitempty"`
	TTL      int64   `json:"ttl_sec"`
}

type linodeZone struct {
	Name string `json:"domain"`
	ID   int64  `json:"id"`
	TTL  int64  `json:"ttl_sec"`
}

func (p *linode) call(ctx context.Context, method, path, filter string, in, out any) error {
	h := http.Header{"Authorization": {"Bearer " + p.params["api_token"]}}
	if filter != "" {
		h.Set("X-Filter", filter)
	}
	a, err := p.json(ctx, method, linodeAPI+path, h, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Errors []struct {
			Field  string `json:"field"`
			Reason string `json:"reason"`
		} `json:"errors"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	var why []string
	for _, e := range bad.Errors {
		why = append(why, strings.TrimPrefix(e.Field+": "+e.Reason, ": "))
	}
	e := p.failed(a, "", strings.Join(why, "; "))
	if strings.Contains(e.Message, "not authorized to use this endpoint") {
		e.Kind = KindPermission // with status 401
	}
	return e
}

// linodeAll reads every page of path.
func linodeAll[T any](ctx context.Context, p *linode, path, filter string) ([]T, error) {
	var out []T
	for page := 1; ; page++ {
		var body struct {
			Data  []T `json:"data"`
			Pages int `json:"pages"`
		}
		if err := p.call(ctx, http.MethodGet, path+"?page_size="+strconv.Itoa(linodePage)+"&page="+strconv.Itoa(page), filter, nil, &body); err != nil {
			return nil, err
		}
		out = append(out, body.Data...)
		if page >= body.Pages {
			return out, nil
		}
	}
}

func (p *linode) zones(ctx context.Context) ([]string, error) {
	all, err := linodeAll[linodeZone](ctx, p, "", "")
	out := make([]string, len(all))
	for i := range all {
		out[i] = all[i].Name
	}
	return out, err
}

func (p *linode) zone(ctx context.Context, zone string) (path string, ttl int64, err error) {
	filter, err := p.encode(map[string]string{"domain": zone})
	if err != nil {
		return "", 0, err
	}
	all, err := linodeAll[linodeZone](ctx, p, "", string(filter))
	if err != nil {
		return "", 0, err
	}
	for _, z := range all {
		if canonZone(z.Name) == zone {
			return "/" + strconv.FormatInt(z.ID, 10) + "/records", cmp.Or(z.TTL, linodeTTL), nil
		}
	}
	return "", 0, p.noZone(zone)
}

// mayWrite deletes a record whose number is nobody's in the zone.
func (p *linode) mayWrite(ctx context.Context, zone string) error {
	path, _, err := p.zone(ctx, zone)
	if err != nil {
		return err
	}
	return asked(p.call(ctx, http.MethodDelete, path+"/1", "", nil, nil))
}

func (p *linode) list(ctx context.Context, zone, _ string) ([]entry, error) {
	path, ttl, err := p.zone(ctx, zone)
	if err != nil {
		return nil, err
	}
	all, err := linodeAll[linodeRecord](ctx, p, path, "")
	if err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(all))
	for i := range all {
		r := &all[i]
		rr := Record{Name: r.Name, Type: r.Type, Data: r.Target, TTL: time.Duration(cmp.Or(r.TTL, ttl)) * time.Second}
		switch r.Type {
		case "MX":
			rr.Data = join(r.Priority, r.Target)
		case "SRV":
			rr.Data = join(r.Priority, join(r.Weight, join(r.Port, r.Target)))
		case "CAA": // the API has no flags
			rr.Data = joinCAA(0, r.Tag, r.Target)
		}
		out = append(out, entry{id: strconv.FormatInt(r.ID, 10), rr: rr})
	}
	return out, nil
}

// check: the API makes the name of a service from its parts, without a place
// for a subdomain, and has no flags for CAA.
func (p *linode) check(rr Record) error {
	service, protocol, _ := strings.Cut(rr.Name, ".")
	if rr.Type == "SRV" && (!strings.HasPrefix(service, "_") || !strings.HasPrefix(protocol, "_") || strings.Contains(protocol, ".")) {
		return p.refuse("a SRV record cannot have the name %q here", rr.Name)
	}
	if flags, _, _, _ := splitCAA(rr.Data); rr.Type == "CAA" && flags != 0 {
		return p.refuse("CAA records cannot have flags here")
	}
	return nil
}

func linodeFrom(rr Record) *linodeRecord {
	r := &linodeRecord{Name: strings.TrimPrefix(rr.Name, "@"), Target: rr.Data, TTL: seconds(rr)}
	switch rr.Type {
	case "CNAME", "NS":
		r.Target = strings.TrimSuffix(rr.Data, ".")
	case "MX":
		n, host := numbersHost(rr.Data)
		r.Priority, r.Target = &n[0], strings.TrimSuffix(host, ".")
	case "SRV": // the name is made of its parts, without their underscores
		n, host := numbersHost(rr.Data)
		r.Priority, r.Weight, r.Port, r.Target = &n[0], &n[1], &n[2], host
		service, protocol, _ := strings.Cut(rr.Name, ".")
		r.Name, r.Service, r.Protocol = "", strings.TrimPrefix(service, "_"), strings.TrimPrefix(protocol, "_")
	case "CAA":
		_, r.Tag, r.Target, _ = splitCAA(rr.Data)
	}
	return r
}

func (p *linode) apply(ctx context.Context, zone string, changes []change) error {
	path, _, err := p.zone(ctx, zone)
	if err != nil {
		return err
	}
	update := func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodPut, path+"/"+url.PathEscape(e.id), "", linodeFrom(e.rr), nil)
	}
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		r := linodeFrom(rr)
		r.Type = rr.Type
		var made linodeRecord
		if err := p.call(ctx, http.MethodPost, path, "", r, &made); err != nil || made.TTL == r.TTL {
			return err
		}
		// The TTL is not always taken over by the first call.
		return update(ctx, entry{id: strconv.FormatInt(made.ID, 10), rr: rr})
	}, update, func(ctx context.Context, e entry) error {
		return asked(p.call(ctx, http.MethodDelete, path+"/"+url.PathEscape(e.id), "", nil, nil))
	})
}
