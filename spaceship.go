package dnsprov

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "spaceship",
		Title: Text{"en": "Spaceship"},
		Ways: keyWay("https://www.spaceship.com/application/api-manager/", []Param{
			{Name: "api_key", Kind: KindText, Label: Text{"en": "API key", "zh-CN": "API 密钥"}},
			{Name: "api_secret", Kind: KindText, Secret: true, Label: Text{"en": "API secret"}},
		}, right{"domains:read", []act{actList}}, right{"dnsrecords:read", []act{actRead}}, right{"dnsrecords:write", []act{actWrite}}),
		Can:  full(allTypes, 60, 3600),
		open: func(c *client) api { return &spaceship{c} },
	})
}

// spaceship speaks the Spaceship API v1. Records have no ids: a record is
// added or gets another TTL by its value and is deleted by it.
type spaceship struct{ *client }

const (
	spaceshipAPI     = "https://spaceship.dev/api/v1"
	spaceshipDomains = 100
	spaceshipRecords = 500
)

type spaceshipRecord struct {
	Preference  *uint16 `json:"preference,omitempty"`
	Priority    *uint16 `json:"priority,omitempty"`
	Weight      *uint16 `json:"weight,omitempty"`
	SvcPriority *uint16 `json:"svcPriority,omitempty"`
	Flag        *uint8  `json:"flag,omitempty"`
	// Port is a number in SRV records and a text like _8443 in others.
	Port      any     `json:"port,omitempty"`
	SvcParams *string `json:"svcParams,omitempty"`
	Group     *struct {
		Type string `json:"type"`
	} `json:"group,omitempty"`
	Type       string `json:"type"`
	Name       string `json:"name"`
	Address    string `json:"address,omitempty"`
	CNAME      string `json:"cname,omitempty"`
	Exchange   string `json:"exchange,omitempty"`
	NameServer string `json:"nameserver,omitempty"`
	Value      string `json:"value,omitempty"`
	Tag        string `json:"tag,omitempty"`
	Service    string `json:"service,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	Scheme     string `json:"scheme,omitempty"`
	Target     string `json:"target,omitempty"`
	TargetName string `json:"targetName,omitempty"`
	TTL        int64  `json:"ttl,omitempty"`
}

func (p *spaceship) call(ctx context.Context, method, path string, in, out any) error {
	h := http.Header{"X-Api-Key": {p.params["api_key"]}, "X-Api-Secret": {p.params["api_secret"]}}
	a, err := p.json(ctx, method, spaceshipAPI+path, h, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Detail string `json:"detail"`
		Data   []struct {
			Field   string `json:"field"`
			Details string `json:"details"`
		} `json:"data"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	for _, d := range bad.Data {
		bad.Detail += "; " + d.Field + ": " + d.Details
	}
	return p.failed(a, a.header.Get("Spaceship-Error-Code"), bad.Detail)
}

func (p *spaceship) zones(ctx context.Context) ([]string, error) {
	var out []string
	for {
		var body struct {
			Items []struct {
				Name string `json:"name"`
			} `json:"items"`
			Total int `json:"total"`
		}
		if err := p.call(ctx, http.MethodGet, "/domains?take="+strconv.Itoa(spaceshipDomains)+"&skip="+strconv.Itoa(len(out)), nil, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Items {
			out = append(out, d.Name)
		}
		if len(out) >= body.Total || len(body.Items) == 0 {
			return out, nil
		}
	}
}

// mayWrite deletes a record that is not there.
func (p *spaceship) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, spaceshipPath(zone), []spaceshipRecord{{Type: "TXT", Name: "_dnsprov", Value: "none"}}, nil))
}

func spaceshipPath(zone string) string { return "/dns/records/" + url.PathEscape(zone) }

func (p *spaceship) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var out []entry
	for {
		var body struct {
			Items []spaceshipRecord `json:"items"`
			Total int               `json:"total"`
		}
		if err := p.call(ctx, http.MethodGet, spaceshipPath(zone)+"?take="+strconv.Itoa(spaceshipRecords)+"&skip="+strconv.Itoa(len(out)), nil, &body); err != nil {
			return nil, zoneMissing(err)
		}
		for i := range body.Items {
			r := &body.Items[i]
			rr := Record{Type: r.Type, TTL: time.Duration(r.TTL) * time.Second}
			rr.Name, rr.Data = r.read()
			old := *r
			old.Group = nil
			if r.Group != nil && r.Group.Type != "custom" {
				rr.ReadOnly, rr.ManagedBy = true, r.Group.Type
			}
			out = append(out, entry{rr: rr, raw: old})
		}
		if len(out) >= body.Total || len(body.Items) == 0 {
			return out, nil
		}
	}
}

// read is the name and the value; the names of services are in parts.
func (r *spaceshipRecord) read() (name, data string) {
	port := ""
	switch v := r.Port.(type) {
	case float64:
		port = strconv.Itoa(int(v))
	case string:
		port = v
	}
	var before []string
	switch r.Type {
	case "A", "AAAA":
		data = r.Address
	case "CNAME":
		data = r.CNAME
	case "NS":
		data = r.NameServer
	case "MX":
		data = join(r.Preference, r.Exchange)
	case "CAA":
		var flags uint8
		if r.Flag != nil {
			flags = *r.Flag
		}
		data = joinCAA(flags, r.Tag, r.Value)
	case "SRV":
		before = []string{r.Service, r.Protocol}
		data = join(r.Priority, join(r.Weight, strings.TrimPrefix(port, "_")+" "+r.Target))
	case "HTTPS", "SVCB":
		if port != "" {
			before = []string{port, r.Scheme}
		}
		data = join(r.SvcPriority, r.TargetName)
		if r.SvcParams != nil {
			data += " " + *r.SvcParams
		}
	default:
		data = r.Value
	}
	if r.Name != "@" && r.Name != "" {
		before = append(before, r.Name)
	}
	return strings.Join(before, "."), data
}

// serviceName takes _service._protocol from the front of a name.
func serviceName(name string) (service, protocol, below string, ok bool) {
	service, rest, _ := strings.Cut(name, ".")
	protocol, below, _ = strings.Cut(rest, ".")
	if below == "" {
		below = "@"
	}
	return service, protocol, below, strings.HasPrefix(service, "_") && strings.HasPrefix(protocol, "_")
}

func (p *spaceship) check(rr Record) error {
	if _, _, _, ok := serviceName(rr.Name); rr.Type == "SRV" && !ok {
		return p.refuse("%q is no name of a service", rr.Name)
	}
	return nil
}

func spaceshipFrom(rr Record) spaceshipRecord {
	r := spaceshipRecord{Type: rr.Type, Name: rr.Name, TTL: seconds(rr)}
	first, second, below, service := serviceName(rr.Name)
	host := strings.TrimSuffix(rr.Data, ".")
	switch rr.Type {
	case "A", "AAAA":
		r.Address = rr.Data
	case "CNAME":
		r.CNAME = host
	case "NS":
		r.NameServer = host
	case "TXT":
		r.Value = rr.Data
	case "MX":
		n, to := numbersHost(rr.Data)
		r.Preference, r.Exchange = &n[0], strings.TrimSuffix(to, ".")
	case "CAA":
		flags, tag, value, _ := splitCAA(rr.Data)
		r.Flag, r.Tag, r.Value = &flags, tag, value
	case "SRV":
		n, to := numbersHost(rr.Data)
		r.Service, r.Protocol, r.Name = first, second, below
		r.Priority, r.Weight, r.Port, r.Target = &n[0], &n[1], n[2], strings.TrimSuffix(to, ".")
	case "HTTPS", "SVCB":
		if service {
			r.Port, r.Scheme, r.Name = first, second, below
		}
		prio, target, params, _ := splitBinding(rr.Data)
		n, _ := numbersHost(prio)
		r.SvcPriority, r.TargetName, r.SvcParams = &n[0], target, &params
		if target != "." {
			r.TargetName = strings.TrimSuffix(target, ".")
		}
	}
	return r
}

func (p *spaceship) apply(ctx context.Context, zone string, changes []change) error {
	for i := range changes {
		c := &changes[i]
		var add, gone []spaceshipRecord
		put := c.create
		for _, e := range c.update {
			put = append(put, e.rr)
			old, _ := e.raw.(spaceshipRecord)
			if !slices.ContainsFunc(c.have, func(o entry) bool { return o.rr.Data == e.rr.Data }) {
				gone = append(gone, old)
			}
		}
		for _, rr := range put {
			add = append(add, spaceshipFrom(rr))
		}
		for _, e := range c.remove {
			old, _ := e.raw.(spaceshipRecord)
			gone = append(gone, old)
		}
		steps := []func() error{func() error { return p.put(ctx, zone, add) }, func() error { return p.remove(ctx, zone, gone) }}
		if c.typ == "CNAME" { // there can be only one
			slices.Reverse(steps)
		}
		for _, step := range steps {
			if err := step(); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *spaceship) put(ctx context.Context, zone string, all []spaceshipRecord) error {
	for part := range slices.Chunk(all, spaceshipRecords) {
		if err := p.call(ctx, http.MethodPut, spaceshipPath(zone), map[string]any{"items": part}, nil); err != nil {
			return err
		}
	}
	return nil
}

func (p *spaceship) remove(ctx context.Context, zone string, all []spaceshipRecord) error {
	for part := range slices.Chunk(all, spaceshipRecords) {
		if err := asked(p.call(ctx, http.MethodDelete, spaceshipPath(zone), part, nil)); err != nil {
			return err
		}
	}
	return nil
}
