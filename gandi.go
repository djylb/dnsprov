package dnsprov

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

func init() {
	register(Method{
		Name:  "gandi",
		Title: Text{"en": "Gandi"},
		Ways: []Way{{
			Name: "token", Title: Text{"en": "Personal access token"}, URL: "https://admin.gandi.net/organizations/account/pat",
			Params: []Param{{Name: "api_token", Kind: KindText, Secret: true, Label: Text{"en": "Personal access token"}}},
			rights: []right{
				{"See and renew domain names", []act{actList, actRead}},
				{"Manage domain name technical configurations", []act{actWrite}},
			},
		}},
		Can:  full(allTypes, 300, 2592000),
		open: func(c *client) api { return &gandi{c} },
	})
}

// gandi speaks Gandi's LiveDNS API v5 (whole record sets).
type gandi struct{ *client }

const (
	gandiAPI  = "https://api.gandi.net/v5/livedns/domains"
	gandiPage = 100
)

type gandiSet struct {
	Name   string   `json:"rrset_name,omitempty"`
	Type   string   `json:"rrset_type,omitempty"`
	Values []string `json:"rrset_values"`
	TTL    int64    `json:"rrset_ttl"`
}

func (p *gandi) call(ctx context.Context, method, path string, in, out any) error {
	a, err := p.json(ctx, method, gandiAPI+path, http.Header{"Authorization": {"Bearer " + p.params["api_token"]}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Cause   string `json:"cause"`
		Message string `json:"message"`
		Object  string `json:"object"`
		Errors  []struct {
			Description string `json:"description"`
		} `json:"errors"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	for _, e := range bad.Errors {
		bad.Message += "; " + e.Description
	}
	return p.failed(a, bad.Cause, bad.Message)
}

func (p *gandi) zones(ctx context.Context) ([]string, error) {
	var out []string
	for page := 1; ; page++ {
		var body []struct {
			Name string `json:"fqdn"`
		}
		if err := p.call(ctx, http.MethodGet, "?per_page="+strconv.Itoa(gandiPage)+"&page="+strconv.Itoa(page), nil, &body); err != nil {
			return nil, err
		}
		for _, z := range body {
			out = append(out, z.Name)
		}
		if len(body) == 0 { // a page may be shorter than asked for
			return out, nil
		}
	}
}

// mayWrite sets an address that is none. The refusal does not prove the
// right: which of the two is looked at first is not documented.
func (p *gandi) mayWrite(ctx context.Context, zone string) error {
	return p.call(ctx, http.MethodPut, "/"+url.PathEscape(zone)+"/records/_dnsprov/A", gandiSet{Values: []string{"none"}, TTL: 300}, nil)
}

// list reads the zone: for a name without records the API says the same as
// for a missing zone.
func (p *gandi) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var out []entry
	for page := 1; ; page++ {
		var body []*gandiSet
		if err := p.call(ctx, http.MethodGet, "/"+url.PathEscape(zone)+"/records?per_page="+strconv.Itoa(gandiPage)+"&page="+strconv.Itoa(page), nil, &body); err != nil {
			return nil, zoneMissing(err)
		}
		for _, s := range body {
			for _, v := range s.Values {
				rr := Record{Name: s.Name, Type: s.Type, Data: v, TTL: time.Duration(s.TTL) * time.Second}
				switch s.Type {
				case "TXT":
					rr.Data = unquote(v)
				case "CNAME", "NS", "MX", "SRV":
					rr.Data = inZone(v, zone)
				}
				out = append(out, entry{rr: rr, raw: s.Name})
			}
		}
		if len(body) == 0 { // a page may be shorter than asked for
			return out, nil
		}
	}
}

func (p *gandi) apply(ctx context.Context, zone string, changes []change) error {
	for _, c := range changes {
		name := c.name
		if len(c.have) > 0 { // names are found only in the case they were given in
			name, _ = c.have[0].raw.(string)
		}
		path := "/" + url.PathEscape(zone) + "/records/" + url.PathEscape(name) + "/" + c.typ
		if len(c.want) == 0 {
			if err := p.call(ctx, http.MethodDelete, path, nil, nil); err != nil {
				return err
			}
			continue
		}
		set := gandiSet{TTL: seconds(c.want[0].rr)}
		for _, e := range c.want {
			v := e.rr.Data
			if c.typ == "TXT" {
				v = quote(v)
			}
			set.Values = append(set.Values, v)
		}
		if err := p.call(ctx, http.MethodPut, path, set, nil); err != nil {
			return err
		}
	}
	return nil
}
