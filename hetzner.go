package dnsprov

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

func init() {
	register(Method{
		Name:  "hetzner",
		Title: Text{"en": "Hetzner"},
		Ways: tokenWay("https://console.hetzner.com/projects", []Param{apiToken},
			right{"Read", []act{actList, actRead}}, right{"Read & Write", []act{actWrite}}),
		Can:  full(allTypes, 60, math.MaxInt32),
		open: func(c *client) api { return &hetzner{c} },
	})
}

// hetzner speaks the DNS part of the Hetzner Cloud API v1 (whole record
// sets).
type hetzner struct{ *client }

const (
	hetznerAPI  = "https://api.hetzner.cloud/v1"
	hetznerPage = 50 // the most there is
)

type hetznerSet struct {
	Protection struct {
		Change bool `json:"change"`
	} `json:"protection,omitzero"`
	TTL     *int64         `json:"ttl"`
	Name    string         `json:"name"`
	Type    string         `json:"type"`
	Records []hetznerValue `json:"records"`
}

type hetznerValue struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

type hetznerZone struct {
	Name string `json:"name"`
	TTL  int64  `json:"ttl"`
}

type hetznerMeta struct {
	Pagination struct {
		Next *int `json:"next_page"`
	} `json:"pagination"`
}

func (p *hetzner) call(ctx context.Context, method, path string, in, out any) error {
	a, err := p.json(ctx, method, hetznerAPI+path, http.Header{"Authorization": {"Bearer " + p.params["api_token"]}}, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	var bad struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	e := p.failed(a, bad.Error.Code, bad.Error.Message)
	if a.status == http.StatusConflict || a.status == http.StatusLocked && e.Code != "protected" {
		e.Kind = KindUnavailable // another change is not finished
	}
	return e
}

type hetznerAction struct {
	Status string `json:"status"`
	Error  struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	ID int64 `json:"id"`
}

// change makes a change and waits for its end: the answer only says that it
// has begun.
func (p *hetzner) change(ctx context.Context, method, path string, in any) error {
	for polls := 0; ; polls++ {
		var body struct {
			Action hetznerAction `json:"action"`
		}
		if err := p.call(ctx, method, path, in, &body); err != nil {
			return err
		}
		switch body.Action.Status {
		case "running":
		case "error":
			return p.fail(&Error{Kind: KindUnavailable, Code: body.Action.Error.Code, Message: body.Action.Error.Message})
		default:
			return nil
		}
		if polls > 0 {
			if err := p.pause(ctx, time.Second); err != nil {
				return err
			}
		}
		method, path, in = http.MethodGet, "/actions/"+strconv.FormatInt(body.Action.ID, 10), nil
	}
}

func (p *hetzner) zones(ctx context.Context) ([]string, error) {
	var out []string
	for page := 1; ; page++ {
		var body struct {
			Zones []hetznerZone `json:"zones"`
			Meta  hetznerMeta   `json:"meta"`
		}
		if err := p.call(ctx, http.MethodGet, "/zones?per_page="+strconv.Itoa(hetznerPage)+"&page="+strconv.Itoa(page), nil, &body); err != nil {
			return nil, err
		}
		for _, z := range body.Zones {
			out = append(out, z.Name)
		}
		if body.Meta.Pagination.Next == nil {
			return out, nil
		}
	}
}

// mayWrite deletes a record set of a type and name that no set has.
func (p *hetzner) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, "/zones/"+url.PathEscape(zone)+"/rrsets/_dnsprov/SOA", nil, nil))
}

func (p *hetzner) list(ctx context.Context, zone, name string) ([]entry, error) {
	var own struct {
		Zone hetznerZone `json:"zone"`
	}
	path := "/zones/" + url.PathEscape(zone)
	if err := p.call(ctx, http.MethodGet, path, nil, &own); err != nil {
		return nil, zoneMissing(err)
	}
	q := url.Values{"per_page": {strconv.Itoa(hetznerPage)}}
	if name != "" {
		q.Set("name", name)
	}
	var out []entry
	for page := 1; ; page++ {
		q.Set("page", strconv.Itoa(page))
		var body struct {
			Sets []*hetznerSet `json:"rrsets"`
			Meta hetznerMeta   `json:"meta"`
		}
		if err := p.call(ctx, http.MethodGet, path+"/rrsets?"+q.Encode(), nil, &body); err != nil {
			return nil, err
		}
		for _, s := range body.Sets {
			ttl := own.Zone.TTL // of sets without their own
			if s.TTL != nil {
				ttl = *s.TTL
			}
			for _, v := range s.Records {
				rr := Record{ReadOnly: s.Protection.Change, Name: s.Name, Type: s.Type, Data: v.Value, TTL: time.Duration(ttl) * time.Second}
				switch s.Type {
				case "TXT":
					rr.Data = unquote(v.Value)
				case "CNAME", "NS", "MX", "SRV":
					rr.Data = inZone(v.Value, zone)
				}
				out = append(out, entry{rr: rr, raw: v.Comment})
			}
		}
		if body.Meta.Pagination.Next == nil {
			return out, nil
		}
	}
}

func (p *hetzner) apply(ctx context.Context, zone string, changes []change) error {
	for _, c := range changes {
		if err := p.set(ctx, "/zones/"+url.PathEscape(zone)+"/rrsets", &c); err != nil {
			return err
		}
	}
	return nil
}

func (p *hetzner) set(ctx context.Context, path string, c *change) error {
	one := path + "/" + url.PathEscape(c.name) + "/" + c.typ
	if len(c.want) == 0 {
		return p.change(ctx, http.MethodDelete, one, nil)
	}
	set := hetznerSet{Name: c.name, Type: c.typ}
	for _, e := range c.want {
		v := hetznerValue{Value: e.rr.Data}
		if c.typ == "TXT" {
			v.Value = quote(v.Value)
		}
		v.Comment, _ = e.raw.(string)
		set.Records = append(set.Records, v)
	}
	ttl := seconds(c.want[0].rr)
	if len(c.have) == 0 {
		set.TTL = &ttl
		return p.change(ctx, http.MethodPost, path, set)
	}
	if !c.sameValues() {
		if err := p.change(ctx, http.MethodPost, one+"/actions/set_records", map[string]any{"records": set.Records}); err != nil {
			return err
		}
	}
	if seconds(c.have[0].rr) == ttl {
		return nil
	}
	return p.change(ctx, http.MethodPost, one+"/actions/change_ttl", map[string]any{"ttl": ttl})
}
