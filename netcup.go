package dnsprov

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "netcup",
		Title: Text{"en": "netcup CloudDNS"},
		Ways:  tokenWay("https://www.customercontrolpanel.de/", []Param{{Name: "api_key", Kind: KindText, Secret: true, Label: Text{"en": "API key", "zh-CN": "API 密钥"}, Hint: Text{"en": "Master Data → API", "zh-CN": "Master Data → API"}}}, right{"API key", []act{actList, actRead, actWrite}}),
		Can:   full(commonTypes, 60, math.MaxInt32),
		open:  func(c *client) api { return &netcup{c} },
	})
}

// netcup speaks the netcup API v1 for zones in CloudDNS. The records of a
// zone are a revision; a change set makes a new one from the active one,
// completely or not at all.
type netcup struct{ *client }

const (
	netcupAPI  = "https://api.netcup.com/v1/domain"
	netcupPage = 50
)

type netcupRecord struct {
	TTL       *int64 `json:"ttl"`
	Name      string `json:"name"`
	Type      string `json:"type"`
	Data      string `json:"rdata"`
	Immutable bool   `json:"immutable,omitempty"`
}

type netcupChange struct {
	Create []netcupRecord `json:"create,omitempty"`
	Delete []netcupRecord `json:"delete,omitempty"`
	Commit bool           `json:"autoCommit"`
	Strict bool           `json:"strict"`
}

type netcupAnswer[T any] struct {
	Errors []struct {
		Code    word   `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
	Meta struct {
		Pagination struct {
			Last int `json:"lastPage"`
		} `json:"pagination"`
	} `json:"meta"`
	Result  T    `json:"result"`
	Success bool `json:"success"`
}

func netcupCall[T any](ctx context.Context, p *netcup, method, path string, in any) (out netcupAnswer[T], err error) {
	a, err := p.json(ctx, method, netcupAPI+path, http.Header{"Authorization": {"Bearer " + p.params["api_key"]}}, in, nil)
	if err != nil {
		return out, err
	}
	if a.status == http.StatusNoContent {
		return out, nil
	}
	if a.status < 300 {
		if err = p.decode(a, &out); err != nil || out.Success {
			return out, err
		}
	}
	var bad netcupAnswer[any]
	if err = p.decode(a, &bad); err != nil {
		return out, err
	}
	if len(bad.Errors) == 0 {
		return out, p.failed(a, "", "")
	}
	return out, p.failed(a, string(bad.Errors[0].Code), bad.Errors[0].Message)
}

// netcupAll reads every page of path.
func netcupAll[T any](ctx context.Context, p *netcup, path string) ([]T, error) {
	var out []T
	for page := 1; ; page++ {
		got, err := netcupCall[[]T](ctx, p, http.MethodGet, path+"?perPage="+strconv.Itoa(netcupPage)+"&page="+strconv.Itoa(page), nil)
		if err != nil {
			return nil, err
		}
		out = append(out, got.Result...)
		if page >= got.Meta.Pagination.Last {
			return out, nil
		}
	}
}

type netcupZone struct {
	Name    string `json:"fqdn"`
	ID      int64  `json:"id"`
	Managed bool   `json:"isDnsManaged"`
}

func (p *netcup) zones(ctx context.Context) ([]string, error) {
	all, err := netcupAll[netcupZone](ctx, p, "")
	var out []string
	for _, z := range all {
		if z.Managed {
			out = append(out, z.Name)
		}
	}
	return out, err
}

func (p *netcup) zonePath(ctx context.Context, zone string) (string, error) {
	all, err := netcupAll[netcupZone](ctx, p, "")
	if err != nil {
		return "", err
	}
	for _, z := range all {
		if z.Managed && canonZone(z.Name) == zone {
			return "/" + strconv.FormatInt(z.ID, 10), nil
		}
	}
	return "", p.noZone(zone)
}

// mayWrite deletes a record that is not there. The refusal does not prove
// the right: which of the two is looked at first is not documented.
func (p *netcup) mayWrite(ctx context.Context, zone string) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	ttl := int64(300)
	none := []netcupRecord{{Name: "_dnsprov", Type: "TXT", Data: `"none"`, TTL: &ttl}}
	_, err = netcupCall[any](ctx, p, http.MethodPost, path+"/changeset", netcupChange{Delete: none, Commit: true, Strict: true})
	return err
}

func (p *netcup) list(ctx context.Context, zone, _ string) ([]entry, error) {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return nil, err
	}
	revisions, err := netcupAll[struct {
		ID    string `json:"identifier"`
		State string `json:"state"`
	}](ctx, p, path+"/dns/revision")
	if err != nil {
		return nil, err
	}
	var out []entry
	for _, v := range revisions {
		if !strings.EqualFold(v.State, "active") {
			continue
		}
		got, err := netcupCall[[]netcupRecord](ctx, p, http.MethodGet, path+"/dns/revision/"+url.PathEscape(v.ID)+"/record", nil)
		if err != nil {
			return nil, err
		}
		for _, r := range got.Result {
			rr := Record{Name: r.Name, Type: r.Type, Data: r.Data}
			if r.TTL != nil {
				rr.TTL = time.Duration(*r.TTL) * time.Second
			}
			if r.Type == "TXT" {
				rr.Data = unquote(r.Data)
			}
			rr.ReadOnly = r.Immutable
			out = append(out, entry{rr: rr, raw: r})
		}
		return out, nil
	}
	return nil, p.fail(&Error{Kind: KindUnavailable, Message: "the zone has no active revision"})
}

func (p *netcup) check(rr Record) error { return p.noText(rr, "\"\\") }

func (p *netcup) apply(ctx context.Context, zone string, changes []change) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	all := netcupChange{Commit: true, Strict: true}
	for _, c := range changes {
		for _, e := range slices.Concat(c.update, c.remove) {
			old, _ := e.raw.(netcupRecord) // as it was read
			all.Delete = append(all.Delete, old)
		}
		add := c.create
		for _, e := range c.update {
			add = append(add, e.rr)
		}
		for _, rr := range add {
			ttl := seconds(rr)
			r := netcupRecord{Name: rr.Name, Type: rr.Type, Data: rr.Data, TTL: &ttl}
			if rr.Type == "TXT" {
				r.Data = quote(rr.Data)
			}
			all.Create = append(all.Create, r)
		}
	}
	_, err = netcupCall[any](ctx, p, http.MethodPost, path+"/changeset", all)
	return err
}
