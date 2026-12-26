package dnsprov

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	password := Param{Name: "auth_password", Kind: KindText, Secret: true, Label: Text{"en": "API password", "zh-CN": "API 密码"}}
	rights := []right{{"HTTP API", []act{actList, actRead, actWrite}}}
	register(Method{
		Name:  "cloudns",
		Title: Text{"en": "ClouDNS"},
		Ways: []Way{
			{
				Name: "sub_user", Title: Text{"en": "API sub-user", "zh-CN": "API 子用户"}, URL: "https://www.cloudns.net/api-settings/", rights: rights,
				Params: []Param{{Name: "sub_auth_id", Kind: KindText, Pattern: "[0-9]+", Label: Text{"en": "sub-auth-id"}}, password},
			},
			{
				Name: "user", Title: Text{"en": "API user", "zh-CN": "API 用户"}, URL: "https://www.cloudns.net/api-settings/", rights: rights,
				Params: []Param{{Name: "auth_id", Kind: KindText, Pattern: "[0-9]+", Label: Text{"en": "auth-id"}}, password},
			},
		},
		Can:     full(commonTypes, 60, 2592000),
		PlanTTL: true,
		plans:   time.Hour,
		ttls:    []int64{60, 300, 900, 1800, 3600, 21600, 43200, 86400, 172800, 259200, 604800, 1209600, 2592000},
		open:    func(c *client) api { return &cloudns{c} },
	})
}

// cloudns speaks the ClouDNS HTTP API (single records).
type cloudns struct{ *client }

const (
	cloudnsAPI  = "https://api.cloudns.net/dns/"
	cloudnsPage = 100
)

type cloudnsRecord struct {
	ID       word   `json:"id"`
	Type     string `json:"type"`
	Host     string `json:"host"`
	Record   string `json:"record"`
	Priority word   `json:"priority"`
	Weight   word   `json:"weight"`
	Port     word   `json:"port"`
	Flag     word   `json:"caa_flag"`
	Tag      string `json:"caa_type"`
	Value    string `json:"caa_value"`
	TTL      word   `json:"ttl"`
	Status   word   `json:"status"`
	Location word   `json:"geodns-location-code"`
}

// call posts q, so that the password is in no URL.
func (p *cloudns) call(ctx context.Context, operation string, q url.Values, out any) error {
	for param, name := range map[string]string{"auth_id": "auth-id", "sub_auth_id": "sub-auth-id", "auth_password": "auth-password"} {
		if v := p.params[param]; v != "" {
			q.Set(name, v)
		}
	}
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	a, err := p.do(ctx, request{method: http.MethodPost, url: cloudnsAPI + operation + ".json", header: h, body: []byte(q.Encode())})
	if err != nil {
		return err
	}
	// Errors come with status 200; lists and numbers have no status.
	var bad struct {
		Status      string `json:"status"`
		Description string `json:"statusDescription"`
	}
	if a.status >= 300 || bytes.HasPrefix(bytes.TrimSpace(a.body), []byte("{")) {
		if err := p.decode(a, &bad); err != nil {
			return err
		}
	}
	if a.status < 300 && bad.Status != "Failed" {
		if out == nil {
			return nil
		}
		return p.decode(a, out)
	}
	e := p.failed(a, "", bad.Description)
	switch {
	case strings.HasPrefix(bad.Description, "Invalid authentication"):
		e.Kind = KindAuth
	case strings.HasPrefix(bad.Description, "Request blocked"):
		e.Kind = KindRate
	case strings.HasPrefix(bad.Description, "Missing domain-name"):
		e.Kind = KindZone
	}
	return e
}

func (p *cloudns) zones(ctx context.Context) ([]string, error) {
	size := strconv.Itoa(cloudnsPage)
	var pages int
	if err := p.call(ctx, "get-pages-count", url.Values{"rows-per-page": {size}}, &pages); err != nil {
		return nil, err
	}
	var out []string
	for page := 1; page <= pages; page++ {
		var zones []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}
		if err := p.call(ctx, "list-zones", url.Values{"page": {strconv.Itoa(page)}, "rows-per-page": {size}}, &zones); err != nil {
			return nil, err
		}
		for _, z := range zones {
			if z.Type == "master" {
				out = append(out, z.Name)
			}
		}
	}
	return out, nil
}

// mayWrite deletes a record that is not there. The refusal does not prove
// the right: which of the two is looked at first is not documented.
func (p *cloudns) mayWrite(ctx context.Context, zone string) error {
	return p.call(ctx, "delete-record", url.Values{"domain-name": {zone}, "record-id": {"0"}}, nil)
}

func (p *cloudns) minTTL(ctx context.Context, zone string) (time.Duration, error) {
	var all []int64
	err := p.call(ctx, "get-available-ttl", url.Values{"domain-name": {zone}}, &all)
	if err != nil || len(all) == 0 {
		return 0, err
	}
	return time.Duration(all[0]) * time.Second, nil
}

// cloudnsRecords are written as an object by id, or as an empty list.
type cloudnsRecords map[string]cloudnsRecord

func (r *cloudnsRecords) UnmarshalJSON(b []byte) error {
	if string(b) == "[]" {
		return nil
	}
	if err := json.Unmarshal(b, (*map[string]cloudnsRecord)(r)); err != nil {
		return fmt.Errorf("records: %w", err)
	}
	return nil
}

func (p *cloudns) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var all cloudnsRecords
	if err := p.call(ctx, "records", url.Values{"domain-name": {zone}}, &all); err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(all))
	for _, id := range slices.Sorted(maps.Keys(all)) {
		r := all[id]
		if r.Status == "0" {
			continue
		}
		ttl, err := strconv.ParseInt(string(r.TTL), 10, 32)
		if err != nil {
			return nil, p.lost(err)
		}
		rr := Record{Name: r.Host, Type: r.Type, Data: r.Record, TTL: time.Duration(ttl) * time.Second}
		switch r.Type {
		case "MX":
			rr.Data = string(r.Priority) + " " + r.Record
		case "SRV":
			rr.Data = strings.Join([]string{string(r.Priority), string(r.Weight), string(r.Port), r.Record}, " ")
		case "CAA":
			rr.Data = string(r.Flag) + " " + r.Tag + " " + quote(r.Value)
		}
		out = append(out, entry{id: id, rr: rr, foreign: r.Location != "" && r.Location != "0"})
	}
	return out, nil
}

func (p *cloudns) check(rr Record) error { return p.noText(rr, "\"`") }

func cloudnsQuery(zone string, rr Record) url.Values {
	value := rr.Data
	q := url.Values{"domain-name": {zone}, "host": {strings.TrimPrefix(rr.Name, "@")}, "ttl": {strconv.FormatInt(seconds(rr), 10)}}
	switch rr.Type {
	case "CNAME", "NS":
		value = strings.TrimSuffix(value, ".")
	case "MX", "SRV":
		f := strings.Fields(value)
		q.Set("priority", f[0])
		if rr.Type == "SRV" {
			q.Set("weight", f[1])
			q.Set("port", f[2])
		}
		value = strings.TrimSuffix(f[len(f)-1], ".")
	case "CAA":
		flags, tag, issuer, _ := splitCAA(value)
		q.Set("caa_flag", strconv.Itoa(int(flags)))
		q.Set("caa_type", tag)
		q.Set("caa_value", issuer)
	}
	q.Set("record", value)
	return q
}

func (p *cloudns) apply(ctx context.Context, zone string, changes []change) error {
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		q := cloudnsQuery(zone, rr)
		q.Set("record-type", rr.Type)
		return p.call(ctx, "add-record", q, nil)
	}, func(ctx context.Context, e entry) error {
		q := cloudnsQuery(zone, e.rr)
		q.Set("record-id", e.id)
		return p.call(ctx, "mod-record", q, nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, "delete-record", url.Values{"domain-name": {zone}, "record-id": {e.id}}, nil)
	})
}
