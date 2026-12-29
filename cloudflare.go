package dnsprov

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "cloudflare",
		Title: Text{"en": "Cloudflare"},
		Ways: tokenWay("https://dash.cloudflare.com/profile/api-tokens", []Param{apiToken, {
			Name: "zone_id", Kind: KindText, Optional: true, Pattern: "[0-9a-f]{32}", Label: Text{"en": "Zone ID", "zh-CN": "区域 ID"},
			Hint: Text{"en": "Only for a token without Zone Read", "zh-CN": "仅用于没有 Zone Read 权限的令牌"},
		}},
			right{"Zone.Zone Read", []act{actList}}, right{"Zone.DNS Read", []act{actRead}}, right{"Zone.DNS Edit", []act{actWrite}}),
		Can:  cloudflareCan(),
		open: func(c *client) api { return &cloudflare{c} },
	})
}

func cloudflareCan() Ability {
	can := full(allTypes, 60, 86400)
	can.CustomHostname = true
	can.ApexAlias, can.Proxy, can.Flatten = true, true, true
	return can
}

// cloudflare speaks the Cloudflare API v4. A batch is made completely or not
// at all, and each record keeps its proxy status, comment and tags.
type cloudflare struct{ *client }

const (
	cloudflareAPI = "https://api.cloudflare.com/client/v4"
	// cloudflareAuto is the TTL value 1, "automatic", which is proxyTTL.
	cloudflareAuto = 1
)

type cloudflareZone struct {
	Plan struct {
		Name   string `json:"name"`
		Legacy string `json:"legacy_id"`
	} `json:"plan"`
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type cloudflareSettings struct {
	Flatten bool `json:"flatten_cname"`
}

type cloudflareRecord struct {
	Locked bool `json:"locked,omitempty"`
	Meta   *struct {
		Source string `json:"source"`
	} `json:"meta,omitempty"`
	Settings *cloudflareSettings `json:"settings,omitempty"`
	Data     *cloudflareData     `json:"data,omitempty"`
	Priority *uint16             `json:"priority,omitempty"`
	ID       string              `json:"id,omitempty"`
	Name     string              `json:"name,omitempty"`
	Type     string              `json:"type,omitempty"`
	Content  string              `json:"content,omitempty"`
	TTL      int                 `json:"ttl,omitempty"`
	// Proxied is sent only where it changes.
	Proxied *bool `json:"proxied,omitempty"`
}

// cloudflareData are the parts of SRV, CAA, HTTPS and SVCB values; the API
// refuses these types as text.
type cloudflareData struct {
	Flags    *uint8  `json:"flags,omitempty"`
	Priority *uint16 `json:"priority,omitempty"`
	Weight   *uint16 `json:"weight,omitempty"`
	Port     *uint16 `json:"port,omitempty"`
	Target   string  `json:"target,omitempty"`
	Tag      string  `json:"tag,omitempty"`
	Value    string  `json:"value,omitempty"`
}

type cloudflareAnswer struct {
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Total      int `json:"total_count"`
		TotalPages int `json:"total_pages"`
		PerPage    int `json:"per_page"`
	} `json:"result_info"`
	Errors []struct {
		Message string `json:"message"`
		Chain   []struct {
			Message string `json:"message"`
		} `json:"error_chain"`
		Code int `json:"code"`
	} `json:"errors"`
	Success bool `json:"success"`
}

// call returns the number of pages of a list.
func (p *cloudflare) call(ctx context.Context, method, path string, in, out any) (pages int, err error) {
	return p.request(ctx, method, path, in, out, nil)
}

func (p *cloudflare) request(ctx context.Context, method, path string, in, out any, total *int) (int, error) {
	if err := p.rested(); err != nil {
		return 0, err
	}
	r := request{method: method, url: cloudflareAPI + path, header: http.Header{"Authorization": {"Bearer " + p.params["api_token"]}}}
	if in != nil {
		var err error
		if r.body, err = p.encode(in); err != nil {
			return 0, err
		}
		r.header.Set("Content-Type", "application/json")
	}
	a, err := p.do(ctx, r)
	if err != nil {
		return 0, err
	}
	var body cloudflareAnswer
	if err = p.decode(a, &body); err != nil {
		return 0, err
	}
	if a.status >= 300 || !body.Success {
		return 0, p.apiError(a, &body, method, path)
	}
	if total != nil {
		*total = body.ResultInfo.Total
	}
	if err := json.Unmarshal(body.Result, out); err != nil {
		return 0, p.unexpected(a)
	}
	if info := body.ResultInfo; info.TotalPages == 0 && info.PerPage > 0 && info.Total > 0 {
		return 1 + (info.Total-1)/info.PerPage, nil
	}
	return body.ResultInfo.TotalPages, nil
}

func (p *cloudflare) apiError(a answer, body *cloudflareAnswer, method, path string) error {
	var code string
	var words []string
	for i, e := range body.Errors {
		if i == 0 {
			code = strconv.Itoa(e.Code)
		}
		words = append(words, e.Message)
		for _, c := range e.Chain {
			words = append(words, c.Message)
		}
	}
	e := p.failed(a, code, strings.Join(words, "; "))
	switch code {
	case "1404", "1405", "1414":
		e.Kind = KindRefused
		e.Problem = map[string]string{"1404": "plan", "1405": "quota", "1414": "custom_origin"}[code]
	case "6003", "9109": // a malformed, unknown or expired token
		e.Kind = KindAuth
	case "7003": // the zone went since it was looked up
		e.Kind = KindZone
	}
	// A plan restriction can also arrive as HTTP 403, including
	// in the error chain of a batch.
	if e.Kind == KindPermission {
		msg := strings.ToLower(e.Message)
		if strings.Contains(msg, "flatten") && (strings.Contains(msg, "plan") || strings.Contains(msg, "paid")) {
			e.Kind = KindRefused
		}
	}
	if strings.Contains(path, "/custom_hostnames") && e.Kind == KindPermission {
		e.Right = "SSL and Certificates Write"
		if method == http.MethodGet {
			e.Right = "SSL and Certificates Read"
		}
	}
	if e.Kind == KindRate {
		p.delay(e.RetryAfter)
	}
	return e
}

func (p *cloudflare) zones(ctx context.Context) ([]string, error) {
	var out []string
	for page := 1; ; page++ {
		var zones []cloudflareZone
		pages, err := p.call(ctx, http.MethodGet, "/zones?per_page=50&page="+strconv.Itoa(page), nil, &zones)
		if err != nil {
			return nil, err
		}
		for _, z := range zones {
			out = append(out, z.Name)
		}
		if page >= pages || len(zones) == 0 {
			return out, nil
		}
	}
}

// expires asks about a token of a user; one of an account is not known there.
func (p *cloudflare) expires(ctx context.Context) time.Time {
	var token struct {
		ExpiresOn time.Time `json:"expires_on"`
	}
	if _, err := p.call(ctx, http.MethodGet, "/user/tokens/verify", nil, &token); err != nil {
		return time.Time{}
	}
	return token.ExpiresOn
}

// mayWrite deletes a record with an id that no record has.
func (p *cloudflare) mayWrite(ctx context.Context, zone string) error {
	path, err := p.zonePath(ctx, zone)
	if err == nil {
		var done json.RawMessage
		_, err = p.call(ctx, http.MethodDelete, path+"/"+strings.Repeat("0", 32), nil, &done)
	}
	return asked(err, "81044")
}

// zonePath finds the zone's id. A name can be in several accounts the token
// reaches; the active one is the one that is served.
func (p *cloudflare) zonePath(ctx context.Context, zone string) (string, error) {
	path, _, err := p.zoneBase(ctx, zone)
	return path + "/dns_records", err
}
func (p *cloudflare) zoneBase(ctx context.Context, zone string) (string, int, error) {
	zone = canonZone(zone)
	var zones []cloudflareZone
	if _, err := p.call(ctx, http.MethodGet, "/zones?"+url.Values{"name": {zone}}.Encode(), nil, &zones); err != nil {
		id, lack := p.givenZone(err, "zone_id", "Zone.Zone Read")
		return "/zones/" + id, 0, lack
	}
	var best cloudflareZone
	for _, z := range zones {
		if ascii(z.Name) == zone && (best.ID == "" || z.Status == "active") {
			best = z
		}
	}
	if best.ID == "" {
		return "", 0, p.noZone(zone)
	}
	limit := 0
	for _, plan := range []string{"free", "pro", "business"} {
		if best.Plan.Legacy == plan || strings.EqualFold(best.Plan.Name, plan+" Website") || strings.EqualFold(best.Plan.Name, plan) {
			limit = 50000
		}
	}
	return "/zones/" + url.PathEscape(best.ID), limit, nil
}

func (p *cloudflare) list(ctx context.Context, zone, name string) ([]entry, error) {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return nil, err
	}
	q := url.Values{"per_page": {"100"}}
	if name != "" {
		q.Set("name.exact", absName(name, zone))
	}
	var out []entry
	for page := 1; ; page++ {
		q.Set("page", strconv.Itoa(page))
		var recs []cloudflareRecord
		pages, err := p.call(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &recs)
		if err != nil {
			return nil, err
		}
		for i := range recs {
			out = append(out, recs[i].entry())
		}
		if page >= pages || len(recs) == 0 {
			return out, nil
		}
	}
}

func (r *cloudflareRecord) entry() entry {
	e := entry{id: r.ID, rr: Record{Name: r.Name + ".", Type: r.Type, Data: r.Content, TTL: time.Duration(r.TTL) * time.Second}}
	e.rr.ReadOnly = r.Locked
	if r.Meta != nil && r.Meta.Source != "" && r.Meta.Source != "primary" {
		e.rr.ManagedBy = r.Meta.Source
		e.rr.ReadOnly = true
	}
	if r.Type == "CNAME" && tunnelTarget(r.Content) {
		e.rr.ProxyOnly = true
	}
	if r.TTL == cloudflareAuto {
		e.rr.TTL = proxyTTL
	}
	if can := cloudflareCan(); can.Proxies(r.Type) {
		e.rr.Proxied = No
		if r.Proxied != nil && *r.Proxied {
			e.rr.Proxied = Yes
		}
	}
	if r.Type == "CNAME" && e.rr.Proxied != Yes {
		e.rr.Flatten = No
		if r.Settings != nil && r.Settings.Flatten {
			e.rr.Flatten = Yes
		}
	}
	switch d := r.Data; {
	case r.Type == "TXT":
		e.rr.Data = unquote(r.Content)
	case r.Type == "MX" && r.Priority != nil:
		e.rr.Data = join(r.Priority, r.Content)
	case d == nil:
	case r.Type == "SRV":
		e.rr.Data = join(d.Priority, join(d.Weight, join(d.Port, d.Target)))
	case r.Type == "CAA" && d.Flags != nil:
		e.rr.Data = strconv.Itoa(int(*d.Flags)) + " " + d.Tag + " " + quote(d.Value)
	case r.Type == "HTTPS", r.Type == "SVCB":
		e.rr.Data = join(d.Priority, d.Target+" "+d.Value)
	}
	return e
}

func join(n *uint16, rest string) string {
	if n == nil {
		n = new(uint16)
	}
	return strconv.Itoa(int(*n)) + " " + rest
}

func (p *cloudflare) record(rr Record, zone string) cloudflareRecord {
	r := cloudflareRecord{Name: absName(rr.Name, zone), Type: rr.Type, TTL: int(seconds(rr)), Content: rr.Data}
	if rr.Proxied != "" {
		proxied := rr.Proxied == Yes
		r.Proxied = &proxied
		if proxied {
			r.TTL = cloudflareAuto
		}
	}
	if rr.Type == "CNAME" && rr.Proxied != Yes && rr.Flatten != "" {
		r.Settings = &cloudflareSettings{Flatten: rr.Flatten == Yes}
	}
	switch rr.Type {
	case "TXT":
		r.Content = quote(rr.Data)
	case "CNAME", "NS":
		r.Content = strings.TrimSuffix(rr.Data, ".")
	case "MX":
		n, host := numbersHost(rr.Data)
		r.Priority, r.Content = &n[0], strings.TrimSuffix(host, ".")
	case "SRV":
		n, host := numbersHost(rr.Data)
		r.Content, r.Data = "", &cloudflareData{Priority: &n[0], Weight: &n[1], Port: &n[2], Target: host}
	case "CAA":
		flags, tag, value, _ := splitCAA(rr.Data)
		r.Content, r.Data = "", &cloudflareData{Flags: &flags, Tag: tag, Value: value}
	case "HTTPS", "SVCB":
		prio, target, params, _ := splitBinding(rr.Data)
		n, _ := numbersHost(prio)
		r.Content, r.Data = "", &cloudflareData{Priority: &n[0], Target: target, Value: params}
	}
	return r
}

type cloudflareID struct {
	ID string `json:"id"`
}

type cloudflareBatch struct {
	Deletes []cloudflareID     `json:"deletes,omitempty"`
	Patches []cloudflareRecord `json:"patches,omitempty"`
	Posts   []cloudflareRecord `json:"posts,omitempty"`
}

func (p *cloudflare) apply(ctx context.Context, zone string, changes []change) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	// covers are the requests that proxy a record. They go first where a
	// proxied one goes: a batch is not atomic on its way to the name
	// servers, so that the addresses it hid could be seen for a moment.
	var covers, rest cloudflareBatch
	uncovers, covered := false, false
	for _, c := range changes {
		for _, e := range c.remove {
			rest.Deletes = append(rest.Deletes, cloudflareID{e.id})
			uncovers = uncovers || e.rr.Proxied == Yes
		}
		for _, e := range c.update {
			r := p.record(e.rr, zone)
			r.ID = e.id
			i := slices.IndexFunc(c.have, func(o entry) bool { return o.id == e.id })
			if i >= 0 && c.have[i].rr.Flatten == e.rr.Flatten {
				r.Settings = nil
			}
			same := i >= 0 && c.have[i].rr.Proxied == e.rr.Proxied
			if same {
				r.Proxied = nil
			}
			uncovers = uncovers || e.rr.Proxied != Yes && !same
			if e.rr.Proxied == Yes && !same {
				covers.Patches, covered = append(covers.Patches, r), true
			} else {
				rest.Patches = append(rest.Patches, r)
			}
		}
		for _, rr := range c.create {
			if rr.Proxied == Yes {
				covers.Posts, covered = append(covers.Posts, p.record(rr, zone)), true
			} else {
				rest.Posts = append(rest.Posts, p.record(rr, zone))
			}
		}
	}
	batches := []cloudflareBatch{covers, rest}
	if !uncovers || !covered {
		batches = []cloudflareBatch{{Deletes: rest.Deletes, Patches: slices.Concat(covers.Patches, rest.Patches), Posts: slices.Concat(covers.Posts, rest.Posts)}}
	}
	for _, batch := range batches {
		var done json.RawMessage
		if _, err := p.call(ctx, http.MethodPost, path+"/batch", batch, &done); err != nil {
			return err
		}
	}
	return nil
}

func tunnelTarget(target string) bool {
	name := canonZone(target)
	return strings.HasSuffix(name, ".cfargotunnel.com") || strings.HasSuffix(name, ".fed-cfargotunnel.com")
}

func (p *cloudflare) check(rr Record) error {
	if rr.Type == "CNAME" && tunnelTarget(rr.Data) && rr.Proxied != Yes {
		return p.refuse("this target requires the proxy")
	}
	return nil
}

type cloudflareHostname struct {
	ID, Hostname, Status string
	Ownership            struct{ Name, Type, Value string } `json:"ownership_verification"`
	SSL                  struct {
		Status  string
		Expires time.Time `json:"expires_on"`
		// Issued certificates carry their own dates, one for each key type.
		Certificates []struct {
			Expires time.Time `json:"expires_on"`
		} `json:"certificates"`
		Records []struct {
			Name  string `json:"txt_name"`
			Value string `json:"txt_value"`
		} `json:"validation_records"`
	} `json:"ssl"`
}

func (v *cloudflareHostname) hostname() Hostname {
	h := Hostname{ID: v.ID, Name: v.Hostname, Status: v.Status, Certificate: v.SSL.Status, Expires: v.SSL.Expires}
	for _, c := range v.SSL.Certificates {
		if !c.Expires.IsZero() && (h.Expires.IsZero() || c.Expires.Before(h.Expires)) {
			h.Expires = c.Expires
		}
	}
	add := func(name, value string) {
		if name != "" && value != "" {
			rr := Record{Name: canonZone(name) + ".", Type: "TXT", Data: value}
			if !slices.Contains(h.Verification, rr) {
				h.Verification = append(h.Verification, rr)
			}
		}
	}
	if strings.EqualFold(v.Ownership.Type, "txt") {
		add(v.Ownership.Name, v.Ownership.Value)
	}
	for _, rec := range v.SSL.Records {
		add(rec.Name, rec.Value)
	}
	return h
}

func (p *cloudflare) ListHostnames(ctx context.Context, zone string, page int) (HostnamePage, error) {
	path, limit, err := p.zoneBase(ctx, zone)
	if err != nil {
		return HostnamePage{}, err
	}
	out := HostnamePage{Limit: limit}
	var list []cloudflareHostname
	pages, err := p.request(ctx, http.MethodGet, path+"/custom_hostnames?page="+strconv.Itoa(page), nil, &list, &out.Total)
	if err != nil {
		return HostnamePage{}, err
	}
	for i := range list {
		out.Names = append(out.Names, list[i].hostname())
	}
	if page < pages {
		out.Next = page + 1
	}
	return out, nil
}

func (p *cloudflare) hostCall(ctx context.Context, zone, method, suffix string, in, out any) error {
	path, _, err := p.zoneBase(ctx, zone)
	if err != nil {
		return err
	}
	_, err = p.call(ctx, method, path+"/custom_hostnames"+suffix, in, out)
	return err
}

func (p *cloudflare) CreateHostname(ctx context.Context, zone, name, origin string) (Hostname, error) {
	in := map[string]any{"hostname": canonZone(name), "ssl": map[string]string{"type": "dv", "method": "txt"}}
	if origin != "" {
		in["custom_origin_server"] = canonZone(origin)
	}
	var v cloudflareHostname
	err := p.hostCall(ctx, zone, http.MethodPost, "", in, &v)
	if err == nil && v.ID == "" {
		err = p.fail(&Error{Kind: KindUnavailable, Message: "missing hostname ID"})
	}
	return v.hostname(), err
}

func (p *cloudflare) GetHostname(ctx context.Context, zone, id string) (Hostname, error) {
	var v cloudflareHostname
	err := p.hostCall(ctx, zone, http.MethodGet, "/"+url.PathEscape(id), nil, &v)
	return v.hostname(), err
}

func (p *cloudflare) DeleteHostname(ctx context.Context, zone, id string) error {
	if id == "" || id == "fallback_origin" || id == "." || id == ".." {
		return p.refuse("invalid hostname ID")
	}
	var v json.RawMessage
	err := p.hostCall(ctx, zone, http.MethodDelete, "/"+url.PathEscape(id), nil, &v)
	var e *Error
	if errors.As(err, &e) && e.Code == "1436" {
		return nil
	}
	return err
}

func (p *cloudflare) DefaultOrigin(ctx context.Context, zone string) (Origin, error) {
	var v Origin
	err := p.hostCall(ctx, zone, http.MethodGet, "/fallback_origin", nil, &v)
	v.Target = v.Name
	return v, asked(err)
}
func (p *cloudflare) SetDefaultOrigin(ctx context.Context, zone, name string) error {
	var v Origin
	return p.hostCall(ctx, zone, http.MethodPut, "/fallback_origin", map[string]string{"origin": canonZone(name)}, &v)
}

func (p *cloudflare) DeleteDefaultOrigin(ctx context.Context, zone string) error {
	var result json.RawMessage
	return p.hostCall(ctx, zone, http.MethodDelete, "/fallback_origin", nil, &result)
}
