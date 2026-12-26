package dnsprov

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() {
	endpoint := Param{
		Name: "endpoint", Kind: KindChoice, Optional: true, Default: "eu", Label: Text{"en": "Region", "zh-CN": "区域"},
		Choices: []Choice{{"eu", Text{"en": "Europe", "zh-CN": "欧洲"}}, {"ca", Text{"en": "Canada", "zh-CN": "加拿大"}}, {"us", Text{"en": "United States", "zh-CN": "美国"}}},
	}
	rights := []right{
		{"GET /domain/zone", []act{actList}}, {"GET /domain/zone/*", []act{actRead}}, {"POST /domain/zone/*", []act{actWrite}},
		{"PUT /domain/zone/*", []act{actWrite}}, {"DELETE /domain/zone/*", []act{actWrite}},
	}
	register(Method{
		Name:  "ovh",
		Title: Text{"en": "OVHcloud"},
		Ways: []Way{
			{
				Name: "key", Title: Text{"en": "Application key", "zh-CN": "应用密钥"}, URL: "https://api.ovh.com/createToken/", rights: rights,
				Params: []Param{
					{Name: "application_key", Kind: KindText, Label: Text{"en": "Application key"}},
					{Name: "application_secret", Kind: KindText, Secret: true, Label: Text{"en": "Application secret"}},
					{Name: "consumer_key", Kind: KindText, Secret: true, Label: Text{"en": "Consumer key"}},
					endpoint,
				},
			},
			{
				Name: "oauth2", Title: Text{"en": "Service account (OAuth2)", "zh-CN": "服务账号（OAuth2）"}, URL: "https://www.ovh.com/manager/#/iam/service-accounts", rights: rights,
				Params: []Param{
					{Name: "client_id", Kind: KindText, Label: Text{"en": "Client ID"}},
					{Name: "client_secret", Kind: KindText, Secret: true, Label: Text{"en": "Client secret"}},
					endpoint,
				},
			},
		},
		Can:  full(commonTypes, 60, math.MaxInt32),
		open: func(c *client) api { return &ovh{c} },
	})
}

// ovh speaks the OVHcloud API v1 (single records). What was written goes to
// the name servers with a refresh of the zone.
type ovh struct{ *client }

// ovhDefaultTTL is that of records without their own.
const ovhDefaultTTL = 3600

type ovhRecord struct {
	SubDomain *string `json:"subDomain,omitempty"`
	Type      string  `json:"fieldType,omitempty"`
	Target    string  `json:"target,omitempty"`
	ID        int64   `json:"id,omitempty"`
	TTL       int64   `json:"ttl"`
}

// hosts are the API and the token service of a region.
func (p *ovh) hosts() (api, token string) {
	switch p.params["endpoint"] {
	case "ca":
		return "https://ca.api.ovh.com/1.0", "https://ca.ovh.com/auth/oauth2/token"
	case "us":
		return "https://api.us.ovhcloud.com/1.0", "https://us.ovhcloud.com/auth/oauth2/token"
	}
	return "https://eu.api.ovh.com/1.0", "https://www.ovh.com/auth/oauth2/token"
}

func (p *ovh) login() (url.Values, error) {
	return url.Values{"grant_type": {"client_credentials"}, "scope": {"all"}, "client_id": {p.params["client_id"]}, "client_secret": {p.params["client_secret"]}}, nil
}

func (p *ovh) call(ctx context.Context, method, path string, in, out any) error {
	host, service := p.hosts()
	r := request{method: method, url: host + path, header: http.Header{}}
	if in != nil {
		var err error
		if r.body, err = p.encode(in); err != nil {
			return err
		}
		r.header.Set("Content-Type", "application/json")
	}
	if p.way == "oauth2" {
		token, err := p.bearer(ctx, service, p.login)
		if err != nil {
			return err
		}
		r.header.Set("Authorization", "Bearer "+token)
	} else {
		if !ovhHash.Available() {
			return p.refuse("this program has no SHA-1, which the signature needs")
		}
		ovhSign(&r, p.params["application_key"], p.params["application_secret"], p.params["consumer_key"], p.now())
	}
	a, err := p.do(ctx, r)
	if err != nil {
		return err
	}
	if a.status < 300 {
		if out == nil {
			return nil
		}
		return p.decode(a, out)
	}
	var bad struct {
		Code    string `json:"errorCode"`
		Class   string `json:"class"`
		Message string `json:"message"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	if bad.Code == "" {
		bad.Code = bad.Class
	}
	e := p.failed(a, bad.Code, bad.Message)
	switch bad.Code { // with status 400 or 403
	case "INVALID_CREDENTIAL", "INVALID_KEY", "INVALID_SIGNATURE", "NOT_CREDENTIAL", "QUERY_TIME_OUT":
		e.Kind = KindAuth
	}
	return e
}

// ovhHash is prescribed by OVHcloud for signatures; net/http links it.
const ovhHash = crypto.SHA1

// ovhSign signs a request.
func ovhSign(r *request, app, secret, consumer string, now time.Time) {
	stamp := strconv.FormatInt(now.Unix(), 10)
	sum := ovhHash.New()
	sum.Write([]byte(strings.Join([]string{secret, consumer, r.method, r.url, string(r.body), stamp}, "+")))
	r.header.Set("X-Ovh-Application", app)
	r.header.Set("X-Ovh-Consumer", consumer)
	r.header.Set("X-Ovh-Timestamp", stamp)
	r.header.Set("X-Ovh-Signature", "$1$"+hex.EncodeToString(sum.Sum(nil)))
}

func (p *ovh) zones(ctx context.Context) ([]string, error) {
	var out []string
	err := p.call(ctx, http.MethodGet, "/domain/zone", nil, &out)
	return out, err
}

// expires is known of a consumer key only.
func (p *ovh) expires(ctx context.Context) time.Time {
	var credential struct {
		Expiration time.Time `json:"expiration"`
	}
	if p.way == "oauth2" || p.call(ctx, http.MethodGet, "/auth/currentCredential", nil, &credential) != nil {
		return time.Time{}
	}
	return credential.Expiration
}

// mayWrite deletes a record whose number is nobody's in the zone.
func (p *ovh) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, ovhPath(zone)+"/1", nil, nil))
}

func ovhPath(zone string) string { return "/domain/zone/" + url.PathEscape(zone) + "/record" }

func (p *ovh) list(ctx context.Context, zone, name string) ([]entry, error) {
	path := ovhPath(zone)
	var query string
	if name != "" {
		query = "?" + url.Values{"subDomain": {strings.TrimPrefix(name, "@")}}.Encode()
	}
	var ids []int64
	if err := p.call(ctx, http.MethodGet, path+query, nil, &ids); err != nil {
		return nil, zoneMissing(err)
	}
	var out []entry
	for _, id := range ids { // there is no question for several
		var r ovhRecord
		number := strconv.FormatInt(id, 10)
		err := p.call(ctx, http.MethodGet, path+"/"+number, nil, &r)
		if e, ok := errors.AsType[*Error](err); ok && e.Status == http.StatusNotFound {
			continue // it went in between
		}
		if err != nil {
			return nil, err
		}
		rr := Record{Type: r.Type, Data: r.Target, TTL: time.Duration(r.TTL) * time.Second}
		if r.SubDomain != nil {
			rr.Name = *r.SubDomain
		}
		if r.TTL == 0 {
			rr.TTL = ovhDefaultTTL * time.Second
		}
		switch r.Type {
		case "TXT", "SPF", "DKIM", "DMARC": // OVH's own names for some texts
			rr.Type, rr.Data = "TXT", unquote(r.Target)
		case "CNAME", "NS", "MX", "SRV":
			rr.Data = inZone(r.Target, zone)
		}
		out = append(out, entry{id: number, rr: rr, raw: r.Type})
	}
	return out, nil
}

func (p *ovh) apply(ctx context.Context, zone string, changes []change) error {
	path := ovhPath(zone)
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		name := strings.TrimPrefix(rr.Name, "@")
		return p.call(ctx, http.MethodPost, path, ovhRecord{SubDomain: &name, Type: rr.Type, Target: rr.Data, TTL: seconds(rr)}, nil)
	}, func(ctx context.Context, e entry) error {
		name := strings.TrimPrefix(e.rr.Name, "@")
		return p.call(ctx, http.MethodPut, path+"/"+e.id, ovhRecord{SubDomain: &name, Target: e.rr.Data, TTL: seconds(e.rr)}, nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, http.MethodDelete, path+"/"+e.id, nil, nil)
	})
}

func (p *ovh) publish(ctx context.Context, zone string) error {
	return p.call(ctx, http.MethodPost, strings.TrimSuffix(ovhPath(zone), "/record")+"/refresh", nil, nil)
}

// check: how OVH takes escapes is not documented.
func (p *ovh) check(rr Record) error { return p.noText(rr, "\"\\") }
