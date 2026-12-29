package dnsprov

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func init() {
	guid := "[0-9a-fA-F-]{36}"
	register(Method{
		Name:  "azure",
		Title: Text{"en": "Azure DNS"},
		Ways: []Way{{
			Name: "client_secret", Title: Text{"en": "Client secret", "zh-CN": "客户端密码"},
			URL: "https://portal.azure.com/#view/Microsoft_AAD_IAM/ActiveDirectoryMenuBlade/~/RegisteredApps",
			Params: []Param{
				{Name: "tenant_id", Kind: KindText, Label: Text{"en": "Directory (tenant) ID", "zh-CN": "目录(租户) ID"}, Pattern: "[0-9a-zA-Z.-]+"},
				{Name: "client_id", Kind: KindText, Label: Text{"en": "Application (client) ID", "zh-CN": "应用程序(客户端) ID"}, Pattern: guid},
				{Name: "client_secret", Kind: KindText, Secret: true, Label: Text{"en": "Client secret", "zh-CN": "客户端密码"}, Hint: Text{"en": "The value, not the secret ID", "zh-CN": "密码的“值”，不是“机密 ID”"}},
				{Name: "subscription_id", Kind: KindText, Label: Text{"en": "Subscription ID", "zh-CN": "订阅 ID"}, Pattern: guid},
				{Name: "resource_group", Kind: KindText, Label: Text{"en": "Resource group", "zh-CN": "资源组"}, Hint: Text{"en": "Of the DNS zone", "zh-CN": "DNS 区域所在的资源组"}},
			},
			rights: []right{{"DNS Zone Contributor", []act{actList, actRead, actWrite}}},
		}},
		Can:  full(commonTypes, 1, math.MaxInt32),
		open: func(c *client) api { return &azure{c} },
	})
}

// azure speaks the Azure DNS API of 2018-05-01 (whole record sets). A set is
// written only if it is still what was read. Alias record sets are the
// user's.
type azure struct{ *client }

const (
	azureAPI     = "https://management.azure.com"
	azureVersion = "api-version=2018-05-01"
)

type azureSet struct {
	ETag  string     `json:"etag,omitempty"`
	Name  string     `json:"name,omitempty"`
	Type  string     `json:"type,omitempty"`
	Props azureProps `json:"properties"`
}

type azureProps struct {
	Metadata map[string]string `json:"metadata,omitempty"`
	Target   *struct {
		ID string `json:"id"`
	} `json:"targetResource,omitempty"`
	CNAME *azureHost  `json:"CNAMERecord,omitempty"`
	A     []azureV4   `json:"ARecords,omitempty"`
	AAAA  []azureV6   `json:"AAAARecords,omitempty"`
	MX    []azureMX   `json:"MXRecords,omitempty"`
	NS    []azureNS   `json:"NSRecords,omitempty"`
	TXT   []azureText `json:"TXTRecords,omitempty"`
	SRV   []azureSRV  `json:"SRVRecords,omitempty"`
	CAA   []azureCAA  `json:"caaRecords,omitempty"`
	TTL   int64       `json:"TTL"`
}

type (
	azureHost struct {
		Host string `json:"cname"`
	}
	azureV4 struct {
		IP string `json:"ipv4Address"`
	}
	azureV6 struct {
		IP string `json:"ipv6Address"`
	}
	azureNS struct {
		Host string `json:"nsdname"`
	}
	azureText struct {
		Value []string `json:"value"`
	}
	azureMX struct {
		Host     string `json:"exchange"`
		Priority uint16 `json:"preference"`
	}
	azureSRV struct {
		Host     string `json:"target"`
		Priority uint16 `json:"priority"`
		Weight   uint16 `json:"weight"`
		Port     uint16 `json:"port"`
	}
	azureCAA struct {
		Tag   string `json:"tag"`
		Value string `json:"value"`
		Flags uint8  `json:"flags"`
	}
)

func (p *azure) login() (url.Values, error) {
	return url.Values{
		"grant_type": {"client_credentials"}, "scope": {azureAPI + "/.default"},
		"client_id": {p.params["client_id"]}, "client_secret": {p.params["client_secret"]},
	}, nil
}

func (p *azure) call(ctx context.Context, method, to string, h http.Header, in, out any) error {
	token, err := p.bearer(ctx, "https://login.microsoftonline.com/"+url.PathEscape(p.params["tenant_id"])+"/oauth2/v2.0/token", p.login)
	if err != nil {
		return err
	}
	if h == nil {
		h = http.Header{}
	}
	h.Set("Authorization", "Bearer "+token)
	a, err := p.json(ctx, method, to, h, in, out)
	if err != nil || a.status < 300 {
		return err
	}
	e := p.unauthorized(a)
	// Another change is not finished, or was made since the set was read.
	if a.status == http.StatusConflict || a.status == http.StatusPreconditionFailed {
		e.Kind = KindUnavailable
	}
	return e
}

func (p *azure) base() string {
	return azureAPI + "/subscriptions/" + url.PathEscape(p.params["subscription_id"]) + "/resourceGroups/" +
		url.PathEscape(p.params["resource_group"]) + "/providers/Microsoft.Network/dnsZones"
}

// next is the address of the following page, if it is one of this API: the
// token goes nowhere else.
func (p *azure) next(link string) (string, error) {
	if link != "" && !strings.HasPrefix(link, azureAPI+"/") {
		return "", p.fail(&Error{Kind: KindUnavailable, Message: "the next page is at another host"})
	}
	return link, nil
}

func (p *azure) zones(ctx context.Context) ([]string, error) {
	var out []string
	to := p.base() + "?" + azureVersion
	for to != "" {
		var body struct {
			Next  string `json:"nextLink"`
			Zones []struct {
				Name string `json:"name"`
			} `json:"value"`
		}
		err := p.call(ctx, http.MethodGet, to, nil, nil, &body)
		if err != nil {
			return nil, err
		}
		for _, z := range body.Zones {
			out = append(out, z.Name)
		}
		if to, err = p.next(body.Next); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// mayWrite deletes a record set on a condition that none meets.
func (p *azure) mayWrite(ctx context.Context, zone string) error {
	return asked(p.call(ctx, http.MethodDelete, p.base()+"/"+url.PathEscape(zone)+"/TXT/_dnsprov?"+azureVersion, http.Header{"If-Match": {"none"}}, nil, nil), "PreconditionFailed")
}

// list reads the zone: the API has no question for one name.
func (p *azure) list(ctx context.Context, zone, _ string) ([]entry, error) {
	var out []entry
	to := p.base() + "/" + url.PathEscape(zone) + "/all?" + azureVersion
	for to != "" {
		var body struct {
			Next string            `json:"nextLink"`
			Sets []json.RawMessage `json:"value"`
		}
		err := p.call(ctx, http.MethodGet, to, nil, nil, &body)
		if err != nil {
			return nil, zoneMissing(err)
		}
		for _, raw := range body.Sets {
			s := new(azureSet)
			if err = json.Unmarshal(raw, s); err != nil {
				return nil, p.lost(err)
			}
			typ := s.Type[strings.LastIndexByte(s.Type, '/')+1:]
			values := s.Props.values()
			if s.Props.Target != nil && s.Props.Target.ID != "" || len(values) == 0 {
				var data struct {
					Props json.RawMessage `json:"properties"`
				}
				if err = json.Unmarshal(raw, &data); err != nil {
					return nil, p.lost(err)
				}
				out = append(out, entry{rr: Record{Name: s.Name, Type: typ, Data: string(data.Props), ReadOnly: true, TTL: time.Duration(s.Props.TTL) * time.Second}})
				continue
			}
			for _, v := range values {
				out = append(out, entry{raw: s, rr: Record{Name: s.Name, Type: typ, Data: v, TTL: time.Duration(s.Props.TTL) * time.Second}})
			}
		}
		if to, err = p.next(body.Next); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// values are those of the one type that a set has.
func (s *azureProps) values() []string {
	var out []string
	if s.CNAME != nil {
		out = append(out, s.CNAME.Host)
	}
	for _, r := range s.A {
		out = append(out, r.IP)
	}
	for _, r := range s.AAAA {
		out = append(out, r.IP)
	}
	for _, r := range s.NS {
		out = append(out, r.Host)
	}
	for _, r := range s.TXT {
		out = append(out, strings.Join(r.Value, ""))
	}
	for _, r := range s.MX {
		out = append(out, join(&r.Priority, r.Host))
	}
	for _, r := range s.SRV {
		out = append(out, join(&r.Priority, join(&r.Weight, join(&r.Port, r.Host))))
	}
	for _, r := range s.CAA {
		out = append(out, joinCAA(r.Flags, r.Tag, r.Value))
	}
	return out
}

func (s *azureProps) add(typ, v string) {
	switch typ {
	case "A":
		s.A = append(s.A, azureV4{v})
	case "AAAA":
		s.AAAA = append(s.AAAA, azureV6{v})
	case "CNAME":
		s.CNAME = &azureHost{v}
	case "NS":
		s.NS = append(s.NS, azureNS{v})
	case "TXT":
		s.TXT = append(s.TXT, azureText{pieces(v)})
	case "MX":
		n, host := numbersHost(v)
		s.MX = append(s.MX, azureMX{Host: host, Priority: n[0]})
	case "SRV":
		n, host := numbersHost(v)
		s.SRV = append(s.SRV, azureSRV{Host: host, Priority: n[0], Weight: n[1], Port: n[2]})
	case "CAA":
		flags, tag, value, _ := splitCAA(v)
		s.CAA = append(s.CAA, azureCAA{Tag: tag, Value: value, Flags: flags})
	}
}

func (p *azure) apply(ctx context.Context, zone string, changes []change) error {
	for _, c := range changes {
		to := p.base() + "/" + url.PathEscape(zone) + "/" + c.typ + "/" + url.PathEscape(c.name) + "?" + azureVersion
		set, h := azureSet{}, http.Header{"If-None-Match": {"*"}}
		if len(c.have) > 0 {
			if old, ok := c.have[0].raw.(*azureSet); ok {
				set.Props.Metadata, h = old.Props.Metadata, http.Header{"If-Match": {old.ETag}}
			}
		}
		if len(c.want) == 0 {
			if err := p.call(ctx, http.MethodDelete, to, h, nil, nil); err != nil {
				return err
			}
			continue
		}
		set.Props.TTL = seconds(c.want[0].rr)
		for _, e := range c.want {
			set.Props.add(c.typ, e.rr.Data)
		}
		if err := p.call(ctx, http.MethodPut, to, h, set, nil); err != nil {
			return err
		}
	}
	return nil
}
