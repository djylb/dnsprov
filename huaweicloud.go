package dnsprov

import (
	"context"
	"encoding/hex"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
)

func init() {
	region := Param{
		Name: "region", Kind: KindText, Optional: true, Default: "cn-south-1", Pattern: "[a-z0-9-]+",
		Label: Text{"en": "Region", "zh-CN": "区域"},
	}
	register(Method{
		Name:  "huaweicloud",
		Title: Text{"en": "Huawei Cloud DNS", "zh-CN": "华为云 DNS"},
		Ways: keyWay("https://console.huaweicloud.com/iam/#/mine/accessKey", []Param{accessKeyID, secretAccessKey, region},
			right{"dns:zone:list", []act{actList}}, right{"dns:recordset:list", []act{actRead}}, right{"dns:recordset:create", []act{actWrite}},
			right{"dns:recordset:update", []act{actWrite}}, right{"dns:recordset:delete", []act{actWrite}}),
		Can:  full(commonTypes, 1, math.MaxInt32),
		open: func(c *client) api { return &huaweicloud{c} },
	})
}

// huaweicloud speaks the Huawei Cloud DNS API v2.1 (whole record sets with a
// line). A set has a weight and a description, which an update has to repeat.
//
// Only sets of the default line are read and changed. Where the user has
// split one into several with weights, it is not changed.
type huaweicloud struct{ *client }

const huaweicloudLine = "default_view"

type huaweicloudSet struct {
	Weight      *int32   `json:"weight,omitempty"`
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Line        string   `json:"line,omitempty"`
	Status      string   `json:"status,omitempty"`
	Description string   `json:"description,omitempty"`
	Records     []string `json:"records"`
	TTL         int64    `json:"ttl"`
}

func (p *huaweicloud) call(ctx context.Context, method, path string, query map[string]string, in, out any) error {
	r := request{method: method, header: http.Header{}}
	if in != nil {
		var err error
		if r.body, err = p.encode(in); err != nil {
			return err
		}
		r.header.Set("Content-Type", "application/json")
	}
	q := sortedQuery(query)
	huaweiSign(r.header, p.params["access_key_id"], p.params["secret_access_key"], method, path, q, r.body, p.now())
	r.url = "https://dns." + p.params["region"] + ".myhuaweicloud.com" + path + "?" + q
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
	// The gateway in front of the service has its own names.
	var bad struct {
		Code     string `json:"code"`
		Message  string `json:"message"`
		GateCode string `json:"error_code"`
		GateMsg  string `json:"error_msg"`
	}
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	e := p.failed(a, bad.Code+bad.GateCode, bad.Message+bad.GateMsg)
	if strings.Contains(e.Message, "over ratelimit") {
		e.Kind = KindRate
	}
	return e
}

// huaweiSign signs the date only, as Huawei's SDK does.
func huaweiSign(h http.Header, id, key, method, path, query string, body []byte, now time.Time) {
	const alg = "SDK-HMAC-SHA256"
	stamp := now.UTC().Format("20060102T150405Z")
	h.Set("X-Sdk-Date", stamp)
	canonical := method + "\n" + strings.TrimSuffix(path, "/") + "/\n" + query + "\nx-sdk-date:" + stamp + "\n\nx-sdk-date\n" + sha256Hex(body)
	sig := hmacSHA256([]byte(key), alg+"\n"+stamp+"\n"+sha256Hex([]byte(canonical)))
	h.Set("Authorization", alg+" Access="+id+", SignedHeaders=x-sdk-date, Signature="+hex.EncodeToString(sig))
}

type huaweicloudZones struct {
	Zones []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"zones"`
	Links struct {
		Next string `json:"next"`
	} `json:"links"`
}

// zoneList reads the public zones, with a name those that contain it.
func (p *huaweicloud) zoneList(ctx context.Context, name string) (names, ids []string, err error) {
	q := map[string]string{"type": "public", "limit": "500"}
	if name != "" {
		q["name"] = name
	}
	for {
		var body huaweicloudZones
		if err := p.call(ctx, http.MethodGet, "/v2/zones", q, nil, &body); err != nil {
			return nil, nil, err
		}
		for _, z := range body.Zones {
			names, ids = append(names, z.Name), append(ids, z.ID)
			q["marker"] = z.ID
		}
		if body.Links.Next == "" || len(body.Zones) == 0 {
			return names, ids, nil
		}
	}
}

func (p *huaweicloud) zones(ctx context.Context) ([]string, error) {
	names, _, err := p.zoneList(ctx, "")
	return names, err
}

// mayWrite deletes a record set with an id that none has.
func (p *huaweicloud) mayWrite(ctx context.Context, zone string) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	return asked(p.call(ctx, http.MethodDelete, path+"/"+strings.Repeat("0", 32), nil, nil, nil))
}

func (p *huaweicloud) zonePath(ctx context.Context, zone string) (string, error) {
	names, ids, err := p.zoneList(ctx, zone)
	if err != nil {
		return "", lacking(err, "dns:zone:list")
	}
	for i, name := range names {
		if canonZone(name) == zone {
			return "/v2.1/zones/" + ids[i] + "/recordsets", nil
		}
	}
	return "", p.noZone(zone)
}

func (p *huaweicloud) list(ctx context.Context, zone, name string) ([]entry, error) {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return nil, err
	}
	q := map[string]string{"limit": "500"}
	if name != "" {
		q["name"] = absName(name, zone) // also finds the names below it
	}
	var out []entry
	for {
		var body struct {
			Sets  []*huaweicloudSet `json:"recordsets"`
			Links struct {
				Next string `json:"next"`
			} `json:"links"`
		}
		if err := p.call(ctx, http.MethodGet, path, q, nil, &body); err != nil {
			return nil, err
		}
		for _, s := range body.Sets {
			served := s.Status == "ACTIVE" || s.Status == "PENDING_CREATE" || s.Status == "PENDING_UPDATE"
			if !served {
				continue
			}
			for _, v := range s.Records {
				if s.Type == "TXT" {
					v = unquote(v)
				}
				out = append(out, entry{id: s.ID, raw: s, foreign: s.Line != huaweicloudLine, altered: s.Weight != nil && *s.Weight != 1, rr: Record{Name: s.Name, Type: s.Type, Data: v, TTL: time.Duration(s.TTL) * time.Second}})
			}
		}
		if body.Links.Next == "" || len(body.Sets) == 0 {
			return out, nil
		}
		q["marker"] = body.Sets[len(body.Sets)-1].ID
	}
}

// check: how the API takes escapes is not documented.
func (p *huaweicloud) check(rr Record) error { return p.noText(rr, "\"\\") }

func (p *huaweicloud) apply(ctx context.Context, zone string, changes []change) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	for _, c := range changes {
		if slices.ContainsFunc(c.have, func(e entry) bool { return e.id != c.have[0].id }) {
			return p.refuse("%s has several %s record sets with weights", absName(c.name, zone), c.typ)
		}
	}
	for _, c := range changes {
		old := new(huaweicloudSet)
		if len(c.have) > 0 {
			old, _ = c.have[0].raw.(*huaweicloudSet)
		}
		set := huaweicloudSet{Name: absName(c.name, zone) + ".", Type: c.typ}
		for _, e := range c.want {
			rr := e.rr
			if c.typ == "TXT" {
				rr.Data = quote(rr.Data)
				// What is there already goes back as it came.
				if i := slices.IndexFunc(old.Records, func(v string) bool { return unquote(v) == e.rr.Data }); i >= 0 {
					rr.Data = old.Records[i]
				}
			}
			set.Records, set.TTL = append(set.Records, rr.Data), seconds(rr)
		}
		switch {
		case len(c.have) == 0:
			set.Line = huaweicloudLine
			err = p.call(ctx, http.MethodPost, path, nil, set, nil)
		case len(c.want) == 0:
			err = p.call(ctx, http.MethodDelete, path+"/"+c.have[0].id, nil, nil, nil)
		default:
			set.Weight, set.Description = old.Weight, old.Description
			err = p.call(ctx, http.MethodPut, path+"/"+c.have[0].id, nil, set, nil)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
