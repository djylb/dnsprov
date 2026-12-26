package dnsprov

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "volcengine",
		Title: Text{"en": "Volcengine DNS", "zh-CN": "火山引擎云解析 DNS"},
		Ways: keyWay("https://console.volcengine.com/iam/keymanage", []Param{accessKeyID, secretAccessKey},
			right{"dns:ListZones", []act{actList}}, right{"dns:ListRecords", []act{actRead}}, right{"dns:CreateRecord", []act{actWrite}},
			right{"dns:UpdateRecord", []act{actWrite}}, right{"dns:DeleteRecord", []act{actWrite}}),
		Can:     full(commonTypes, 1, 86400),
		PlanTTL: true,
		open:    func(c *client) api { return &volcengine{c} },
	})
}

// volcengine speaks the Volcengine DNS API of 2018-08-01 (single records).
//
// Only enabled records of the default line are read and changed.
type volcengine struct{ *client }

const (
	volcengineHost = "dns.volcengineapi.com"
	volcengineLine = "default"
	volcenginePage = 500
)

var volcengineAuth = scoped{alg: "HMAC-SHA256", region: "cn-beijing", service: "dns", last: "request", date: "X-Date"}

type volcengineRecord struct {
	Weight   *int64 `json:"Weight,omitempty"`
	Enable   *bool  `json:"Enable,omitempty"`
	RecordID string `json:"RecordID,omitempty"`
	Host     string `json:"Host"`
	Type     string `json:"Type"`
	Line     string `json:"Line"`
	Value    string `json:"Value"`
	ZID      int64  `json:"ZID,omitempty"`
	TTL      int64  `json:"TTL"`
}

type volcengineZone struct {
	ZoneName  string `json:"ZoneName"`
	TradeCode string `json:"TradeCode"`
	ZID       int64  `json:"ZID"`
}

// call reads with parameters in the query and writes with a body.
func (p *volcengine) call(ctx context.Context, action string, query map[string]string, in, out any) error {
	r := request{method: http.MethodGet, header: http.Header{}}
	if in != nil {
		var err error
		if r.body, err = p.encode(in); err != nil {
			return err
		}
		r.method = http.MethodPost
		r.header.Set("Content-Type", "application/json")
	}
	all := map[string]string{"Action": action, "Version": "2018-08-01"}
	maps.Copy(all, query)
	q := sortedQuery(all)
	r.header.Set("X-Content-Sha256", sha256Hex(r.body))
	volcengineAuth.sign(r.header, p.params["access_key_id"], p.params["secret_access_key"], r.method, volcengineHost, "/", q, r.body, p.now())
	r.url = "https://" + volcengineHost + "/?" + q
	a, err := p.do(ctx, r)
	if err != nil {
		return err
	}
	var body struct {
		ResponseMetadata struct {
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"ResponseMetadata"`
		Result json.RawMessage `json:"Result"`
	}
	if err := p.decode(a, &body); err != nil {
		return err
	}
	bad := body.ResponseMetadata.Error
	if bad == nil && a.status < 300 {
		if out == nil {
			return nil
		}
		return p.decode(answer{status: a.status, body: body.Result}, out)
	}
	if bad == nil {
		return p.failed(a, "", "")
	}
	e := p.failed(a, bad.Code, bad.Message)
	switch bad.Code {
	case "ErrZoneNotFound":
		e.Kind = KindZone
	case "AccessDenied": // comes with status 401
		e.Kind = KindPermission
	}
	return e
}

type volcengineZones struct {
	Zones []volcengineZone `json:"Zones"`
}

func (p *volcengine) zones(ctx context.Context) ([]string, error) {
	const size = 100
	var out []string
	for page := 1; ; page++ {
		var body volcengineZones
		if err := p.call(ctx, "ListZones", map[string]string{"PageNumber": strconv.Itoa(page), "PageSize": strconv.Itoa(size)}, nil, &body); err != nil {
			return nil, err
		}
		for _, z := range body.Zones {
			out = append(out, z.ZoneName)
		}
		if len(body.Zones) == 0 {
			return out, nil
		}
	}
}

// mayWrite deletes a record with an id that none has.
func (p *volcengine) mayWrite(ctx context.Context, _ string) error {
	return asked(p.call(ctx, "DeleteRecord", nil, map[string]string{"RecordID": "0"}, nil))
}

func (p *volcengine) zone(ctx context.Context, zone string) (volcengineZone, error) {
	var body volcengineZones
	if err := p.call(ctx, "ListZones", map[string]string{"Key": zone, "SearchMode": "exact", "PageSize": "100"}, nil, &body); err != nil {
		return volcengineZone{}, lacking(err, "dns:ListZones")
	}
	for _, z := range body.Zones {
		if canonZone(z.ZoneName) == zone {
			return z, nil
		}
	}
	return volcengineZone{}, p.noZone(zone)
}

func (p *volcengine) list(ctx context.Context, zone, name string) ([]entry, error) {
	z, err := p.zone(ctx, zone)
	if err != nil {
		return nil, err
	}
	q := map[string]string{"ZID": strconv.FormatInt(z.ZID, 10), "PageSize": strconv.Itoa(volcenginePage)}
	if name != "" {
		q["Host"], q["SearchMode"] = name, "exact"
	}
	var out []entry
	for page, seen := 1, 0; ; page++ {
		q["PageNumber"] = strconv.Itoa(page)
		var body struct {
			Records    []volcengineRecord `json:"Records"`
			TotalCount int                `json:"TotalCount"`
		}
		if err := p.call(ctx, "ListRecords", q, nil, &body); err != nil {
			return nil, err
		}
		for _, r := range body.Records {
			if r.Enable == nil || *r.Enable {
				out = append(out, entry{id: r.RecordID, raw: r.Weight, foreign: r.Line != volcengineLine, rr: Record{Name: r.Host, Type: r.Type, Data: r.Value, TTL: time.Duration(r.TTL) * time.Second}})
			}
		}
		seen += len(body.Records)
		if seen >= body.TotalCount || len(body.Records) == 0 {
			return out, nil
		}
	}
}

func volcengineOf(rr Record) volcengineRecord {
	r := volcengineRecord{Host: rr.Name, Type: rr.Type, Line: volcengineLine, Value: rr.Data, TTL: seconds(rr)}
	switch rr.Type {
	case "CNAME", "NS", "MX", "SRV": // hosts are taken without the final dot
		r.Value = strings.TrimSuffix(r.Value, ".")
	}
	return r
}

func (p *volcengine) apply(ctx context.Context, zone string, changes []change) error {
	z, err := p.zone(ctx, zone)
	if err != nil {
		return err
	}
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		r := volcengineOf(rr)
		r.ZID = z.ZID
		return p.call(ctx, "CreateRecord", nil, r, nil)
	}, func(ctx context.Context, e entry) error {
		r := volcengineOf(e.rr)
		r.RecordID = e.id
		r.Weight, _ = e.raw.(*int64)
		return p.call(ctx, "UpdateRecord", nil, r, nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, "DeleteRecord", nil, map[string]string{"RecordID": e.id}, nil)
	})
}

// minTTL is the limit of the zone's edition, as the documentation of the
// editions gives it.
func (p *volcengine) minTTL(ctx context.Context, zone string) (time.Duration, error) {
	z, err := p.zone(ctx, zone)
	if err != nil {
		return planFloor, err
	}
	switch edition, _, _ := strings.Cut(z.TradeCode, "_"); edition {
	case "professional":
		return 300 * time.Second, nil
	case "enterprise":
		return time.Minute, nil
	case "ultimate":
		return time.Second, nil
	}
	return planFloor, nil
}
