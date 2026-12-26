package dnsprov

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "tencentcloud",
		Title: Text{"en": "Tencent Cloud DNSPod", "zh-CN": "腾讯云 DNSPod"},
		Ways: keyWay("https://console.cloud.tencent.com/cam/capi", []Param{
			{Name: "secret_id", Kind: KindText, Label: Text{"en": "SecretId"}},
			{Name: "secret_key", Kind: KindText, Secret: true, Label: Text{"en": "SecretKey"}},
		}, right{"dnspod:DescribeDomainList", []act{actList}}, right{"dnspod:DescribeRecordList", []act{actRead}},
			right{"dnspod:CreateRecord", []act{actWrite}}, right{"dnspod:ModifyRecord", []act{actWrite}}, right{"dnspod:DeleteRecord", []act{actWrite}}),
		Can:     full(allTypes, 1, 604800),
		PlanTTL: true,
		open:    func(c *client) api { return &tencent{c} },
	})
}

// tencent speaks the DNSPod API of Tencent Cloud (2021-03-23), signed with
// TC3-HMAC-SHA256. Only enabled records of the default line are read and
// changed.
type tencent struct{ *client }

const (
	tencentHost = "dnspod.tencentcloudapi.com"
	// The default line. The API wants its name even next to the id.
	tencentLineID = "0"
	tencentLine   = "默认"
	tencentPage   = 3000
	tencentType   = "application/json"
)

type tencentRecord struct {
	Weight   *uint64 `json:"Weight"`
	Value    string  `json:"Value"`
	Status   string  `json:"Status"`
	Name     string  `json:"Name"`
	LineID   string  `json:"LineId"`
	Type     string  `json:"Type"`
	RecordID uint64  `json:"RecordId"`
	TTL      int64   `json:"TTL"`
	MX       uint64  `json:"MX"`
}

type tencentError struct {
	Code    string `json:"Code"`
	Message string `json:"Message"`
}

func (p *tencent) call(ctx context.Context, action string, in map[string]any, out any) error {
	body, err := p.encode(in)
	if err != nil {
		return err
	}
	now := p.now().UTC()
	h := http.Header{}
	h.Set("Content-Type", tencentType)
	h.Set("X-Tc-Action", action)
	h.Set("X-Tc-Version", "2021-03-23")
	h.Set("X-Tc-Timestamp", strconv.FormatInt(now.Unix(), 10))
	h.Set("Authorization", tc3Sign(p.params["secret_id"], p.params["secret_key"], "dnspod", tencentHost, tencentType, action, body, now))
	a, err := p.do(ctx, request{method: http.MethodPost, url: "https://" + tencentHost, header: h, body: body})
	if err != nil {
		return err
	}
	// Errors come with status 200.
	var wrap struct{ Response json.RawMessage }
	if err := p.decode(a, &wrap); err != nil {
		return err
	}
	var bad struct {
		Error *tencentError `json:"Error"`
	}
	if err := json.Unmarshal(wrap.Response, &bad); err != nil || a.status >= 300 && bad.Error == nil {
		return p.unexpected(a)
	}
	if bad.Error != nil {
		return p.refused(a, bad.Error)
	}
	if out == nil {
		return nil
	}
	return p.decode(answer{status: a.status, body: wrap.Response}, out)
}

func (p *tencent) refused(a answer, bad *tencentError) *Error {
	e := p.failed(a, bad.Code, bad.Message)
	switch class, _, _ := strings.Cut(bad.Code, "."); class {
	case "AuthFailure":
		e.Kind = KindAuth
	case "UnauthorizedOperation":
		e.Kind = KindPermission
	case "RequestLimitExceeded":
		e.Kind = KindRate
	case "InternalError", "ServiceUnavailable":
		e.Kind = KindUnavailable
	}
	switch bad.Code {
	case "OperationDenied.NoPermissionToOperateDomain", "FailedOperation.NotDomainOwner", "InvalidParameterValue.DomainNotExists", "ResourceNotFound.NoDataOfDomain":
		e.Kind = KindZone
	}
	return e
}

// tc3Sign signs a POST of "/".
func tc3Sign(id, key, service, host, contentType, action string, body []byte, now time.Time) string {
	const signed = "content-type;host;x-tc-action"
	sum := sha256.Sum256(body)
	canonical := "POST\n/\n\ncontent-type:" + contentType + "\nhost:" + host + "\nx-tc-action:" + strings.ToLower(action) + "\n\n" + signed + "\n" + hex.EncodeToString(sum[:])
	sum = sha256.Sum256([]byte(canonical))
	day := now.UTC().Format(time.DateOnly)
	scope := day + "/" + service + "/tc3_request"
	k := hmacSHA256([]byte("TC3"+key), day)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "tc3_request")
	sig := hmacSHA256(k, "TC3-HMAC-SHA256\n"+strconv.FormatInt(now.Unix(), 10)+"\n"+scope+"\n"+hex.EncodeToString(sum[:]))
	return "TC3-HMAC-SHA256 Credential=" + id + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(sig)
}

func (p *tencent) list(ctx context.Context, zone, name string) ([]entry, error) {
	in := map[string]any{"Domain": zone, "Limit": tencentPage, "ErrorOnEmpty": "no"}
	if name != "" {
		in["SubDomain"] = name
	}
	var out []entry
	for offset := 0; ; {
		in["Offset"] = offset
		var body struct {
			RecordList      []tencentRecord
			RecordCountInfo struct{ TotalCount int }
		}
		if err := p.call(ctx, "DescribeRecordList", in, &body); err != nil {
			return nil, err
		}
		for _, r := range body.RecordList {
			if r.Status != "ENABLE" {
				continue
			}
			rr := Record{Name: r.Name, Type: r.Type, Data: r.Value, TTL: time.Duration(r.TTL) * time.Second}
			if priorityApart(r.Type) {
				rr.Data = strconv.FormatUint(r.MX, 10) + " " + r.Value
			}
			out = append(out, entry{id: strconv.FormatUint(r.RecordID, 10), rr: rr, raw: r, foreign: r.LineID != tencentLineID, altered: r.Weight != nil})
		}
		offset += len(body.RecordList)
		if offset >= body.RecordCountInfo.TotalCount || len(body.RecordList) == 0 {
			return out, nil
		}
	}
}

func (p *tencent) values(zone string, rr Record) map[string]any {
	in := map[string]any{"Domain": zone, "SubDomain": rr.Name, "RecordType": rr.Type, "RecordLine": tencentLine, "RecordLineId": tencentLineID,
		"Value": rr.Data, "TTL": seconds(rr)}
	if priorityApart(rr.Type) {
		prio, rest, _ := strings.Cut(rr.Data, " ")
		n, _ := strconv.ParseUint(prio, 10, 16)
		in["MX"], in["Value"] = n, rest
	}
	return in
}

func (p *tencent) apply(ctx context.Context, zone string, changes []change) error {
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		in := p.values(zone, rr)
		return p.call(ctx, "CreateRecord", in, nil)
	}, func(ctx context.Context, e entry) error {
		in := p.values(zone, e.rr)
		old, _ := e.raw.(tencentRecord)
		in["RecordId"] = old.RecordID
		if old.Weight != nil {
			in["Weight"] = *old.Weight // left out, it would be cleared
		}
		return p.call(ctx, "ModifyRecord", in, nil)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, "DeleteRecord", map[string]any{"Domain": zone, "RecordId": json.Number(e.id)}, nil)
	})
}

func (p *tencent) zones(ctx context.Context) ([]string, error) {
	var out []string
	for {
		var body struct {
			DomainList      []struct{ Name string }
			DomainCountInfo struct{ DomainTotal int }
		}
		if err := p.call(ctx, "DescribeDomainList", map[string]any{"Limit": tencentPage, "Offset": len(out)}, &body); err != nil {
			return nil, err
		}
		for _, d := range body.DomainList {
			out = append(out, d.Name)
		}
		if len(out) >= body.DomainCountInfo.DomainTotal || len(body.DomainList) == 0 {
			return out, nil
		}
	}
}

// mayWrite deletes a record whose number is nobody's in the zone.
func (p *tencent) mayWrite(ctx context.Context, zone string) error {
	err := p.call(ctx, "DeleteRecord", map[string]any{"Domain": zone, "RecordId": 1}, nil)
	return asked(err, "InvalidParameter.RecordIdInvalid")
}

// minTTL finds the zone's plan and what the plan allows.
func (p *tencent) minTTL(ctx context.Context, zone string) (time.Duration, error) {
	var domain struct{ DomainInfo struct{ Grade string } }
	if err := p.call(ctx, "DescribeDomain", map[string]any{"Domain": zone}, &domain); err != nil {
		return 0, err
	}
	var plans struct {
		Info []struct {
			DomainGrade string
			MinTTL      int64 `json:"MinTtl"`
		}
	}
	if err := p.call(ctx, "DescribePackageDetail", map[string]any{}, &plans); err != nil {
		return 0, err
	}
	for _, plan := range plans.Info {
		if strings.EqualFold(plan.DomainGrade, domain.DomainInfo.Grade) && plan.MinTTL > 0 {
			return time.Duration(plan.MinTTL) * time.Second, nil
		}
	}
	return planFloor, nil
}
