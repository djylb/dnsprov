package dnsprov

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "alidns",
		Title: Text{"en": "Alibaba Cloud DNS", "zh-CN": "阿里云云解析 DNS"},
		Ways: keyWay("https://ram.console.aliyun.com/profile/access-keys", []Param{
			{Name: "access_key_id", Kind: KindText, Label: Text{"en": "AccessKey ID"}},
			{Name: "access_key_secret", Kind: KindText, Secret: true, Label: Text{"en": "AccessKey Secret"}},
		}, right{"alidns:DescribeDomains", []act{actList}}, right{"alidns:DescribeDomainRecords", []act{actRead}},
			right{"alidns:AddDomainRecord", []act{actWrite}}, right{"alidns:UpdateDomainRecord", []act{actWrite}}, right{"alidns:DeleteDomainRecord", []act{actWrite}}),
		Can:     full(allTypes, 1, 86400),
		PlanTTL: true,
		open:    func(c *client) api { return &alidns{c} },
	})
}

// alidns speaks the Alibaba Cloud DNS API of 2015-01-09, signed with
// ACS3-HMAC-SHA256. Only enabled records of the default line are read and
// changed.
type alidns struct{ *client }

const (
	alidnsHost    = "alidns.aliyuncs.com"
	alidnsVersion = "2015-01-09"
	alidnsLine    = "default"
	alidnsPage    = 500
)

type alidnsRecord struct {
	Locked   bool   `json:"Locked,omitempty"`
	RecordID string `json:"RecordId"`
	RR       string `json:"RR"`
	Type     string `json:"Type"`
	Value    string `json:"Value"`
	Line     string `json:"Line"`
	Status   string `json:"Status"`
	TTL      int64  `json:"TTL"`
	Priority int64  `json:"Priority"`
}

// call makes one signed request; the parameters are in the query, as the API
// describes them.
func (p *alidns) call(ctx context.Context, action string, params map[string]string, out any) error {
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(p.rand, nonce); err != nil {
		return p.lost(err)
	}
	head := map[string]string{
		"host":                  alidnsHost,
		"x-acs-action":          action,
		"x-acs-version":         alidnsVersion,
		"x-acs-date":            p.now().UTC().Format("2006-01-02T15:04:05Z"),
		"x-acs-signature-nonce": hex.EncodeToString(nonce),
	}
	query := sortedQuery(params)
	auth := acsSign(p.params["access_key_id"], p.params["access_key_secret"], query, head)
	h := http.Header{"Authorization": {auth}}
	for k, v := range head {
		if k != "host" {
			h.Set(k, v)
		}
	}
	a, err := p.do(ctx, request{method: http.MethodPost, url: "https://" + alidnsHost + "/?" + query, header: h})
	if err != nil {
		return err
	}
	if a.status < 300 {
		return p.decode(a, out)
	}
	var bad struct{ Code, Message string }
	if err := p.decode(a, &bad); err != nil {
		return err
	}
	e := p.failed(a, bad.Code, bad.Message)
	switch code, _, _ := strings.Cut(bad.Code, "."); {
	case code == "Throttling":
		e.Kind = KindRate
	case code == "InvalidAccessKeyId", code == "InvalidAccessKeySecret", code == "SignatureDoesNotMatch",
		code == "IncompleteSignature":
		e.Kind = KindAuth
	case code == "Forbidden", code == "NoPermission":
		e.Kind = KindPermission
	case bad.Code == "InvalidDomainName.NoExist":
		e.Kind = KindZone
	case e.Kind == KindPermission:
		e.Kind = KindRefused // 403 also stands for records that are locked
	}
	return e
}

// sortedQuery is the query as the signatures want it: sorted and escaped by RFC 3986.
func sortedQuery(params map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(params)) {
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(escape3986(k) + "=" + escape3986(params[k]))
	}
	return b.String()
}

func escape3986(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// acsSign signs a POST of "/" without a body. It adds the header of the
// body's hash to head and signs all of head.
func acsSign(id, secret, query string, head map[string]string) string {
	sum := sha256.Sum256(nil)
	hash := hex.EncodeToString(sum[:])
	head["x-acs-content-sha256"] = hash
	names := slices.Sorted(maps.Keys(head))
	var b strings.Builder
	b.WriteString("POST\n/\n" + query + "\n")
	for _, n := range names {
		b.WriteString(n + ":" + head[n] + "\n")
	}
	signed := strings.Join(names, ";")
	b.WriteString("\n" + signed + "\n" + hash)
	sum = sha256.Sum256([]byte(b.String()))
	sig := hmacSHA256([]byte(secret), "ACS3-HMAC-SHA256\n"+hex.EncodeToString(sum[:]))
	return "ACS3-HMAC-SHA256 Credential=" + id + ",SignedHeaders=" + signed + ",Signature=" + hex.EncodeToString(sig)
}

func hmacSHA256(key []byte, text string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(text))
	return m.Sum(nil)
}

func (p *alidns) list(ctx context.Context, zone, name string) ([]entry, error) {
	q := map[string]string{"DomainName": zone, "PageSize": strconv.Itoa(alidnsPage)}
	if name != "" {
		q["SearchMode"], q["RRKeyWord"] = "COMBINATION", name // exact
	}
	var out []entry
	for page, seen := 1, 0; ; page++ {
		q["PageNumber"] = strconv.Itoa(page)
		var body struct {
			DomainRecords struct{ Record []alidnsRecord }
			TotalCount    int
		}
		if err := p.call(ctx, "DescribeDomainRecords", q, &body); err != nil {
			return nil, err
		}
		for _, r := range body.DomainRecords.Record {
			if !strings.EqualFold(r.Status, "enable") {
				continue
			}
			rr := Record{ReadOnly: r.Locked, Name: r.RR, Type: r.Type, Data: r.Value, TTL: time.Duration(r.TTL) * time.Second}
			if priorityApart(r.Type) {
				rr.Data = strconv.FormatInt(r.Priority, 10) + " " + r.Value
			}
			out = append(out, entry{id: r.RecordID, rr: rr, foreign: r.Line != alidnsLine})
		}
		seen += len(body.DomainRecords.Record)
		if seen >= body.TotalCount || len(body.DomainRecords.Record) == 0 {
			return out, nil
		}
	}
}

// priorityApart: Alibaba Cloud and Tencent Cloud keep the first number of
// these values in a field of its own. Tencent documents it for all three,
// Alibaba only for MX.
func priorityApart(typ string) bool { return typ == "MX" || typ == "HTTPS" || typ == "SVCB" }

func (p *alidns) values(rr Record) map[string]string {
	q := map[string]string{"RR": rr.Name, "Type": rr.Type, "Value": rr.Data, "Line": alidnsLine, "TTL": strconv.FormatInt(seconds(rr), 10)}
	if priorityApart(rr.Type) {
		q["Priority"], q["Value"], _ = strings.Cut(rr.Data, " ")
	}
	switch rr.Type {
	case "CNAME", "NS", "MX", "SRV": // hosts are taken without the final dot
		q["Value"] = strings.TrimSuffix(q["Value"], ".")
	}
	return q
}

func (p *alidns) apply(ctx context.Context, zone string, changes []change) error {
	var done struct{}
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		q := p.values(rr)
		q["DomainName"] = zone
		return p.call(ctx, "AddDomainRecord", q, &done)
	}, func(ctx context.Context, e entry) error {
		q := p.values(e.rr)
		q["RecordId"] = e.id
		return p.call(ctx, "UpdateDomainRecord", q, &done)
	}, func(ctx context.Context, e entry) error {
		return p.call(ctx, "DeleteDomainRecord", map[string]string{"RecordId": e.id}, &done)
	})
}

func (p *alidns) zones(ctx context.Context) ([]string, error) {
	const size = 100
	var out []string
	for page := 1; ; page++ {
		var body struct {
			Domains struct {
				Domain []struct{ DomainName string }
			}
			TotalCount int
		}
		if err := p.call(ctx, "DescribeDomains", map[string]string{"PageSize": strconv.Itoa(size), "PageNumber": strconv.Itoa(page)}, &body); err != nil {
			return nil, err
		}
		for _, d := range body.Domains.Domain {
			out = append(out, d.DomainName)
		}
		if len(out) >= body.TotalCount || len(body.Domains.Domain) == 0 {
			return out, nil
		}
	}
}

// mayWrite adds an address that is none. A right may be given for one domain
// only, so the question has to name it, which a deletion by id does not. The
// refusal of the address does not prove the right: which of the two is looked
// at first is not documented.
func (p *alidns) mayWrite(ctx context.Context, zone string) error {
	q := p.values(Record{Name: "_dnsprov", Type: "A", Data: "none", TTL: planFloor})
	q["DomainName"] = zone
	var done struct{}
	return p.call(ctx, "AddDomainRecord", q, &done)
}

func (p *alidns) minTTL(ctx context.Context, zone string) (time.Duration, error) {
	var body struct {
		MinTTL int64 `json:"MinTtl"`
	}
	err := p.call(ctx, "DescribeDomainInfo", map[string]string{"DomainName": zone}, &body)
	if err == nil && body.MinTTL <= 0 {
		return planFloor, nil
	}
	return time.Duration(body.MinTTL) * time.Second, err
}
