package dnsprov

import (
	"context"
	"encoding/xml"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "route53",
		Title: Text{"en": "Amazon Route 53"},
		Ways: keyWay("https://console.aws.amazon.com/iam/home#/security_credentials", []Param{accessKeyID, secretAccessKey, {
			Name: "hosted_zone_id", Kind: KindText, Optional: true, Pattern: "[A-Z0-9]{1,32}", Label: Text{"en": "Hosted zone ID"},
			Hint: Text{"en": "Only for a key that cannot list the hosted zones", "zh-CN": "仅用于无权列出托管区域的密钥"},
		}}, right{"route53:ListHostedZones", []act{actList}}, right{"route53:ListResourceRecordSets", []act{actRead}},
			right{"route53:ChangeResourceRecordSets", []act{actWrite}}),
		Can:  full(allTypes, 1, math.MaxInt32),
		open: func(c *client) api { return &route53{c} },
	})
}

// route53 speaks the Amazon Route 53 API of 2013-04-01 (whole record sets,
// XML).
//
// Alias records and records with a routing policy are the user's: they are
// neither read nor changed. A set is deleted as it was read and created anew
// in one change that Amazon makes completely or not at all, so a value that
// somebody else adds in between is not lost, and an alias is not replaced.
type route53 struct{ *client }

const (
	route53Host = "route53.amazonaws.com"
	route53Path = "/2013-04-01/"
	// The limits of one change.
	route53Values = 1000
	route53Chars  = 32000
)

var route53Auth = scoped{alg: "AWS4-HMAC-SHA256", keyPrefix: "AWS4", region: "us-east-1", service: "route53", last: "aws4_request", date: "X-Amz-Date"}

// route53Set has the fields in the order of the API's schema.
type route53Set struct {
	Name          string         `xml:"Name"`
	Type          string         `xml:"Type"`
	SetIdentifier string         `xml:"SetIdentifier,omitempty"`
	TTL           int64          `xml:"TTL"`
	Records       []route53Value `xml:"ResourceRecords>ResourceRecord"`
	AliasTarget   *struct {
		Name string `xml:"DNSName"`
	} `xml:"AliasTarget"`
	HealthCheckID   string `xml:"HealthCheckId,omitempty"`
	TrafficPolicyID string `xml:"TrafficPolicyInstanceId,omitempty"`
}

type route53Value struct {
	Value string `xml:"Value"`
}

type route53Change struct {
	Action string      `xml:"Action"`
	Set    *route53Set `xml:"ResourceRecordSet"`
}

type route53Done struct {
	XMLName xml.Name `xml:"ChangeResourceRecordSetsResponse"`
}

type route53Batch struct {
	XMLName xml.Name        `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
	Changes []route53Change `xml:"ChangeBatch>Changes>Change"`
}

// route53Error covers both forms of an error; the second is that of a change
// that is refused.
type route53Error struct {
	Code     string   `xml:"Error>Code"`
	Message  string   `xml:"Error>Message"`
	Messages []string `xml:"Messages>Message"`
	XMLName  xml.Name
}

func (p *route53) call(ctx context.Context, method, path string, query map[string]string, in, out any) error {
	r := request{method: method, header: http.Header{}}
	if in != nil {
		var err error
		if r.body, err = xml.Marshal(in); err != nil {
			return p.lost(err)
		}
	}
	path, q := route53Path+path, sortedQuery(query)
	route53Auth.sign(r.header, p.params["access_key_id"], p.params["secret_access_key"], method, route53Host, path, q, r.body, p.now())
	r.header.Set("Content-Type", "application/xml")
	r.url = "https://" + route53Host + path + "?" + q
	a, err := p.do(ctx, r)
	if err != nil {
		return err
	}
	if a.status < 300 {
		return p.decodeAs(xml.Unmarshal, a, out)
	}
	var bad route53Error
	if err := p.decodeAs(xml.Unmarshal, a, &bad); err != nil {
		return err
	}
	if len(bad.Messages) > 0 {
		bad.Code, bad.Message = bad.XMLName.Local, strings.Join(bad.Messages, "; ")
	}
	e := p.failed(a, bad.Code, bad.Message)
	switch bad.Code {
	case "Throttling", "ThrottlingException", "PriorRequestNotComplete":
		e.Kind = KindRate
	case "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken", "MissingAuthenticationToken", "InvalidSignature":
		e.Kind = KindAuth
	case "NoSuchHostedZone":
		e.Kind = KindZone
	case "InvalidChangeBatch":
		for _, why := range []string{"not found", "do not match the current values", "already exists"} {
			if strings.Contains(e.Message, why) {
				e.Kind = KindUnavailable // the set was changed since it was read
			}
		}
	}
	return e
}

type route53Zone struct {
	ID      string `xml:"Id"`
	Name    string `xml:"Name"`
	Private bool   `xml:"Config>PrivateZone"`
}

func (p *route53) zones(ctx context.Context) ([]string, error) {
	var out []string
	q := map[string]string{"maxitems": "100"}
	for {
		var body struct {
			XMLName   xml.Name      `xml:"ListHostedZonesResponse"`
			Marker    string        `xml:"NextMarker"`
			Zones     []route53Zone `xml:"HostedZones>HostedZone"`
			Truncated bool          `xml:"IsTruncated"`
		}
		if err := p.call(ctx, http.MethodGet, "hostedzone", q, nil, &body); err != nil {
			return nil, err
		}
		for _, z := range body.Zones {
			if !z.Private {
				out = append(out, z.Name)
			}
		}
		if !body.Truncated {
			return out, nil
		}
		q["marker"] = body.Marker
	}
}

// mayWrite deletes a record that is not there.
func (p *route53) mayWrite(ctx context.Context, zone string) error {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	none := &route53Set{Name: "_dnsprov." + zone + ".", Type: "TXT", TTL: 1, Records: []route53Value{{`"none"`}}}
	var done route53Done
	err = p.call(ctx, http.MethodPost, path, nil, route53Batch{Changes: []route53Change{{"DELETE", none}}}, &done)
	return asked(err, "InvalidChangeBatch")
}

// zonePath finds the public zone; private ones may have the same name.
func (p *route53) zonePath(ctx context.Context, zone string) (string, error) {
	var body struct {
		XMLName xml.Name      `xml:"ListHostedZonesByNameResponse"`
		Zones   []route53Zone `xml:"HostedZones>HostedZone"`
	}
	if err := p.call(ctx, http.MethodGet, "hostedzonesbyname", map[string]string{"dnsname": zone + ".", "maxitems": "100"}, nil, &body); err != nil {
		id, lack := p.givenZone(err, "hosted_zone_id", "route53:ListHostedZonesByName")
		return "hostedzone/" + id + "/rrset", lack
	}
	var ids []string
	for _, z := range body.Zones {
		if canonZone(z.Name) == zone && !z.Private {
			ids = append(ids, strings.TrimPrefix(z.ID, "/hostedzone/"))
		}
	}
	if given := p.params["hosted_zone_id"]; slices.Contains(ids, given) {
		ids = []string{given}
	}
	switch len(ids) {
	case 0:
		return "", p.noZone(zone)
	case 1:
		return "hostedzone/" + ids[0] + "/rrset", nil
	}
	return "", p.fail(&Error{Kind: KindZone, Message: "there are several public zones " + zone + "; the hosted zone ID decides"})
}

func (p *route53) list(ctx context.Context, zone, name string) ([]entry, error) {
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return nil, err
	}
	q := map[string]string{"maxitems": "300"}
	if name != "" {
		q["name"] = absName(name, zone) + "." // where the list begins
	}
	var out []entry
	for {
		var body struct {
			XMLName   xml.Name      `xml:"ListResourceRecordSetsResponse"`
			Sets      []*route53Set `xml:"ResourceRecordSets>ResourceRecordSet"`
			Truncated bool          `xml:"IsTruncated"`
			Name      string        `xml:"NextRecordName"`
			Type      string        `xml:"NextRecordType"`
			ID        string        `xml:"NextRecordIdentifier"`
		}
		if err := p.call(ctx, http.MethodGet, path, q, nil, &body); err != nil {
			return nil, err
		}
		for _, s := range body.Sets {
			if s.AliasTarget != nil {
				out = append(out, entry{rr: Record{Name: octal(s.Name), Type: s.Type, Data: s.AliasTarget.Name, ReadOnly: true}, altered: true})
				continue
			}
			for _, v := range s.Records {
				rr := Record{ReadOnly: s.SetIdentifier != "" || s.TrafficPolicyID != "", Name: octal(s.Name), Type: s.Type, Data: v.Value, TTL: time.Duration(s.TTL) * time.Second}
				if s.Type == "TXT" {
					rr.Data = unquoteBase(v.Value, 8)
				}
				out = append(out, entry{rr: rr, raw: s, altered: rr.ReadOnly})
			}
		}
		if !body.Truncated || name != "" && canonName(octal(body.Name), zone) != name {
			return out, nil
		}
		q["name"], q["type"] = body.Name, body.Type
		delete(q, "identifier")
		if body.ID != "" {
			q["identifier"] = body.ID
		}
	}
}

// octal undoes the escapes of names: \052 is "*".
func octal(name string) string { return unquoteBase(`"`+name+`"`, 8) }

// quoteOctal is quote for an API that wants everything outside of printable
// ASCII as an octal escape.
func quoteOctal(text string) string {
	var b strings.Builder
	for _, c := range []byte(quote(text)) {
		if c < ' ' || c > '~' {
			b.WriteString(`\` + fmt.Sprintf("%03o", c))
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func (p *route53) apply(ctx context.Context, zone string, changes []change) error {
	for _, c := range changes {
		if len(c.have) == 0 && c.want[0].altered {
			return p.refuse("%s has a %s alias or record sets with a routing policy", absName(c.name, zone), c.typ)
		}
	}
	path, err := p.zonePath(ctx, zone)
	if err != nil {
		return err
	}
	var batch route53Batch
	values, chars := 0, 0
	send := func() error {
		var done route53Done
		err := p.call(ctx, http.MethodPost, path, nil, batch, &done)
		batch.Changes, values, chars = nil, 0, 0
		return err
	}
	for _, c := range changes {
		var both []route53Change // of one set, in one request
		var old *route53Set
		if len(c.have) > 0 {
			old, _ = c.have[0].raw.(*route53Set)
			both = append(both, route53Change{"DELETE", old})
		}
		if len(c.want) > 0 {
			set := &route53Set{Name: absName(c.name, zone) + ".", Type: c.typ, TTL: seconds(c.want[0].rr)}
			if old != nil {
				set.HealthCheckID = old.HealthCheckID
			}
			for _, e := range c.want {
				v := e.rr.Data
				if c.typ == "TXT" {
					v = quoteOctal(v)
				}
				set.Records = append(set.Records, route53Value{v})
			}
			both = append(both, route53Change{"CREATE", set})
		}
		n, size := 0, 0
		for _, ch := range both {
			n += len(ch.Set.Records)
			for _, v := range ch.Set.Records {
				size += len(v.Value)
			}
		}
		if len(batch.Changes) > 0 && (values+n > route53Values || chars+size > route53Chars) {
			if err := send(); err != nil {
				return err
			}
		}
		batch.Changes = slices.Concat(batch.Changes, both)
		values, chars = values+n, chars+size
	}
	return send()
}
