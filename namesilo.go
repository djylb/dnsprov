package dnsprov

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func init() {
	register(Method{
		Name:  "namesilo",
		Title: Text{"en": "NameSilo"},
		Ways: tokenWay("https://www.namesilo.com/account/api-manager", []Param{{Name: "api_key", Kind: KindText, Secret: true, Label: Text{"en": "API key", "zh-CN": "API 密钥"}}},
			right{"API key", []act{actList, actRead}}, right{"API key that is not read-only", []act{actWrite}}),
		Can:  full([]string{"A", "AAAA", "CNAME", "TXT", "MX", "CAA"}, 3600, 2592000),
		open: func(c *client) api { return &namesilo{c} },
	})
}

// namesilo speaks the NameSilo API version 1 (single records). Every call is
// a GET with the key in the query, so no URL may get into an error. SRV is
// left out: a priority is documented for MX alone.
type namesilo struct{ *client }

const namesiloAPI = "https://www.namesilo.com/api/"

// namesiloList is a list that is written without brackets when it has one
// element.
type namesiloList[T any] []T

func (l *namesiloList[T]) UnmarshalJSON(b []byte) error {
	if b = bytes.TrimSpace(b); len(b) == 0 || b[0] != '[' {
		b = append(append([]byte("["), b...), ']')
	}
	var all []T
	if err := json.Unmarshal(b, &all); err != nil {
		return fmt.Errorf("list: %w", err)
	}
	*l = all
	return nil
}

// namesiloName is a domain, alone or with its dates.
type namesiloName string

func (n *namesiloName) UnmarshalJSON(b []byte) error {
	var with struct {
		Domain string `json:"domain"`
	}
	if b[0] != '{' {
		*n = namesiloName(bytes.Trim(b, `"`))
		return nil
	}
	if err := json.Unmarshal(b, &with); err != nil {
		return fmt.Errorf("domain: %w", err)
	}
	*n = namesiloName(with.Domain)
	return nil
}

type namesiloRecord struct {
	ID       string `json:"record_id"`
	Type     string `json:"type"`
	Host     string `json:"host"`
	Value    string `json:"value"`
	TTL      word   `json:"ttl"`
	Distance word   `json:"distance"`
}

type namesiloReply struct {
	Code    word                         `json:"code"`
	Detail  string                       `json:"detail"`
	Records namesiloList[namesiloRecord] `json:"resource_record"`
	Domains json.RawMessage              `json:"domains"`
}

func (p *namesilo) call(ctx context.Context, operation string, q url.Values) (*namesiloReply, error) {
	q.Set("version", "1")
	q.Set("type", "json")
	q.Set("key", p.params["api_key"])
	a, err := p.do(ctx, request{method: http.MethodGet, url: namesiloAPI + operation + "?" + q.Encode()})
	if err != nil {
		return nil, err
	}
	var body struct {
		Reply namesiloReply `json:"reply"`
	}
	if err := p.decode(a, &body); err != nil {
		return nil, err
	}
	// Errors come with status 200.
	if a.status < 300 && body.Reply.Code == "300" {
		return &body.Reply, nil
	}
	e := p.failed(a, string(body.Reply.Code), body.Reply.Detail)
	switch e.Code {
	case "110", "113": // no such key, or not from this address
		e.Kind = KindAuth
	case "200": // not a domain of this account
		e.Kind = KindZone
	}
	return nil, e
}

func (p *namesilo) zones(ctx context.Context) ([]string, error) {
	reply, err := p.call(ctx, "listDomains", url.Values{})
	if err != nil || len(reply.Domains) == 0 {
		return nil, err
	}
	var names namesiloList[namesiloName]
	var under struct {
		Domain namesiloList[namesiloName] `json:"domain"`
	}
	if json.Unmarshal(reply.Domains, &under) == nil {
		names = under.Domain
	} else if json.Unmarshal(reply.Domains, &names) != nil {
		return nil, p.fail(&Error{Kind: KindUnavailable, Message: "the list of domains is not of the expected form"})
	}
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = string(n)
	}
	return out, nil
}

// mayWrite deletes a record that is not there. The refusal does not prove
// the right: which of the two is looked at first is not documented.
func (p *namesilo) mayWrite(ctx context.Context, zone string) error {
	_, err := p.call(ctx, "dnsDeleteRecord", url.Values{"domain": {zone}, "rrid": {"none"}})
	return err
}

func (p *namesilo) list(ctx context.Context, zone, _ string) ([]entry, error) {
	reply, err := p.call(ctx, "dnsListRecords", url.Values{"domain": {zone}})
	if err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(reply.Records))
	for _, r := range reply.Records {
		ttl, err := strconv.ParseInt(string(r.TTL), 10, 32)
		if err != nil {
			return nil, p.lost(err)
		}
		rr := Record{Name: strings.TrimSuffix(r.Host, ".") + ".", Type: r.Type, Data: r.Value, TTL: time.Duration(ttl) * time.Second}
		part := strings.SplitN(r.Value, ":", 3)
		switch {
		case r.Type == "MX":
			rr.Data = string(r.Distance) + " " + r.Value
		case r.Type == "CAA" && len(part) == 3:
			rr.Data = part[0] + " " + part[1] + " " + quote(part[2])
		}
		out = append(out, entry{id: r.ID, rr: rr})
	}
	return out, nil
}

func namesiloQuery(zone string, rr Record) url.Values {
	value := rr.Data
	q := url.Values{"domain": {zone}, "rrhost": {strings.TrimPrefix(rr.Name, "@")}, "rrttl": {strconv.FormatInt(seconds(rr), 10)}}
	switch rr.Type {
	case "CNAME":
		value = strings.TrimSuffix(value, ".")
	case "MX":
		distance, host, _ := strings.Cut(value, " ")
		q.Set("rrdistance", distance)
		value = strings.TrimSuffix(host, ".")
	case "CAA":
		flags, tag, issuer, _ := splitCAA(value)
		value = strconv.Itoa(int(flags)) + ":" + tag + ":" + issuer
	}
	q.Set("rrvalue", value)
	return q
}

func (p *namesilo) apply(ctx context.Context, zone string, changes []change) error {
	return each(ctx, changes, func(ctx context.Context, rr Record) error {
		q := namesiloQuery(zone, rr)
		q.Set("rrtype", rr.Type)
		_, err := p.call(ctx, "dnsAddRecord", q)
		return err
	}, func(ctx context.Context, e entry) error {
		q := namesiloQuery(zone, e.rr)
		q.Set("rrid", e.id)
		_, err := p.call(ctx, "dnsUpdateRecord", q)
		return err
	}, func(ctx context.Context, e entry) error {
		_, err := p.call(ctx, "dnsDeleteRecord", url.Values{"domain": {zone}, "rrid": {e.id}})
		return err
	})
}
