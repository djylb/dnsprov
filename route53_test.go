package dnsprov

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var route53Fake = &fake{
	method: "route53", params: map[string]string{"access_key_id": "id"}, serve: serveRoute53, deny: denyRoute53, act: route53Act,
	pageSize: 300, sets: true, quoted: true, atomic: true,
}

func writeXMLf(w http.ResponseWriter, status int, format string, args ...any) {
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?>`+"\n"+format, args...)
}

func escapeXML(s string) string {
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		panic(err)
	}
	return b.String()
}

func route53Fail(w http.ResponseWriter, status int, code, message string) {
	writeXMLf(w, status, `<ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>%s</Code><Message>%s</Message></Error></ErrorResponse>`, code, escapeXML(message))
}

func denyRoute53(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		route53Fail(w, http.StatusBadRequest, "Throttling", "Rate exceeded "+echo)
	case denyRight:
		route53Fail(w, http.StatusForbidden, "AccessDenied", "User is not authorized to perform this "+echo)
	case denyExpired:
		route53Fail(w, http.StatusForbidden, "InvalidClientTokenId", "The security token included in the request is invalid "+echo)
	default:
		route53Fail(w, http.StatusForbidden, "SignatureDoesNotMatch", "The request signature does not match "+echo)
	}
}

// findZone is the right to look a zone up by its name.
const findZone act = "find zone"

func route53Act(r *http.Request) act {
	switch {
	case strings.HasSuffix(r.URL.Path, "/hostedzonesbyname"):
		return findZone
	case strings.HasSuffix(r.URL.Path, "/hostedzone"):
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveRoute53(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/2013-04-01/"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	const one = `<HostedZone><Id>/hostedzone/%s</Id><Name>%s.</Name><Config><PrivateZone>%t</PrivateZone></Config></HostedZone>`
	mine := fmt.Sprintf(one, "Z0", testZone, true) + fmt.Sprintf(one, "Z1", testZone, false)
	other := fmt.Sprintf(one, "Z2", "example.org", false)
	switch {
	case !strings.Contains(r.Header.Get("Authorization"), "Credential=id/"):
		route53Fail(w, http.StatusForbidden, "InvalidClientTokenId", "no such key")
	case path == "hostedzonesbyname":
		if q.Get("dnsname") == testZone+"." {
			other = mine + other
		}
		writeXMLf(w, http.StatusOK, "<ListHostedZonesByNameResponse><HostedZones>%s</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesByNameResponse>", other)
	case path == "hostedzone" && q.Get("marker") == "":
		writeXMLf(w, http.StatusOK, "<ListHostedZonesResponse><HostedZones>%s</HostedZones><IsTruncated>true</IsTruncated><NextMarker>Z2</NextMarker></ListHostedZonesResponse>", mine)
	case path == "hostedzone":
		writeXMLf(w, http.StatusOK, "<ListHostedZonesResponse><HostedZones>%s</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesResponse>", other)
	case path != "hostedzone/Z1/rrset":
		route53Fail(w, http.StatusNotFound, "NoSuchHostedZone", "no such zone")
	case r.Method == http.MethodPost:
		route53Write(z, w, r)
	default:
		route53List(z, w, q.Get("name"), q.Get("type"), atoi(q.Get("maxitems")))
	}
}

func route53List(z *fakeZone, w http.ResponseWriter, name, typ string, size int) {
	sets := z.sets()
	if name != "" {
		from := setOrder(relative(strings.TrimSuffix(strings.ToLower(octal(name)), ".")), typ)
		sets = slices.DeleteFunc(sets, func(s rowSet) bool { return s.id < from })
	}
	var b strings.Builder
	for _, s := range sets[:min(size, len(sets))] {
		r := s.rows[0]
		full := strings.ReplaceAll(absName(r.name, testZone), "*", `\052`) + "."
		_, _ = fmt.Fprintf(&b, "<ResourceRecordSet><Name>%s</Name><Type>%s</Type>", full, r.typ)
		if r.paused {
			b.WriteString("<AliasTarget><HostedZoneId>Z9</HostedZoneId><DNSName>lb.example.net.</DNSName></AliasTarget></ResourceRecordSet>")
			continue
		}
		if r.line != "" {
			_, _ = fmt.Fprintf(&b, "<SetIdentifier>%s</SetIdentifier><Weight>1</Weight>", r.line)
		}
		_, _ = fmt.Fprintf(&b, "<TTL>%d</TTL><ResourceRecords>", r.ttl)
		for _, r := range s.rows {
			_, _ = fmt.Fprintf(&b, "<ResourceRecord><Value>%s</Value></ResourceRecord>", escapeXML(r.value))
		}
		b.WriteString("</ResourceRecords></ResourceRecordSet>")
	}
	next := ""
	if len(sets) > size {
		r := sets[size].rows[0]
		next = fmt.Sprintf("<NextRecordName>%s.</NextRecordName><NextRecordType>%s</NextRecordType>", absName(r.name, testZone), r.typ)
	}
	writeXMLf(w, http.StatusOK, "<ListResourceRecordSetsResponse><ResourceRecordSets>%s</ResourceRecordSets><IsTruncated>%t</IsTruncated>%s</ListResourceRecordSetsResponse>", b.String(), next != "", next)
}

// route53Write makes a batch or nothing.
func route53Write(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	var batch route53Batch
	body, err := io.ReadAll(r.Body)
	if err == nil {
		err = xml.Unmarshal(body, &batch)
	}
	if err != nil {
		route53Fail(w, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	before, writes, why := slices.Clone(z.rows), z.writes, ""
	for i, c := range batch.Changes {
		name := relative(strings.TrimSuffix(c.Set.Name, "."))
		var rows, have []row
		for _, v := range c.Set.Records {
			rows = append(rows, row{name: name, typ: c.Set.Type, value: v.Value, ttl: int(c.Set.TTL)})
		}
		for _, o := range z.rows {
			if o.name == name && o.typ == c.Set.Type {
				o.id = 0
				have = append(have, o)
			}
		}
		replaced := i > 0 && batch.Changes[i-1].Action == "DELETE" && batch.Changes[i-1].Set.Name == c.Set.Name && batch.Changes[i-1].Set.Type == c.Set.Type
		switch {
		case why != "":
		case c.Action == "DELETE" && !slices.Equal(rows, have):
			why = "the record set was not found with these values"
		case c.Action == "DELETE" && i+1 < len(batch.Changes) && batch.Changes[i+1].Set.Name == c.Set.Name && batch.Changes[i+1].Set.Type == c.Set.Type:
		case c.Action == "DELETE":
			why = z.set(name, c.Set.Type)
		case len(have) > 0 && !replaced:
			why = "the record set already exists"
		default:
			why = z.set(name, c.Set.Type, rows...)
		}
	}
	if why != "" {
		z.rows, z.writes = before, writes
		writeXMLf(w, http.StatusBadRequest, `<InvalidChangeBatch xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Messages><Message>%s</Message></Messages></InvalidChangeBatch>`, escapeXML(why))
		return
	}
	writeXMLf(w, http.StatusOK, "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>")
}

// Records with a provider policy stay visible and read-only.
func TestRoute53Policies(t *testing.T) {
	t.Parallel()
	e, z := route53Fake.zone(t)
	z.add(row{name: "lb", typ: "A", paused: true, ttl: 600}, row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600, line: "blue"}, row{name: "www", typ: "A", value: "192.0.2.2", ttl: 600, line: "green"})
	before := z.dump()
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || len(got) != 3 || !got[0].ReadOnly || got[0].Data == "" {
		t.Fatal(got, err)
	}
	for _, name := range []string{"lb", "www"} {
		if _, err := e.SetRecords(t.Context(), testZone, []Record{rr(name, "A", "192.0.2.9", 600)}); kindOf(err) != KindReadOnly {
			t.Fatal(err)
		}
	}
	want(t, z, before...)
}

// Text outside of ASCII and names with a star travel as octal escapes.
func TestRoute53Escapes(t *testing.T) {
	t.Parallel()
	e, z := route53Fake.zone(t)
	set := []Record{rr("*.w", "TXT", `a "ü" \ b`, 600)}
	if _, err := e.SetRecords(t.Context(), testZone, set); err != nil {
		t.Fatal(err)
	}
	want(t, z, `*.w TXT "a \"\303\274\" \\ b" 600`)
	got, err := e.GetName(t.Context(), testZone, "*.w")
	if err != nil || !slices.Equal(texts(got), texts(set)) {
		t.Fatal(texts(got), err)
	}
}

// More values than one request may have go in several.
func TestRoute53Batches(t *testing.T) {
	t.Parallel()
	e, z := route53Fake.zone(t)
	set := make([]Record, 0, 90*12)
	for i := range 90 {
		for j := range 12 {
			set = append(set, rr(fmt.Sprintf("n%d", i), "A", fmt.Sprintf("192.0.2.%d", j), 600))
		}
	}
	if _, err := e.SetRecords(t.Context(), testZone, set); err != nil {
		t.Fatal(err)
	}
	posts := 0
	for _, c := range z.calls {
		if strings.HasPrefix(c, http.MethodPost) {
			posts++
		}
	}
	if len(z.rows) != len(set) || posts != 2 {
		t.Fatal(len(z.rows), posts)
	}
}

// A key that cannot look the zone up works with the zone's id.
func TestRoute53ZoneID(t *testing.T) {
	t.Parallel()
	e, z := route53Fake.zone(t)
	z.without = []act{findZone, actList}
	set := func() error {
		_, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 600)})
		return err
	}
	if ee, _ := errors.AsType[*Error](set()); ee == nil || ee.Right != "route53:ListHostedZonesByName" {
		t.Fatal(ee)
	}
	e.client.params["hosted_zone_id"] = "Z1"
	if err := set(); err != nil {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.1 600")
}

// With several public zones of one name the id decides.
func TestRoute53SameName(t *testing.T) {
	t.Parallel()
	const zone = `<HostedZone><Id>/hostedzone/%s</Id><Name>example.com.</Name></HostedZone>`
	var read string
	e := route53Fake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/hostedzonesbyname") {
			writeXMLf(w, http.StatusOK, "<ListHostedZonesByNameResponse><HostedZones>"+zone+zone+"</HostedZones></ListHostedZonesByNameResponse>", "Z1", "Z2")
			return
		}
		read = r.URL.Path
		writeXMLf(w, http.StatusOK, "<ListResourceRecordSetsResponse></ListResourceRecordSetsResponse>")
	}))
	if _, err := e.GetRecords(t.Context(), testZone); kindOf(err) != KindZone {
		t.Fatal(err)
	}
	e.client.params["hosted_zone_id"] = "Z2"
	if _, err := e.GetRecords(t.Context(), testZone); err != nil || !strings.HasSuffix(read, "/hostedzone/Z2/rrset") {
		t.Fatal(read, err)
	}
}

// A set that was changed since it was read is read anew by a repetition;
// other refusals would come again.
func TestRoute53Changed(t *testing.T) {
	t.Parallel()
	for message, kind := range map[string]Kind{
		"[Tried to delete resource record set [name='www.example.com.', type='A'] but it was not found]":                                              KindUnavailable,
		"[Tried to delete resource record set [name='www.example.com.', type='A'] but the values provided do not match the current values]":           KindUnavailable,
		"[Tried to create resource record set [name='www.example.com.', type='A'] but it already exists]":                                             KindUnavailable,
		"[RRSet of type CNAME with DNS name www.example.com. is not permitted as it conflicts with other records with the same DNS name in the zone]": KindRefused,
	} {
		e := route53Fake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				route53Fail(w, http.StatusBadRequest, "InvalidChangeBatch", message)
				return
			}
			serveRoute53(&fakeZone{}, w, r)
		}))
		if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 600)}); kindOf(err) != kind {
			t.Errorf("%s: %v", message, err)
		}
	}
}
