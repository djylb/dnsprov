package dnsprov

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var cloudnsFake = &fake{
	method: "cloudns", params: map[string]string{"sub_auth_id": "1"}, serve: serveCloudns, deny: denyCloudns, act: cloudnsAct,
	pageSize: 5, planTTL: 300, guess: true, wordless: true, noText: "\"`", coarse: true, lines: true,
}

func cloudnsFail(w http.ResponseWriter, why string) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "Failed", "statusDescription": why})
}

func denyCloudns(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		cloudnsFail(w, "Request blocked. 192.0.2.1 is sending more than 20 requests per second. "+echo)
	case denyRight:
		writeJSON(w, http.StatusForbidden, map[string]string{"status": "Failed", "statusDescription": "No access " + echo})
	default:
		cloudnsFail(w, "Invalid authentication, incorrect sub-auth-id, sub-auth-user or auth-password. "+echo)
	}
}

func cloudnsAct(r *http.Request) act {
	switch strings.TrimPrefix(r.URL.Path, "/dns/") {
	case "list-zones.json", "get-pages-count.json":
		return actList
	case "records.json":
		return actRead
	case "get-available-ttl.json":
		return ""
	}
	return actWrite
}

// cloudnsRow keeps the parts of a value in the provider's notation.
func cloudnsRow(q url.Values, o *row) {
	o.name, o.value, o.ttl, o.prio = q.Get("host"), q.Get("record"), atoi(q.Get("ttl")), atoi(q.Get("priority"))
	if o.name == "" {
		o.name = "@"
	}
	if q.Has("weight") {
		o.value = q.Get("weight") + " " + q.Get("port") + " " + o.value
	}
	if q.Has("caa_tag") || q.Has("caa_type") {
		o.value = q.Get("caa_flag") + " " + q.Get("caa_type") + " " + q.Get("caa_value")
	}
}

func cloudnsOf(o row) cloudnsRecord {
	rec := cloudnsRecord{ID: word(strconv.Itoa(o.id)), Type: o.typ, Host: strings.TrimPrefix(o.name, "@"), Record: o.value, TTL: word(strconv.Itoa(o.ttl)), Status: "1", Priority: word(strconv.Itoa(o.prio)), Location: word(o.line)}
	if o.paused {
		rec.Status = "0"
	}
	switch f := strings.Fields(o.value); o.typ {
	case "SRV":
		rec.Weight, rec.Port, rec.Record = word(f[0]), word(f[1]), f[2]
	case "CAA":
		rec.Flag, rec.Tag, rec.Value = word(f[0]), f[1], f[2]
	}
	return rec
}

func serveCloudns(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	operation := strings.TrimPrefix(r.URL.Path, "/dns/")
	z.calls = append(z.calls, operation)
	if err := r.ParseForm(); err != nil || r.URL.RawQuery != "" || r.Form.Get("sub-auth-id")+r.Form.Get("auth-id") != "1" || r.Form.Get("auth-password") != sentinel {
		cloudnsFail(w, "Invalid authentication")
		return
	}
	q := r.Form
	var why string
	switch {
	case operation == "get-pages-count.json":
		writeJSON(w, http.StatusOK, 3)
		return
	case operation == "list-zones.json": // a zone a page
		n := atoi(q.Get("page")) - 1
		writeJSON(w, http.StatusOK, []any{map[string]string{"name": []string{testZone, "example.net", "example.org"}[n], "type": []string{"master", "slave", "master"}[n]}})
		return
	case q.Get("domain-name") != testZone:
		why = "Missing domain-name"
	case operation == "get-available-ttl.json":
		writeJSON(w, http.StatusOK, []int{300, 900, 1800, 3600})
		return
	case operation == "records.json" && len(z.rows) == 0:
		writeJSON(w, http.StatusOK, []any{})
		return
	case operation == "records.json":
		out := map[string]cloudnsRecord{}
		for _, o := range z.rows {
			out[strconv.Itoa(o.id)] = cloudnsOf(o)
		}
		writeJSON(w, http.StatusOK, out)
		return
	case operation == "add-record.json":
		o := row{typ: q.Get("record-type")}
		cloudnsRow(q, &o)
		why = z.create(o)
	case operation == "mod-record.json":
		why = z.update(q.Get("record-id"), func(o *row) { cloudnsRow(q, o) })
	default:
		why = z.remove(q.Get("record-id"))
	}
	if why != "" {
		cloudnsFail(w, why)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "Success", "statusDescription": "The record was changed."})
}

// The main user of the API signs in with another parameter, and texts that
// could come back as others are refused.
func TestCloudnsWays(t *testing.T) {
	t.Parallel()
	f := *cloudnsFake
	f.way, f.params = "user", map[string]string{"auth_id": "1"}
	e, z := f.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600})
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || !slices.Equal(texts(got), []string{"www A 192.0.2.1 600"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("t", "TXT", `a "b"`, 600)}); kindOf(err) != KindRefused || z.writes != 0 {
		t.Fatal(err)
	}
}
