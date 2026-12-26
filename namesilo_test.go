package dnsprov

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var namesiloFake = &fake{method: "namesilo", serve: serveNamesilo, deny: denyNamesilo, act: namesiloAct, pageSize: 5, guess: true, coarse: true}

func namesiloAnswer(w http.ResponseWriter, code int, detail string, more map[string]any) {
	reply := map[string]any{"code": code, "detail": detail}
	maps.Copy(reply, more)
	writeJSON(w, http.StatusOK, map[string]any{"request": map[string]string{"operation": "any"}, "reply": reply})
}

func denyNamesilo(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"reply": map[string]string{"code": "429", "detail": "Too many requests " + echo}})
	case denyRight:
		writeJSON(w, http.StatusForbidden, map[string]any{"reply": map[string]string{"code": "403", "detail": "Not allowed " + echo}})
	default:
		namesiloAnswer(w, 110, "Invalid API Key "+echo, nil)
	}
}

func namesiloAct(r *http.Request) act {
	switch strings.TrimPrefix(r.URL.Path, "/api/") {
	case "listDomains":
		return actList
	case "dnsListRecords":
		return actRead
	}
	return actWrite
}

func serveNamesilo(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	operation, q := strings.TrimPrefix(r.URL.Path, "/api/"), r.URL.Query()
	z.calls = append(z.calls, operation)
	set := func(o *row) {
		o.name, o.value, o.ttl, o.prio = q.Get("rrhost"), q.Get("rrvalue"), atoi(q.Get("rrttl")), atoi(q.Get("rrdistance"))
		if o.name == "" {
			o.name = "@"
		}
	}
	var why string
	switch {
	case q.Get("key") != sentinel || q.Get("type") != "json" || q.Get("version") != "1":
		why = "wrong call"
	case operation == "listDomains":
		namesiloAnswer(w, 300, "success", map[string]any{"domains": []any{map[string]string{"domain": testZone, "created": "2020-01-01"}, map[string]string{"domain": "example.org"}}})
		return
	case q.Get("domain") != testZone:
		namesiloAnswer(w, 200, "Domain is not active, or does not belong to this user", nil)
		return
	case operation == "dnsListRecords":
		out := make([]namesiloRecord, 0)
		for _, o := range z.rows {
			out = append(out, namesiloRecord{
				ID: strconv.Itoa(o.id), Type: o.typ, Host: absName(o.name, testZone), Value: o.value,
				TTL: word(strconv.Itoa(o.ttl)), Distance: word(strconv.Itoa(o.prio)),
			})
		}
		namesiloAnswer(w, 300, "success", map[string]any{"resource_record": out})
		return
	case operation == "dnsAddRecord":
		o := row{typ: q.Get("rrtype")}
		set(&o)
		why = z.create(o)
	case operation == "dnsUpdateRecord":
		why = z.update(q.Get("rrid"), set)
	default:
		why = z.remove(q.Get("rrid"))
	}
	if why != "" {
		namesiloAnswer(w, 280, "DNS modification error: "+why, nil)
		return
	}
	namesiloAnswer(w, 300, "success", nil)
}

// One element comes without its list, numbers come as numbers or as texts,
// and domains in three forms.
func TestNamesiloForms(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{"reply":{"code":"300","resource_record":{"record_id":"1","type":"MX","host":"example.com","value":"mail.example.net","ttl":"7207","distance":10}}}`: "@ MX 10 mail.example.net. 7207",
		`{"reply":{"code":300,"resource_record":[{"record_id":"1","type":"A","host":"www.example.com","value":"192.0.2.1","ttl":3600,"distance":"0"}]}}`:      "www A 192.0.2.1 3600",
		`{"reply":{"code":300,"detail":"success"}}`: "",
	} {
		e := namesiloFake.open(t, handler(func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, json.RawMessage(body)) }))
		got, err := e.GetRecords(t.Context(), testZone)
		if err != nil || strings.Join(texts(got), "") != want {
			t.Errorf("%s: %v %v", body, texts(got), err)
		}
	}
	for _, domains := range []string{`{"domain":["example.com","example.org"]}`, `["example.com","example.org"]`, `[{"domain":"example.com"},{"domain":"example.org"}]`} {
		e := namesiloFake.open(t, handler(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, json.RawMessage(`{"reply":{"code":300,"domains":`+domains+`}}`))
		}))
		if got, err := e.api.zones(t.Context()); err != nil || !slices.Equal(got, []string{testZone, "example.org"}) {
			t.Errorf("%s: %v %v", domains, got, err)
		}
	}
}
