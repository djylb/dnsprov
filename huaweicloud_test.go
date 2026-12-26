package dnsprov

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

var huaweicloudFake = &fake{
	method: "huaweicloud", params: map[string]string{"access_key_id": "id"}, serve: serveHuaweicloud, deny: denyHuaweicloud, act: huaweicloudAct,
	pageSize: 500, noText: "\"\\", sets: true, quoted: true, lines: true, atomic: true,
}

func huaweicloudFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"code": code, "message": message})
}

func denyHuaweicloud(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate: // the gateway's form
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error_code": "APIGW.0308", "error_msg": "The throttling threshold has been reached: policy user over ratelimit " + echo})
	case denyRight:
		huaweicloudFail(w, http.StatusForbidden, "DNS.0030", "Policy doesn't allow this to be performed "+echo)
	default:
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error_code": "APIGW.0301", "error_msg": "Incorrect IAM authentication information " + echo})
	}
}

func huaweicloudAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v2/zones" && r.URL.Query().Has("name"):
		return findZone
	case r.URL.Path == "/v2/zones":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveHuaweicloud(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+r.URL.Path)
	id, mine := strings.CutPrefix(r.URL.Path, "/v2.1/zones/z1/recordsets")
	id = strings.TrimPrefix(id, "/")
	sets := z.sets()
	at := slices.IndexFunc(sets, func(s rowSet) bool { return s.id == id })
	var in huaweicloudSet
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			huaweicloudFail(w, http.StatusBadRequest, "DNS.0002", err.Error())
			return
		}
	}
	name := relative(strings.TrimSuffix(in.Name, "."))
	var rows []row
	for _, v := range in.Records {
		rows = append(rows, row{value: v, ttl: int(in.TTL)})
	}
	var why string
	switch {
	case !strings.Contains(r.Header.Get("Authorization"), "Access=id,") || r.URL.Host != "dns.cn-south-1.myhuaweicloud.com":
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error_code": "APIGW.0301", "error_msg": "no such key"})
		return
	case r.URL.Path == "/v2/zones":
		zones := []any{map[string]string{"id": "z0", "name": "sub." + testZone + "."}, map[string]string{"id": "z1", "name": testZone + "."}, map[string]string{"id": "z2", "name": "example.org."}}
		switch {
		case q.Get("name") == testZone:
			zones = zones[:2]
		case q.Has("name"):
			zones = zones[:0]
		default:
			zones = zones[1:]
		}
		writeJSON(w, http.StatusOK, map[string]any{"zones": zones, "links": map[string]string{}})
		return
	case !mine, id != "" && at < 0:
		huaweicloudFail(w, http.StatusNotFound, "DNS.0013", "The resource does not exist.")
		return
	case r.Method == http.MethodGet:
		huaweicloudList(w, sets, q.Get("name"), q.Get("marker"), atoi(q.Get("limit")))
		return
	case r.Method == http.MethodPost:
		if slices.ContainsFunc(z.rows, func(o row) bool { return o.ours(name, in.Type) }) {
			why = "the record set exists"
			break
		}
		why = z.set(name, in.Type, rows...)
	default:
		o := sets[at].rows[0]
		why = z.set(o.name, o.typ, rows...)
	}
	if why != "" {
		huaweicloudFail(w, http.StatusBadRequest, "DNS.0312", why)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "PENDING_UPDATE"})
}

func huaweicloudList(w http.ResponseWriter, sets []rowSet, name, marker string, size int) {
	sets = slices.DeleteFunc(sets, func(s rowSet) bool {
		return s.id <= marker || !strings.Contains(absName(s.rows[0].name, testZone), name)
	})
	links := map[string]string{}
	if len(sets) > size {
		sets, links["next"] = sets[:size], "https://dns.example.net/next"
	}
	out := make([]any, 0, len(sets))
	for _, s := range sets {
		o := s.rows[0]
		set := huaweicloudSet{ID: s.id, Name: absName(o.name, testZone) + ".", Type: o.typ, TTL: int64(o.ttl), Status: "ACTIVE", Line: cmp.Or(o.line, "default_view")}
		if o.paused {
			set.Status = "DISABLE"
		}
		for _, r := range s.rows {
			set.Records = append(set.Records, r.value)
		}
		out = append(out, set)
	}
	writeJSON(w, http.StatusOK, map[string]any{"recordsets": out, "links": links})
}

// A set that the user has split by weights stays as it is, and an update
// repeats what the user gave to a single one.
func TestHuaweicloudWeights(t *testing.T) {
	t.Parallel()
	var put huaweicloudSet
	sets := `{"id":"s1","name":"www.example.com.","type":"A","line":"default_view","status":"ACTIVE","weight":10,"description":"mine","ttl":600,"records":["192.0.2.1"]}`
	e := huaweicloudFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v2/zones":
			writeJSON(w, http.StatusOK, json.RawMessage(`{"zones":[{"id":"z1","name":"example.com."}]}`))
		case r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, json.RawMessage(`{"recordsets":[`+sets+`]}`))
		default:
			if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
				panic(err)
			}
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	set := func() error {
		_, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.9", 600)})
		return err
	}
	if err := set(); err != nil || put.Weight == nil || *put.Weight != 10 || put.Description != "mine" || !slices.Equal(put.Records, []string{"192.0.2.9"}) {
		t.Fatalf("%+v %v", put, err)
	}
	put = huaweicloudSet{}
	sets += "," + strings.ReplaceAll(strings.ReplaceAll(sets, `"s1"`, `"s2"`), "192.0.2.1", "192.0.2.2")
	if err := set(); kindOf(err) != KindRefused || put.Name != "" {
		t.Fatal(put, err)
	}
}

func TestHuaweiSignature(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	huaweiSign(h, "AccessKey", "SecretKey", http.MethodGet, "/path", "limit=1", nil, time.Date(2006, 1, 2, 15, 4, 5, 0, time.UTC))
	const want = "SDK-HMAC-SHA256 Access=AccessKey, SignedHeaders=x-sdk-date, Signature=5a2ce64c865e0e6046321c6f3d5a77ba8413eeaf355c3166c03d58d02ac79624"
	if got := h.Get("Authorization"); got != want {
		t.Fatal(got)
	}
}

// Texts that this package would not write stay as they came when others are
// added to their set.
func TestHuaweicloudTexts(t *testing.T) {
	t.Parallel()
	e, z := huaweicloudFake.zone(t)
	z.add(row{name: "www", typ: "TXT", value: `"a \"b\" \065"`, ttl: 600})
	if _, err := e.AppendRecords(t.Context(), testZone, []Record{rr("www", "TXT", "c", 600)}); err != nil {
		t.Fatal(err)
	}
	want(t, z, `www TXT "a \"b\" \065" 600`, `www TXT "c" 600`)
}
