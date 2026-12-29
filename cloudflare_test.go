package dnsprov

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var cloudflareFake = &fake{method: "cloudflare", serve: serveCloudflare, deny: denyCloudflare, retryAfter: true, act: cloudflareAct, pageSize: 100, planTTL: 60, quoted: true, atomic: true}

func cloudflareFail(w http.ResponseWriter, status, code int, message string) {
	writeJSON(w, status, map[string]any{"success": false, "result": nil, "errors": []any{map[string]any{"code": code, "message": message}}})
}

func cloudflareAct(r *http.Request) act {
	switch path := strings.TrimPrefix(r.URL.Path, "/client/v4"); {
	case path == "/zones":
		return actList
	case path == "/user/tokens/verify":
		return ""
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func denyCloudflare(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		w.Header().Set("Retry-After", "7")
		cloudflareFail(w, http.StatusTooManyRequests, 10013, "slow down "+echo)
	case denyRight:
		cloudflareFail(w, http.StatusForbidden, 10000, "Authentication error "+echo)
	case denyExpired:
		cloudflareFail(w, http.StatusForbidden, 9109, "Expired access token "+echo)
	default:
		cloudflareFail(w, http.StatusBadRequest, 6003, "Invalid request headers "+echo)
	}
}

func serveCloudflare(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	ok := func(result any, pages int) {
		writeJSON(w, http.StatusOK, map[string]any{"success": true, "errors": []any{}, "result": result, "result_info": map[string]int{"total_pages": pages}})
	}
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	z.calls = append(z.calls, r.Method+" "+path)
	switch q := r.URL.Query(); {
	case path == "/user/tokens/verify":
		ok(map[string]string{"id": "t", "status": "active", "expires_on": "2030-01-02T03:04:05Z"}, 0)
	case path == "/zones" && !q.Has("name"):
		n, _ := strconv.Atoi(q.Get("page"))
		ok([]cloudflareZone{{ID: "z" + q.Get("page"), Name: []string{testZone, "example.org"}[n-1]}}, 2)
	case path == "/zones":
		if q.Get("name") != testZone {
			ok([]any{}, 0)
			return
		}
		// the same name waits in another account
		ok([]cloudflareZone{{ID: "other", Name: testZone, Status: "pending"}, {ID: "z1", Name: testZone, Status: "active"}}, 1)
	case path == "/zones/z1/custom_hostnames":
		ok([]any{}, 1)
	case r.Method == http.MethodGet && path == "/zones/z1/dns_records":
		rows := slices.Clone(z.rows)
		if n := q.Get("name.exact"); n != "" {
			rows = slices.DeleteFunc(rows, func(o row) bool { return o.name != relative(n) })
		}
		size, _ := strconv.Atoi(q.Get("per_page"))
		n, _ := strconv.Atoi(q.Get("page"))
		out := make([]cloudflareRecord, 0)
		for _, o := range page(rows, (n-1)*size, size) {
			out = append(out, cloudflareOut(o))
		}
		ok(out, (len(rows)+size-1)/size)
	case r.Method == http.MethodPost && path == "/zones/z1/dns_records/batch":
		var in struct {
			Deletes []json.RawMessage `json:"deletes"`
			Patches []json.RawMessage `json:"patches"`
			Posts   []json.RawMessage `json:"posts"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			cloudflareFail(w, http.StatusBadRequest, 9207, err.Error())
			return
		}
		before, writes, why := slices.Clone(z.rows), z.writes, ""
		do := func(raw json.RawMessage, f func(id string, change func(*row)) string) {
			var rec cloudflareRecord
			_ = json.Unmarshal(raw, &rec)
			if why == "" {
				why = f(rec.ID, func(o *row) { cloudflareIn(&rec, o) })
			}
		}
		for _, raw := range in.Deletes {
			do(raw, func(id string, _ func(*row)) string { return z.remove(id) })
		}
		for _, raw := range in.Patches {
			do(raw, z.update)
		}
		for _, raw := range in.Posts {
			do(raw, func(_ string, change func(*row)) string {
				var o row
				change(&o)
				return z.create(o)
			})
		}
		if why != "" {
			z.rows, z.writes = before, writes
			cloudflareFail(w, http.StatusBadRequest, 81058, why)
			return
		}
		ok(map[string]any{}, 0)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/zones/z1/dns_records/"):
		if why := z.remove(strings.TrimPrefix(path, "/zones/z1/dns_records/")); why != "" {
			cloudflareFail(w, http.StatusNotFound, 81044, "Record does not exist.")
			return
		}
		ok(map[string]any{}, 0)
	default:
		cloudflareFail(w, http.StatusNotFound, 7003, "no route")
	}
}

func cloudflareIn(rec *cloudflareRecord, o *row) {
	o.name, o.typ, o.value = relative(rec.Name), rec.Type, rec.Content
	if o.ttl = rec.TTL; rec.TTL == cloudflareAuto {
		o.ttl = 300
	}
	if rec.Proxied != nil {
		o.proxied = *rec.Proxied
	}
	if rec.Settings != nil {
		o.flatten = rec.Settings.Flatten
	}
	if rec.Priority != nil {
		o.prio = int(*rec.Priority)
	}
	if rec.Data != nil {
		b, err := json.Marshal(rec.Data)
		if err != nil {
			panic(err)
		}
		o.value = string(b)
	}
}

func cloudflareOut(o row) cloudflareRecord {
	rec := cloudflareRecord{ID: strconv.Itoa(o.id), Name: absName(o.name, testZone), Type: o.typ, Content: o.value, TTL: o.ttl, Proxied: &o.proxied}
	if o.proxied {
		rec.TTL = cloudflareAuto
	}
	if o.typ == "CNAME" && !o.proxied {
		rec.Settings = &cloudflareSettings{Flatten: o.flatten}
	}
	if o.typ == "MX" {
		n, _ := numbersHost(strconv.Itoa(o.prio))
		rec.Priority = &n[0]
	}
	if strings.HasPrefix(o.value, "{") {
		_ = json.Unmarshal([]byte(o.value), &rec.Data)
	}
	return rec
}

// A record behind Cloudflare's proxy stays there when its address changes,
// and its automatic TTL is no reason to write.
func TestCloudflareProxied(t *testing.T) {
	t.Parallel()
	e, z := cloudflareFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 300, proxied: true})
	set := func(ip string) {
		t.Helper()
		out, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", ip, 120)})
		if err != nil || out[0].AsWritten {
			t.Fatalf("%+v %v", out, err)
		}
	}
	set("192.0.2.1")
	if z.writes != 0 {
		t.Fatalf("%d writes for an unchanged record", z.writes)
	}
	set("192.0.2.2")
	want(t, z, "www A 192.0.2.2 300 proxied")
}

func TestCloudflareProxy(t *testing.T) {
	t.Parallel()
	e, z := cloudflareFake.zone(t)
	a := func(ip string, proxied Answer) Record {
		return Record{Name: "www", Type: "A", Data: ip, TTL: 10 * time.Minute, Proxied: proxied}
	}
	for _, tc := range []struct {
		does  string
		write func(context.Context, string, []Record) ([]Record, error)
		give  []Record
		after []string
		// writes, and what the returned records say
		writes    int
		proxied   Answer
		asWritten bool
	}{
		{"a new set is not proxied", e.SetRecords, []Record{a("192.0.2.1", "")}, []string{"www A 192.0.2.1 600"}, 1, No, true},
		{"on", e.SetRecords, []Record{a("192.0.2.1", Yes)}, []string{"www A 192.0.2.1 300 proxied"}, 1, Yes, false},
		{"on again", e.SetRecords, []Record{a("192.0.2.1", Yes)}, []string{"www A 192.0.2.1 300 proxied"}, 0, Yes, false},
		{"a new value follows its set", e.SetRecords, []Record{a("192.0.2.1", ""), a("192.0.2.2", "")}, []string{"www A 192.0.2.1 300 proxied", "www A 192.0.2.2 300 proxied"}, 1, Yes, false},
		{"the other family is hidden too", e.SetRecords, []Record{{Name: "www", Type: "AAAA", Data: "2001:db8::1", TTL: 10 * time.Minute, Proxied: No}}, []string{"www A 192.0.2.1 300 proxied", "www A 192.0.2.2 300 proxied", "www AAAA 2001:db8::1 600"}, 1, No, false},
		{"off, with a TTL again", e.SetRecords, []Record{a("192.0.2.1", No)}, []string{"www A 192.0.2.1 600", "www AAAA 2001:db8::1 600"}, 2, No, true},
		{"adding leaves the others", e.AppendRecords, []Record{a("192.0.2.3", Yes)}, []string{"www A 192.0.2.1 600", "www A 192.0.2.3 300 proxied", "www AAAA 2001:db8::1 600"}, 1, Yes, false},
	} {
		z.writes = 0
		got, err := tc.write(t.Context(), testZone, tc.give)
		if err != nil || z.writes != tc.writes || len(got) != len(tc.give) {
			t.Fatalf("%s: %+v %v, %d writes", tc.does, got, err, z.writes)
		}
		for _, r := range got {
			if r.Proxied != tc.proxied || r.AsWritten != tc.asWritten {
				t.Errorf("%s: %+v", tc.does, r)
			}
		}
		want(t, z, tc.after...)
		read, err := e.GetRecords(t.Context(), testZone)
		if err != nil || !slices.ContainsFunc(read, func(r Record) bool { return r == got[0] }) {
			t.Errorf("%s: %+v is not what is read: %+v %v", tc.does, got[0], read, err)
		}
	}
}

// What cannot be proxied is refused before any request.
func TestProxyRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fake *fake
		give []Record
	}{
		{alidnsFake, []Record{{Name: "www", Type: "A", Data: "192.0.2.1", Proxied: Yes}}},
		{cloudflareFake, []Record{{Name: "www", Type: "TXT", Data: "text", Proxied: Yes}}},
		{cloudflareFake, []Record{{Name: "www", Type: "A", Data: "192.0.2.1", Proxied: Unknown}}},
		{cloudflareFake, []Record{{Name: "www", Type: "A", Data: "192.0.2.1", Proxied: Yes}, {Name: "www", Type: "A", Data: "192.0.2.2", Proxied: No}}},
	} {
		e, z := tc.fake.zone(t)
		if _, err := e.SetRecords(t.Context(), testZone, tc.give); kindOf(err) != KindRefused || len(z.calls) != 0 {
			t.Errorf("%s %+v: %v, calls %q", tc.fake.method, tc.give, err, z.calls)
		}
	}
}

// A token without the right to look the zone up works with the zone's id.
func TestCloudflareZoneID(t *testing.T) {
	t.Parallel()
	e, z := cloudflareFake.zone(t)
	z.without = []act{actList}
	set := func() error {
		_, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 600)})
		return err
	}
	if ee, _ := errors.AsType[*Error](set()); ee == nil || ee.Right != "Zone.Zone Read" {
		t.Fatal(ee)
	}
	in, err := e.Inspect(t.Context(), testZone)
	if err != nil || in.Can.List != No || in.Can.Read != No || !slices.Equal(in.Missing, []string{"Zone.Zone Read"}) {
		t.Fatalf("%+v %v", in, err)
	}
	e.client.params["zone_id"] = "z1"
	if in, err = e.Inspect(t.Context(), testZone); err != nil || in.Can.List != No || in.Can.Read != Yes || in.Can.Write != Yes || in.Zone != Yes {
		t.Fatalf("%+v %v", in, err)
	}
	if err := set(); err != nil {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.1 600")
}

// A name that is hidden by one proxied record stays hidden, whichever record
// goes, and is hidden at every step of the way.
func TestCloudflareHidden(t *testing.T) {
	t.Parallel()
	a := func(typ, data string, proxied Answer) Record {
		return Record{Name: "www", Type: typ, Data: data, TTL: 10 * time.Minute, Proxied: proxied}
	}
	one := row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600}
	two := row{name: "www", typ: "A", value: "192.0.2.2", ttl: 300, proxied: true}
	six := row{name: "www", typ: "AAAA", value: "2001:db8::1", ttl: 600}
	set, add, remove := (*zoneWriter).SetRecords, (*zoneWriter).AppendRecords, (*zoneWriter).DeleteRecords
	for _, tc := range []struct {
		does  string
		write func(*zoneWriter, context.Context, string, []Record) ([]Record, error)
		have  []row
		give  []Record
		after []string
	}{
		{"a new value for both", set, []row{one, two}, []Record{a("A", "192.0.2.3", "")}, []string{"www A 192.0.2.3 300 proxied"}},
		{"the plain one stays", set, []row{one, two}, []Record{a("A", "192.0.2.1", "")}, []string{"www A 192.0.2.1 300 proxied"}},
		{"the proxied one stays", set, []row{one, two}, []Record{a("A", "192.0.2.2", "")}, []string{"www A 192.0.2.2 300 proxied"}},
		{"another family comes", set, []row{two}, []Record{a("AAAA", "2001:db8::2", "")}, []string{"www A 192.0.2.2 300 proxied", "www AAAA 2001:db8::2 300 proxied"}},
		{"another family changes", set, []row{two, six}, []Record{a("AAAA", "2001:db8::2", "")}, []string{"www A 192.0.2.2 300 proxied", "www AAAA 2001:db8::2 300 proxied"}},
		{"both families change", set, []row{two, six}, []Record{a("A", "192.0.2.3", ""), a("AAAA", "2001:db8::1", "")}, []string{"www A 192.0.2.3 300 proxied", "www AAAA 2001:db8::1 600"}},
		{"a value is added", add, []row{two, six}, []Record{a("AAAA", "2001:db8::2", "")}, []string{"www A 192.0.2.2 300 proxied", "www AAAA 2001:db8::1 600", "www AAAA 2001:db8::2 300 proxied"}},
		{"the only proxied one is deleted", remove, []row{one, two, six}, []Record{a("A", "192.0.2.2", "")}, []string{"www A 192.0.2.1 300 proxied", "www AAAA 2001:db8::1 300 proxied"}},
		{"its whole set is deleted", remove, []row{two, six}, []Record{{Name: "www", Type: "A"}}, []string{"www AAAA 2001:db8::1 300 proxied"}},
		{"everything is deleted", remove, []row{two, six}, []Record{{Name: "www"}}, nil},
	} {
		z := &fakeZone{minTTL: 60, last: 1000}
		z.add(tc.have...)
		e := cloudflareFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				hiddenOnTheWay(t, tc.does, z, r)
			}
			serveCloudflare(z, w, r)
		}))
		if _, err := tc.write(e, t.Context(), testZone, tc.give); err != nil {
			t.Fatalf("%s: %v", tc.does, err)
		}
		if got := z.dump(); !slices.Equal(got, tc.after) {
			t.Errorf("%s: %q", tc.does, got)
		}
	}
}

// hiddenOnTheWay reads a batch, of which each part may be seen alone: if it
// deletes proxied records, one that was proxied before has to stay, or none
// is left at all.
func hiddenOnTheWay(t *testing.T, does string, z *fakeZone, r *http.Request) {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var in cloudflareBatch
	if err := json.Unmarshal(body, &in); err != nil {
		t.Fatal(err)
	}
	left := slices.Clone(z.rows)
	for _, d := range in.Deletes {
		left = slices.DeleteFunc(left, func(o row) bool { return strconv.Itoa(o.id) == d.ID })
	}
	if len(left) > 0 && !slices.ContainsFunc(left, func(o row) bool { return o.proxied }) {
		t.Errorf("%s: a batch shows %v", does, left)
	}
}

func TestCloudflareFlatten(t *testing.T) {
	t.Parallel()
	z := &fakeZone{}
	var settings []string
	e := cloudflareFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			var batch map[string][]map[string]json.RawMessage
			if err := json.Unmarshal(body, &batch); err != nil {
				t.Fatal(err)
			}
			for _, rows := range batch {
				for _, row := range rows {
					settings = append(settings, string(row["settings"]))
				}
			}
		}
		serveCloudflare(z, w, r)
	}))
	if !e.method.Can.Flatten {
		t.Fatal("missing flatten ability")
	}
	const first, next = "one.example.net.", "two.example.net."
	const on, off = `{"flatten_cname":true}`, `{"flatten_cname":false}`
	for _, tc := range []struct {
		does, target           string
		ttl                    int
		flatten, proxy, result Answer
		sent                   []string
	}{
		{"create", first, 600, Yes, "", Yes, []string{on}},
		{"unchanged", first, 600, Yes, "", Yes, nil},
		{"keep across TTL", first, 900, "", "", Yes, []string{""}},
		{"keep across target", next, 900, "", "", Yes, []string{""}},
		{"disable", next, 900, No, "", No, []string{off}},
		{"keep disabled", next, 600, "", "", No, []string{""}},
		{"enable", next, 600, Yes, "", Yes, []string{on}},
		{"proxy", next, 600, Yes, Yes, Yes, []string{""}},
		{"already proxied", next, 600, Yes, "", Yes, nil},
		{"change while proxied", first, 600, Yes, "", Yes, []string{""}},
		{"unproxy", first, 600, No, No, No, []string{off}},
	} {
		settings = nil
		r := rr("alias", "CNAME", tc.target, tc.ttl)
		r.Flatten, r.Proxied = tc.flatten, tc.proxy
		got, err := e.SetRecords(t.Context(), testZone, []Record{r})
		if err != nil || len(got) != 1 || got[0].Flatten != tc.result || got[0].AsWritten != (tc.result == No) || !slices.Equal(settings, tc.sent) {
			t.Fatalf("%s: %+v %v, settings %q", tc.does, got, err, settings)
		}
		read, err := e.GetName(t.Context(), testZone, r.Name)
		if err != nil || !slices.Equal(read, got) {
			t.Fatalf("%s: read %+v %v, wrote %+v", tc.does, read, err, got)
		}
	}
}

func TestCloudflareFlattenPlan(t *testing.T) {
	t.Parallel()
	z := &fakeZone{}
	z.add(row{name: "alias", typ: "CNAME", value: "one.example.net", ttl: 600})
	e := cloudflareFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			cloudflareFail(w, http.StatusForbidden, 10000, "CNAME flattening is not available on this plan")
			return
		}
		serveCloudflare(z, w, r)
	}))
	r := rr("alias", "CNAME", "one.example.net.", 600)
	r.Flatten = Yes
	got, err := e.SetRecords(t.Context(), testZone, []Record{r})
	if kindOf(err) != KindRefused || len(got) != 1 || got[0].Flatten != No {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestCloudflareFlattenConflict(t *testing.T) {
	t.Parallel()
	e, z := cloudflareFake.zone(t)
	on := rr("alias", "CNAME", "one.example.net.", 600)
	on.Flatten = Yes
	off := on
	off.Flatten = No
	proxy := off
	proxy.Proxied = Yes
	txt := rr("txt", "TXT", "text", 600)
	txt.Flatten = Yes
	for _, give := range [][]Record{{on, off}, {proxy}, {on, txt}} {
		if _, err := e.SetRecords(t.Context(), testZone, give); kindOf(err) != KindRefused || z.writes != 0 {
			t.Fatalf("%+v: %v, %d writes", give, err, z.writes)
		}
	}
}

func hostnameHandler(t *testing.T, code *int) http.RoundTripper {
	t.Helper()
	return handler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/client/v4/zones" {
			writeJSON(w, 200, json.RawMessage(`{"success":true,"result":[{"id":"z","name":"`+testZone+`","plan":{"legacy_id":"free"}}]}`))
			return
		}
		if *code != 0 {
			cloudflareFail(w, 403, *code, "denied")
			return
		}
		const path = "/client/v4/zones/z/custom_hostnames"
		const host = `{"id":"id","hostname":"www.example.org","status":"pending","ownership_verification":{"type":"txt","name":"_check.www.example.org","value":"proof"},"ssl":{"status":"pending_validation","certificates":[{"expires_on":"2030-01-02T00:00:00Z"},{"expires_on":"2030-01-01T00:00:00Z"}],"validation_records":[{"txt_name":"_acme-challenge.www.example.org","txt_value":"proof2"}]}}`
		var result json.RawMessage
		switch r.Method + " " + r.URL.Path {
		case http.MethodGet + " " + path:
			result = json.RawMessage("[" + host + "]")
		case http.MethodPost + " " + path:
			var body struct {
				SSL struct {
					Type   string `json:"type"`
					Method string `json:"method"`
				} `json:"ssl"`
				Origin string `json:"custom_origin_server"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.SSL.Method != "txt" || body.SSL.Type != "dv" || body.Origin != testZone {
				t.Fatal("create request")
			}
			result = json.RawMessage(host)
		case http.MethodGet + " " + path + "/id", http.MethodDelete + " " + path + "/id":
			result = json.RawMessage(host)
		case http.MethodDelete + " " + path + "/fallback_origin", http.MethodGet + " " + path + "/fallback_origin", http.MethodPut + " " + path + "/fallback_origin":
			result = json.RawMessage(`{"origin":"` + testZone + `"}`)
		default:
			t.Fatal("unexpected call")
		}
		writeJSON(w, 200, map[string]any{"success": true, "result": result, "result_info": map[string]int{"total_count": 50000, "per_page": 50}})
	})
}

func TestHostnameLifecycle(t *testing.T) {
	var code int
	h := Hostnames(cloudflareFake.open(t, hostnameHandler(t, &code)))
	ctx := t.Context()
	o, err := h.DefaultOrigin(ctx, testZone)
	if err != nil || o.Target != testZone || h.SetDefaultOrigin(ctx, testZone, o.Name) != nil || h.DeleteDefaultOrigin(ctx, testZone) != nil {
		t.Fatal(err)
	}
	list, err := h.ListHostnames(ctx, testZone, 1)
	if err != nil || list.Limit != 50000 || list.Total != list.Limit || list.Next != 2 || len(list.Names) != 1 {
		t.Fatal(err)
	}
	created, err := h.CreateHostname(ctx, testZone, list.Names[0].Name, testZone)
	if err != nil || created.ID != "id" || len(created.Verification) != 2 {
		t.Fatal(err)
	}
	got, err := h.GetHostname(ctx, testZone, created.ID)
	if err != nil || got.Certificate != "pending_validation" || !got.Expires.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) || h.DeleteHostname(ctx, testZone, created.ID) != nil {
		t.Fatal(err)
	}
	for c, problem := range map[int]string{1404: "plan", 1405: "quota", 1414: "custom_origin", 10000: ""} {
		code = c
		_, err = h.CreateHostname(ctx, testZone, got.Name, "")
		e, ok := errors.AsType[*Error](err)
		if !ok || e.Problem != problem || (problem == "" && (e.Kind != KindPermission || e.Right == "")) || problem != "" && e.Kind != KindRefused {
			t.Fatal(err)
		}
	}
}

func TestRecordOwnership(t *testing.T) {
	e := cloudflareFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatal("unexpected write")
		}
		if r.URL.Path == "/client/v4/zones" {
			serveCloudflare(&fakeZone{}, w, r)
			return
		}
		writeJSON(w, 200, json.RawMessage(`{"success":true,"result":[{"name":"a.`+testZone+`","type":"A","locked":true,"meta":{"source":"primary"}},{"name":"b.`+testZone+`","type":"TXT","meta":{"source":"product"}},{"name":"c.`+testZone+`","type":"CNAME","proxied":true,"content":"x.cfargotunnel.com"},{"name":"d.`+testZone+`","type":"TYPE123","content":" Raw  TEXT "}]}`))
	}))
	ctx := t.Context()
	got, err := e.GetRecords(ctx, testZone)
	if err != nil || len(got) != 4 || !got[0].ReadOnly || got[0].ManagedBy != "" || got[1].ManagedBy != "product" || !got[2].ProxyOnly || !got[3].ReadOnly || got[3].Data != " Raw  TEXT " {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b", "d"} {
		if _, err = e.DeleteRecords(ctx, testZone, []Record{{Name: name}}); kindOf(err) != KindReadOnly {
			t.Fatal(err)
		}
		if _, err = e.SetRecords(ctx, testZone, []Record{{Name: name, Type: "CNAME", Data: testZone}}); kindOf(err) != KindReadOnly {
			t.Fatal(err)
		}
	}
	got[2].Proxied = No
	if _, err = e.SetRecords(ctx, testZone, got[2:3]); kindOf(err) != KindRefused {
		t.Fatal(err)
	}
}
