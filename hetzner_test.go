package dnsprov

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

var hetznerFake = &fake{method: "hetzner", serve: serveHetzner, deny: denyHetzner, act: hetznerAct, pageSize: hetznerPage, sets: true, quoted: true, atomic: true}

func hetznerFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func denyHetzner(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		hetznerFail(w, http.StatusTooManyRequests, "rate_limit_exceeded", "limit of 3600 requests per hour reached "+echo)
	case denyRight:
		hetznerFail(w, http.StatusForbidden, "token_readonly", "the token is only allowed to perform GET requests "+echo)
	default:
		hetznerFail(w, http.StatusUnauthorized, "unauthorized", "the token you provided is invalid "+echo)
	}
}

func hetznerAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v1/zones":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

// hetznerPaging tells the next page of total entries, null after the last.
func hetznerPaging(number, size, total int) map[string]any {
	var next any
	if number*size < total {
		next = number + 1
	}
	return map[string]any{"pagination": map[string]any{"page": number, "next_page": next}}
}

func serveHetzner(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/v1/zones"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	rest, mine := strings.CutPrefix(path, "/"+testZone)
	number, size := atoi(q.Get("page")), atoi(q.Get("per_page"))
	var in hetznerSet
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			hetznerFail(w, http.StatusBadRequest, "json_error", err.Error())
			return
		}
	}
	switch {
	case path == "/v1/actions/1":
		writeJSON(w, http.StatusOK, map[string]any{"action": map[string]any{"id": 1, "status": "success"}})
	case path == "":
		names := []string{testZone, "example.org"}[number-1:]
		writeJSON(w, http.StatusOK, map[string]any{"zones": []any{map[string]any{"name": names[0], "ttl": 3600}}, "meta": hetznerPaging(number, 1, 2)})
	case !mine:
		hetznerFail(w, http.StatusNotFound, "not_found", "zone not found")
	case rest == "":
		writeJSON(w, http.StatusOK, map[string]any{"zone": map[string]any{"name": testZone, "ttl": 3600}})
	case r.Method == http.MethodGet:
		sets := z.sets()
		if q.Has("name") {
			sets = slices.DeleteFunc(sets, func(s rowSet) bool { return s.rows[0].name != q.Get("name") })
		}
		out := make([]hetznerSet, 0)
		for _, s := range sets[(number-1)*size : min(number*size, len(sets))] {
			set := hetznerSet{Name: s.rows[0].name, Type: s.rows[0].typ}
			if ttl := int64(s.rows[0].ttl); ttl > 0 {
				set.TTL = &ttl
			}
			for _, o := range s.rows {
				set.Records = append(set.Records, hetznerValue{Value: o.value, Comment: o.line})
			}
			out = append(out, set)
		}
		writeJSON(w, http.StatusOK, map[string]any{"rrsets": out, "meta": hetznerPaging(number, size, len(sets))})
	default:
		hetznerWrite(z, w, r.Method, strings.Split(strings.TrimPrefix(rest, "/rrsets"), "/"), &in)
	}
}

// hetznerWrite changes the set that at names: "", name, type, "actions" and
// the action, or none for a new one.
func hetznerWrite(z *fakeZone, w http.ResponseWriter, method string, at []string, in *hetznerSet) {
	name, typ := in.Name, in.Type
	if len(at) > 1 {
		name, typ = at[1], at[2]
	}
	var rows, have []row
	for _, o := range z.rows {
		if o.name == name && o.typ == typ {
			have = append(have, o)
		}
	}
	if len(at) > 1 && len(have) == 0 {
		hetznerFail(w, http.StatusNotFound, "not_found", "rrset not found")
		return
	}
	for _, v := range in.Records {
		o := row{name: name, typ: typ, value: v.Value, line: v.Comment}
		switch {
		case in.TTL != nil:
			o.ttl = int(*in.TTL)
		case len(have) > 0:
			o.ttl = have[0].ttl
		}
		rows = append(rows, o)
	}
	if strings.HasSuffix(strings.Join(at, "/"), "/change_ttl") {
		for _, o := range have {
			o.ttl = int(*in.TTL)
			rows = append(rows, o)
		}
	}
	if len(at) == 1 && len(have) > 0 {
		hetznerFail(w, http.StatusConflict, "uniqueness_error", "the rrset exists")
		return
	}
	// The comments are in the lines of the rows, so all of a set are "ours".
	if why := z.replace(have, rows); why != "" {
		hetznerFail(w, http.StatusUnprocessableEntity, "invalid_input", why)
		return
	}
	status := http.StatusCreated
	if method == http.MethodDelete {
		status = http.StatusOK
	}
	writeJSON(w, status, map[string]any{"action": map[string]any{"id": 1, "status": "running"}})
}

// A set without a TTL has that of the zone, and the comments of values that
// stay are kept.
func TestHetznerDefaults(t *testing.T) {
	t.Parallel()
	e, z := hetznerFake.zone(t)
	z.minTTL = 0 // that of the zone
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", line: "mine"})
	got, err := e.GetRecords(t.Context(), testZone)
	if err != nil || !slices.Equal(texts(got), []string{"www A 192.0.2.1 3600"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.AppendRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.2", 600)}); err != nil {
		t.Fatal(err)
	}
	if len(z.rows) != 2 || z.rows[0].line != "mine" || z.rows[1].line != "" {
		t.Fatal(z.dump())
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 300), rr("www", "A", "192.0.2.2", 300)}); err != nil {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.1 300 line=mine", "www A 192.0.2.2 300")
	z.calls = slices.DeleteFunc(z.calls, func(c string) bool { return strings.Contains(c, "/actions/1") })
	if last := z.calls[len(z.calls)-1]; !strings.HasSuffix(last, "/change_ttl") || slices.ContainsFunc(z.calls[len(z.calls)-2:], func(c string) bool { return strings.HasSuffix(c, "/set_records") }) {
		t.Fatal(strconv.Quote(last))
	}
}

// A change has been made when its action has ended, which can be in an error.
func TestHetznerAction(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		does  string
		polls []string
		kind  Kind
		after time.Duration
	}{
		{"succeeds late", []string{"running", "running", "success"}, "", 2 * time.Second},
		{"fails late", []string{"running", "error"}, KindUnavailable, time.Second},
		{"never ends", nil, KindUnavailable, time.Minute},
	} {
		synctest.Test(t, func(t *testing.T) {
			polls, begun := 0, time.Now()
			z := &fakeZone{minTTL: 60}
			e := hetznerFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/actions/1" {
					serveHetzner(z, w, r)
					return
				}
				action := map[string]any{"id": 1, "status": "running"}
				if polls < len(tc.polls) {
					action["status"] = tc.polls[polls]
				}
				if action["status"] == "error" {
					action["error"] = map[string]string{"code": "action_failed", "message": "Action failed"}
				}
				polls++
				writeJSON(w, http.StatusOK, map[string]any{"action": action})
			}))
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			_, err := e.SetRecords(ctx, testZone, []Record{rr("www", "A", "192.0.2.1", 600)})
			if (err != nil) != (tc.kind != "") || err != nil && kindOf(err) != tc.kind || time.Since(begun) != tc.after {
				t.Errorf("%s: %v after %v", tc.does, err, time.Since(begun))
			}
		})
	}
}

// Another change that is not finished is no reason to give up.
func TestHetznerLocked(t *testing.T) {
	t.Parallel()
	for status, code := range map[int]string{http.StatusLocked: "locked", http.StatusConflict: "conflict"} {
		e := hetznerFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				serveHetzner(&fakeZone{}, w, r)
				return
			}
			hetznerFail(w, status, code, "another action is running")
		}))
		if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 600)}); kindOf(err) != KindUnavailable {
			t.Errorf("%d: %v", status, err)
		}
	}
}

func TestHetznerProtection(t *testing.T) {
	e := hetznerFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatal("unexpected write")
		}
		writeJSON(w, 200, json.RawMessage(`{"zone":{"ttl":60},"rrsets":[{"name":"a","type":"TXT","protection":{"change":true},"records":[{"value":"proof"}]}]}`))
	}))
	rows, err := e.GetName(t.Context(), testZone, "a")
	if err != nil || len(rows) != 1 || !rows[0].ReadOnly {
		t.Fatal(rows, err)
	}
	if _, err = e.DeleteRecords(t.Context(), testZone, []Record{{Name: "a"}}); kindOf(err) != KindReadOnly {
		t.Fatal(err)
	}
}
