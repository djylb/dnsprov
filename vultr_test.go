package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var vultrFake = &fake{method: "vultr", serve: serveVultr, deny: denyVultr, act: vultrAct, pageSize: 500, quoted: true, wordless: true, noText: "\""}

func vultrFail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{"error": message, "status": status})
}

func denyVultr(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		vultrFail(w, http.StatusTooManyRequests, "Rate limit reached "+echo)
	case denyRight:
		vultrFail(w, http.StatusForbidden, "Unauthorized: user lacks the ACL "+echo)
	default:
		vultrFail(w, http.StatusUnauthorized, "Invalid API token. "+echo)
	}
}

func vultrAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v2/domains":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveVultr(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/v2/domains"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	id, mine := strings.CutPrefix(path, "/"+testZone+"/records")
	id = strings.TrimPrefix(id, "/")
	cursor := func(next string) any { return map[string]any{"links": map[string]string{"next": next, "prev": ""}} }
	switch {
	case path == "" && !q.Has("cursor"):
		writeJSON(w, http.StatusOK, map[string]any{"domains": []any{map[string]string{"domain": testZone}}, "meta": cursor("more")})
	case path == "":
		writeJSON(w, http.StatusOK, map[string]any{"domains": []any{map[string]string{"domain": "example.org"}}, "meta": cursor("")})
	case !mine, id != "" && z.index(id) < 0:
		vultrFail(w, http.StatusNotFound, "Invalid resource")
	case r.Method == http.MethodGet:
		start, size := atoi(q.Get("cursor")), atoi(q.Get("per_page"))
		rows := page(z.rows, start, size)
		out := make([]vultrRecord, 0, len(rows))
		for _, o := range rows {
			out = append(out, vultrRecord{ID: strconv.Itoa(o.id), Name: strings.TrimPrefix(o.name, "@"), Type: o.typ, Data: o.value, Priority: o.number(), TTL: int64(o.ttl)})
		}
		next := ""
		if start+size < len(z.rows) {
			next = strconv.Itoa(start + size)
		}
		writeJSON(w, http.StatusOK, map[string]any{"records": out, "meta": cursor(next)})
	default:
		if why := vultrWrite(z, r, id); why != "" {
			vultrFail(w, http.StatusBadRequest, why)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func vultrWrite(z *fakeZone, r *http.Request, id string) string {
	if r.Method == http.MethodDelete {
		return z.remove(id)
	}
	var in vultrRecord
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return err.Error()
	}
	o := row{typ: in.Type, id: atoi(id)}
	if id != "" {
		o = z.rows[z.index(id)]
	}
	o.name, o.value, o.ttl = in.Name, in.Data, int(in.TTL)
	if o.name == "" {
		o.name = "@"
	}
	if in.Priority != nil {
		o.prio = int(*in.Priority)
	}
	if o.typ == "TXT" && strings.Contains(strings.Trim(o.value, `"`), `"`) {
		return "Quotes may only appear at the beginning and end of the data"
	}
	for _, other := range z.at(o.name, o.typ) {
		if other.id != o.id && other.ttl != o.ttl {
			return "All records of a set must have the same TTL"
		}
	}
	if id == "" {
		return z.create(o)
	}
	return z.update(id, func(old *row) { *old = o })
}

// The TTL of a set with several values is changed without two TTLs in it and
// without a moment that has no value.
func TestVultrTTL(t *testing.T) {
	t.Parallel()
	e, z := vultrFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600}, row{name: "www", typ: "A", value: "192.0.2.2", ttl: 600})
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 300), rr("www", "A", "192.0.2.3", 300)}); err != nil {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.1 300", "www A 192.0.2.3 300")
	methods := make([]string, 0, len(z.calls))
	for _, c := range z.calls {
		method, _, _ := strings.Cut(c, " ")
		methods = append(methods, method)
	}
	if !slices.Equal(methods, []string{"GET", "DELETE", "PATCH", "POST"}) {
		t.Fatal(z.calls)
	}
}
