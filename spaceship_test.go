package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var spaceshipFake = &fake{method: "spaceship", params: map[string]string{"api_key": "id"}, serve: serveSpaceship, deny: denySpaceship, act: spaceshipAct, pageSize: 500, atomic: true}

func spaceshipFail(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Spaceship-Error-Code", code)
	writeJSON(w, status, map[string]string{"detail": detail})
}

func denySpaceship(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		spaceshipFail(w, http.StatusTooManyRequests, "infrastructure.rateLimit", "Rate limit exceeded "+echo)
	case denyRight:
		spaceshipFail(w, http.StatusForbidden, "business.forbidden", "Not with these scopes "+echo)
	default:
		spaceshipFail(w, http.StatusUnauthorized, "business.unauthorized", "Wrong key "+echo)
	}
}

func spaceshipAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/api/v1/domains":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

// spaceshipOf is a record as the API holds it; its value is kept as JSON
// where it is more than an address or a text.
func spaceshipOf(o row) spaceshipRecord {
	r := spaceshipRecord{Name: o.name}
	switch {
	case strings.HasPrefix(o.value, "{"):
		if err := json.Unmarshal([]byte(o.value), &r); err != nil {
			panic(err)
		}
	case o.typ == "TXT":
		r.Value = o.value
	default:
		r.Address = o.value
	}
	r.Type, r.TTL = o.typ, int64(o.ttl)
	return r
}

func spaceshipRow(r spaceshipRecord) row {
	name, _ := r.read()
	if name == "" {
		name = "@"
	}
	o := row{name: name, typ: r.Type, ttl: int(r.TTL)}
	if o.value = r.Address + r.Value; r.Tag != "" || o.value == "" {
		r.TTL = 0
		b, err := json.Marshal(r)
		if err != nil {
			panic(err)
		}
		o.value = string(b)
	}
	return o
}

func serveSpaceship(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/api/v1"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	skip, take := atoi(q.Get("skip")), atoi(q.Get("take"))
	switch {
	case path == "/domains":
		all := []any{map[string]string{"name": testZone}, map[string]string{"name": "example.org"}}
		writeJSON(w, http.StatusOK, map[string]any{"items": all[skip : skip+1], "total": len(all)})
	case path != "/dns/records/"+testZone:
		spaceshipFail(w, http.StatusNotFound, "business.notFound", "Domain not found")
	case r.Method == http.MethodGet:
		rows := page(z.rows, skip, take)
		out := make([]spaceshipRecord, 0, len(rows))
		for _, o := range rows {
			out = append(out, spaceshipOf(o))
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": out, "total": len(z.rows)})
	default:
		status, why := spaceshipWrite(z, r)
		if why != "" {
			spaceshipFail(w, status, "business.invalid", why)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// spaceshipWrite adds records or gives them another TTL, or deletes them, all
// or none. Deletions do not count as writes when something was added.
func spaceshipWrite(z *fakeZone, r *http.Request) (status int, why string) {
	var in struct {
		Items []spaceshipRecord `json:"items"`
	}
	var err error
	if r.Method == http.MethodPut {
		err = json.NewDecoder(r.Body).Decode(&in)
	} else {
		err = json.NewDecoder(r.Body).Decode(&in.Items)
	}
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	rows := make([]row, 0, len(in.Items))
	var gone []row
	for _, v := range in.Items {
		o := spaceshipRow(v)
		rows = append(rows, o)
		if i := slices.IndexFunc(z.rows, func(have row) bool { return have.name == o.name && have.typ == o.typ && have.value == o.value }); i >= 0 {
			gone = append(gone, z.rows[i])
		}
	}
	if r.Method == http.MethodPut {
		return http.StatusUnprocessableEntity, z.replace(gone, rows)
	}
	if len(gone) < len(rows) {
		return http.StatusNotFound, "Records not found"
	}
	z.writes++
	z.rows = slices.DeleteFunc(z.rows, func(o row) bool { return slices.Contains(gone, o) })
	return 0, ""
}

// A CNAME goes before the next one comes, other values after it. Records
// that belong to a product are the user's.
func TestSpaceshipOrder(t *testing.T) {
	t.Parallel()
	e, z := spaceshipFake.zone(t)
	for _, tc := range []struct{ typ, old, data, first string }{{"CNAME", "a.example.net.", "b.example.net.", "DELETE"}, {"A", "192.0.2.1", "192.0.2.2", "PUT"}} {
		if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("w"+strings.ToLower(tc.typ), tc.typ, tc.old, 600)}); err != nil {
			t.Fatal(err)
		}
		z.calls = nil
		if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("w"+strings.ToLower(tc.typ), tc.typ, tc.data, 600)}); err != nil {
			t.Fatal(err)
		}
		if len(z.calls) != 3 || !strings.HasPrefix(z.calls[1], tc.first) {
			t.Fatal(tc.typ, z.calls)
		}
	}
	if len(z.rows) != 2 {
		t.Fatal(z.dump())
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("sip", "SRV", "1 2 3 sip.example.net.", 600)}); kindOf(err) != KindRefused {
		t.Fatal(err)
	}
	e = spaceshipFake.open(t, handler(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, json.RawMessage(`{"total":1,"items":[{"type":"A","name":"@","address":"192.0.2.1","ttl":600,"group":{"type":"product"}}]}`))
	}))
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || len(got) != 1 || !got[0].ReadOnly || got[0].ManagedBy != "product" {
		t.Fatal(texts(got), err)
	}
}
