package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var dynv6Fake = &fake{method: "dynv6", serve: serveDynv6, deny: denyDynv6, act: dynv6Act, pageSize: 5, flat: true}

func dynv6Fail(w http.ResponseWriter, status int, name, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"name": name, "message": message}})
}

func denyDynv6(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		dynv6Fail(w, http.StatusTooManyRequests, "TooManyRequests", "slow down "+echo)
	case denyRight:
		dynv6Fail(w, http.StatusForbidden, "Forbidden", "not with this token "+echo)
	default:
		dynv6Fail(w, http.StatusUnauthorized, "Unauthorized", "invalid token "+echo)
	}
}

func dynv6Act(r *http.Request) act {
	path := strings.TrimPrefix(r.URL.Path, "/api/v2/zones")
	switch {
	case path == "":
		return actList
	case strings.HasPrefix(path, "/by-name/"):
		return findZone
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

// dynv6Row holds what is more than a text as the JSON of the record.
func dynv6Row(in *dynv6Record, o *row) {
	o.name, o.value, o.ttl = in.Name, in.Data, 600
	if o.name == "" {
		o.name = "@"
	}
	if in.Priority != nil || in.Tag != "" {
		b, err := json.Marshal(in)
		if err != nil {
			panic(err)
		}
		o.value = string(b)
	}
}

func dynv6Of(o row) dynv6Record {
	r := dynv6Record{Data: o.value}
	if strings.HasPrefix(o.value, "{") {
		if err := json.Unmarshal([]byte(o.value), &r); err != nil {
			panic(err)
		}
	}
	r.ID, r.Name, r.Type = int64(o.id), strings.TrimPrefix(o.name, "@"), o.typ
	return r
}

func serveDynv6(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v2/zones")
	z.calls = append(z.calls, r.Method+" "+path)
	id := strings.TrimPrefix(strings.TrimPrefix(path, "/7/records"), "/")
	var in dynv6Record
	if r.Method == http.MethodPost || r.Method == http.MethodPatch {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			dynv6Fail(w, http.StatusBadRequest, "BadRequest", err.Error())
			return
		}
	}
	var why string
	switch {
	case path == "":
		writeJSON(w, http.StatusOK, []dynv6Zone{{Name: testZone, ID: 7}, {Name: "example.org", ID: 8}})
		return
	case path == "/by-name/"+testZone:
		writeJSON(w, http.StatusOK, dynv6Zone{Name: testZone, ID: 7})
		return
	case !strings.HasPrefix(path, "/7/records"), id != "" && z.index(id) < 0:
		dynv6Fail(w, http.StatusNotFound, "NotFound", "no such thing")
		return
	case r.Method == http.MethodGet:
		out := make([]dynv6Record, 0, len(z.rows))
		for _, o := range z.rows {
			out = append(out, dynv6Of(o))
		}
		writeJSON(w, http.StatusOK, out)
		return
	case r.Method == http.MethodPost:
		o := row{typ: in.Type}
		dynv6Row(&in, &o)
		why = z.create(o)
	case r.Method == http.MethodPatch:
		why = z.update(id, func(o *row) { dynv6Row(&in, o) })
	default:
		why = z.remove(id)
	}
	if why != "" {
		dynv6Fail(w, http.StatusUnprocessableEntity, "ValidationError", why)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// The address of the zone itself is not ours, and hosts and addresses may be
// written in a short form.
func TestDynv6Short(t *testing.T) {
	t.Parallel()
	e := dynv6Fake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/by-name/"):
			writeJSON(w, http.StatusOK, dynv6Zone{Name: testZone, ID: 7, IPv4: "192.0.2.7"})
		case r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, json.RawMessage(`[{"id":1,"type":"CNAME","name":"a","data":"www","expandedData":"www.example.com."},
				{"id":2,"type":"CNAME","name":"b","data":"www"},{"id":3,"type":"AAAA","name":"c","data":"00:00:5e:00:53:01","expandedData":"2001:db8::1"}]`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{}"))
		}
	}))
	got, err := e.GetRecords(t.Context(), testZone)
	if err != nil || !slices.Equal(texts(got), []string{"a CNAME www.example.com. 60", "b CNAME www.example.com. 60", "c AAAA 2001:db8::1 60"}) {
		t.Fatal(texts(got), err)
	}
	if out, err := e.SetRecords(t.Context(), testZone, []Record{rr("@", "A", "192.0.2.1", 60)}); err != nil || out[0].AsWritten {
		t.Fatalf("the zone's own address is answered too: %+v %v", out, err)
	}
}
