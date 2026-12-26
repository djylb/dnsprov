package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var digitaloceanFake = &fake{method: "digitalocean", serve: serveDigitalocean, deny: denyDigitalocean, act: digitaloceanAct, pageSize: 200, noText: "\\"}

func digitaloceanFail(w http.ResponseWriter, status int, id, message string) {
	writeJSON(w, status, map[string]string{"id": id, "message": message})
}

func denyDigitalocean(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		digitaloceanFail(w, http.StatusTooManyRequests, "too_many_requests", "API rate limit exceeded "+echo)
	case denyRight:
		digitaloceanFail(w, http.StatusForbidden, "forbidden", "You are not authorized to perform this operation "+echo)
	default:
		digitaloceanFail(w, http.StatusUnauthorized, "unauthorized", "Unable to authenticate you "+echo)
	}
}

func digitaloceanAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v2/domains":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

// digitaloceanRow holds what is more than a text as the JSON of the record.
func digitaloceanRow(in *digitaloceanRecord, o *row) {
	o.name, o.typ, o.value, o.ttl = in.Name, in.Type, in.Data, int(in.TTL)
	if in.Priority != nil || in.Tag != "" {
		b, err := json.Marshal(in)
		if err != nil {
			panic(err)
		}
		o.value = string(b)
	}
}

func digitaloceanOf(o row) digitaloceanRecord {
	r := digitaloceanRecord{Data: o.value}
	if strings.HasPrefix(o.value, "{") {
		if err := json.Unmarshal([]byte(o.value), &r); err != nil {
			panic(err)
		}
	}
	r.ID, r.Name, r.Type, r.TTL = int64(o.id), o.name, o.typ, int64(o.ttl)
	if o.typ != "TXT" { // hosts are shown without the final dot
		r.Data = strings.TrimSuffix(r.Data, ".")
	}
	return r
}

func serveDigitalocean(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/v2/domains"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	id, mine := strings.CutPrefix(path, "/"+testZone+"/records")
	id = strings.TrimPrefix(id, "/")
	var in digitaloceanRecord
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			digitaloceanFail(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
	}
	var why string
	switch {
	case path == "":
		writeJSON(w, http.StatusOK, map[string]any{"domains": []any{map[string]string{"name": testZone}, map[string]string{"name": "example.org"}}, "meta": map[string]int{"total": 2}})
		return
	case !mine, id != "" && z.index(id) < 0:
		digitaloceanFail(w, http.StatusNotFound, "not_found", "The resource you requested could not be found.")
		return
	case r.Method == http.MethodGet:
		rows := slices.Clone(z.rows)
		if n := q.Get("name"); n != "" {
			rows = slices.DeleteFunc(rows, func(o row) bool { return absName(o.name, testZone) != n })
		}
		out := make([]digitaloceanRecord, 0)
		size := atoi(q.Get("per_page"))
		for _, o := range page(rows, (atoi(q.Get("page"))-1)*size, size) {
			out = append(out, digitaloceanOf(o))
		}
		writeJSON(w, http.StatusOK, map[string]any{"domain_records": out, "meta": map[string]int{"total": len(rows)}})
		return
	case r.Method == http.MethodPost:
		var o row
		digitaloceanRow(&in, &o)
		why = z.create(o)
	case r.Method == http.MethodPut:
		why = z.update(id, func(o *row) { digitaloceanRow(&in, o) })
	default:
		why = z.remove(id)
	}
	if why != "" {
		digitaloceanFail(w, http.StatusUnprocessableEntity, "unprocessable_entity", why)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// The API takes the value of a CAA record like a host and shows it without
// the dot.
func TestDigitaloceanCAA(t *testing.T) {
	t.Parallel()
	e, z := digitaloceanFake.zone(t)
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("@", "CAA", `0 issue "ca.example.net"`, 600)}); err != nil {
		t.Fatal(err)
	}
	if len(z.rows) != 1 || !strings.Contains(z.rows[0].value, `"data":"ca.example.net."`) {
		t.Fatal(z.dump())
	}
}
