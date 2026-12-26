package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var ionosFake = &fake{method: "ionos", params: map[string]string{"api_key": "public." + sentinel}, serve: serveIonos, deny: denyIonos, act: ionosAct, pageSize: 5, quoted: true, noText: "\"\\"}

func ionosFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, []any{map[string]string{"code": code, "message": message}})
}

func denyIonos(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		ionosFail(w, http.StatusTooManyRequests, "RATE_LIMIT", "Too many requests "+echo)
	case denyRight:
		ionosFail(w, http.StatusForbidden, "FORBIDDEN", "The customer is not authorized to do this operation. "+echo)
	default:
		ionosFail(w, http.StatusUnauthorized, "UNAUTHORIZED", "The customer is not authorized to do this operation. "+echo)
	}
}

func ionosAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/dns/v1/zones":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveIonos(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/dns/v1/zones")
	z.calls = append(z.calls, r.Method+" "+path)
	id := strings.TrimPrefix(strings.TrimPrefix(path, "/z1/records"), "/")
	switch {
	case path == "":
		writeJSON(w, http.StatusOK, []any{map[string]string{"id": "z1", "name": testZone, "type": "NATIVE"}, map[string]string{"id": "z2", "name": "example.org", "type": "NATIVE"}})
	case r.Method == http.MethodGet:
		out := make([]ionosRecord, 0, len(z.rows))
		for _, o := range z.rows {
			value := o.value
			if o.typ == "TXT" && !strings.HasPrefix(value, `"`) {
				value = quote(value)
			}
			out = append(out, ionosRecord{ID: strconv.Itoa(o.id), Name: absName(o.name, testZone), Type: o.typ, Content: value, Prio: o.number(), TTL: int64(o.ttl), Disabled: o.paused})
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": "z1", "name": testZone, "records": out})
	case id != "" && z.index(id) < 0:
		ionosFail(w, http.StatusNotFound, "RECORD_NOT_FOUND", "Record does not exist.")
	default:
		if why := ionosWrite(z, r, id); why != "" {
			ionosFail(w, http.StatusBadRequest, "INVALID_RECORD", why)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}

func ionosWrite(z *fakeZone, r *http.Request, id string) string {
	if r.Method == http.MethodDelete {
		return z.remove(id)
	}
	var in ionosRecord
	var err error
	if r.Method == http.MethodPost {
		var all []ionosRecord
		if err = json.NewDecoder(r.Body).Decode(&all); err == nil {
			in = all[0]
		}
	} else {
		err = json.NewDecoder(r.Body).Decode(&in)
	}
	if err != nil {
		return err.Error()
	}
	set := func(o *row) {
		o.value, o.ttl = in.Content, int(in.TTL)
		if in.Prio != nil {
			o.prio = int(*in.Prio)
		}
	}
	if id != "" {
		return z.update(id, set)
	}
	o := row{name: relative(in.Name), typ: in.Type}
	set(&o)
	return z.create(o)
}

// Records that are turned off are neither shown nor replaced, and texts that
// could come back as others are refused.
func TestIonosLimits(t *testing.T) {
	t.Parallel()
	e, z := ionosFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600, paused: true}, row{name: "_a._tcp", typ: "SRV", value: "1 2 3 sip.example.net", ttl: 600})
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || !slices.Equal(texts(got), []string{"_a._tcp SRV 1 2 3 sip.example.net. 600"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("t", "TXT", `a "b"`, 600)}); kindOf(err) != KindRefused || z.writes != 0 {
		t.Fatal(err)
	}
}
