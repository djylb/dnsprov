package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var gandiFake = &fake{method: "gandi", serve: serveGandi, deny: denyGandi, act: gandiAct, pageSize: 100, sets: true, quoted: true, atomic: true, guess: true}

func gandiFail(w http.ResponseWriter, status int, cause, message string) {
	writeJSON(w, status, map[string]any{"code": status, "cause": cause, "message": message, "object": "HTTPError"})
}

func denyGandi(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		gandiFail(w, http.StatusTooManyRequests, "Too Many Requests", "The rate limit is reached "+echo)
	case denyRight:
		gandiFail(w, http.StatusForbidden, "Forbidden", "Access was denied to this resource. "+echo)
	default:
		gandiFail(w, http.StatusUnauthorized, "Unauthorized", "The server could not verify that you are authorized "+echo)
	}
}

func gandiAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v5/livedns/domains":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveGandi(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/v5/livedns/domains"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	at, mine := strings.CutPrefix(path, "/"+testZone+"/records")
	switch {
	case path == "":
		zones := []any{map[string]string{"fqdn": testZone}, map[string]string{"fqdn": "example.org"}} // one a page
		n := min(atoi(q.Get("page")), 3)
		writeJSON(w, http.StatusOK, zones[n-1:min(n, 2)])
	case !mine:
		gandiFail(w, http.StatusNotFound, "Not Found", "The resource could not be found.")
	case r.Method == http.MethodGet:
		sets := z.sets()
		start, size := (atoi(q.Get("page"))-1)*atoi(q.Get("per_page")), atoi(q.Get("per_page"))
		sets = sets[min(start, len(sets)):min(start+size, len(sets))]
		out := make([]gandiSet, 0, len(sets))
		for _, s := range sets {
			set := gandiSet{Name: s.rows[0].name, Type: s.rows[0].typ, TTL: int64(s.rows[0].ttl)}
			for _, o := range s.rows {
				set.Values = append(set.Values, o.value)
			}
			out = append(out, set)
		}
		writeJSON(w, http.StatusOK, out)
	default:
		name, typ, _ := strings.Cut(strings.TrimPrefix(at, "/"), "/")
		gandiWrite(z, w, r, name, typ)
	}
}

func gandiWrite(z *fakeZone, w http.ResponseWriter, r *http.Request, name, typ string) {
	have := z.at(name, typ)
	if r.Method == http.MethodDelete {
		if len(have) == 0 {
			gandiFail(w, http.StatusNotFound, "Not Found", "Can't find the DNS record")
			return
		}
		if why := z.replace(have, nil); why != "" {
			gandiFail(w, http.StatusBadRequest, "Bad Request", why)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var in gandiSet
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || typ == "A" && slices.Contains(in.Values, "none") {
		gandiFail(w, http.StatusBadRequest, "Bad Request", "rrset_values: is not a valid address")
		return
	}
	var rows []row
	for _, v := range in.Values {
		rows = append(rows, row{name: name, typ: typ, value: v, ttl: int(in.TTL)})
	}
	if why := z.replace(have, rows); why != "" {
		gandiFail(w, http.StatusBadRequest, "Bad Request", why)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"message": "DNS Record Created"})
}

// Hosts may be relative to the zone, and a name is found only as it was
// written.
func TestGandiNames(t *testing.T) {
	t.Parallel()
	e, z := gandiFake.zone(t)
	z.add(row{name: "WWW", typ: "CNAME", value: "web", ttl: 600}, row{name: "@", typ: "MX", value: "10 mail", ttl: 600})
	got, err := e.GetRecords(t.Context(), testZone)
	if err != nil || !slices.Equal(texts(got), []string{"@ MX 10 mail.example.com. 600", "www CNAME web.example.com. 600"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.DeleteRecords(t.Context(), testZone, []Record{rr("www", "CNAME", "", 0)}); err != nil {
		t.Fatal(err)
	}
	want(t, z, "@ MX 10 mail 600")
}
