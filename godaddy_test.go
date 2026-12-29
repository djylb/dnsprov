package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var godaddyFake = &fake{
	method: "godaddy", params: map[string]string{"api_key": "id"}, serve: serveGodaddy, deny: denyGodaddy, act: godaddyAct,
	pageSize: 500, retryAfter: true, atomic: true, guess: true,
}

func godaddyFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"code": code, "message": message})
}

func denyGodaddy(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"code": "TOO_MANY_REQUESTS", "message": "Too many requests " + echo, "retryAfterSec": 7})
	case denyRight:
		godaddyFail(w, http.StatusForbidden, "ACCESS_DENIED", "Authenticated user is not allowed access "+echo)
	default:
		godaddyFail(w, http.StatusUnauthorized, "UNABLE_TO_AUTHENTICATE", "Unauthorized: could not authenticate "+echo)
	}
}

func godaddyAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v1/domains":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveGodaddy(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/v1/domains"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	records, mine := strings.CutPrefix(path, "/"+testZone+"/records")
	parts := strings.Split(records, "/") // "", type, name
	switch {
	case !strings.HasPrefix(r.Header.Get("Authorization"), "sso-key id:"):
		godaddyFail(w, http.StatusUnauthorized, "UNABLE_TO_AUTHENTICATE", "no such key")
	case path == "":
		zones := []any{map[string]string{"domain": testZone}, map[string]string{"domain": "example.org"}} // one a page
		n := map[string]int{"": 0, testZone: 1, "example.org": 2}[q.Get("marker")]
		writeJSON(w, http.StatusOK, zones[n:min(n+1, 2)])
	case !mine:
		godaddyFail(w, http.StatusNotFound, "UNKNOWN_DOMAIN", "The given domain is not registered")
	case r.Method == http.MethodGet:
		size := atoi(q.Get("limit"))
		start := (atoi(q.Get("offset")) - 1) * size
		if start > 0 && start >= len(z.rows) {
			godaddyFail(w, http.StatusUnprocessableEntity, "INVALID_OFFSET", "no such page")
			return
		}
		out := make([]any, 0)
		for _, o := range page(z.rows, start, size) {
			rec := map[string]any{"type": o.typ, "name": o.name, "data": o.value, "ttl": o.ttl}
			if o.typ == "MX" {
				rec["priority"] = o.prio
			}
			out = append(out, rec)
		}
		writeJSON(w, http.StatusOK, out)
	default:
		var in []struct {
			Data     string `json:"data"`
			Priority int    `json:"priority"`
			TTL      int    `json:"ttl"`
		}
		if r.Method == http.MethodPut {
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				godaddyFail(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
				return
			}
		}
		var rows []row
		for _, v := range in {
			if parts[1] == "A" && v.Data == "none" {
				godaddyFail(w, http.StatusUnprocessableEntity, "INVALID_VALUE_ENUM", "not an address")
				return
			}
			rows = append(rows, row{value: v.Data, prio: v.Priority, ttl: v.TTL})
		}
		if why := z.set(parts[2], parts[1], rows...); why != "" {
			godaddyFail(w, http.StatusUnprocessableEntity, "REFUSED", why)
			return
		}
		if r.Method == http.MethodPut {
			w.WriteHeader(http.StatusOK) // without a body
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// Services at a name share it in this API, so none of them is touched.
func TestGodaddySRV(t *testing.T) {
	t.Parallel()
	e, z := godaddyFake.zone(t)
	z.add(row{name: "@", typ: "SRV", value: "sip.example.net", ttl: 600}, row{name: "a", typ: "CNAME", value: "@", ttl: 600})
	got, err := e.GetRecords(t.Context(), testZone)
	if err != nil || len(got) != 2 || !got[0].ReadOnly || got[0].Data != "sip.example.net" || !slices.Equal(texts(got[1:]), []string{"a CNAME example.com. 600"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.DeleteRecords(t.Context(), testZone, []Record{rr("@", "", "", 0)}); kindOf(err) != KindReadOnly {
		t.Fatal(err)
	}
	if len(z.rows) != 2 {
		t.Fatal(z.dump())
	}
}
