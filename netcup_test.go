package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

var netcupFake = &fake{method: "netcup", serve: serveNetcup, deny: denyNetcup, act: netcupAct, pageSize: 5, guess: true, atomic: true, quoted: true, noText: "\"\\"}

func netcupFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"success": false, "errors": []any{map[string]string{"code": code, "message": message}}, "result": nil})
}

func denyNetcup(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		netcupFail(w, http.StatusTooManyRequests, "rate_limit", "Too many requests "+echo)
	case denyRight:
		netcupFail(w, http.StatusForbidden, "forbidden", "Not allowed "+echo)
	default:
		netcupFail(w, http.StatusUnauthorized, "unauthorized", "Invalid key "+echo)
	}
}

func netcupAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v1/domain":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func netcupOK(w http.ResponseWriter, last int, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "errors": []any{}, "meta": map[string]any{"pagination": map[string]int{"lastPage": last}}, "result": result})
}

func serveNetcup(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, number := strings.TrimPrefix(r.URL.Path, "/v1/domain"), atoi(r.URL.Query().Get("page"))
	z.calls = append(z.calls, r.Method+" "+path)
	switch path {
	case "":
		all := []netcupZone{{Name: testZone, ID: 7, Managed: true}, {Name: "example.org", ID: 8, Managed: true}, {Name: "example.net", ID: 9}}
		netcupOK(w, len(all), all[number-1:number])
	case "/7/dns/revision":
		netcupOK(w, 2, []any{map[string]string{"identifier": []string{"old", "now"}[number-1], "state": []string{"inactive", "active"}[number-1]}})
	case "/7/dns/revision/now/record":
		ttl := int64(3600)
		out := make([]netcupRecord, 0, len(z.rows)+2)
		out = append(out, netcupRecord{Name: "@", Type: "SOA", Data: "whatever", TTL: &ttl, Immutable: true}, netcupRecord{Name: "@", Type: "NS", Data: "ns1.example.net.", TTL: &ttl, Immutable: true})
		for _, o := range z.rows {
			own := int64(o.ttl)
			out = append(out, netcupRecord{Name: o.name, Type: o.typ, Data: o.value, TTL: &own})
		}
		netcupOK(w, 1, out)
	case "/7/changeset":
		if why := netcupWrite(z, r); why != "" {
			netcupFail(w, http.StatusUnprocessableEntity, "invalid", why)
			return
		}
		netcupOK(w, 1, map[string]string{"identifier": "new"})
	default:
		netcupFail(w, http.StatusNotFound, "not_found", "no such thing")
	}
}

// netcupWrite makes all of a change set or nothing.
func netcupWrite(z *fakeZone, r *http.Request) string {
	var in netcupChange
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return err.Error()
	}
	of := func(all []netcupRecord) []row {
		out := make([]row, 0, len(all))
		for _, v := range all {
			out = append(out, row{name: v.Name, typ: v.Type, value: v.Data, ttl: int(*v.TTL)})
		}
		return out
	}
	var gone []row
	for _, want := range of(in.Delete) {
		i := slices.IndexFunc(z.rows, func(o row) bool {
			want.id = o.id
			return o == want
		})
		if i < 0 {
			return "a record to delete does not exist"
		}
		gone = append(gone, z.rows[i])
	}
	return z.replace(gone, of(in.Create))
}

// Immutable records are read-only, and texts that would come back as
// others are refused.
func TestNetcupLimits(t *testing.T) {
	t.Parallel()
	e, z := netcupFake.zone(t)
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || len(got) != 2 || !got[0].ReadOnly || !got[1].ReadOnly {
		t.Fatal(texts(got), err)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("t", "TXT", `a \ b`, 600)}); kindOf(err) != KindRefused || z.writes != 0 {
		t.Fatal(err)
	}
	if _, err := e.GetRecords(t.Context(), "example.net"); kindOf(err) != KindZone {
		t.Fatal("a zone that is not in CloudDNS:", err)
	}
}
