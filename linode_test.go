package dnsprov

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var linodeFake = &fake{method: "linode", serve: serveLinode, deny: denyLinode, act: linodeAct, pageSize: 500, wordless: true, coarse: true}

func linodeFail(w http.ResponseWriter, status int, reason string) {
	writeJSON(w, status, map[string]any{"errors": []any{map[string]string{"reason": reason}}})
}

func denyLinode(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		linodeFail(w, http.StatusTooManyRequests, "Too many requests "+echo)
	case denyRight:
		linodeFail(w, http.StatusForbidden, "Your OAuth token is not authorized to use this endpoint. "+echo)
	default:
		linodeFail(w, http.StatusUnauthorized, "Invalid Token "+echo)
	}
}

func linodeAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/v4/domains" && r.Header.Get("X-Filter") == "":
		return actList
	case r.URL.Path == "/v4/domains":
		return findZone
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

// linodeRow holds what is more than a text as the JSON of the record.
func linodeRow(in *linodeRecord, o *row) {
	o.name, o.value, o.ttl = in.Name, in.Target, int(in.TTL)
	if o.typ == "SRV" {
		o.name = "_" + in.Service + "._" + in.Protocol
	}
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

func linodeOf(o row) linodeRecord {
	r := linodeRecord{Target: o.value}
	if strings.HasPrefix(o.value, "{") {
		if err := json.Unmarshal([]byte(o.value), &r); err != nil {
			panic(err)
		}
	}
	r.ID, r.Name, r.Type, r.TTL = int64(o.id), strings.TrimPrefix(o.name, "@"), o.typ, int64(o.ttl)
	return r
}

func serveLinode(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/v4/domains"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	number, size := atoi(q.Get("page")), atoi(q.Get("page_size"))
	id := strings.TrimPrefix(strings.TrimPrefix(path, "/7/records"), "/")
	zone := func(id int64, name string) linodeZone { return linodeZone{ID: id, Name: name} }
	switch {
	case path == "" && r.Header.Get("X-Filter") != "":
		found := make([]linodeZone, 0)
		if r.Header.Get("X-Filter") == `{"domain":"`+testZone+`"}` {
			found = append(found, zone(7, testZone))
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": found, "page": 1, "pages": 1})
	case path == "":
		writeJSON(w, http.StatusOK, map[string]any{"data": []linodeZone{zone(7, testZone), zone(8, "example.org")}[number-1 : number], "page": number, "pages": 2})
	case r.Method == http.MethodGet:
		rows := page(z.rows, (number-1)*size, size)
		out := make([]linodeRecord, 0, len(rows))
		for _, o := range rows {
			out = append(out, linodeOf(o))
		}
		writeJSON(w, http.StatusOK, map[string]any{"data": out, "page": number, "pages": (len(z.rows) + size - 1) / size})
	case id != "" && z.index(id) < 0:
		linodeFail(w, http.StatusNotFound, "Not found")
	default:
		linodeWrite(z, w, r, id)
	}
}

func linodeWrite(z *fakeZone, w http.ResponseWriter, r *http.Request, id string) {
	var in linodeRecord
	var why string
	if r.Method != http.MethodDelete {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			linodeFail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	switch i := z.index(id); {
	case r.Method == http.MethodDelete:
		why = z.remove(id)
	case r.Method == http.MethodPost: // the TTL gets lost
		o := row{typ: in.Type}
		linodeRow(&in, &o)
		if why = z.create(o); why == "" {
			o.id, o.ttl = z.last, 0
			z.rows[z.index(strconv.Itoa(z.last))].ttl = 0
			writeJSON(w, http.StatusOK, linodeOf(o))
			return
		}
	case z.rows[i].ttl == 0: // the second half of a creation
		linodeRow(&in, &z.rows[i])
	default:
		why = z.update(id, func(o *row) { linodeRow(&in, o) })
	}
	if why != "" {
		linodeFail(w, http.StatusBadRequest, why)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// Records without a TTL have that of the zone, which without its own is a
// day. Flags of CAA records, names that are no service and services of a
// subdomain are refused before anything is written.
func TestLinodeLimits(t *testing.T) {
	t.Parallel()
	e, z := linodeFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1"})
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || !slices.Equal(texts(got), []string{"www A 192.0.2.1 86400"}) {
		t.Fatal(texts(got), err)
	}
	for _, bad := range []Record{rr("@", "CAA", `128 issue "ca.example.net"`, 600), rr("sip", "SRV", "1 2 3 sip.example.net.", 600), rr("_sip._tcp.sub", "SRV", "1 2 3 sip.example.net.", 600)} {
		if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("a", "A", "192.0.2.1", 600), bad}); kindOf(err) != KindRefused || z.writes != 0 {
			t.Fatal(bad, err)
		}
	}
}

// A token without the scope gets the status of a wrong one.
func TestLinodeScope(t *testing.T) {
	t.Parallel()
	e := linodeFake.open(t, handler(func(w http.ResponseWriter, _ *http.Request) {
		linodeFail(w, http.StatusUnauthorized, "Your OAuth token is not authorized to use this endpoint.")
	}))
	if _, err := e.GetRecords(t.Context(), testZone); kindOf(err) != KindPermission {
		t.Fatal(err)
	}
}
