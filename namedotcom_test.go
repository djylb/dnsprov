package dnsprov

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

var namedotcomFake = &fake{method: "namedotcom", params: map[string]string{"username": "id"}, serve: serveNamedotcom, deny: denyNamedotcom, act: namedotcomAct, pageSize: 1000, wordless: true, noText: "\""}

func namedotcomFail(w http.ResponseWriter, status int, message, details string) {
	writeJSON(w, status, map[string]string{"message": message, "details": details})
}

func denyNamedotcom(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		namedotcomFail(w, http.StatusTooManyRequests, "Too Many Requests "+echo, "")
	case denyRight:
		namedotcomFail(w, http.StatusForbidden, "Permission Denied", "Account Has Two-Step Verification Enabled "+echo)
	default:
		namedotcomFail(w, http.StatusUnauthorized, "Unauthenticated "+echo, "")
	}
}

func namedotcomAct(r *http.Request) act {
	switch {
	case r.URL.Path == "/core/v1/domains":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveNamedotcom(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := strings.TrimPrefix(r.URL.Path, "/core/v1/domains"), r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	id, mine := strings.CutPrefix(path, "/"+testZone+"/records")
	id = strings.TrimPrefix(id, "/")
	number, size := atoi(q.Get("page")), atoi(q.Get("perPage"))
	user, secret, _ := r.BasicAuth()
	switch {
	case user != "id" || secret != sentinel:
		namedotcomFail(w, http.StatusUnauthorized, "Unauthenticated", "")
	case path == "" && number == 1:
		writeJSON(w, http.StatusOK, map[string]any{"domains": []any{map[string]string{"domainName": testZone}}, "nextPage": 2})
	case path == "":
		writeJSON(w, http.StatusOK, map[string]any{"domains": []any{map[string]string{"domainName": "example.org"}}})
	case !mine, id != "" && z.index(id) < 0:
		namedotcomFail(w, http.StatusNotFound, "Not Found", "")
	case r.Method == http.MethodGet:
		rows := page(z.rows, (number-1)*size, size)
		out := make([]namedotcomRecord, 0, len(rows))
		for _, o := range rows {
			rec := namedotcomRecord{ID: int64(o.id), Host: strings.TrimPrefix(o.name, "@"), FQDN: absName(o.name, testZone) + ".", Type: o.typ, Answer: o.value, TTL: int64(o.ttl)}
			if o.typ != "TXT" { // hosts are shown without the final dot
				rec.Answer = strings.TrimSuffix(o.value, ".")
			}
			if o.prio != 0 { // zero is left out
				rec.Priority = o.number()
			}
			out = append(out, rec)
		}
		body := map[string]any{"records": out}
		if number*size < len(z.rows) {
			body["nextPage"] = number + 1
		}
		writeJSON(w, http.StatusOK, body)
	default:
		if why := namedotcomWrite(z, r, id); why != "" {
			namedotcomFail(w, http.StatusBadRequest, "Invalid Argument", why)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{})
	}
}

func namedotcomWrite(z *fakeZone, r *http.Request, id string) string {
	if r.Method == http.MethodDelete {
		return z.remove(id)
	}
	var in namedotcomRecord
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return err.Error()
	}
	set := func(o *row) {
		o.name, o.typ, o.value, o.ttl = in.Host, in.Type, in.Answer, int(in.TTL)
		if o.name == "" {
			o.name = "@"
		}
		if in.Priority != nil {
			o.prio = int(*in.Priority)
		}
	}
	if id != "" {
		return z.update(id, set)
	}
	var o row
	set(&o)
	return z.create(o)
}

// A priority of zero is not in the answer.
func TestNamedotcomPriority(t *testing.T) {
	t.Parallel()
	e, z := namedotcomFake.zone(t)
	z.add(row{name: "@", typ: "MX", value: "mail.example.net", ttl: 600})
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || strings.Join(texts(got), "") != "@ MX 0 mail.example.net. 600" {
		t.Fatal(texts(got), err)
	}
}
