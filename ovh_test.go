package dnsprov

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var ovhFake = &fake{method: "ovh", params: map[string]string{"application_key": "id"}, serve: serveOVH, deny: denyOVH, act: ovhAct, pageSize: 5, noText: "\"\\"}

func ovhFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"errorCode": code, "httpCode": strconv.Itoa(status), "message": message})
}

func denyOVH(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		ovhFail(w, http.StatusTooManyRequests, "TOO_MANY_REQUESTS", "Too many requests "+echo)
	case denyRight:
		ovhFail(w, http.StatusForbidden, "NOT_GRANTED_CALL", "This call has not been granted "+echo)
	case denyExpired:
		ovhFail(w, http.StatusForbidden, "NOT_CREDENTIAL", "This credential is not valid "+echo)
	default:
		ovhFail(w, http.StatusBadRequest, "INVALID_SIGNATURE", "Invalid signature "+echo)
	}
}

func ovhAct(r *http.Request) act {
	switch path := strings.TrimPrefix(r.URL.Path, "/1.0"); {
	case strings.Contains(path, "/auth/"):
		return ""
	case path == "/domain/zone":
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveOVH(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/1.0")
	z.calls = append(z.calls, r.Method+" "+path)
	id, mine := strings.CutPrefix(path, "/domain/zone/"+testZone+"/")
	id = strings.TrimPrefix(strings.TrimPrefix(id, "record"), "/")
	var in ovhRecord
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil && id != "refresh" && path != "/auth/oauth2/token" {
			ovhFail(w, http.StatusBadRequest, "INVALID_BODY", err.Error())
			return
		}
	}
	set := func(o *row) {
		o.name, o.value, o.ttl = "@", in.Target, int(in.TTL)
		if *in.SubDomain != "" {
			o.name = *in.SubDomain
		}
		if in.Type != "" {
			o.typ = in.Type
		}
	}
	var why string
	switch {
	case path == "/auth/oauth2/token":
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "access", "expires_in": 3599, "token_type": "Bearer"})
		return
	case r.Header.Get("X-Ovh-Application") != "id" && r.Header.Get("Authorization") != "Bearer access":
		ovhFail(w, http.StatusForbidden, "INVALID_KEY", "This application key is invalid")
		return
	case path == "/auth/currentCredential":
		writeJSON(w, http.StatusOK, map[string]string{"expiration": "2030-01-02T03:04:05+01:00"})
		return
	case path == "/domain/zone":
		writeJSON(w, http.StatusOK, []string{testZone, "example.org"})
		return
	case !mine:
		ovhFail(w, http.StatusNotFound, "", "This service does not exist")
		return
	case id == "refresh":
	case r.Method == http.MethodPost:
		var o row
		set(&o)
		why = z.create(o)
	case r.Method == http.MethodGet && id == "":
		ids := make([]int, 0)
		for _, o := range z.rows {
			if q := r.URL.Query(); !q.Has("subDomain") || strings.TrimPrefix(o.name, "@") == q.Get("subDomain") {
				ids = append(ids, o.id)
			}
		}
		writeJSON(w, http.StatusOK, ids)
		return
	case z.index(id) < 0:
		ovhFail(w, http.StatusNotFound, "", "The requested object (id = "+id+") does not exist")
		return
	case r.Method == http.MethodGet:
		o := z.rows[z.index(id)]
		name := strings.TrimPrefix(o.name, "@")
		writeJSON(w, http.StatusOK, ovhRecord{ID: int64(o.id), SubDomain: &name, Type: o.typ, Target: o.value, TTL: int64(o.ttl)})
		return
	case r.Method == http.MethodPut:
		why = z.update(id, set)
	default:
		why = z.remove(id)
	}
	if why != "" {
		ovhFail(w, http.StatusBadRequest, "INVALID_ARGUMENT", why)
		return
	}
	writeJSON(w, http.StatusOK, nil)
}

// Texts under OVH's own type names are texts and keep the name; every change
// is followed by a refresh, also one that failed half way.
func TestOVHTexts(t *testing.T) {
	t.Parallel()
	e, z := ovhFake.zone(t)
	z.add(row{name: "_dmarc", typ: "DMARC", value: "v=DMARC1; p=none", ttl: 0}, row{name: "@", typ: "SPF", value: `"v=spf1 -all"`, ttl: 600})
	got, err := e.GetRecords(t.Context(), testZone)
	if err != nil || !slices.Equal(texts(got), []string{"@ TXT v=spf1 -all 600", "_dmarc TXT v=DMARC1; p=none 3600"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("_dmarc", "TXT", "v=DMARC1; p=reject", 600)}); err != nil {
		t.Fatal(err)
	}
	want(t, z, "_dmarc DMARC v=DMARC1; p=reject 600", `@ SPF "v=spf1 -all" 600`)
	refreshed := func() bool { return slices.Contains(z.calls, "POST /domain/zone/"+testZone+"/refresh") }
	if !refreshed() {
		t.Fatal(z.calls)
	}
	z.calls, z.writes, z.failAfter = nil, 0, 1
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("a", "A", "192.0.2.1", 600), rr("b", "A", "192.0.2.1", 600)}); kindOf(err) != KindRefused || !refreshed() {
		t.Fatal(err, z.calls)
	}
}

func TestOVHWays(t *testing.T) {
	t.Parallel()
	e, _ := ovhFake.zone(t)
	in, err := e.Inspect(t.Context(), testZone)
	if err != nil || !in.Expires.Equal(time.Date(2030, 1, 2, 2, 4, 5, 0, time.UTC)) {
		t.Fatal(in, err)
	}
	f := *ovhFake
	f.way, f.params = "oauth2", map[string]string{"client_id": "id", "endpoint": "ca"}
	e, z := f.zone(t)
	in, err = e.Inspect(t.Context(), testZone)
	if err != nil || !in.Expires.IsZero() || in.Can.Write != Yes || z.calls[0] != "POST /auth/oauth2/token" {
		t.Fatal(in, err, z.calls)
	}
}

// The example of OVH's guide to its API.
func TestOVHSignature(t *testing.T) {
	t.Parallel()
	r := request{method: http.MethodGet, url: "https://eu.api.ovh.com/1.0/domains/", header: http.Header{}}
	ovhSign(&r, "app", "EXEgWIz07P0HYwtQDs7cNIqCiQaWSuHF", "MtSwSrPpNjqfVSmJhLbPyr2i45lSwPU1", time.Unix(1366560945, 0))
	if got := r.header.Get("X-Ovh-Signature"); got != "$1$d3705e8afb27a0d2970a322b96550abfc67bb798" {
		t.Fatal(got)
	}
}

// Records that were written but not published are published by a repetition,
// which finds nothing to write. The end of the caller's context does not keep
// them back.
func TestOVHRefresh(t *testing.T) {
	t.Parallel()
	z := &fakeZone{minTTL: 60, last: 1000}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var refreshes int
	fails := true
	e := ovhFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/refresh") {
			if refreshes++; fails {
				ovhFail(w, http.StatusInternalServerError, "INTERNAL", "try again")
				return
			}
		}
		serveOVH(z, w, r)
		if ctx.Err() == nil && z.writes == 2 {
			cancel()
		}
	}))
	set := func(ctx context.Context, ip string) error {
		_, err := e.SetRecords(ctx, testZone, []Record{rr("www", "A", ip, 600)})
		return err
	}
	if err := set(t.Context(), "192.0.2.1"); kindOf(err) != KindUnavailable || refreshes != 1 || z.writes != 1 {
		t.Fatal(err, refreshes, z.writes)
	}
	fails = false
	if err := set(t.Context(), "192.0.2.1"); err != nil || refreshes != 2 || z.writes != 1 {
		t.Fatal(err, refreshes, z.writes)
	}
	if err := set(ctx, "192.0.2.2"); err != nil || ctx.Err() == nil || refreshes != 3 {
		t.Fatal(err, ctx.Err(), refreshes)
	}
}
