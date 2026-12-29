package dnsprov

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var gcloudFake = &fake{
	method: "gcloud", params: map[string]string{"key": testServiceAccount()}, serve: serveGcloud, deny: denyGcloud, act: gcloudAct,
	pageSize: gcloudTestPage, sets: true, quoted: true, atomic: true,
}

const gcloudTestPage = 100

// testServiceAccount is a key file made for this run.
func testServiceAccount() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	file := struct {
		Elsewhere string `json:"token_uri"`
		gcloudKey
	}{"https://elsewhere.example.net/", gcloudKey{Email: "dns@mine.example", ID: sentinel, Private: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), Project: "mine"}}
	b, err := json.Marshal(file)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// oauthFail is the form of errors of token services (RFC 6749).
func oauthFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": code, "error_description": message})
}

func gcloudFail(w http.ResponseWriter, status int, reason, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": status, "message": message, "errors": []any{map[string]string{"reason": reason, "message": message}}}})
}

func denyGcloud(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		gcloudFail(w, http.StatusForbidden, "rateLimitExceeded", "Rate Limit Exceeded "+echo)
	case denyRight:
		gcloudFail(w, http.StatusForbidden, "forbidden", "The caller does not have permission "+echo)
	default:
		oauthFail(w, http.StatusBadRequest, "invalid_grant", "Invalid JWT Signature. "+echo)
	}
}

func gcloudAct(r *http.Request) act {
	switch {
	case r.URL.Host == "oauth2.googleapis.com":
		return ""
	case strings.HasSuffix(r.URL.Path, "/managedZones") && r.URL.Query().Has("dnsName"):
		return findZone
	case strings.HasSuffix(r.URL.Path, "/managedZones"):
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func serveGcloud(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	path, q := r.URL.Path, r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+path)
	zone := func(id, name, visibility string) any {
		return map[string]string{"name": id, "dnsName": name + ".", "visibility": visibility}
	}
	switch {
	case r.URL.Host+path == "oauth2.googleapis.com/token":
		if err := r.ParseForm(); err != nil || strings.Count(r.Form.Get("assertion"), ".") != 2 {
			oauthFail(w, http.StatusBadRequest, "invalid_request", "no assertion")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "access", "expires_in": 3600, "token_type": "Bearer"})
	case r.URL.Host != "dns.googleapis.com" || r.Header.Get("Authorization") != "Bearer access":
		gcloudFail(w, http.StatusUnauthorized, "authError", "Invalid Credentials")
	case path == "/dns/v1/projects/mine/managedZones" && q.Has("dnsName"):
		zones := make([]any, 0)
		if q.Get("dnsName") == testZone+"." {
			zones = append(zones, zone("inside", testZone, "private"), zone("z1", testZone, "public"))
		}
		writeJSON(w, http.StatusOK, map[string]any{"managedZones": zones})
	case path == "/dns/v1/projects/mine/managedZones" && !q.Has("pageToken"):
		writeJSON(w, http.StatusOK, map[string]any{"managedZones": []any{zone("inside", testZone, "private"), zone("z1", testZone, "public")}, "nextPageToken": "2"})
	case path == "/dns/v1/projects/mine/managedZones":
		writeJSON(w, http.StatusOK, map[string]any{"managedZones": []any{zone("z2", "example.org", "public")}})
	case path == "/dns/v1/projects/mine/managedZones/z1/rrsets":
		gcloudList(z, w, q.Get("name"), atoi(q.Get("pageToken")))
	case path == "/dns/v1/projects/mine/managedZones/z1/changes":
		gcloudWrite(z, w, r)
	default:
		gcloudFail(w, http.StatusNotFound, "notFound", "no such thing")
	}
}

func gcloudList(z *fakeZone, w http.ResponseWriter, name string, start int) {
	sets := z.sets()
	if name != "" {
		sets = slices.DeleteFunc(sets, func(s rowSet) bool { return absName(s.rows[0].name, testZone)+"." != name })
	}
	end := min(start+gcloudTestPage, len(sets))
	out := make([]any, 0)
	for _, s := range sets[start:end] {
		o := s.rows[0]
		set := map[string]any{"kind": "dns#resourceRecordSet", "name": absName(o.name, testZone) + ".", "type": o.typ, "ttl": o.ttl}
		if o.line != "" {
			set["routingPolicy"] = map[string]any{"geo": map[string]any{}}
			out = append(out, set)
			continue
		}
		var data []string
		for _, o := range s.rows {
			data = append(data, o.value)
		}
		set["rrdatas"] = data
		out = append(out, set)
	}
	body := map[string]any{"rrsets": out}
	if end < len(sets) {
		body["nextPageToken"] = strconv.Itoa(end)
	}
	writeJSON(w, http.StatusOK, body)
}

func gcloudRows(s *gcloudSet) []row {
	rows := make([]row, 0, len(s.Data))
	for _, v := range s.Data {
		rows = append(rows, row{name: relative(strings.TrimSuffix(s.Name, ".")), typ: s.Type, value: v, ttl: int(s.TTL)})
	}
	return rows
}

// gcloudWrite makes all of a change or nothing.
func gcloudWrite(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	var in gcloudChange
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		gcloudFail(w, http.StatusBadRequest, "invalid", err.Error())
		return
	}
	var gone, come []row
	for _, s := range in.Deletions {
		rows := gcloudRows(s)
		have := z.at(rows[0].name, s.Type)
		if !slices.EqualFunc(rows, have, func(a, b row) bool { return a.value == b.value && a.ttl == b.ttl && b.line == "" }) {
			gcloudFail(w, http.StatusNotFound, "notFound", "The 'entity.change.deletions[0]' resource does not exist.")
			return
		}
		gone = append(gone, have...)
	}
	for _, s := range in.Additions {
		rows := gcloudRows(s)
		for _, o := range z.at(rows[0].name, s.Type) {
			if !slices.Contains(gone, o) {
				gcloudFail(w, http.StatusConflict, "alreadyExists", "The 'entity.change.additions[0]' resource already exists.")
				return
			}
		}
		come = append(come, rows...)
	}
	if why := z.replace(gone, come); why != "" {
		gcloudFail(w, http.StatusBadRequest, "invalid", why)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "pending"})
}

// Records with a provider policy stay visible and read-only.
func TestGcloudPolicy(t *testing.T) {
	t.Parallel()
	e, z := gcloudFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600, line: "geo"})
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || len(got) != 1 || !got[0].ReadOnly || got[0].Data == "" {
		t.Fatal(got, err)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.9", 600)}); kindOf(err) != KindReadOnly {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.1 600 line=geo")
}

// One access token serves until it ends.
func TestGcloudToken(t *testing.T) {
	t.Parallel()
	e, z := gcloudFake.zone(t)
	for range 3 {
		if _, err := e.GetRecords(t.Context(), testZone); err != nil {
			t.Fatal(err)
		}
	}
	logins := 0
	for _, c := range z.calls {
		if c == "POST /token" {
			logins++
		}
	}
	if logins != 1 {
		t.Fatal(z.calls)
	}
}

// What is no key file is told as such, without a request.
func TestGcloudKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{sentinel, `{"private_key":"` + sentinel + `"}`} {
		f := *gcloudFake
		f.params = map[string]string{"key": key}
		e, z := f.zone(t)
		_, err := e.GetRecords(t.Context(), testZone)
		if kindOf(err) != KindAuth || len(z.calls) != 0 {
			t.Fatal(err, z.calls)
		}
		noSentinel(t, "key", err)
	}
}

// A token that the API does not take is not used again, and is in no error.
func TestTokenDropped(t *testing.T) {
	t.Parallel()
	logins := 0
	e := gcloudFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "oauth2.googleapis.com" {
			logins++
			writeJSON(w, http.StatusOK, map[string]any{"access_token": fmt.Sprintf("issued-%d", logins), "expires_in": 3600})
			return
		}
		gcloudFail(w, http.StatusUnauthorized, "authError", "Invalid Credentials: "+r.Header.Get("Authorization"))
	}))
	for n := range 2 {
		_, err := e.GetRecords(t.Context(), testZone)
		if kindOf(err) != KindAuth || logins != n+1 || strings.Contains(err.Error(), "issued") {
			t.Fatal(logins, err)
		}
	}
}
