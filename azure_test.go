package dnsprov

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	testGUID      = "00000000-0000-0000-0000-000000000001"
	azureTestPage = 100
)

var azureFake = &fake{
	method: "azure", params: map[string]string{"tenant_id": "mine.example", "client_id": testGUID, "subscription_id": testGUID, "resource_group": "dns"},
	serve: serveAzure, deny: denyAzure, act: azureAct, pageSize: azureTestPage, sets: true, retryAfter: true, atomic: true,
}

func azureFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

func denyAzure(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		w.Header().Set("Retry-After", "7")
		azureFail(w, http.StatusTooManyRequests, "TooManyRequests", "The request is being throttled "+echo)
	case denyRight:
		azureFail(w, http.StatusForbidden, "AuthorizationFailed", "The client does not have authorization to perform action "+echo)
	default:
		oauthFail(w, http.StatusUnauthorized, "invalid_client", "AADSTS7000215: Invalid client secret provided. "+echo)
	}
}

func azureAct(r *http.Request) act {
	switch {
	case r.URL.Host == "login.microsoftonline.com":
		return ""
	case strings.HasSuffix(r.URL.Path, "/dnsZones"):
		return actList
	case r.Method == http.MethodGet:
		return actRead
	}
	return actWrite
}

func azureTag(rows []row) string { return fmt.Sprintf("%x", fmt.Sprint(rows)) }

func serveAzure(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	const zones = "/subscriptions/" + testGUID + "/resourceGroups/dns/providers/Microsoft.Network/dnsZones"
	q := r.URL.Query()
	z.calls = append(z.calls, r.Method+" "+r.URL.Path)
	if r.URL.Host+r.URL.Path == "login.microsoftonline.com/mine.example/oauth2/v2.0/token" {
		if r.PostFormValue("client_secret") != sentinel {
			oauthFail(w, http.StatusUnauthorized, "invalid_client", "wrong secret")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "access", "expires_in": 3599, "token_type": "Bearer"})
		return
	}
	rest, mine := strings.CutPrefix(r.URL.Path, zones+"/"+testZone+"/")
	skip := atoi(q.Get("$skipToken"))
	next := "https://" + r.URL.Host + r.URL.Path + "?api-version=2018-05-01&$skipToken="
	switch {
	case r.URL.Host != "management.azure.com" || r.Header.Get("Authorization") != "Bearer access" || q.Get("api-version") != "2018-05-01":
		azureFail(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "The access token is invalid.")
	case r.URL.Path == zones && skip == 0:
		writeJSON(w, http.StatusOK, map[string]any{"value": []any{map[string]string{"name": testZone}}, "nextLink": next + "1"})
	case r.URL.Path == zones:
		writeJSON(w, http.StatusOK, map[string]any{"value": []any{map[string]string{"name": "example.org"}}})
	case !mine:
		azureFail(w, http.StatusNotFound, "ResourceNotFound", "The Resource was not found.")
	case rest == "all":
		sets := z.sets()
		end := min(skip+azureTestPage, len(sets))
		out := make([]any, 0)
		for _, s := range sets[skip:end] {
			o := s.rows[0]
			set := azureSet{ETag: azureTag(s.rows), Name: o.name, Type: "Microsoft.Network/dnszones/" + o.typ, Props: azureProps{TTL: int64(o.ttl)}}
			for _, o := range s.rows {
				set.Props.add(o.typ, o.value)
			}
			out = append(out, set)
		}
		body := map[string]any{"value": out}
		if end < len(sets) {
			body["nextLink"] = next + strconv.Itoa(end)
		}
		writeJSON(w, http.StatusOK, body)
	default:
		typ, name, _ := strings.Cut(rest, "/")
		azureWrite(z, w, r, typ, name)
	}
}

func azureWrite(z *fakeZone, w http.ResponseWriter, r *http.Request, typ, name string) {
	have := z.at(name, typ)
	if m := r.Header.Get("If-Match"); m != "" && (len(have) == 0 || m != azureTag(have)) || r.Header.Get("If-None-Match") == "*" && len(have) > 0 {
		azureFail(w, http.StatusPreconditionFailed, "PreconditionFailed", "The condition set in the request was not met.")
		return
	}
	var rows []row
	if r.Method == http.MethodPut {
		var in azureSet
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			azureFail(w, http.StatusBadRequest, "BadRequest", err.Error())
			return
		}
		for _, v := range in.Props.values() {
			rows = append(rows, row{name: name, typ: typ, value: v, ttl: int(in.Props.TTL)})
		}
	}
	if why := z.replace(have, rows); why != "" {
		azureFail(w, http.StatusBadRequest, "BadRequest", why)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{})
}

// A set that somebody else changed since it was read is not
// overwritten; a repetition would read it anew.
func TestAzureCondition(t *testing.T) {
	t.Parallel()
	e, z := azureFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600})
	have, err := e.api.list(t.Context(), testZone, "www")
	if err != nil {
		t.Fatal(err)
	}
	z.add(row{name: "www", typ: "A", value: "192.0.2.2", ttl: 600})
	set := change{name: "www", typ: "A", have: have, want: []entry{{rr: rr("www", "A", "192.0.2.3", 600)}}}
	if err := e.api.apply(t.Context(), testZone, []change{set}); kindOf(err) != KindUnavailable {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.1 600", "www A 192.0.2.2 600")
}

// The token goes to no other host, wherever the next page is said to be.
func TestAzureNextPage(t *testing.T) {
	t.Parallel()
	var hosts []string
	e := azureFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		hosts = append(hosts, r.URL.Host)
		writeJSON(w, http.StatusOK, map[string]any{"access_token": "access", "expires_in": 3599, "nextLink": "https://elsewhere.example.net/"})
	}))
	if _, err := e.GetRecords(t.Context(), testZone); kindOf(err) != KindUnavailable || slices.Contains(hosts, "elsewhere.example.net") {
		t.Fatal(err, hosts)
	}
}

// Alias record sets are read-only, and their metadata
// stays with a set that is written.
func TestAzureAlias(t *testing.T) {
	t.Parallel()
	var put azureSet
	e := azureFake.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Host == "login.microsoftonline.com":
			writeJSON(w, http.StatusOK, map[string]any{"access_token": "access", "expires_in": 3599})
		case r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, json.RawMessage(`{"value":[
				{"name":"lb","type":"Microsoft.Network/dnszones/A","etag":"1","properties":{"TTL":60,"targetResource":{"id":"/subscriptions/x"}}},
				{"name":"www","type":"Microsoft.Network/dnszones/A","etag":"2","properties":{"TTL":60,"metadata":{"by":"me"},"targetResource":{},"ARecords":[{"ipv4Address":"192.0.2.1"}]}}]}`))
		default:
			if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
				panic(err)
			}
			writeJSON(w, http.StatusOK, put)
		}
	}))
	got, err := e.GetRecords(t.Context(), testZone)
	if err != nil || len(got) != 2 || !got[0].ReadOnly || !slices.Equal(texts(got[1:]), []string{"www A 192.0.2.1 60"}) {
		t.Fatal(texts(got), err)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.2", 60)}); err != nil || put.Props.Metadata["by"] != "me" {
		t.Fatalf("%+v %v", put, err)
	}
}
