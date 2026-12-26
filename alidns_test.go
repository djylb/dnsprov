package dnsprov

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var alidnsFake = &fake{method: "alidns", params: map[string]string{"access_key_id": "id"}, serve: serveAlidns, deny: denyAlidns, pageSize: 500, planTTL: 600, lines: true, act: alidnsAct, guess: true}

func alidnsFail(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"Code": code, "Message": message, "RequestId": "r"})
}

func alidnsAct(r *http.Request) act { return actOf(r.Header.Get("X-Acs-Action")) }

func denyAlidns(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		alidnsFail(w, http.StatusBadRequest, "Throttling.User", "Request was denied due to user flow control. "+echo)
	case denyRight:
		alidnsFail(w, http.StatusForbidden, "Forbidden.RAM", "User not authorized to operate on the specified resource. "+echo)
	case denyExpired:
		alidnsFail(w, http.StatusBadRequest, "InvalidAccessKeyId.Inactive", "Specified access key is disabled. "+echo)
	default:
		alidnsFail(w, http.StatusBadRequest, "SignatureDoesNotMatch", "Specified signature is not matched "+echo)
	}
}

func serveAlidns(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	q, action := r.URL.Query(), r.Header.Get("X-Acs-Action")
	z.calls = append(z.calls, action)
	number := func(k string) int { n, _ := strconv.Atoi(q.Get(k)); return n }
	set := func(o *row) {
		o.name, o.typ, o.value, o.ttl, o.prio = q.Get("RR"), q.Get("Type"), q.Get("Value"), number("TTL"), number("Priority")
	}
	if !strings.Contains(r.Header.Get("Authorization"), "Credential=id,") {
		alidnsFail(w, http.StatusBadRequest, "InvalidAccessKeyId.NotFound", "Specified access key is not found.")
		return
	}
	if d := q.Get("DomainName"); d != testZone && !q.Has("RecordId") && action != "DescribeDomains" {
		alidnsFail(w, http.StatusBadRequest, "InvalidDomainName.NoExist", "The specified domain name does not exist.")
		return
	}
	var why string
	switch action {
	case "DescribeDomainRecords":
		rows := slices.Clone(z.rows)
		if n := q.Get("RRKeyWord"); n != "" && q.Get("SearchMode") == "COMBINATION" {
			rows = slices.DeleteFunc(rows, func(o row) bool { return o.name != n })
		}
		out := make([]alidnsRecord, 0)
		for _, o := range page(rows, (number("PageNumber")-1)*number("PageSize"), number("PageSize")) {
			rec := alidnsRecord{RecordID: strconv.Itoa(o.id), RR: o.name, Type: o.typ, Value: o.value, Line: "default", Status: "Enable", TTL: int64(o.ttl), Priority: int64(o.prio)}
			if o.line != "" {
				rec.Line = o.line
			}
			if o.paused {
				rec.Status = "Disable"
			}
			out = append(out, rec)
		}
		writeJSON(w, http.StatusOK, map[string]any{"TotalCount": len(rows), "DomainRecords": map[string]any{"Record": out}})
		return
	case "DescribeDomains":
		writeJSON(w, http.StatusOK, map[string]any{"TotalCount": 2, "Domains": map[string]any{"Domain": []any{map[string]string{"DomainName": testZone}, map[string]string{"DomainName": "example.org"}}}})
		return
	case "DescribeDomainInfo":
		writeJSON(w, http.StatusOK, map[string]int{"MinTtl": z.minTTL})
		return
	case "AddDomainRecord":
		var o row
		if set(&o); o.value == "none" {
			why = "the value is no address"
			break
		}
		why = z.create(o)
	case "UpdateDomainRecord":
		why = z.update(q.Get("RecordId"), set)
	case "DeleteDomainRecord":
		why = z.remove(q.Get("RecordId"))
	default:
		why = "unknown action"
	}
	if why != "" {
		alidnsFail(w, http.StatusBadRequest, "Refused", why)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"RecordId": "1"})
}

// The worked example of Alibaba Cloud's description of the signature.
func TestACS3Signature(t *testing.T) {
	t.Parallel()
	head := map[string]string{
		"host": "ecs.cn-shanghai.aliyuncs.com", "x-acs-action": "RunInstances", "x-acs-version": "2014-05-26",
		"x-acs-date": "2023-10-26T10:22:32Z", "x-acs-signature-nonce": "3156853299f313e23d1673dc12e1703d",
	}
	query := sortedQuery(map[string]string{"RegionId": "cn-shanghai", "ImageId": "win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd"})
	got := acsSign("YourAccessKeyId", "YourAccessKeySecret", query, head)
	const want = "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if q := sortedQuery(map[string]string{"b": "a b*~+/", "a": "记"}); q != "a=%E8%AE%B0&b=a%20b%2A~%2B%2F" {
		t.Fatal(q)
	}
}
