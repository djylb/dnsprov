package dnsprov

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var tencentFake = &fake{method: "tencentcloud", params: map[string]string{"secret_id": "id"}, serve: serveTencent, deny: denyTencent, pageSize: 3000, planTTL: 600, lines: true, act: tencentAct}

func tencentAnswer(w http.ResponseWriter, v map[string]any) {
	v["RequestId"] = "r"
	writeJSON(w, http.StatusOK, map[string]any{"Response": v})
}

func tencentFail(w http.ResponseWriter, code, message string) {
	tencentAnswer(w, map[string]any{"Error": tencentError{Code: code, Message: message}})
}

func tencentAct(r *http.Request) act { return actOf(r.Header.Get("X-Tc-Action")) }

func denyTencent(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		tencentFail(w, "RequestLimitExceeded", "too many requests "+echo)
	case denyRight:
		tencentFail(w, "UnauthorizedOperation.Cam", "no right to this "+echo)
	case denyExpired:
		tencentFail(w, "AuthFailure.TokenFailure", "token expired "+echo)
	default:
		tencentFail(w, "AuthFailure.SignatureFailure", "signature wrong "+echo)
	}
}

func serveTencent(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	action := r.Header.Get("X-Tc-Action")
	z.calls = append(z.calls, action)
	var in struct {
		Weight       *int   `json:"Weight"`
		Domain       string `json:"Domain"`
		SubDomain    string `json:"SubDomain"`
		RecordType   string `json:"RecordType"`
		Value        string `json:"Value"`
		ErrorOnEmpty string `json:"ErrorOnEmpty"`
		RecordID     int    `json:"RecordId"`
		MX           int    `json:"MX"`
		TTL          int    `json:"TTL"`
		Offset       int    `json:"Offset"`
		Limit        int    `json:"Limit"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		tencentFail(w, "InvalidParameter", err.Error())
		return
	}
	if !strings.Contains(r.Header.Get("Authorization"), "Credential=id/") {
		tencentFail(w, "AuthFailure.SecretIdNotFound", "no such id")
		return
	}
	if in.Domain != testZone && action != "DescribePackageDetail" && action != "DescribeDomainList" {
		tencentFail(w, "InvalidParameterValue.DomainNotExists", "domain does not exist")
		return
	}
	set := func(o *row) {
		o.name, o.typ, o.value, o.ttl, o.prio, o.weight = in.SubDomain, in.RecordType, in.Value, in.TTL, in.MX, 0
		if in.Weight != nil {
			o.weight = *in.Weight
		}
	}
	var why string
	switch action {
	case "DescribeRecordList":
		rows := slices.Clone(z.rows)
		if in.SubDomain != "" {
			rows = slices.DeleteFunc(rows, func(o row) bool { return o.name != in.SubDomain })
		}
		if len(rows) == 0 && in.ErrorOnEmpty != "no" {
			tencentFail(w, "ResourceNotFound.NoDataOfRecord", "no records")
			return
		}
		out := make([]any, 0)
		if z.most > 0 {
			in.Limit = min(in.Limit, z.most)
		}
		for _, o := range page(rows, in.Offset, in.Limit) {
			rec := map[string]any{"RecordId": o.id, "Name": o.name, "Type": o.typ, "Value": o.value, "TTL": o.ttl, "MX": o.prio}
			rec["LineId"] = cmp.Or(o.line, "0")
			rec["Status"] = map[bool]string{true: "DISABLE", false: "ENABLE"}[o.paused]
			if o.weight > 0 {
				rec["Weight"] = o.weight
			}
			out = append(out, rec)
		}
		tencentAnswer(w, map[string]any{"RecordCountInfo": map[string]int{"TotalCount": len(rows)}, "RecordList": out})
		return
	case "DescribeDomainList":
		tencentAnswer(w, map[string]any{"DomainCountInfo": map[string]int{"DomainTotal": 2}, "DomainList": []any{map[string]string{"Name": testZone}, map[string]string{"Name": "example.org"}}})
		return
	case "DescribeDomain":
		tencentAnswer(w, map[string]any{"DomainInfo": map[string]string{"Grade": "DP_FREE"}})
		return
	case "DescribePackageDetail":
		tencentAnswer(w, map[string]any{"Info": []any{map[string]any{"DomainGrade": "DP_ULTRA", "MinTtl": 1}, map[string]any{"DomainGrade": "DP_FREE", "MinTtl": z.minTTL}}})
		return
	case "CreateRecord":
		var o row
		set(&o)
		why = z.create(o)
	case "ModifyRecord":
		why = z.update(strconv.Itoa(in.RecordID), set)
	case "DeleteRecord":
		if z.index(strconv.Itoa(in.RecordID)) < 0 {
			tencentFail(w, "InvalidParameter.RecordIdInvalid", "no such record")
			return
		}
		why = z.remove(strconv.Itoa(in.RecordID))
	default:
		why = "unknown action"
	}
	if why != "" {
		tencentFail(w, "InvalidParameter.Refused", why)
		return
	}
	tencentAnswer(w, map[string]any{"RecordId": 1})
}

// The weight a user gave a record survives a change of its value.
func TestTencentWeight(t *testing.T) {
	t.Parallel()
	e, z := tencentFake.zone(t)
	z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600, weight: 30})
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.2", 600)}); err != nil {
		t.Fatal(err)
	}
	want(t, z, "www A 192.0.2.2 600 weight=30")
}

// The worked example of Tencent Cloud's description of the signature, whose
// credentials are masked.
func TestTC3Signature(t *testing.T) {
	t.Parallel()
	const body = `{"Limit": 1, "Filters": [{"Values": ["\u672a\u547d\u540d"], "Name": "instance-name"}]}`
	stars := strings.Repeat("*", 32)
	got := tc3Sign("AKID"+stars, stars, "cvm", "cvm.tencentcloudapi.com", "application/json; charset=utf-8", "DescribeInstances", []byte(body), time.Unix(1551113065, 0))
	want := "TC3-HMAC-SHA256 Credential=AKID" + stars + "/2019-02-25/cvm/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=10b1a37a7301a02ca19a647ad722d5e43b4b3cff309d421d85b46093f6ab6c4f"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
