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

var volcengineFake = &fake{
	method: "volcengine", params: map[string]string{"access_key_id": "id"}, serve: serveVolcengine, deny: denyVolcengine, act: volcengineAct,
	pageSize: 500, planTTL: 600, lines: true,
}

func volcengineAnswer(w http.ResponseWriter, status int, result, bad any) {
	meta := map[string]any{"RequestId": "r"}
	if bad != nil {
		meta["Error"] = bad
	}
	writeJSON(w, status, map[string]any{"ResponseMetadata": meta, "Result": result})
}

func volcengineFail(w http.ResponseWriter, status int, code, message string) {
	volcengineAnswer(w, status, nil, map[string]any{"Code": code, "Message": message})
}

func denyVolcengine(w http.ResponseWriter, d denial, echo string) {
	switch d {
	case denyRate:
		volcengineFail(w, http.StatusTooManyRequests, "FlowLimitExceeded", "Request was rejected because of flow limiting "+echo)
	case denyRight:
		volcengineFail(w, http.StatusUnauthorized, "AccessDenied", "User is not authorized to perform this "+echo)
	case denyExpired:
		volcengineFail(w, http.StatusUnauthorized, "InvalidAccessKey", "The access key is invalid "+echo)
	default:
		volcengineFail(w, http.StatusUnauthorized, "SignatureDoesNotMatch", "The signature does not match "+echo)
	}
}

func volcengineAct(r *http.Request) act {
	q := r.URL.Query()
	if q.Has("Key") {
		return findZone
	}
	return actOf(q.Get("Action"))
}

func serveVolcengine(z *fakeZone, w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	action := q.Get("Action")
	z.calls = append(z.calls, action)
	if !strings.Contains(r.Header.Get("Authorization"), "Credential=id/") {
		volcengineFail(w, http.StatusUnauthorized, "InvalidAccessKey", "no such key")
		return
	}
	var in volcengineRecord
	if r.Method == http.MethodPost {
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			volcengineFail(w, http.StatusBadRequest, "InvalidParameter", err.Error())
			return
		}
	}
	set := func(o *row) { o.name, o.typ, o.value, o.ttl = in.Host, in.Type, in.Value, int(in.TTL) }
	var why string
	switch action {
	case "ListZones":
		zones := []any{map[string]any{"ZoneName": testZone, "ZID": 1, "TradeCode": "free_inner"}, map[string]any{"ZoneName": "example.org", "ZID": 2, "TradeCode": "ultimate"}}
		switch {
		case q.Get("Key") == testZone:
			zones = zones[:1]
		case q.Has("Key"):
			zones = zones[:0]
		default: // one a page
			n := min(atoi(q.Get("PageNumber")), 3)
			zones = zones[n-1 : min(n, 2)]
		}
		volcengineAnswer(w, http.StatusOK, map[string]any{"Zones": zones, "Total": len(zones)}, nil)
		return
	case "ListRecords":
		if q.Get("ZID") != "1" {
			volcengineFail(w, http.StatusNotFound, "ErrZoneNotFound", "no such zone")
			return
		}
		rows := slices.Clone(z.rows)
		if q.Has("Host") {
			rows = slices.DeleteFunc(rows, func(o row) bool { return o.name != q.Get("Host") })
		}
		size := atoi(q.Get("PageSize"))
		out := make([]any, 0)
		for _, o := range page(rows, (atoi(q.Get("PageNumber"))-1)*size, size) {
			out = append(out, map[string]any{"RecordID": strconv.Itoa(o.id), "Host": o.name, "Type": o.typ, "Value": o.value, "TTL": o.ttl, "Line": cmp.Or(o.line, "default"), "Enable": !o.paused, "Weight": max(o.weight, 1)})
		}
		volcengineAnswer(w, http.StatusOK, map[string]any{"Records": out, "TotalCount": len(rows)}, nil)
		return
	case "CreateRecord":
		var o row
		set(&o)
		why = z.create(o)
	case "UpdateRecord", "DeleteRecord":
		if z.index(in.RecordID) < 0 {
			volcengineFail(w, http.StatusNotFound, "ErrRecordNotFound", "no such record")
			return
		}
		if action == "DeleteRecord" {
			why = z.remove(in.RecordID)
			break
		}
		why = z.update(in.RecordID, set)
	default:
		why = "unknown action"
	}
	if why != "" {
		volcengineFail(w, http.StatusBadRequest, "ErrRefused", why)
		return
	}
	volcengineAnswer(w, http.StatusOK, map[string]any{}, nil)
}

// The lowest TTL is that of the zone's edition.
func TestVolcengineEditions(t *testing.T) {
	t.Parallel()
	for code, least := range map[string]time.Duration{"free_inner": 10 * time.Minute, "professional_inner": 5 * time.Minute, "enterprise_inner": time.Minute, "ultimate_inner": time.Second, "new_one": 10 * time.Minute} {
		e := volcengineFake.open(t, handler(func(w http.ResponseWriter, _ *http.Request) {
			volcengineAnswer(w, http.StatusOK, map[string]any{"Zones": []any{map[string]any{"ZoneName": testZone, "ZID": 1, "TradeCode": code}}}, nil)
		}))
		p, ok := e.api.(planTTL)
		if !ok {
			t.Fatal("no plan")
		}
		if got, err := p.minTTL(t.Context(), testZone); err != nil || got != least {
			t.Errorf("%s: %s %v", code, got, err)
		}
	}
}
