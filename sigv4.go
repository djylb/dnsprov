package dnsprov

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

// scoped is the signature of AWS (Signature Version 4) and of the providers
// that took it over with other words.
type scoped struct {
	alg       string
	keyPrefix string
	region    string
	service   string
	last      string // the end of the scope
	date      string // header of the date
}

// sign sets the date and Authorization of a request. The host, the date and
// the headers in h are signed; query is in canonical form (sortedQuery).
func (s scoped) sign(h http.Header, id, key, method, host, path, query string, body []byte, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	h.Set(s.date, stamp)
	head := map[string]string{"host": host}
	for k := range h {
		head[strings.ToLower(k)] = h.Get(k)
	}
	names := slices.Sorted(maps.Keys(head))
	signed := strings.Join(names, ";")
	var b strings.Builder
	b.WriteString(method + "\n" + path + "\n" + query + "\n")
	for _, n := range names {
		b.WriteString(n + ":" + head[n] + "\n")
	}
	b.WriteString("\n" + signed + "\n" + sha256Hex(body))
	scope := strings.Join([]string{stamp[:8], s.region, s.service, s.last}, "/")
	k := []byte(s.keyPrefix + key)
	for part := range strings.SplitSeq(scope, "/") {
		k = hmacSHA256(k, part)
	}
	sig := hmacSHA256(k, s.alg+"\n"+stamp+"\n"+scope+"\n"+sha256Hex([]byte(b.String())))
	h.Set("Authorization", s.alg+" Credential="+id+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(sig))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
