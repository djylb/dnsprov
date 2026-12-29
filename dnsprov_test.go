package dnsprov

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"
)

func rr(name, typ, data string, ttl int) Record {
	return Record{Name: name, Type: typ, Data: data, TTL: time.Duration(ttl) * time.Second}
}

func want(t *testing.T, z *fakeZone, rows ...string) {
	t.Helper()
	slices.Sort(rows)
	if got := z.dump(); !slices.Equal(got, rows) {
		t.Fatalf("zone:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(rows, "\n"))
	}
}

func texts(recs []Record) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, fmt.Sprintf("%s %s %s %d", r.Name, r.Type, r.Data, int(r.TTL.Seconds())))
	}
	slices.Sort(out)
	return out
}

func forEach(t *testing.T, test func(t *testing.T, f *fake)) {
	t.Helper()
	for _, f := range fakes {
		t.Run(f.method, func(t *testing.T) { test(t, f) })
	}
}

// Values that others keep at a name survive: other types, other names and,
// when one value is added or removed, the rest of the set.
func TestValuesOfOthers(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		e, z := f.zone(t)
		z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600}, row{name: "www", typ: "A", value: "192.0.2.2", ttl: 600},
			row{name: "www", typ: "TXT", value: f.txt("theirs"), ttl: 600}, row{name: "www2", typ: "A", value: "192.0.2.9", ttl: 600})
		out, err := e.SetRecords(t.Context(), testZone+".", []Record{rr("www", "A", "192.0.2.2", 600), rr("www", "A", "192.0.2.3", 600), rr("www", "A", "192.0.2.4", 600), rr("www", "AAAA", "2001:DB8:0::1", 600)})
		if err != nil {
			t.Fatal(err)
		}
		if got := texts(out); !slices.Equal(got, []string{"www A 192.0.2.2 600", "www A 192.0.2.3 600", "www A 192.0.2.4 600", "www AAAA 2001:db8::1 600"}) {
			t.Fatal(got)
		}
		want(t, z, "www A 192.0.2.2 600", "www A 192.0.2.3 600", "www A 192.0.2.4 600", "www AAAA 2001:db8::1 600", "www TXT "+f.txt("theirs")+" 600", "www2 A 192.0.2.9 600")

		if _, err = e.AppendRecords(t.Context(), testZone, []Record{rr("www", "TXT", "ours", 1200)}); err != nil {
			t.Fatal(err)
		}
		var got []Record
		if got, err = e.GetName(t.Context(), testZone, "www."+testZone+"."); err != nil || !slices.Contains(texts(got), "www TXT ours 600") || !slices.Contains(texts(got), "www TXT theirs 600") {
			t.Fatal(texts(got), err)
		}
		gone, err := e.DeleteRecords(t.Context(), testZone, []Record{rr("www", "TXT", "ours", 0), rr("www", "A", "192.0.2.77", 0), rr("www", "AAAA", "", 0)})
		if err != nil || !slices.Equal(texts(gone), []string{"www AAAA 2001:db8::1 600", "www TXT ours 600"}) {
			t.Fatal(texts(gone), err)
		}
		if _, err = e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.5", 600)}); err != nil {
			t.Fatal(err)
		}
		want(t, z, "www A 192.0.2.5 600", "www TXT "+f.txt("theirs")+" 600", "www2 A 192.0.2.9 600")
	})
}

// Records for some networks only and paused ones are the user's.
func TestLinesAndPaused(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		if f.lines {
			e, z := f.zone(t)
			z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600}, row{name: "www", typ: "A", value: "192.0.2.2", ttl: 600, line: "telecom"}, row{name: "www", typ: "A", value: "192.0.2.3", ttl: 600, paused: true})
			if got, err := e.GetRecords(t.Context(), testZone); err != nil || !slices.Equal(texts(got), []string{"www A 192.0.2.1 600"}) {
				t.Fatal(texts(got), err)
			}
			out, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 600), rr("w2", "A", "192.0.2.1", 600)})
			if err != nil || out[0].AsWritten || !out[1].AsWritten {
				t.Fatalf("not everybody gets www: %+v %v", out, err)
			}
			if _, err := e.DeleteRecords(t.Context(), testZone, []Record{rr("www", "", "", 0), rr("w2", "", "", 0)}); err != nil {
				t.Fatal(err)
			}
			want(t, z, "www A 192.0.2.2 600 line=telecom", "www A 192.0.2.3 600 paused")
		}
	})
}

// Every type is written, read back as the value that was given, and then
// needs no second write.
func TestTypes(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		e, z := f.zone(t)
		long := strings.Repeat("k", 254) + "ü" + ` "q" \ ` + strings.Repeat("記", 100)
		for _, c := range f.noText {
			// It is refused before anything is written, also what comes before it.
			if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("a", "A", "192.0.2.1", 600), rr("t", "TXT", "a"+string(c)+"b", 600)}); kindOf(err) != KindRefused || z.writes != 0 {
				t.Fatalf("a text with %c: %v, %d writes", c, err, z.writes)
			}
			long = strings.ReplaceAll(long, string(c), "")
		}
		recs := []Record{
			rr("@", "A", "192.0.2.1", 600), rr("a", "CNAME", "Host.example.net.", 600), rr("@", "MX", "10 mail.example.net.", 600), rr("@", "MX", "20 mail2.example.net.", 600),
			rr("sub", "NS", "ns1.example.net.", 600), rr("_sip._tcp", "SRV", "1 2 5060 sip.example.net.", 600), rr("@", "CAA", `0 issue "ca.example.net"`, 600),
			rr("t", "TXT", long, 600), rr("*.w", "TXT", "wild", 600), rr("@", "HTTPS", `1 . port=8443 alpn="h3,h2"`, 600), rr("_dns", "SVCB", "1 dns.example.net. alpn=dot", 600),
		}
		wantRecs := []string{
			"@ A 192.0.2.1 600", "a CNAME host.example.net. 600", "@ MX 10 mail.example.net. 600", "@ MX 20 mail2.example.net. 600", "sub NS ns1.example.net. 600",
			"_sip._tcp SRV 1 2 5060 sip.example.net. 600", `@ CAA 0 issue "ca.example.net" 600`, "t TXT " + long + " 600", "*.w TXT wild 600",
			`@ HTTPS 1 . alpn="h3,h2" port="8443" 600`, `_dns SVCB 1 dns.example.net. alpn="dot" 600`,
		}
		for i, one := range slices.Backward(recs) { // recs and wantRecs go together
			if !slices.Contains(e.method.Can.Types, one.Type) {
				if _, err := e.SetRecords(t.Context(), testZone, []Record{one}); kindOf(err) != KindRefused {
					t.Fatal(one, err)
				}
				recs, wantRecs = slices.Delete(recs, i, i+1), slices.Delete(wantRecs, i, i+1)
			}
		}
		if _, err := e.SetRecords(t.Context(), testZone, recs); err != nil {
			t.Fatal(err)
		}
		got, err := e.GetRecords(t.Context(), testZone)
		if err != nil {
			t.Fatal(err)
		}
		got = slices.DeleteFunc(got, func(r Record) bool { return r.ReadOnly })
		slices.Sort(wantRecs)
		if !slices.Equal(texts(got), wantRecs) {
			t.Fatalf("got\n%s\nwant\n%s", strings.Join(texts(got), "\n"), strings.Join(wantRecs, "\n"))
		}
		writes := z.writes
		if _, err = e.SetRecords(t.Context(), testZone, got); err != nil || z.writes != writes {
			t.Fatalf("%d writes for the same records, %v", z.writes-writes, err)
		}
		if _, err = e.SetRecords(t.Context(), testZone, []Record{rr("x", "LOC", "0", 600)}); kindOf(err) != KindRefused {
			t.Fatal(err)
		}
		for _, bad := range []Record{rr("x", "MX", "mail", 600), rr("x", "A", "2001:db8::1", 600), rr("x", "TXT", "", 600), rr("x", "CAA", "issue ca", 600)} {
			if _, err = e.SetRecords(t.Context(), testZone, []Record{bad}); kindOf(err) != KindRefused || z.writes != writes {
				t.Fatal(bad, err)
			}
		}
	})
}

// The apex is "@" whatever the caller calls it.
func TestApex(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		e, z := f.zone(t)
		z.add(row{name: "@", typ: "A", value: "192.0.2.1", ttl: 600}, row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600})
		for i, name := range []string{"@", "", testZone + "."} {
			ip := fmt.Sprintf("192.0.2.%d", 10+i)
			if _, err := e.SetRecords(t.Context(), testZone+".", []Record{rr(name, "A", ip, 600)}); err != nil {
				t.Fatal(err)
			}
			want(t, z, "@ A "+ip+" 600", "www A 192.0.2.1 600")
		}
	})
}

// The second round is with a server that gives shorter pages than asked for.
func TestPaging(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		testPaging(t, f, 2*f.pageSize+1, 0)
		testPaging(t, f, 151, 50)
	})
}

func testPaging(t *testing.T, f *fake, n, most int) {
	t.Helper()
	e, z := f.zone(t)
	z.most = most
	at := func(i int) string {
		if f.sets {
			return fmt.Sprintf("many%04d", i)
		}
		return "many"
	}
	for i := range n {
		z.add(row{name: at(i), typ: "TXT", value: f.txt(strconv.Itoa(i)), ttl: 600})
	}
	if got, err := e.GetRecords(t.Context(), testZone); err != nil || len(slices.DeleteFunc(got, func(r Record) bool { return r.ReadOnly })) != n {
		t.Fatal(len(got), err)
	}
	if _, err := e.DeleteRecords(t.Context(), testZone, []Record{rr(at(n-1), "TXT", strconv.Itoa(n-1), 0)}); err != nil {
		t.Fatal(err)
	}
	if len(z.rows) != n-1 || z.rows[len(z.rows)-1].value != f.txt(strconv.Itoa(n-2)) {
		t.Fatal("not the value of the last page was deleted")
	}
}

// A TTL outside the limits is moved to them, reported as written, and does
// not make the next call write again.
func TestTTL(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		e, z := f.zone(t)
		e.method, _ = Find(f.method)
		if one, ok := e.api.(flat); ok {
			e.api = one.api
		}
		can := &e.method.Can
		z.minTTL = f.planTTL
		for _, tc := range []struct{ ask, ttl int }{{1, 1}, {0, 300}, {1 << 30, 1 << 30}, {900, 900}} {
			tc.ttl = min(max(tc.ttl, f.planTTL, can.MinTTL), can.MaxTTL)
			if i := slices.IndexFunc(e.method.ttls, func(n int64) bool { return n >= int64(tc.ttl) }); i >= 0 {
				tc.ttl = int(e.method.ttls[i])
			}
			set := []Record{rr("www", "A", "192.0.2.1", tc.ask), rr("www", "A", "192.0.2.2", 77)}
			out, err := e.SetRecords(t.Context(), testZone, set)
			if err != nil || !slices.Equal(texts(out), []string{fmt.Sprintf("www A 192.0.2.1 %d", tc.ttl), fmt.Sprintf("www A 192.0.2.2 %d", tc.ttl)}) {
				t.Fatal(tc, texts(out), err)
			}
			writes := z.writes
			if _, err = e.SetRecords(t.Context(), testZone, set); err != nil || z.writes != writes {
				t.Fatalf("%+v: %d writes for the same set, %v", tc, z.writes-writes, err)
			}
		}
	})
}

// A change that stops half way leaves the name with values and tells which.
func TestPartial(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		for stop := 1; stop <= 3; stop++ {
			e, z := f.zone(t)
			z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600}, row{name: "www", typ: "A", value: "192.0.2.2", ttl: 600})
			z.failAfter = stop
			out, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.3", 600), rr("www", "A", "192.0.2.4", 600), rr("www", "A", "192.0.2.5", 600)})
			if !slices.Equal(texts(out), z.dump()) {
				t.Fatalf("told that %v stand, not %v", texts(out), z.dump())
			}
			switch {
			case stop == 3 && (err != nil || len(z.rows) != 3):
				t.Fatal(err, z.dump())
			case stop < 3 && (kindOf(err) != KindRefused || len(z.rows) < 2):
				t.Fatal(err, z.dump())
			case stop < 3 && f.atomic:
				want(t, z, "www A 192.0.2.1 600", "www A 192.0.2.2 600")
			}
		}
	})
}

// Failures say what they mean and keep the provider's words, never a secret.
func TestDenied(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		for d, kind := range map[denial]Kind{denyWrong: KindAuth, denyExpired: KindAuth, denyRate: KindRate, denyOutage: KindUnavailable} {
			e := f.denying(t, d)
			_, get := e.GetRecords(t.Context(), testZone)
			_, set := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 60)})
			_, del := e.DeleteRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.1", 60)})
			for _, err := range []error{get, set, del} {
				if kindOf(err) != kind {
					t.Fatalf("%s: %q %v", d, kindOf(err), err)
				}
				noSentinel(t, string(d), err)
			}
			ee, _ := errors.AsType[*Error](get)
			wait := map[bool]time.Duration{true: 7 * time.Second, false: time.Minute}[f.retryAfter]
			if again, _ := errors.AsType[*Error](del); d == denyRate && (ee.RetryAfter != wait || again.RetryAfter != wait || again.Status != 0) {
				t.Fatalf("%+v, then %+v", ee, again)
			}
			if d != denyOutage && ((ee.Code == "") != f.wordless || !strings.Contains(ee.Message, "***")) {
				t.Fatalf("the provider's words are missing: %+v", ee)
			}
			noSentinel(t, "executor", e, e.api)
		}
	})
}

func TestUnknownZone(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		e, _ := f.zone(t)
		if _, err := e.SetRecords(t.Context(), "example.net", []Record{rr("www", "A", "192.0.2.1", 600)}); kindOf(err) != KindZone {
			t.Fatal(err)
		}
	})
}

// A provider that does not answer holds nobody longer than the context
// lasts, neither the call itself nor one that waits for its turn.
func TestCancelAndTimeout(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		synctest.Test(t, func(t *testing.T) {
			e := f.open(t, transport(func(r *http.Request) (*http.Response, error) {
				<-r.Context().Done()
				return nil, fmt.Errorf("%s: %w", sentinel, r.Context().Err())
			}))
			set := func(ctx context.Context) error {
				_, err := e.SetRecords(ctx, testZone, []Record{rr("www", "A", "192.0.2.1", 600)})
				return err
			}
			slow, cancel := context.WithCancel(t.Context())
			first := make(chan error)
			go func() { first <- set(slow) }()
			synctest.Wait()
			short, done := context.WithTimeout(t.Context(), time.Second)
			defer done()
			if err := set(short); !errors.Is(err, context.DeadlineExceeded) || kindOf(err) != KindUnavailable {
				t.Fatal(err)
			}
			cancel()
			err := <-first
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			noSentinel(t, "lost call", err)
			alone, done := context.WithTimeout(t.Context(), time.Second)
			defer done()
			if err := set(alone); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal(err)
			}
		})
	})
}

// Credentials do not follow a redirect.
func TestNoRedirect(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		hosts := map[string]bool{}
		e := f.open(t, handler(func(w http.ResponseWriter, r *http.Request) {
			hosts[r.URL.Host] = true
			http.Redirect(w, r, "https://elsewhere.example.net/", http.StatusTemporaryRedirect)
		}))
		if _, err := e.GetRecords(t.Context(), testZone); kindOf(err) != KindUnavailable || hosts["elsewhere.example.net"] {
			t.Fatal(err, hosts)
		}
	})
}

func TestCanonicalValues(t *testing.T) {
	t.Parallel()
	for _, tc := range [][3]string{
		{"A", "::ffff:192.0.2.1", "192.0.2.1"}, {"CNAME", "Bücher.Example", "xn--bcher-kva.example."}, {"CNAME", "", ""}, {"CAA", "0 Issue ca.example", `0 issue "ca.example"`},
		{"HTTPS", "0 svc.example.net", "0 svc.example.net."}, {"MX", "010 Mail.example.", "10 mail.example."}, {"TXT", ` "as is" `, ` "as is" `}, {"SRV", "broken", "broken"},
	} {
		if got := canonData(tc[0], tc[1]); got != tc[2] {
			t.Errorf("%s %q: %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
	for text, want := range map[string]string{`"a" "b"`: "ab", `"\"\\\065"`: `"\A`, "plain": "plain", quote(strings.Repeat(`\`, 600)): strings.Repeat(`\`, 600)} {
		if got := unquote(text); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
	for part := range strings.SplitSeq(quote(strings.Repeat("記", 200)), `" "`) {
		if part = strings.Trim(part, `"`); len(part) > 255 || !utf8.ValidString(part) {
			t.Errorf("character string of %d bytes: %q", len(part), part)
		}
	}
	for in, out := range map[string]string{"他们为什么不说中文": "xn--ihqwcrb4cv8a8dqg056pqjye", "münchen-ost": "xn--mnchen-ost-9db", "3年b組金八先生": "xn--3b-ww4c5e180e575a65lsy2b"} {
		if got := ascii(in + "._tcp"); got != out+"._tcp" {
			t.Errorf("%s: %s", in, got)
		}
	}
	if n := canonName("Bücher", "example.com"); n != "xn--bcher-kva" {
		t.Error(n)
	}
}

func TestRetryAfterHeader(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for v, want := range map[string]time.Duration{"": 0, "12": 12 * time.Second, "-1": 0, now.Add(time.Minute).Format(http.TimeFormat): time.Minute, now.Add(-time.Minute).Format(http.TimeFormat): 0} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("%q: %s", v, got)
		}
	}
}

// Names are converted by the program, which shows them.
func TestASCII(t *testing.T) {
	t.Parallel()
	e, z := fakes[0].zone(t)
	for _, call := range []func() ([]Record, error){
		func() ([]Record, error) { return e.GetRecords(t.Context(), "bücher.example") },
		func() ([]Record, error) { return e.GetName(t.Context(), testZone, "bücher") },
		func() ([]Record, error) {
			return e.SetRecords(t.Context(), testZone, []Record{rr("bücher", "A", "192.0.2.1", 600)})
		},
		func() ([]Record, error) {
			return e.AppendRecords(t.Context(), testZone, []Record{rr("www", "CNAME", "bücher.example.", 600)})
		},
		func() ([]Record, error) {
			return e.DeleteRecords(t.Context(), testZone, []Record{rr("bücher", "", "", 0)})
		},
	} {
		if _, err := call(); kindOf(err) != KindRefused || !strings.Contains(err.Error(), "ASCII") {
			t.Error(err)
		}
	}
	if len(z.calls) != 0 {
		t.Error(z.calls)
	}
	if _, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "TXT", "bücher", 600)}); err != nil {
		t.Error(err)
	}
}

func TestNoDependency(t *testing.T) {
	t.Parallel()
	mod, err := os.ReadFile("go.mod")
	if err != nil || strings.Contains(string(mod), "require") {
		t.Fatalf("%s %v", mod, err)
	}
}

func TestFlattenRefused(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		e, z := f.zone(t)
		r := rr("alias", "CNAME", "one.example.net.", 600)
		bad := []Answer{Unknown}
		if !e.method.Can.Flatten {
			bad = append(bad, Yes, No)
		}
		for _, ask := range bad {
			r.Flatten = ask
			for _, write := range []func(context.Context, string, []Record) ([]Record, error){e.SetRecords, e.AppendRecords} {
				if _, err := write(t.Context(), testZone, []Record{rr("txt", "TXT", "text", 600), r}); kindOf(err) != KindRefused || len(z.calls) != 0 {
					t.Fatalf("%+v: %v, calls %q", r, err, z.calls)
				}
			}
		}
	})
}

func TestOverlappingRateLimits(t *testing.T) {
	t.Parallel()
	now := time.Time{}
	c := newClient("", &Way{}, &Config{Now: func() time.Time { return now }})
	w := zoneWriter{client: c}
	if err := c.rested(); err != nil {
		t.Fatal(err)
	}
	if err := w.failed(&Error{Kind: KindRate, RetryAfter: time.Minute}, actRead); kindOf(err) != KindRate {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	if err := w.failed(&Error{Kind: KindRate, RetryAfter: time.Second}, actRead); kindOf(err) != KindRate {
		t.Fatal(err)
	}
	e, ok := errors.AsType[*Error](c.rested())
	if !ok || e.RetryAfter != time.Minute-time.Second {
		t.Fatalf("remaining wait: %v", e)
	}
	now = now.Add(time.Minute - time.Second)
	if err := c.rested(); err != nil {
		t.Fatal(err)
	}
}

func TestAbsoluteNameOutsideZone(t *testing.T) {
	t.Parallel()
	e, z := fakes[0].zone(t)
	// The suffix matches the zone text, but has no label boundary.
	relative := "other" + testZone
	z.add(row{name: relative, typ: "TXT", value: "keep", ttl: 600})
	rec := []Record{rr(relative+".", "TXT", "keep", 600)}
	_, read := e.GetName(t.Context(), testZone, rec[0].Name)
	_, write := e.SetRecords(t.Context(), testZone, rec)
	_, remove := e.DeleteRecords(t.Context(), testZone, rec)
	for _, err := range []error{read, write, remove} {
		if kindOf(err) != KindRefused {
			t.Errorf("outside zone: %v", err)
		}
	}
	if len(z.calls) != 0 {
		t.Error("provider contacted for an unrelated name")
	}
	want(t, z, relative+" TXT keep 600")
}
