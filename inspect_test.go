package dnsprov

import (
	"errors"
	"slices"
	"testing"
)

// What a credential can do is found out without a change, and a call that
// lacks a right names it.
func TestInspect(t *testing.T) {
	t.Parallel()
	forEach(t, func(t *testing.T, f *fake) {
		may := Yes
		if f.guess {
			may = Unknown
		}
		inspect := func(e *zoneWriter, zone string) *Inspection {
			t.Helper()
			in, err := e.Inspect(t.Context(), zone)
			if err != nil {
				t.Fatal(err)
			}
			return in
		}
		start := func(without ...act) (*zoneWriter, *fakeZone) {
			e, z := f.zone(t)
			z.minTTL = f.planTTL
			z.add(row{name: "www", typ: "A", value: "192.0.2.1", ttl: 600})
			z.without = without
			return e, z
		}
		e, z := start()
		in := inspect(e, testZone+".")
		if in.Zone != Yes || in.Can.List != Yes || in.Can.Read != Yes || in.Can.Write != may || in.Can.MinTTL != max(f.planTTL, e.method.Can.MinTTL) || in.Missing != nil {
			t.Fatalf("with every right: %+v", in)
		}
		if !slices.Equal(in.Zones, []string{testZone, "example.org"}) || z.writes != 0 {
			t.Fatalf("zones %v, %d writes", in.Zones, z.writes)
		}
		if in.Can.Writes("A") != may || in.Can.Writes("LOC") != No {
			t.Fatal("types")
		}
		if in = inspect(e, "example.net"); in.Zone != No {
			t.Fatalf("a zone of somebody else: %+v", in)
		}
		if in = inspect(e, ""); in.Zone != Unknown || len(in.Zones) != 2 {
			t.Fatalf("without a zone: %+v", in)
		}

		for _, lacks := range []act{actRead, actWrite} {
			e, z = start(lacks)
			in = inspect(e, testZone)
			if got := map[act]Answer{actRead: in.Can.Read, actWrite: in.Can.Write}[lacks]; got != No || !slices.Equal(in.Missing, e.way.rightsFor(lacks)) || len(in.Missing) == 0 {
				t.Fatalf("without %s: %+v", lacks, in)
			}
			_, err := e.SetRecords(t.Context(), testZone, []Record{rr("www", "A", "192.0.2.2", 600)})
			if ee, _ := errors.AsType[*Error](err); ee == nil || ee.Kind != KindPermission || ee.Right == "" {
				t.Fatalf("without %s: %v", lacks, err)
			}
			want(t, z, "www A 192.0.2.1 600")
		}

		e, _ = start(actList)
		if in = inspect(e, testZone); in.Can.List != No || in.Zones != nil || !slices.Equal(in.Missing, e.way.rightsFor(actList)) {
			t.Fatalf("without %s: %+v", actList, in)
		}
		for d, kind := range map[denial]Kind{denyExpired: KindAuth, denyRate: KindRate, denyOutage: KindUnavailable} {
			if _, err := f.denying(t, d).Inspect(t.Context(), testZone); kindOf(err) != kind {
				t.Fatalf("%s: %v", d, err)
			}
		}
	})
}
