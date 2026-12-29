package dnsprov

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"
)

// Inspection is what one credential can really do.
type Inspection struct {
	// Expires is when the credential ends, zero where the provider does not
	// tell or it does not end.
	Expires time.Time `json:"expires,omitzero"`
	// Zones are those the credential reaches, where Can.List is Yes.
	Zones []string `json:"zones,omitempty"`
	// Zone: the zone asked for is there.
	Zone Answer `json:"zone"`
	// Missing are the rights behind every No in Can, as the provider's page
	// names them.
	Missing []string `json:"missing,omitempty"`
	// Can is for the zone asked for.
	Can Ability `json:"can"`
}

// Inspect implements Executor.
func (w *zoneWriter) Inspect(ctx context.Context, zone string) (*Inspection, error) {
	if !isASCII(zone) {
		return nil, w.client.notASCII(zone)
	}
	if err := w.client.rested(); err != nil {
		return nil, err
	}
	in, err := w.inspect(ctx, canonZone(zone))
	if err != nil {
		return nil, w.failed(err, "")
	}
	return in, nil
}

func (w *zoneWriter) inspect(ctx context.Context, zone string) (*Inspection, error) {
	in := &Inspection{Zone: Unknown, Can: w.method.Can}
	in.Can.Types = slices.Clone(in.Can.Types)
	in.Can.Read, in.Can.Write = Unknown, Unknown
	zones, err := w.api.zones(ctx)
	if kindOf(err) == KindZone { // some call it an error to have none
		err = nil
	}
	if in.Can.List, err = w.answer(in, err, actList); err != nil {
		return nil, err
	}
	for _, z := range zones {
		in.Zones = append(in.Zones, canonZone(z))
	}
	slices.Sort(in.Zones)
	if x, ok := w.api.(expiring); ok {
		in.Expires = x.expires(ctx)
	}
	if zone == "" {
		return in, nil
	}
	_, err = w.api.list(ctx, zone, "@")
	if kindOf(err) == KindZone {
		in.Zone = No
		return in, nil
	}
	if in.Can.Read, err = w.answer(in, err, actRead); err != nil {
		return nil, err
	}
	if in.Can.Read == Yes {
		in.Zone = Yes
	}
	if in.Can.Write, err = w.answer(in, w.api.mayWrite(ctx, zone), actWrite); err != nil {
		return nil, err
	}
	if h := Hostnames(w); h != nil && in.Zone == Yes {
		page, err := h.ListHostnames(ctx, zone, 1)
		in.Can.CustomHostname = err == nil
		if err == nil {
			in.Can.HostnameLimit, in.Can.HostnameCount = page.Limit, page.Total
		}
	}
	if p, ok := w.api.(planTTL); ok && in.Zone == Yes {
		least, err := p.minTTL(ctx, zone)
		if err != nil && kindOf(err) != KindPermission {
			return nil, err
		}
		if err == nil {
			in.Can.MinTTL = max(in.Can.MinTTL, int(least/time.Second))
		}
	}
	return in, nil
}

// answer is what the outcome of a call says about the right to a. An error
// that says nothing about it is returned.
func (w *zoneWriter) answer(in *Inspection, err error, a act) (Answer, error) {
	switch kindOf(err) {
	case "":
		return Yes, nil
	case KindRefused, KindZone:
		return Unknown, nil
	case KindPermission:
		e, _ := errors.AsType[*Error](err)
		for _, r := range w.missing(e, a) {
			if !slices.Contains(in.Missing, r) {
				in.Missing = append(in.Missing, r)
			}
		}
		return No, nil
	case KindAuth, KindRate, KindUnavailable, KindReadOnly:
	}
	return Unknown, err
}

// missing names the rights whose lack made a fail.
func (w *zoneWriter) missing(e *Error, a act) []string {
	if e.Right != "" {
		return []string{e.Right}
	}
	return w.way.rightsFor(a)
}

// asked is the outcome of mayWrite when the provider answers with status 404
// or one of codes that it does not know the record.
func asked(err error, codes ...string) error {
	e, ok := errors.AsType[*Error](err)
	if ok && (e.Status == http.StatusNotFound && e.Kind != KindZone || slices.Contains(codes, e.Code)) {
		return nil
	}
	return err
}

func kindOf(err error) Kind {
	if e, ok := errors.AsType[*Error](err); ok {
		return e.Kind
	}
	if err != nil {
		return KindUnavailable
	}
	return ""
}
