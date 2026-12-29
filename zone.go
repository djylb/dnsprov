package dnsprov

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
)

// api is what a provider's file implements. Zones are canonical (A-labels,
// no final dot) and names relative to them, "@" for the zone itself.
type api interface {
	// zones lists the zones that the credential reaches.
	zones(ctx context.Context) ([]string, error)
	// list returns the records of name, or of the whole zone for "". It may
	// return more than asked for, but no paused records. Unknown types keep their original data.
	list(ctx context.Context, zone, name string) ([]entry, error)
	// apply makes the changes. An error may leave some of them made, never
	// a set with fewer values than both before and after. The exceptions are
	// what a provider refuses: at Vultr values with different TTLs in one set
	// (see oneTTL), at Spaceship a second CNAME record.
	apply(ctx context.Context, zone string, changes []change) error
	// mayWrite asks for a change that cannot be made. nil means that the
	// provider got as far as noticing that, so the right is there;
	// KindPermission that it is not; KindRefused that this does not tell.
	mayWrite(ctx context.Context, zone string) error
}

// expiring is implemented where the provider tells when a credential ends;
// zero if it does not say so for this one.
type expiring interface {
	expires(ctx context.Context) time.Time
}

// checking is implemented where the provider cannot hold every valid record.
// check is asked about each record that is to be written before the first one
// is.
type checking interface {
	check(rr Record) error
}

// publishing is implemented where written records are answered only after
// another call. It follows every change, also one that failed half way or
// found nothing to do: only so does a repetition make up for a call that got
// lost.
type publishing interface {
	publish(ctx context.Context, zone string) error
}

// publishTime is how long publish may take. The caller's context does not end
// it, as what was written before has to get out.
const publishTime = 15 * time.Second

// planTTL is implemented where the lowest TTL depends on the user's plan
// (Method.PlanTTL).
type planTTL interface {
	minTTL(ctx context.Context, zone string) (time.Duration, error)
}

// entry is one record as the provider holds it.
type entry struct {
	rr Record
	// id is the provider's; empty where the API has whole sets only.
	id string
	// raw is what the provider's file needs again for an update.
	raw any
	// foreign: the record is for some askers only and belongs to the user.
	foreign bool
	// altered: the provider answers with something else than the value.
	altered bool
	// hidden: the provider answers with its own addresses, see hide.
	hidden bool
}

// change is what happens to one record set. Providers with an API of sets
// write want in place of have (empty: the set goes); the others do update,
// create and remove.
type change struct {
	name, typ string
	have      []entry
	want      []entry
	create    []Record
	update    []entry // the present id and raw with the new record
	remove    []entry
	first     []entry // to be removed before all else, see oneTTL
}

// each applies changes one record at a time. Values are added and rewritten
// before the first one goes, so that a failure leaves the name answered.
func each(ctx context.Context, changes []change, create func(context.Context, Record) error, update, remove func(context.Context, entry) error) error {
	for _, c := range changes {
		for _, e := range c.first {
			if err := remove(ctx, e); err != nil {
				return err
			}
		}
		for _, e := range c.update {
			if err := update(ctx, e); err != nil {
				return err
			}
		}
		for _, rr := range c.create {
			if err := create(ctx, rr); err != nil {
				return err
			}
		}
		for _, e := range c.remove {
			if err := remove(ctx, e); err != nil {
				return err
			}
		}
	}
	return nil
}

// zoneWriter is the Executor over a provider's api.
type zoneWriter struct {
	api    api
	client *client
	// turn serializes changes: each one reads before it writes.
	turn   chan struct{}
	method Method
	way    Way
}

var _ Executor = (*zoneWriter)(nil)

func (w *zoneWriter) GetRecords(ctx context.Context, zone string) ([]Record, error) {
	return w.read(ctx, zone, "")
}

func (w *zoneWriter) GetName(ctx context.Context, zone, name string) ([]Record, error) {
	if err := w.checkName(zone, name); err != nil {
		return nil, err
	}
	return w.read(ctx, zone, canonName(name, canonZone(zone)))
}

func (w *zoneWriter) read(ctx context.Context, zone, name string) ([]Record, error) {
	if !isASCII(zone) {
		return nil, w.client.notASCII(zone)
	}
	if err := w.client.rested(); err != nil {
		return nil, err
	}
	have, _, err := w.list(ctx, canonZone(zone), name)
	if err != nil {
		return nil, w.failed(err, actRead)
	}
	return w.records(have), nil
}

func (w *zoneWriter) records(list []entry) []Record {
	out := make([]Record, len(list))
	for i := range list {
		e := &list[i]
		rr := e.rr
		if w.method.Can.Flatten && rr.Type == "CNAME" {
			rr.Flatten = cmp.Or(rr.Flatten, No)
			if rr.Proxied == Yes {
				rr.Flatten = Yes
			}
		}
		// A CNAME at the zone itself always gives addresses.
		apexAlias := rr.Type == "CNAME" && rr.Name == "@"
		rr.AsWritten = !e.altered && !e.hidden && !apexAlias && rr.Flatten != Yes
		out[i] = rr
	}
	return out
}

// failed completes the error of a call that did a.
func (w *zoneWriter) failed(err error, a act) error {
	e, ok := errors.AsType[*Error](err)
	if !ok {
		return w.client.lost(err)
	}
	if e.Kind == KindPermission {
		e.Right = strings.Join(w.missing(e, a), ", ")
	}
	if e.Kind == KindRate {
		if e.RetryAfter <= 0 {
			e.RetryAfter = time.Minute // what the limits that are published count in
		}
		w.client.delay(e.RetryAfter)
	}
	return e
}

// list is api.list in canonical form and without what was not asked
// for. Unsupported values remain visible but read-only. split are the sets of which some askers get
// other records.
func (w *zoneWriter) list(ctx context.Context, zone, name string) (ours []entry, split map[setKey]bool, err error) {
	all, err := w.api.list(ctx, zone, name)
	if err != nil {
		return nil, nil, err
	}
	split = make(map[setKey]bool)
	for i := range all {
		r := &all[i].rr
		if !r.ReadOnly && slices.Contains(w.method.Can.Types, strings.ToUpper(r.Type)) {
			*r = canonRR(*r, zone)
		} else {
			r.Name = canonName(r.Name, zone)
			r.ReadOnly = true
		}
		if all[i].foreign {
			split[setKey{all[i].rr.Name, all[i].rr.Type}] = true
		}
	}
	out := all[:0]
	for _, e := range all {
		if e.foreign {
			continue
		}
		e.altered = e.altered || split[setKey{e.rr.Name, e.rr.Type}]
		if name == "" || e.rr.Name == name {
			out = append(out, e)
		}
	}
	hide(out)
	return out, split, nil
}

// hide marks what is proxied. One proxied address makes the provider answer
// with its own ones for all addresses of the name, A and AAAA alike.
func hide(all []entry) {
	proxied := make(map[string]bool)
	for _, e := range all {
		if e.rr.Proxied == Yes {
			proxied[e.rr.Name] = true
		}
	}
	for i := range all {
		all[i].hidden = all[i].rr.Proxied != "" && proxied[all[i].rr.Name]
	}
}

// isHidden is hide for the records of one name.
func isHidden(all []entry) bool {
	return slices.ContainsFunc(all, func(e entry) bool { return e.rr.Proxied == Yes })
}

// keepHidden is for a name that was hidden. If changes take the last proxied
// record from it, those that stay (now) become proxied, as they would show the
// addresses that nobody saw.
func keepHidden(changes []change, name string, now []entry) []change {
	if isHidden(now) {
		return changes
	}
	for i := range now {
		e := &now[i]
		if e.rr.Proxied == "" {
			continue
		}
		at := slices.IndexFunc(changes, func(c change) bool { return c.name == name && c.typ == e.rr.Type })
		if at < 0 {
			at = len(changes)
			same := ofType(now, e.rr.Type)
			changes = append(changes, change{name: name, typ: e.rr.Type, have: same, want: slices.Clone(same)})
		}
		e.rr.Proxied, e.rr.TTL = Yes, proxyTTL
		changes[at].want = putEntry(changes[at].want, *e)
		changes[at].update = putEntry(changes[at].update, *e)
	}
	return changes
}

// putEntry adds e in place of the entry with its id.
func putEntry(all []entry, e entry) []entry {
	if i := slices.IndexFunc(all, func(o entry) bool { return o.id == e.id }); i >= 0 {
		all[i] = e
		return all
	}
	return append(all, e)
}

func canonRR(rr Record, zone string) Record {
	rr.Type = strings.ToUpper(rr.Type)
	rr.Name = canonName(rr.Name, zone)
	rr.Data = canonData(rr.Type, rr.Data)
	return rr
}

// SetRecords implements Executor.
func (w *zoneWriter) SetRecords(ctx context.Context, zone string, recs []Record) ([]Record, error) {
	return w.write(ctx, zone, recs, false)
}

// AppendRecords adds values to their sets. A value that is there already
// stays as it is and is returned like an added one. A set has one TTL: that
// of the values already there.
func (w *zoneWriter) AppendRecords(ctx context.Context, zone string, recs []Record) ([]Record, error) {
	return w.write(ctx, zone, recs, true)
}

type setKey struct{ name, typ string }

// addValue keeps one copy of a value, including a setting given on
// any copy of it.
func (w *zoneWriter) addValue(set []Record, rr Record) ([]Record, error) {
	if rr.Flatten != "" && (!w.method.Can.Flatten || rr.Type != "CNAME" || rr.Flatten != Yes && rr.Flatten != No) {
		return nil, w.client.refuse("flatten %q cannot be set for a %s record", rr.Flatten, rr.Type)
	}
	i := slices.IndexFunc(set, func(o Record) bool { return o.Data == rr.Data })
	if i < 0 {
		return append(set, rr), nil
	}
	if rr.Flatten != "" {
		if set[i].Flatten != "" && set[i].Flatten != rr.Flatten {
			return nil, w.client.refuse("conflicting flatten settings for %q", rr.Name)
		}
		set[i].Flatten = rr.Flatten
	}
	return set, nil
}

func (w *zoneWriter) setProxy(proxied map[setKey]Answer, k setKey, ask Answer) error {
	if ask == "" {
		return nil
	}
	if !w.method.Can.Proxies(k.typ) || ask != Yes && ask != No {
		return w.client.refuse("proxied %q cannot be set for a %s record", ask, k.typ)
	}
	if old := proxied[k]; old != "" && old != ask {
		return w.client.refuse("the %s records of %q cannot be proxied in part", k.typ, k.name)
	}
	proxied[k] = ask
	return nil
}

func (w *zoneWriter) checkWritable(k setKey, have []entry) error {
	// An apex alias can coexist with the zone's other data.
	apexAlias := k.name == "@" && w.method.Can.ApexAlias
	for _, e := range have {
		if !e.rr.ReadOnly {
			continue
		}
		if strings.EqualFold(e.rr.Type, k.typ) || !apexAlias && (e.rr.Type == "CNAME" || k.typ == "CNAME") {
			return w.readOnly(e.rr)
		}
	}
	return nil
}

func (w *zoneWriter) write(ctx context.Context, zone string, recs []Record, keep bool) ([]Record, error) {
	if err := w.plain(zone, recs); err != nil {
		return nil, err
	}
	zone = canonZone(zone)
	var order []setKey
	sets := make(map[setKey][]Record)
	proxied := make(map[setKey]Answer)
	for _, r := range recs {
		rr := canonRR(r, zone)
		if !slices.Contains(w.method.Can.Types, rr.Type) {
			return nil, w.client.refuse("records of type %q cannot be written", rr.Type)
		}
		if !validData(rr.Type, rr.Data) {
			return nil, w.client.refuse("%q is no value of a %s record", rr.Data, rr.Type)
		}
		k := setKey{rr.Name, rr.Type}
		if _, known := sets[k]; !known {
			order = append(order, k)
		}
		if err := w.setProxy(proxied, k, rr.Proxied); err != nil {
			return nil, err
		}
		set, err := w.addValue(sets[k], rr)
		if err != nil {
			return nil, err
		}
		sets[k] = set
	}
	if err := w.take(ctx); err != nil {
		return nil, err
	}
	defer w.release()
	if err := w.fitTTL(ctx, zone, order, sets); err != nil {
		return nil, w.failed(err, actRead)
	}
	have := make(map[string][]entry)
	hidden := make(map[string]bool) // before the call, and unless it asks otherwise
	split := make(map[setKey]bool)
	var changes []change
	var out []entry
	for _, k := range order {
		if _, read := have[k.name]; !read {
			list, others, err := w.list(ctx, zone, k.name)
			if err != nil {
				return nil, w.failed(err, actRead)
			}
			have[k.name], hidden[k.name] = list, isHidden(list)
			maps.Copy(split, others)
		}
		if err := w.checkWritable(k, have[k.name]); err != nil {
			return nil, err
		}
		old := ofType(have[k.name], k.typ)
		c := diff(k, old, sets[k], proxying{ask: proxied[k], can: w.method.Can.Proxies(k.typ), hidden: hidden[k.name]}, keep, split[k])
		if len(c.create)+len(c.update)+len(c.remove) > 0 {
			changes = append(changes, c)
		}
		// what will stand at the name
		have[k.name] = append(slices.DeleteFunc(have[k.name], func(e entry) bool { return e.rr.Type == k.typ }), c.want...)
	}
	for k, ask := range proxied {
		if ask == No {
			hidden[k.name] = false
		}
	}
	for _, k := range order {
		if hidden[k.name] {
			changes = keepHidden(changes, k.name, have[k.name])
		}
		hide(have[k.name])
		for _, e := range ofType(have[k.name], k.typ) {
			if i := slices.IndexFunc(sets[k], func(o Record) bool { return o.Data == e.rr.Data }); i >= 0 {
				if e.rr.Proxied == Yes && sets[k][i].Flatten == No {
					return nil, w.client.refuse("flattening cannot be disabled for a proxied CNAME")
				}
				out = append(out, e)
			}
		}
	}
	return w.commit(ctx, zone, changes, out)
}

// commit applies changes and returns done, or what stands after a failure.
func (w *zoneWriter) commit(ctx context.Context, zone string, changes []change, done []entry) ([]Record, error) {
	for _, c := range changes {
		for _, e := range c.have {
			if e.rr.ReadOnly {
				return nil, w.readOnly(e.rr)
			}
		}
	}
	err := w.apply(ctx, zone, changes)
	if err == nil {
		return w.records(done), nil
	}
	err = w.failed(err, actWrite)
	if kind := kindOf(err); kind == KindRate || kind == KindAuth || ctx.Err() != nil {
		return nil, err // nor would the provider answer now
	}
	var stands []entry
	for i := range changes {
		c := &changes[i]
		have, _, lost := w.list(ctx, zone, c.name)
		if lost != nil {
			return nil, err
		}
		stands = append(stands, ofType(have, c.typ)...)
	}
	return w.records(stands), err
}

func (w *zoneWriter) apply(ctx context.Context, zone string, changes []change) error {
	if err := w.check(changes); err != nil {
		return err
	}
	var err error
	if len(changes) > 0 {
		err = w.api.apply(ctx, zone, changes)
	}
	if p, ok := w.api.(publishing); ok {
		own, cancel := context.WithTimeout(context.WithoutCancel(ctx), publishTime)
		defer cancel()
		if lost := p.publish(own, zone); err == nil {
			err = lost
		}
	}
	return err
}

func (w *zoneWriter) check(changes []change) error {
	p, ok := w.api.(checking)
	if !ok {
		return nil
	}
	for _, c := range changes {
		for _, rr := range c.create {
			if err := p.check(rr); err != nil {
				return err
			}
		}
		for _, e := range c.update {
			if err := p.check(e.rr); err != nil {
				return err
			}
		}
	}
	return nil
}

// DeleteRecords implements Executor.
func (w *zoneWriter) DeleteRecords(ctx context.Context, zone string, recs []Record) ([]Record, error) {
	if err := w.plain(zone, recs); err != nil {
		return nil, err
	}
	zone = canonZone(zone)
	if err := w.take(ctx); err != nil {
		return nil, err
	}
	defer w.release()
	var names []string
	for _, r := range recs {
		if n := canonName(r.Name, zone); !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	var changes []change
	var out []entry
	for _, name := range names {
		have, _, err := w.list(ctx, zone, name)
		if err != nil {
			return nil, w.failed(err, actRead)
		}
		at := make(map[string]int) // by type, the change of this name
		var stay []entry
		for _, e := range have {
			if !slices.ContainsFunc(recs, func(r Record) bool { return matches(canonRR(r, zone), e.rr) }) {
				stay = append(stay, e)
				continue
			}
			i, open := at[e.rr.Type]
			if !open {
				i = len(changes)
				at[e.rr.Type] = i
				changes = append(changes, change{name: name, typ: e.rr.Type, have: ofType(have, e.rr.Type)})
			}
			changes[i].remove = append(changes[i].remove, e)
			out = append(out, e)
		}
		for _, i := range at {
			for _, e := range changes[i].have {
				if !slices.ContainsFunc(changes[i].remove, func(gone entry) bool { return gone.rr.Data == e.rr.Data }) {
					changes[i].want = append(changes[i].want, e)
				}
			}
		}
		if isHidden(have) {
			changes = keepHidden(changes, name, stay)
		}
	}
	return w.commit(ctx, zone, changes, out)
}

// A full name outside the zone must never become a relative name in it.
func (w *zoneWriter) checkName(zone, name string) error {
	if !isASCII(name) {
		return w.client.notASCII(name)
	}
	if full, absolute := strings.CutSuffix(name, "."); absolute {
		full, zone = strings.ToLower(full), canonZone(zone)
		if zone != "" && full != zone && !strings.HasSuffix(full, "."+zone) {
			return w.client.refuse("%q is outside zone %q", name, zone)
		}
	}
	return nil
}

func (w *zoneWriter) readOnly(r Record) error {
	return w.client.fail(&Error{Kind: KindReadOnly, Message: "read-only " + r.Type + " record at " + r.Name})
}

// plain checks names and non-text data before any provider calls.
func (w *zoneWriter) plain(zone string, recs []Record) error {
	if !isASCII(zone) {
		return w.client.notASCII(zone)
	}
	for _, r := range recs {
		if r.ReadOnly {
			return w.readOnly(r)
		}
		if err := w.checkName(zone, r.Name); err != nil {
			return err
		}
		if !strings.EqualFold(r.Type, "TXT") && !isASCII(r.Data) {
			return w.client.notASCII(r.Data)
		}
	}
	return nil
}

func matches(ask, have Record) bool {
	return ask.Name == have.Name && (ask.Type == "" || strings.EqualFold(ask.Type, have.Type)) && (ask.Data == "" || ask.Data == have.Data)
}

func ofType(all []entry, typ string) []entry {
	var out []entry
	for _, e := range all {
		if e.rr.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

// proxying is what is asked for a set and whether its type can have it.
type proxying struct {
	ask    Answer
	can    bool
	hidden bool // the name was, see hide
}

// proxyTTL is the TTL of proxied records, which the provider chooses.
const proxyTTL = 5 * time.Minute

// apply gives rr what is asked, else own, and the TTL that goes with it.
func (p proxying) apply(rr Record, own Answer, ttl time.Duration) Record {
	rr.Proxied, rr.TTL = cmp.Or(p.ask, own), ttl
	if rr.Proxied == Yes {
		rr.TTL = proxyTTL
		rr.Flatten = "" // implicit while proxied
	}
	return rr
}

// fresh is what a new value gets if nothing is asked.
func (p proxying) fresh() Answer {
	switch {
	case !p.can:
		return ""
	case p.hidden:
		return Yes
	}
	return No
}

// diff is the change from have to want, which has one TTL. With keep the
// values of have stay. A value that goes is rewritten into one that comes
// where there is one, which keeps the settings the user gave the record. With
// split some askers get other records of the set.
func diff(k setKey, have []entry, want []Record, proxy proxying, keep, split bool) change {
	c := change{name: k.name, typ: k.typ, have: have}
	ttl := want[0].TTL
	if keep && len(have) > 0 {
		ttl = have[0].rr.TTL
	}
	var stale []entry
	seen := make(map[string]bool)
	for _, e := range have {
		if !keep {
			i := slices.IndexFunc(want, func(rr Record) bool { return rr.Data == e.rr.Data })
			if i < 0 || seen[e.rr.Data] {
				stale = append(stale, e)
				continue
			}
			to := e.rr
			to.Flatten = cmp.Or(want[i].Flatten, e.rr.Flatten)
			to = proxy.apply(to, e.rr.Proxied, ttl)
			if to != e.rr {
				e.rr = to
				c.update = append(c.update, e)
			}
		}
		seen[e.rr.Data] = true
		c.want = append(c.want, e)
	}
	for _, rr := range want {
		if seen[rr.Data] {
			continue
		}
		if len(stale) == 0 {
			rr = proxy.apply(rr, proxy.fresh(), ttl)
			c.want = append(c.want, entry{rr: rr, altered: split})
			c.create = append(c.create, rr)
			continue
		}
		e := stale[0]
		stale = stale[1:]
		rr.Flatten = cmp.Or(rr.Flatten, e.rr.Flatten)
		e.rr = proxy.apply(rr, proxy.fresh(), ttl)
		c.want = append(c.want, e)
		c.update = append(c.update, e)
	}
	c.remove = stale
	return c
}

// sameValues: only the TTL of the set changes.
func (c *change) sameValues() bool {
	return len(c.create)+len(c.remove) == 0 && !slices.ContainsFunc(c.want, func(e entry) bool {
		return !slices.ContainsFunc(c.have, func(o entry) bool { return o.rr.Data == e.rr.Data })
	})
}

func seconds(rr Record) int64 { return int64(rr.TTL / time.Second) }

// defaultTTL is used for records without a TTL.
const defaultTTL = 5 * time.Minute

// planFloor is the lowest TTL that every plan of every provider allows;
// from there on the plan is not asked for.
const planFloor = 10 * time.Minute

// fitTTL gives every set one TTL within the provider's limits.
func (w *zoneWriter) fitTTL(ctx context.Context, zone string, order []setKey, sets map[setKey][]Record) error {
	floor := cmp.Or(w.method.plans, planFloor)
	least, asked := time.Duration(w.method.Can.MinTTL)*time.Second, false
	for _, k := range order {
		ttl := sets[k][0].TTL
		if ttl <= 0 {
			ttl = defaultTTL
		}
		if p, ok := w.api.(planTTL); ok && w.method.PlanTTL && ttl < floor && !asked {
			asked = true
			own, err := p.minTTL(ctx, zone)
			if kindOf(err) == KindPermission {
				own, err = floor, nil // as good as not knowing the plan
			}
			if err != nil {
				return err
			}
			least = max(least, own)
		}
		ttl = min(max(ttl.Truncate(time.Second), least), time.Duration(w.method.Can.MaxTTL)*time.Second)
		if i := slices.IndexFunc(w.method.ttls, func(n int64) bool { return n >= int64(ttl/time.Second) }); i >= 0 {
			ttl = time.Duration(w.method.ttls[i]) * time.Second
		}
		for i := range sets[k] {
			sets[k][i].TTL = ttl
		}
	}
	return nil
}

func (w *zoneWriter) take(ctx context.Context) error {
	select {
	case w.turn <- struct{}{}:
		if err := w.client.rested(); err != nil {
			w.release()
			return err
		}
		return nil
	case <-ctx.Done():
		return w.client.lost(ctx.Err())
	}
}

func (w *zoneWriter) release() { <-w.turn }
