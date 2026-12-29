package dnsprov

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"
)

// Text is a text by language tag. "en" is always there; a program shows it
// where there is none in its own language.
type Text map[string]string

// Method describes one provider: a program that offers a choice of providers
// and a form for their credentials needs nothing else and names no provider
// itself. It encodes to JSON.
//
// The names of methods, ways and parameters and the values of a choice are
// permanent, because users store them. Texts may change.
type Method struct {
	Name  string `json:"name"`
	Title Text   `json:"title"`
	// Ways are the ways to sign in. The user chooses where there are several.
	Ways []Way `json:"ways"`
	// Can is what the provider offers to a credential with every right in an
	// account with every option.
	Can Ability `json:"can"`
	// PlanTTL: the lowest TTL depends on what the user pays for.
	PlanTTL bool `json:"plan_ttl,omitempty"`

	// ttls are the only ones that can be set, in order; none for any within
	// the limits.
	ttls []int64
	// plans is the lowest TTL of the poorest plan, with PlanTTL; zero is ten
	// minutes.
	plans time.Duration
	open  func(*client) api
}

// cloneMethod separates the editable description from the registry.
func cloneMethod(m Method) Method {
	m.Title = maps.Clone(m.Title)
	m.Can.Types = slices.Clone(m.Can.Types)
	m.Ways = slices.Clone(m.Ways)
	for i := range m.Ways {
		w := &m.Ways[i]
		w.Title = maps.Clone(w.Title)
		w.Params = slices.Clone(w.Params)
		for j := range w.Params {
			p := &w.Params[j]
			p.Label, p.Hint = maps.Clone(p.Label), maps.Clone(p.Hint)
			p.Choices = slices.Clone(p.Choices)
			for k := range p.Choices {
				p.Choices[k].Label = maps.Clone(p.Choices[k].Label)
			}
		}
	}
	return m
}

// Way is one way to sign in: a kind of credential.
type Way struct {
	Name  string `json:"name"`
	Title Text   `json:"title"`
	// URL is the provider's page where the credential is made.
	URL    string  `json:"url"`
	Params []Param `json:"params"`

	rights []right
}

// right is a permission by the name that the provider's page gives it. It is
// told to the user only when it is missing.
type right struct {
	name string
	acts []act
}

type act string

const (
	actList  act = "list"
	actRead  act = "read"
	actWrite act = "write"
)

func (w *Way) rightsFor(a act) []string {
	var out []string
	for _, r := range w.rights {
		if slices.Contains(r.acts, a) {
			out = append(out, r.name)
		}
	}
	return out
}

// Answer is yes, no, or unknown where only trying would tell.
type Answer string

// Answers.
const (
	Yes     Answer = "yes"
	No      Answer = "no"
	Unknown Answer = "unknown"
)

// Ability is what is possible: in a Method with this provider, in an
// Inspection with one credential in one zone.
type Ability struct {
	// List: the zones can be listed. Everything else works without it.
	List Answer `json:"list"`
	// Read: the records can be read. Without it nothing is written either,
	// because values of others at the same name could be lost.
	Read  Answer `json:"read"`
	Write Answer `json:"write"`
	// Types are the record types that are written. Records of other types
	// are neither returned nor changed.
	Types []string `json:"types"`
	// MinTTL and MaxTTL are the limits in seconds. A TTL outside is moved to
	// the nearer one, and SetRecords returns the TTL it wrote. Both are the
	// same where the provider sets the TTL itself.
	MinTTL int `json:"min_ttl"`
	MaxTTL int `json:"max_ttl"`
	// ApexAlias: a CNAME record at the zone itself is possible; the provider
	// answers with the addresses of its target.
	ApexAlias bool `json:"apex_alias"`
	// Flatten allows per-record CNAME flattening at any name, subject to plan.
	Flatten bool `json:"flatten"`
	// Proxy: the provider can answer with addresses of its own that pass the
	// traffic on, see Record.Proxied.
	Proxy bool `json:"proxy"`
	// CustomHostname allows external hostnames on a proxied zone.
	CustomHostname bool `json:"custom_hostname"`
	// HostnameLimit and HostnameCount are observed by Inspect when available.
	HostnameLimit int `json:"hostname_limit,omitempty"`
	HostnameCount int `json:"hostname_count,omitempty"`
}

// Proxies tells whether Record.Proxied can be set for a type.
func (a *Ability) Proxies(typ string) bool {
	return a.Proxy && (typ == "A" || typ == "AAAA" || typ == "CNAME")
}

// Writes tells whether records of a type can be written.
func (a *Ability) Writes(typ string) Answer {
	if !slices.Contains(a.Types, typ) {
		return No
	}
	return a.Write
}

// full is an Ability with every right.
func full(types []string, minTTL, maxTTL int) Ability {
	return Ability{List: Yes, Read: Yes, Write: Yes, Types: types, MinTTL: minTTL, MaxTTL: maxTTL}
}

// ParamKind is how a parameter is entered. Later versions may add kinds; a
// program shows one it does not know like KindText.
type ParamKind string

const (
	// KindText is one line.
	KindText ParamKind = "text"
	// KindLines is text of several lines, such as a key file.
	KindLines ParamKind = "lines"
	// KindChoice is one of Param.Choices.
	KindChoice ParamKind = "choice"
)

// Param is one parameter of a Way.
type Param struct {
	Name string `json:"name"`
	// Label is the name on the provider's own page.
	Label Text `json:"label"`
	// Hint is one short line where the label does not suffice.
	Hint Text      `json:"hint,omitempty"`
	Kind ParamKind `json:"kind"`
	// Secret: the value is never shown again, whatever the kind.
	Secret bool `json:"secret,omitempty"`
	// Optional: the parameter may be empty. Where Default is set, that is
	// then used.
	Optional bool   `json:"optional,omitempty"`
	Default  string `json:"default,omitempty"`
	// Pattern matches every possible value from beginning to end. It means
	// the same in Go and in JavaScript.
	Pattern string   `json:"pattern,omitempty"`
	Choices []Choice `json:"choices,omitempty"`
}

// Choice is one value of a KindChoice parameter.
type Choice struct {
	Value string `json:"value"`
	Label Text   `json:"label"`
}

// Problem says what is wrong with a parameter.
type Problem string

// Problems.
const (
	ProblemUnknown Problem = "unknown" // there is no such parameter
	ProblemMissing Problem = "missing" // it is required
	ProblemInvalid Problem = "invalid" // no choice, or not what Pattern asks for
)

// ParamError is a parameter that Check does not accept. It never contains
// the value.
type ParamError struct {
	Method string
	// Param is the name of the parameter, or "way" for the way itself.
	Param   string
	Problem Problem
}

func (e *ParamError) Error() string {
	return fmt.Sprintf("%s: parameter %s is %s", e.Method, e.Param, e.Problem)
}

// Way is the way called name; "" is the first one.
func (m *Method) Way(name string) (Way, bool) {
	i := slices.IndexFunc(m.Ways, func(w Way) bool { return name == "" || w.Name == name })
	if i < 0 {
		return Way{}, false
	}
	return m.Ways[i], true
}

// Check reports the first parameter that is wrong as a *ParamError. It also
// works on a Method that a program made for a way of writing of its own.
func (m *Method) Check(way string, params map[string]string) error {
	w, ok := m.Way(way)
	if !ok {
		return &ParamError{m.Name, "way", ProblemUnknown}
	}
	for _, name := range slices.Sorted(maps.Keys(params)) {
		if !slices.ContainsFunc(w.Params, func(p Param) bool { return p.Name == name }) {
			return &ParamError{m.Name, name, ProblemUnknown}
		}
	}
	for i := range w.Params {
		p := &w.Params[i]
		switch v := params[p.Name]; {
		case v == "" && !p.Optional:
			return &ParamError{m.Name, p.Name, ProblemMissing}
		case v != "" && !p.accepts(v):
			return &ParamError{m.Name, p.Name, ProblemInvalid}
		}
	}
	return nil
}

func (p *Param) accepts(v string) bool {
	if p.Kind == KindChoice {
		return slices.ContainsFunc(p.Choices, func(c Choice) bool { return c.Value == v })
	}
	return p.Pattern == "" || regexp.MustCompile(`^(?:`+p.Pattern+`)$`).MatchString(v)
}

// values are the parameters with their defaults.
func (w *Way) values(params map[string]string) map[string]string {
	out := make(map[string]string)
	for i := range w.Params {
		p := &w.Params[i]
		out[p.Name] = cmp.Or(params[p.Name], p.Default)
	}
	return out
}

// What several providers have. A copy is adapted where one differs.
var (
	apiToken = Param{
		Name: "api_token", Kind: KindText, Secret: true,
		Label: Text{"en": "API token", "zh-CN": "API 令牌"},
	}
	accessKeyID = Param{
		Name: "access_key_id", Kind: KindText,
		Label: Text{"en": "Access key ID"},
	}
	secretAccessKey = Param{
		Name: "secret_access_key", Kind: KindText, Secret: true,
		Label: Text{"en": "Secret access key"},
	}
)

// tokenWay and keyWay are the usual ways; the name is stored by users.
func tokenWay(url string, params []Param, rights ...right) []Way {
	return []Way{{Name: "token", Title: Text{"en": "API token", "zh-CN": "API 令牌"}, URL: url, Params: params, rights: rights}}
}

func keyWay(url string, params []Param, rights ...right) []Way {
	return []Way{{Name: "key", Title: Text{"en": "Access key", "zh-CN": "访问密钥"}, URL: url, Params: params, rights: rights}}
}
