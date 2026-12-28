package dnsprov

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// everyText fails for a text that English or Chinese speakers cannot read.
func everyText(t *testing.T, what string, text Text) {
	t.Helper()
	for _, lang := range []string{"en", "zh-CN"} {
		if strings.TrimSpace(text[lang]) == "" {
			t.Errorf("%s has no text in %s", what, lang)
		}
	}
}

// Every provider has a fake, so that the other tests run over it, and a
// description from which a form can be made.
func TestDescriptions(t *testing.T) {
	t.Parallel()
	name := regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	var titles []string
	seen := map[string]bool{}
	for _, m := range Methods() {
		t.Run(m.Name, func(t *testing.T) {
			if !slices.ContainsFunc(fakes, func(f *fake) bool { return f.method == m.Name }) {
				t.Error("no fake")
			}
			if seen[m.Name] || !name.MatchString(m.Name) || m.Title["en"] == "" {
				t.Errorf("name %q, title %v", m.Name, m.Title)
			}
			seen[m.Name] = true
			titles = append(titles, strings.ToLower(m.Title["en"]))
			can := &m.Can
			if len(can.Types) == 0 || slices.ContainsFunc(can.Types, func(typ string) bool { return !slices.Contains(allTypes, typ) }) {
				t.Errorf("types %v", can.Types)
			}
			if can.MinTTL < 1 || can.MaxTTL < can.MinTTL || can.List != Yes || can.Read != Yes || can.Write != Yes {
				t.Errorf("abilities %+v", can)
			}
			if len(m.Ways) == 0 {
				t.Error("no way to sign in")
			}
			ways := map[string]bool{}
			for i := range m.Ways {
				w := &m.Ways[i]
				if ways[w.Name] || !name.MatchString(w.Name) || w.Title["en"] == "" || !strings.HasPrefix(w.URL, "https://") {
					t.Errorf("way %q, title %v, page %q", w.Name, w.Title, w.URL)
				}
				ways[w.Name] = true
				for _, a := range []act{actList, actRead, actWrite} {
					if len(w.rightsFor(a)) == 0 {
						t.Errorf("way %s: no right to %s", w.Name, a)
					}
				}
				params := map[string]bool{"way": true} // the word of ParamError
				for j := range w.Params {
					p := &w.Params[j]
					if params[p.Name] || !name.MatchString(p.Name) {
						t.Errorf("parameter %q", p.Name)
					}
					params[p.Name] = true
					describedParam(t, p)
				}
			}
			var back Method
			b, err := json.Marshal(m)
			if err == nil {
				err = json.Unmarshal(b, &back)
			}
			back.open, m.open, m.ttls, m.plans = nil, nil, nil, 0
			m.Ways = slices.Clone(m.Ways)
			for i := range m.Ways {
				m.Ways[i].rights = nil // told when one is missing
			}
			if err != nil || !reflect.DeepEqual(back, m) {
				t.Errorf("not the same after JSON: %v\n%s", err, b)
			}
		})
	}
	if !slices.IsSorted(titles) {
		t.Error(titles)
	}
}

func describedParam(t *testing.T, p *Param) {
	t.Helper()
	// A label may be a name that is the same everywhere.
	if p.Label["en"] == "" {
		t.Errorf("%s has no label", p.Name)
	}
	if p.Hint != nil {
		everyText(t, p.Name+": hint", p.Hint)
	}
	if !slices.Contains([]ParamKind{KindText, KindLines, KindChoice}, p.Kind) || (p.Kind == KindChoice) != (len(p.Choices) > 0) {
		t.Errorf("%s: kind %q with choices %v", p.Name, p.Kind, p.Choices)
	}
	for _, c := range p.Choices {
		if c.Value == "" || c.Label["en"] == "" {
			t.Errorf("%s: choice %+v", p.Name, c)
		}
	}
	for _, v := range []string{p.Default} {
		if v != "" && !p.accepts(v) {
			t.Errorf("%s does not accept its own %q", p.Name, v)
		}
	}
	if p.Secret && p.Default != "" {
		t.Errorf("%s: a secret with a default", p.Name)
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	m := Method{Name: "invented", Ways: []Way{
		{Name: "token", Params: []Param{{Name: "token", Kind: KindText, Secret: true}}},
		{Name: "key", Params: []Param{
			{Name: "id", Kind: KindText, Pattern: "[0-9]+|root"},
			{Name: "place", Kind: KindChoice, Optional: true, Default: "eu", Choices: []Choice{{Value: "eu"}, {Value: "us"}}},
			{Name: "file", Kind: KindLines, Secret: true, Optional: true},
		}},
	}}
	for _, tc := range []struct {
		params map[string]string
		way    string
		param  string
		is     Problem
	}{
		{map[string]string{"token": sentinel}, "", "", ""},
		{map[string]string{"token": sentinel}, "token", "", ""},
		{map[string]string{"token": sentinel}, "password", "way", ProblemUnknown},
		{nil, "token", "token", ProblemMissing},
		{map[string]string{"token": sentinel, "id": sentinel}, "token", "id", ProblemUnknown},
		{map[string]string{"id": "12"}, "key", "", ""},
		{map[string]string{"id": "root", "place": "us"}, "key", "", ""},
		{map[string]string{"id": "12", "place": sentinel}, "key", "place", ProblemInvalid},
		{map[string]string{"id": "12" + sentinel}, "key", "id", ProblemInvalid},
	} {
		err := m.Check(tc.way, tc.params)
		noSentinel(t, "check", err)
		e, bad := errors.AsType[*ParamError](err)
		if bad != (tc.is != "") || bad && (e.Param != tc.param || e.Problem != tc.is) {
			t.Errorf("%s %v: %v", tc.way, tc.params, err)
		}
	}
	if v := m.Ways[1].values(map[string]string{"id": "1"}); v["place"] != "eu" || v["id"] != "1" {
		t.Error(v)
	}
	if _, err := m.Open(Config{}); err == nil {
		t.Error("opened without its parameters")
	}
}

func TestIndependentDescriptions(t *testing.T) {
	m := Methods()[0]
	other, ok := Find(m.Name)
	if !ok {
		t.Fatal("method missing")
	}
	m.Title["en"] = ""
	m.Ways[0].Params[0].Label["en"] = ""
	m.Can.Types[0] = ""
	if other.Title["en"] == "" || other.Ways[0].Params[0].Label["en"] == "" || other.Can.Types[0] == "" {
		t.Fatal("editing a description changed a separate lookup")
	}
}
