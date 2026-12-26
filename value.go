package dnsprov

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// canonZone is a zone as the providers name it: A-labels, no final dot.
func canonZone(zone string) string { return ascii(strings.TrimSuffix(zone, ".")) }

// canonName is a record's name relative to a canonical zone, "@" for the
// zone itself.
func canonName(name, zone string) string {
	abs := strings.HasSuffix(name, ".")
	name = ascii(strings.TrimSuffix(name, "."))
	if name == "" || name == "@" || abs && name == zone {
		return "@"
	}
	if abs {
		return strings.TrimSuffix(name, "."+zone)
	}
	return name
}

// ascii converts what some providers list in Unicode. Programs give names in
// ASCII.
func ascii(name string) string {
	name = strings.ToLower(name)
	if isASCII(name) {
		return name
	}
	labels := strings.Split(name, ".")
	for i, l := range labels {
		if !isASCII(l) {
			labels[i] = "xn--" + punycode([]rune(l))
		}
	}
	return strings.Join(labels, ".")
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= utf8.RuneSelf })
}

// punycode encodes one label as in RFC 3492, section 6.3.
func punycode(label []rune) string {
	const base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
	var out []byte
	for _, r := range label {
		if r < utf8.RuneSelf {
			out = utf8.AppendRune(out, r)
		}
	}
	basic := len(out)
	if basic > 0 {
		out = append(out, '-')
	}
	var n rune = utf8.RuneSelf
	delta, bias := 0, 72
	for done := basic; done < len(label); {
		next := utf8.MaxRune
		for _, r := range label {
			if r >= n {
				next = min(next, r)
			}
		}
		delta += int(next-n) * (done + 1)
		n = next
		for _, r := range label {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, punyDigit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, punyDigit(q))
			if done == basic {
				delta /= damp
			} else {
				delta /= 2
			}
			done++
			delta += delta / done
			k := 0
			for ; delta > (base-tmin)*tmax/2; k += base {
				delta /= base - tmin
			}
			bias = k + (base-tmin+1)*delta/(delta+skew)
			delta = 0
		}
		delta++
		n++
	}
	return string(out)
}

func punyDigit(d int) byte { return "abcdefghijklmnopqrstuvwxyz0123456789"[d] }

// absName is the full name of a canonical relative one, without final dot.
func absName(name, zone string) string {
	if name == "@" {
		return zone
	}
	return name + "." + zone
}

// canonData is a value in the one form in which values are compared and
// returned: absolute hosts with a final dot, addresses and numbers in their
// shortest form. A TXT value is its text.
func canonData(typ, data string) string {
	f := strings.Fields(data)
	switch typ {
	case "A", "AAAA":
		if a, err := netip.ParseAddr(data); err == nil {
			return a.Unmap().String()
		}
	case "CNAME", "NS":
		return canonHost(data)
	case "MX":
		if len(f) == 2 {
			return number(f[0]) + " " + canonHost(f[1])
		}
	case "SRV":
		if len(f) == 4 {
			return number(f[0]) + " " + number(f[1]) + " " + number(f[2]) + " " + canonHost(f[3])
		}
	case "CAA":
		if flags, tag, value, ok := splitCAA(data); ok {
			return fmt.Sprintf("%d %s %s", flags, tag, quote(value))
		}
	case "HTTPS", "SVCB":
		if prio, target, params, ok := splitBinding(data); ok {
			return strings.TrimSuffix(prio+" "+target+" "+params, " ")
		}
	}
	return data
}

func canonHost(h string) string {
	if h == "" {
		return "" // any host, in DeleteRecords
	}
	return ascii(strings.TrimSuffix(h, ".")) + "."
}

func number(s string) string {
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return s
}

func splitCAA(data string) (flags uint8, tag, value string, ok bool) {
	f, rest, _ := strings.Cut(strings.TrimSpace(data), " ")
	tag, value, ok = strings.Cut(strings.TrimSpace(rest), " ")
	n, err := strconv.ParseUint(f, 10, 8)
	if !ok || err != nil {
		return 0, "", "", false
	}
	return uint8(n), strings.ToLower(tag), unquote(strings.TrimSpace(value)), true
}

// splitBinding takes apart the value of an HTTPS or SVCB record; params are
// sorted by key.
func splitBinding(data string) (prio, target, params string, ok bool) {
	prio, rest, _ := strings.Cut(strings.TrimSpace(data), " ")
	target, params, _ = strings.Cut(strings.TrimSpace(rest), " ")
	if target == "" {
		return "", "", "", false
	}
	params, ok = canonParams(params)
	return number(prio), canonHost(target), params, ok
}

// canonParams sorts service parameters by key and quotes every value. The
// escapes in a value stay as they are.
func canonParams(s string) (string, bool) {
	var out []string
	var word strings.Builder
	quoted := false
	end := func() bool {
		if word.Len() == 0 {
			return true
		}
		key, value, _ := strings.Cut(word.String(), "=")
		word.Reset()
		if value != "" {
			value = `="` + value + `"`
		}
		out = append(out, strings.ToLower(key)+value)
		return key != ""
	}
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			word.WriteString(s[i : i+2])
			i++
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ' ' || c == '\t'):
			if !end() {
				return "", false
			}
		default:
			word.WriteByte(c)
		}
	}
	ok := end() && !quoted
	slices.Sort(out)
	return strings.Join(out, " "), ok
}

// validData tells whether a canonical value has the parts its type needs.
func validData(typ, data string) bool {
	f := strings.Fields(data)
	var numbers int
	switch typ {
	case "A", "AAAA":
		a, err := netip.ParseAddr(data)
		return err == nil && a.Is4() == (typ == "A")
	case "MX":
		numbers = 1
	case "SRV":
		numbers = 3
	case "CAA":
		_, _, _, ok := splitCAA(data)
		return ok
	case "HTTPS", "SVCB":
		prio, _, _, ok := splitBinding(data)
		_, err := strconv.ParseUint(prio, 10, 16)
		return ok && err == nil
	default:
		return data != ""
	}
	n, _ := numbersHost(data)
	return len(f) == numbers+1 && len(n) == numbers
}

// numbersHost takes apart the value of an MX or SRV record.
func numbersHost(data string) (n []uint16, host string) {
	for f := range strings.FieldsSeq(data) {
		if v, err := strconv.ParseUint(f, 10, 16); err == nil {
			n = append(n, uint16(v))
		}
		host = f
	}
	return n, host
}

// hostIn is the full name of a host that a provider writes relative to the
// zone when it has "@", and else without the final dot.
func hostIn(host, zone string) string {
	if host == "@" {
		return zone + "."
	}
	return canonHost(host)
}

func joinCAA(flags uint8, tag, value string) string {
	return strconv.Itoa(int(flags)) + " " + tag + " " + quote(value)
}

// inZone completes the host at the end of a value of a provider that writes
// hosts of the zone relative to it.
func inZone(data, zone string) string {
	switch {
	case strings.HasSuffix(data, "."):
		return data
	case strings.HasSuffix(data, "@"):
		return strings.TrimSuffix(data, "@") + zone + "."
	}
	return data + "." + zone + "."
}

// pieces cuts a text into character strings of at most 255 bytes. No
// character is cut in two: the result travels in JSON.
func pieces(text string) []string {
	out := make([]string, 0, len(text)/255+1)
	start := 0
	for i, r := range text {
		if i+utf8.RuneLen(r)-start > 255 {
			out = append(out, text[start:i])
			start = i
		}
	}
	return append(out, text[start:])
}

// quote writes text as character strings of a zone file.
func quote(text string) string {
	parts := pieces(text)
	out := make([]string, 0, len(parts))
	escape := strings.NewReplacer(`"`, `\"`, `\`, `\\`)
	for _, p := range parts {
		out = append(out, `"`+escape.Replace(p)+`"`)
	}
	return strings.Join(out, " ")
}

// unquote is the text of character strings; a value that does not begin with
// a quote is its own text.
func unquote(s string) string { return unquoteBase(s, 10) }

// unquoteBase reads escapes of three digits in base.
func unquoteBase(s string, base int) string {
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var b strings.Builder
	in := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '"':
			in = !in
		case !in: // between two strings
		case s[i] == '\\' && i+3 < len(s) && digits(s[i+1:i+4], base):
			n, _ := strconv.ParseUint(s[i+1:i+4], base, 8)
			b.WriteByte(byte(n))
			i += 3
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func digits(s string, base int) bool {
	_, err := strconv.ParseUint(s, base, 8)
	return err == nil && !strings.ContainsAny(s, "+_")
}
