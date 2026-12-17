package admincheck

import (
	"errors"
	"strings"
)

// DoasRule is one line of doas.conf (AGENT-LINUX-RUNTIME §11.1: "a doas
// rule with nopass for the member or one of its groups").
type DoasRule struct {
	Permit  bool
	Nopass  bool
	Persist bool
	// Ident is a user name, or ":group", or a number (a uid).
	Ident string
}

var errDoas = errors.New("a line of doas.conf does not parse")

// doasTokens splits a line into words, with quotes, "{" and "}" as words
// of their own.
func doasTokens(l string) ([]string, error) {
	var out []string
	var b strings.Builder
	have, quoted := false, false
	flush := func() {
		if have {
			out = append(out, b.String())
			b.Reset()
			have = false
		}
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case quoted:
			if c == '"' {
				quoted = false
			} else {
				b.WriteByte(c)
			}
		case c == '"':
			quoted, have = true, true
		case c == '#':
			flush()
			return out, nil
		case c == ' ' || c == '\t':
			flush()
		case c == '{' || c == '}':
			flush()
			out = append(out, string(c))
		case c == '\\' && i+1 < len(l):
			i++
			b.WriteByte(l[i])
			have = true
		default:
			b.WriteByte(c)
			have = true
		}
	}
	if quoted {
		return nil, errDoas
	}
	flush()
	return out, nil
}

// ParseDoas reads doas.conf. Anything it does not know is an error (the
// file is then "could not check").
func ParseDoas(text string) ([]DoasRule, error) {
	text = strings.ReplaceAll(text, "\\\n", " ")
	var rules []DoasRule
	for _, line := range strings.Split(text, "\n") {
		t, err := doasTokens(line)
		if err != nil {
			return nil, err
		}
		if len(t) == 0 {
			continue
		}
		r := DoasRule{}
		switch t[0] {
		case "permit":
			r.Permit = true
		case "deny":
		default:
			return nil, errDoas
		}
		i := 1
	opts:
		for i < len(t) {
			switch t[i] {
			case "nopass":
				r.Nopass = true
			case "persist":
				r.Persist = true
			case "nolog", "keepenv":
			case "setenv":
				i++
				if i >= len(t) || t[i] != "{" {
					return nil, errDoas
				}
				for i < len(t) && t[i] != "}" {
					i++
				}
				if i >= len(t) {
					return nil, errDoas
				}
			default:
				break opts
			}
			i++
		}
		if i >= len(t) || t[i] == "as" || t[i] == "cmd" || t[i] == "{" || t[i] == "}" {
			return nil, errDoas
		}
		r.Ident = t[i]
		i++
		if i < len(t) && t[i] == "as" {
			if i+1 >= len(t) {
				return nil, errDoas
			}
			i += 2
		}
		if i < len(t) && t[i] == "cmd" {
			if i+1 >= len(t) {
				return nil, errDoas
			}
			i += 2
			if i < len(t) && t[i] == "args" {
				i++
				for i < len(t) {
					i++
				}
			}
		}
		if i != len(t) {
			return nil, errDoas
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// AppliesTo says whether the rule's identity is the subject: its name, a
// number that is its uid, or ":group" for one of its groups (by name or
// by number).
func (r DoasRule) AppliesTo(s Subject) bool {
	id := r.Ident
	if g, ok := strings.CutPrefix(id, ":"); ok {
		if n, ok := u32(g); ok {
			return s.InGID(n)
		}
		for _, n := range s.Groups {
			if n == g {
				return true
			}
		}
		return false
	}
	if n, ok := u32(id); ok {
		return n == s.User.UID
	}
	return id == s.User.Name
}
