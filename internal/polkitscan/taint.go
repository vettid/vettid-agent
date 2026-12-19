package polkitscan

// The parameter-free scan (the extended mode). A rule can reach the groups
// its caller holds only through its second parameter, the subject: its
// isInGroup, isInNetGroup and groups. A file whose every rule function
// lets that parameter go nowhere but to a few plain properties has no way
// to depend on groups, whatever else it does (variables, helper functions,
// loops, regular-expression-free string work, polkit.spawn). It is None
// for this scan, and for this scan alone: the strict whitelist stays what
// the lead's rules ask.
//
// The file passes when, over its tokens:
//
//   - every "polkit" is followed by "." and addRule, addAdminRule, log,
//     spawn or Result, and every addRule and addAdminRule is "polkit" "."
//     name "(" "function" "(" names ")": the only function polkit calls
//     is a literal one, and its second parameter's name (P) is known;
//   - every use of a name in P, anywhere in the file (a rule's parameter
//     list, another function's, a variable), outside a property position
//     (after "."), is followed by "." and one of user, local, active,
//     system_unit, no_new_privileges (not pid, not groups, not a call);
//   - there is no isInGroup or isInNetGroup, and none of eval, Function,
//     arguments (not even as a property: a function's "arguments" would
//     hand over the parameters), constructor, __proto__, prototype, with,
//     import, export, class, globalThis, window, self, Reflect, Proxy.
//
// A computed access to the parameter (subject["isInGroup"]) is a use of it
// not followed by ".", so it fails the second point.
//
// Trust it rests on: the file is root's, so the scan guards against an
// accidental grant on absence, not against a rule written to hide one from
// a reader of its tokens; and polkit.spawn gets no more than the subject's
// plain properties, so what it runs has no handle on the caller's
// process.

var taintBanned = map[string]bool{
	"eval": true, "Function": true, "arguments": true, "constructor": true,
	"__proto__": true, "prototype": true, "with": true, "import": true,
	"export": true, "class": true, "globalThis": true, "window": true,
	"self": true, "Reflect": true, "Proxy": true,
	"isInGroup": true, "isInNetGroup": true,
}

var taintSafeProps = map[string]bool{
	"user": true, "local": true, "active": true, "system_unit": true, "no_new_privileges": true,
}

// beforeArray are the words after which a "/" starts a regular expression,
// not a division.
var beforeArray = map[string]bool{
	"return": true, "typeof": true, "in": true, "instanceof": true, "new": true,
	"delete": true, "void": true, "case": true, "throw": true, "else": true, "do": true,
}

func paramFree(toks []token) (Reason, bool) {
	isP := map[string]bool{}
	skip := map[int]bool{} // the parameter lists of the registered functions
	at := func(i int, kind tokKind, s string) bool {
		return i >= 0 && i < len(toks) && toks[i].kind == kind && toks[i].s == s
	}
	for i, t := range toks {
		if t.kind != tIdent {
			continue
		}
		switch t.s {
		case "polkit":
			if !at(i+1, tPunct, ".") || i+2 >= len(toks) || toks[i+2].kind != tIdent {
				return "", false
			}
			switch toks[i+2].s {
			case "log", "spawn", "Result":
			case "addRule", "addAdminRule":
				j := i + 3
				if !at(j, tPunct, "(") || !at(j+1, tIdent, "function") || !at(j+2, tPunct, "(") {
					return "", false
				}
				j += 3
				var params []string
				k := j
				for ; ; k++ {
					if k >= len(toks) {
						return "", false
					}
					if at(k, tPunct, ")") {
						break
					}
					if (k-j)%2 == 0 && toks[k].kind == tIdent {
						params = append(params, toks[k].s)
						skip[k] = true
					} else if (k-j)%2 != 1 || !at(k, tPunct, ",") {
						return "", false
					}
				}
				if len(params) > 1 {
					isP[params[1]] = true
				}
			default:
				return "", false
			}
		case "addRule", "addAdminRule":
			if !at(i-1, tPunct, ".") || !at(i-2, tIdent, "polkit") {
				return "", false
			}
		}
		if taintBanned[t.s] {
			return "", false
		}
	}
	for i, t := range toks {
		switch {
		case t.kind == tIdent && isP[t.s] && !skip[i] && !at(i-1, tPunct, "."):
			if !at(i+1, tPunct, ".") || i+2 >= len(toks) || toks[i+2].kind != tIdent || !taintSafeProps[toks[i+2].s] {
				return "", false
			}
		}
	}
	return ReasonNoParams, true
}
