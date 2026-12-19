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
//     (after a single "."; "..." is a spread), is followed by "." and one of
//     user, local, active, system_unit, no_new_privileges (not pid, not
//     groups), and then by nothing that assigns to it, calls it, indexes
//     it or updates it (=, (, [, +=, ++ and the like);
//   - "polkit.log", "polkit.spawn" and "polkit.Result" are never assigned
//     to (no state is kept on polkit);
//   - there is no isInGroup or isInNetGroup, and none of eval, Function,
//     arguments (not even as a property: a function's "arguments" would
//     hand over the parameters), constructor, __proto__, prototype, with,
//     import, export, class, globalThis, window, self, Reflect, Proxy.
//
// A computed access to the parameter (subject["isInGroup"]) is a use of it
// not followed by ".", so it fails the second point.
//
// Other files. A rule in one file could read what another stored (on polkit,
// on the global object, in a top-level variable or function). The scan
// answers for the whole set as the AND of its files, and each file is judged
// by these rules: the subject, or a function that can reach it, can be
// stored only by a file that names P beyond the plain properties (or uses
// arguments, this, globalThis, eval: banned), and that file is not None. So
// what a reading file finds there can't depend on held groups, and a reading
// file that is itself None alone makes no difference to the answer: the
// storing file makes the whole set Undecided.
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
	"self": true, "Reflect": true, "Proxy": true, "this": true,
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
				if at(i+3, tPunct, "=") { // polkit.log = ...: state kept on polkit
					return "", false
				}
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
		if t.kind != tIdent || !isP[t.s] || skip[i] {
			continue
		}
		if at(i-1, tPunct, ".") && !at(i-2, tPunct, ".") {
			continue // a property that has this name, not the parameter ("..." is a spread)
		}
		if at(i-1, tPunct, "+") && at(i-2, tPunct, "+") || at(i-1, tPunct, "-") && at(i-2, tPunct, "-") {
			return "", false // ++subject.user
		}
		if !at(i+1, tPunct, ".") || i+2 >= len(toks) || toks[i+2].kind != tIdent || !taintSafeProps[toks[i+2].s] {
			return "", false
		}
		// what follows subject.user: no assignment, call, index or update
		n := i + 3
		if n < len(toks) && toks[n].kind == tPunct {
			switch c := toks[n].s; {
			case c == "=" || c == "(" || c == "[":
				return "", false
			case len(c) == 1 && containsByte("+-*%&|^<>", c[0]) && (at(n+1, tPunct, "=") || at(n+1, tPunct, c)):
				return "", false // +=, ++, <<= and the like
			}
		}
	}
	return ReasonNoParams, true
}
