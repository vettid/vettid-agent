package polkitscan

import "strings"

// The strict whitelist. A file is None only if it is, token for token,
// zero or more of these, nothing else (comments and white space aside):
//
//	file       = { ";" | rule }
//	rule       = "polkit" "." "addRule" "(" "function" "(" A "," S ")" "{" { stmt } "}" ")" end
//	           | "polkit" "." "addAdminRule" "(" "function" "(" A "," S ")" "{" { admin } "}" ")" end
//	end        = ";" | (a line break, or the end of the file)
//	stmt       = ";" | "{" { stmt } "}" | if | return
//	if         = "if" "(" cond ")" stmt [ "else" stmt ]
//	return     = "return" [ "polkit" "." "Result" "." RESULT ] ";"
//	admin      = ";" | "{" { admin } "}" | "if" "(" cond ")" admin [ "else" admin ]
//	           | "return" [ "null" | "[" [ STR { "," STR } [ "," ] ] "]" ] ";"
//	cond       = and { "||" and }
//	and        = unary { "&&" unary }
//	unary      = "!" unary | "(" cond ")" | atom
//	atom       = A "." "id" CMP STR
//	           | A "." "id" "." "indexOf" "(" STR ")" ( "==" | "===" ) "0"
//	           | S "." ( "user" | "system_unit" ) [ CMP STR ]
//	           | S "." ( "local" | "active" | "no_new_privileges" ) [ CMP ( "true" | "false" ) ]
//	           | S "." ( "isInGroup" | "isInNetGroup" ) "(" STR ")"
//	CMP        = "==" | "===" | "!=" | "!=="
//	RESULT     = YES | NO | AUTH_SELF | AUTH_SELF_KEEP | AUTH_ADMIN | AUTH_ADMIN_KEEP | NOT_HANDLED
//
// A and S are any two distinct names (the two parameters), neither
// "polkit" and neither a reserved word of JavaScript (the list is `reserved`: "if",
// "return", "this", "null", "eval", "arguments" and the rest), which a rule
// function can't take as a parameter. A trailing comma in the list of an
// admin rule is valid JavaScript and is accepted (chosen; not in the spec: a
// refusal would be as sound); an empty element or a second comma is not.
// A second registration on the line of the first, with no ";" between, is
// a syntax error in JavaScript (no automatic semicolon insertion without a
// line break), so it is refused. STR is a string literal with no backslash. Every simple
// statement ends in ";" (no automatic semicolon insertion), and a line
// break after "return" is refused (JavaScript would return nothing).
// Whatever isn't in this grammar is Undecided: a variable, a loop, a
// switch, a helper function, a call that is not listed, a computed
// property, a regular expression, a template literal, eval, an escape.
//
// What the scan then decides, for each rule function, from where its
// group predicates stand:
//
//   - a group predicate is un-negated if an even number of "!" (and of
//     "else"s of a group condition) lie between it and the statement; the
//     "else" branch of a condition whose group predicates are all un-negated
//     runs on the predicates' absence. The "else" of a condition with a
//     negated predicate (`if (!g) A else B`) runs on the presence of g, or
//     in a mix of predicates on neither a sure absence nor a sure presence:
//     a YES there is not claimed as an absence grant, and the rule is
//     Undecided because of the negated predicate (a YES in it is a presence
//     grant at worst, so claiming Found would overstate it, and None would
//     be unsound for the negated predicate's other branch);
//   - the rule is None-safe when every return that depends on a group is
//     YES, and no group predicate is negated: with fewer groups, the
//     conditions can only turn false, so a YES can only be lost; a rule
//     function that returns nothing for the lost case falls through to
//     later rules, which can't give more than YES;
//   - YES under a negated group condition (or in the "else" of a condition
//     of un-negated group predicates only) is Found, as is a non-YES return under a group
//     condition that a YES return follows in the same function (the
//     early-return form);
//   - any other negated group predicate, or non-YES return under a
//     group condition, is Undecided.
//
// That a rule with no group predicate passes whatever comes before it
// follows: a group-conditioned non-YES return anywhere makes the whole
// answer not None, so no earlier rule can be hiding it.

var results = map[string]bool{ // name -> is YES
	"YES": true, "NO": false, "AUTH_SELF": false, "AUTH_SELF_KEEP": false,
	"AUTH_ADMIN": false, "AUTH_ADMIN_KEEP": false, "NOT_HANDLED": false,
}

// reserved are the words a rule function can't take as a parameter name.
var reserved = map[string]bool{}

func init() {
	for _, w := range []string{"if", "return", "function", "var", "this", "null", "true", "false", "new", "typeof", "delete", "in", "instanceof", "void", "with", "class", "const", "let", "yield", "await", "enum", "export", "import", "super", "extends", "static", "implements", "interface", "package", "private", "protected", "public", "arguments", "eval",
		"break", "case", "catch", "continue", "debugger", "default", "do", "else", "finally", "for", "switch", "throw", "try", "while"} {
		reserved[w] = true
	}
}

type ctx struct{ grp, neg bool }

type parser struct {
	toks   []token
	i      int
	depth  int
	a, s   string
	admin  bool
	glued  bool // a rule is followed on its line by a token, with no ";"
	bang   int  // "!" operators the atom at hand stands under
	su     bool // the condition at hand holds an acceptable subject.system_unit test
	nonYes int  // returns that are not polkit.Result.YES so far (the reach parse)
	reach  bool // the parse for "reaching the process": a group predicate in an admin rule doesn't stop it

	// per rule function
	sawNeg, foundNeg, negGuard, guard, yesAfter bool
	// per condition
	pos, neg bool
}

func (p *parser) peek() token {
	if p.i < len(p.toks) {
		return p.toks[p.i]
	}
	return token{}
}

func (p *parser) peekAt(n int) token {
	if p.i+n < len(p.toks) {
		return p.toks[p.i+n]
	}
	return token{}
}

func (p *parser) next() token {
	t := p.peek()
	if p.i < len(p.toks) {
		p.i++
	}
	return t
}

func (p *parser) is(kind tokKind, s string) bool {
	t := p.peek()
	return t.kind == kind && t.s == s
}

func (p *parser) punct(s string) bool { return p.is(tPunct, s) }
func (p *parser) word(s string) bool  { return p.is(tIdent, s) }

func (p *parser) eat(kind tokKind, s string) {
	if !p.is(kind, s) {
		p.unexpected()
	}
	p.i++
}

func (p *parser) ident() string {
	t := p.peek()
	if t.kind != tIdent {
		p.unexpected()
	}
	p.i++
	return t.s
}

func (p *parser) enter() {
	if p.depth++; p.depth > maxDepth {
		fail(ReasonDeep)
	}
}
func (p *parser) leave() { p.depth-- }

// unexpected gives up on the token at hand, with the code that says best
// what it was.
func (p *parser) unexpected() {
	t := p.peek()
	switch t.kind {
	case tIdent:
		switch t.s {
		case "var", "let", "const":
			fail(ReasonAlias)
		case "for", "while", "do":
			fail(ReasonLoop)
		case "function", "class", "new":
			fail(ReasonHelper)
		case "eval", "Function", "with":
			fail(ReasonEval)
		}
		if t.s == p.s || t.s == p.a {
			if p.peekAt(1).kind == tPunct && p.peekAt(1).s == "[" {
				fail(ReasonComputed)
			}
			fail(ReasonAlias)
		}
		if p.peekAt(1).kind == tPunct && p.peekAt(1).s == "(" {
			fail(ReasonUnknownCall)
		}
	case tPunct:
		if t.s == "[" {
			fail(ReasonComputed)
		}
		if t.s == "=" {
			fail(ReasonAlias)
		}
	case tStr:
		if t.esc {
			fail(ReasonEscape)
		}
	}
	fail(ReasonParse)
}

func (p *parser) str() string {
	t := p.peek()
	if t.kind != tStr {
		if t.kind == tIdent || t.kind == tNum {
			fail(ReasonGroupName)
		}
		p.unexpected()
	}
	if t.esc {
		fail(ReasonEscape)
	}
	p.i++
	return t.s
}

func isCmp(t token) bool {
	return t.kind == tPunct && (t.s == "==" || t.s == "===" || t.s == "!=" || t.s == "!==")
}

// strictScan parses a whole file. Its Found is the first rule's that holds
// one; a failure in a later rule leaves what was found.
func strictScan(toks []token) (v Verdict, r Reason) {
	v, r, _ = strictParse(toks, false)
	return v, r
}

// strictReach parses a whole file with the same grammar and says whether it
// parses to its end: the reason and the line of the first failure, or "" and
// 0. The group findings are no failure here (AGENT-LINUX-RUNTIME §11.4,
// "Rules that reach the process"): the parse goes on past each of them, and
// no earlier finding hides a later failure.
func strictReach(toks []token) (Reason, int) {
	_, _, f := strictParse(toks, true)
	return f.r, f.line
}

// strictParse is the one parse of the grammar. It returns the group verdict
// (as strictScan gives it) and the first failure, if any. With reach set, a
// group predicate in an admin rule is recorded as a group finding of that
// rule's verdict, as always, but doesn't end the parse; the group verdict
// of a reach parse is not used.
func strictParse(toks []token, reach bool) (v Verdict, r Reason, first failure) {
	p := &parser{toks: toks, reach: reach}
	v, r = None, ReasonClear
	defer func() {
		if e := recover(); e != nil {
			f, ok := e.(failure)
			if !ok {
				panic(e)
			}
			if f.line == 0 {
				switch {
				case p.i < len(p.toks):
					f.line = p.toks[p.i].line
				case len(p.toks) > 0:
					f.line = p.toks[len(p.toks)-1].line
				default:
					f.line = 1
				}
			}
			first = f
			if v != Found {
				v, r = Undecided, f.r
			}
		}
	}()
	for p.i < len(p.toks) {
		if p.punct(";") {
			p.i++
			continue
		}
		rv, rr := p.rule()
		if rv == Found && v != Found || rv == Undecided && v == None {
			v, r = rv, rr
		}
		if p.glued { // what the rule found stays, as for a later failure
			fail(ReasonParse)
		}
	}
	return v, r, first
}

func (p *parser) rule() (Verdict, Reason) {
	p.eat(tIdent, "polkit")
	p.eat(tPunct, ".")
	switch {
	case p.word("addRule"):
		p.admin = false
	case p.word("addAdminRule"):
		p.admin = true
	default:
		p.unexpected()
	}
	p.i++
	p.eat(tPunct, "(")
	if !p.word("function") {
		fail(ReasonHelper) // a rule that is not a literal function
	}
	p.i++
	p.eat(tPunct, "(")
	p.a = p.ident()
	p.eat(tPunct, ",")
	p.s = p.ident()
	p.eat(tPunct, ")")
	if p.a == p.s || p.a == "polkit" || p.s == "polkit" {
		fail(ReasonAlias)
	}
	if reserved[p.a] || reserved[p.s] {
		fail(ReasonParse) // a syntax error for the engine, or a name the rule can't mean
	}
	p.eat(tPunct, "{")
	p.sawNeg, p.foundNeg, p.negGuard, p.guard, p.yesAfter = false, false, false, false, false
	p.enter()
	for !p.punct("}") {
		if p.i >= len(p.toks) {
			fail(ReasonParse)
		}
		p.stmt(ctx{})
	}
	p.leave()
	p.i++
	p.eat(tPunct, ")")
	if p.punct(";") {
		p.i++
	} else if p.i < len(p.toks) && !p.peek().nl {
		p.glued = true // two registrations on a line, with no ";": a syntax error
	}
	switch {
	case p.foundNeg:
		return Found, ReasonAbsence
	case p.guard && p.yesAfter:
		return Found, ReasonEarlyReturn
	case p.sawNeg || p.negGuard:
		return Undecided, ReasonNegGroup
	case p.guard:
		return Undecided, ReasonNonYesGroup
	}
	return None, ReasonClear
}

func (p *parser) stmt(c ctx) {
	p.enter()
	defer p.leave()
	switch {
	case p.punct(";"):
		p.i++
	case p.punct("{"):
		p.i++
		for !p.punct("}") {
			if p.i >= len(p.toks) {
				fail(ReasonParse)
			}
			p.stmt(c)
		}
		p.i++
	case p.word("if"):
		ifTok := p.i
		p.i++
		p.eat(tPunct, "(")
		outerSU := p.su
		p.su = false
		pos, neg := p.cond()
		su := p.su
		p.su = outerSU
		p.eat(tPunct, ")")
		nonYes := p.nonYes
		in, out := c, c
		if pos || neg {
			if p.admin && !p.reach {
				fail(ReasonAdminGroup)
			}
			in.grp = true
			out.grp = true
			if neg {
				in.neg = true
				p.sawNeg = true
			} else {
				out.neg = true // the else runs on the group's absence
			}
		}
		p.stmt(in)
		if su && p.nonYes != nonYes { // a missing field could then take away a refusal
			p.i = ifTok // the finding is on the if
			fail(ReasonSystemUnit)
		}
		if p.word("else") {
			if su {
				fail(ReasonSystemUnit)
			}
			p.i++
			p.stmt(out)
		}
	case p.word("return"):
		p.i++
		if p.peek().nl {
			fail(ReasonReturnLine)
		}
		p.ret(c)
		p.eat(tPunct, ";")
	default:
		p.unexpected()
	}
}

func (p *parser) ret(c ctx) {
	if p.admin {
		p.nonYes++ // an administrator rule returns no polkit.Result.YES
		switch {
		case p.punct(";"):
		case p.word("null"):
			p.i++
		case p.punct("["):
			p.i++
			for !p.punct("]") {
				p.str()
				if p.punct(",") {
					p.i++
				} else if !p.punct("]") {
					p.unexpected()
				}
			}
			p.i++
		default:
			p.unexpected()
		}
		return
	}
	yes := false
	defer func() {
		if !yes {
			p.nonYes++
		}
	}()
	if !p.punct(";") {
		p.eat(tIdent, "polkit")
		p.eat(tPunct, ".")
		p.eat(tIdent, "Result")
		p.eat(tPunct, ".")
		name := p.ident()
		y, ok := results[name]
		if !ok {
			p.i-- // the finding is on the refused token, not on what follows it
			fail(ReasonParse)
		}
		yes = y
	}
	switch {
	case yes:
		if c.grp && c.neg {
			p.foundNeg = true
		}
		if p.guard && !c.grp {
			p.yesAfter = true // a YES that no group stands in front of
		}
	case c.grp && c.neg:
		p.negGuard = true
	case c.grp:
		p.guard = true
	}
}

// cond parses a condition and says whether it holds a group predicate that
// is un-negated, and one that is negated.
func (p *parser) cond() (pos, neg bool) {
	save := [2]bool{p.pos, p.neg}
	p.pos, p.neg = false, false
	p.or(false)
	pos, neg = p.pos, p.neg
	p.pos, p.neg = save[0], save[1]
	return pos, neg
}

func (p *parser) or(neg bool) {
	p.and(neg)
	for p.punct("||") {
		p.i++
		p.and(neg)
	}
}

func (p *parser) and(neg bool) {
	p.unary(neg)
	for p.punct("&&") {
		p.i++
		p.unary(neg)
	}
}

func (p *parser) unary(neg bool) {
	p.enter()
	defer p.leave()
	switch {
	case p.punct("!"):
		p.i++
		p.bang++
		p.unary(!neg)
		p.bang--
	case p.punct("("):
		p.i++
		p.or(neg)
		p.eat(tPunct, ")")
	default:
		p.atom(neg)
	}
}

func (p *parser) atom(neg bool) {
	t := p.peek()
	if t.kind != tIdent {
		p.unexpected()
	}
	switch t.s {
	case p.a:
		p.i++
		p.eat(tPunct, ".")
		if !p.word("id") {
			p.unexpected()
		}
		p.i++
		switch {
		case isCmp(p.peek()):
			p.i++
			p.str()
		case p.punct("."):
			p.i++
			p.eat(tIdent, "indexOf")
			p.eat(tPunct, "(")
			p.str()
			p.eat(tPunct, ")")
			if !p.punct("==") && !p.punct("===") {
				p.unexpected()
			}
			p.i++
			p.eat(tNum, "0")
		default:
			p.unexpected()
		}
	case p.s:
		p.i++
		p.eat(tPunct, ".")
		prop := p.ident()
		switch prop {
		case "system_unit":
			if p.reach {
				p.systemUnit()
				break
			}
			fallthrough
		case "user":
			if isCmp(p.peek()) {
				p.i++
				p.str()
			}
		case "no_new_privileges":
			if p.reach {
				p.i-- // the finding is on the property
				fail(ReasonNoNewPriv)
			}
			fallthrough
		case "local", "active":
			if isCmp(p.peek()) {
				p.i++
				if !p.word("true") && !p.word("false") {
					p.unexpected()
				}
				p.i++
			}
		case "isInGroup", "isInNetGroup":
			p.eat(tPunct, "(")
			p.str()
			p.eat(tPunct, ")")
			if neg {
				p.neg = true
			} else {
				p.pos = true
			}
		default:
			p.i-- // point at the property
			if p.peekAt(1).kind == tPunct && p.peekAt(1).s == "(" {
				fail(ReasonUnknownCall)
			}
			fail(ReasonUnknownToken)
		}
	default:
		p.unexpected()
	}
}

// systemUnit reads subject.system_unit in the reach parse: polkit leaves the
// field out when a service passes only a pid or the unit's lookup fails, so
// a rule may use it only as a grant that a missing field can only take away
// (AGENT-LINUX-RUNTIME §11.4): compared with == or === to a string literal
// that ends in ".service" and doesn't begin with "user@", under no "!", in
// the condition of an "if" that has no else and whose body returns only YES
// (the "if" checks that). Any other use refuses.
func (p *parser) systemUnit() {
	p.i-- // a finding is on the property
	if p.bang > 0 || !(p.peekAt(1).kind == tPunct && (p.peekAt(1).s == "==" || p.peekAt(1).s == "===")) {
		fail(ReasonSystemUnit)
	}
	p.i += 2
	lit := p.str()
	if !strings.HasSuffix(lit, ".service") || strings.HasPrefix(lit, "user@") {
		fail(ReasonSystemUnit)
	}
	p.su = true
}
