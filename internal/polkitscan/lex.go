package polkitscan

// The tokenizer: the JavaScript of a polkit rules file reduced to the
// tokens the scan can reason about. Whatever it can't be sure of is a
// failure (the file is then "undecided"), never a guess: a template
// literal, a regular expression, an escape in an identifier, a character
// outside ASCII anywhere but in a comment or a string, an unterminated
// string or comment.

type tokKind uint8

const (
	tIdent tokKind = iota + 1
	tNum
	tStr
	tPunct
)

type token struct {
	kind tokKind
	s    string // the text; for a string, what is between the quotes, raw
	esc  bool   // a string with a backslash in it
	nl   bool   // a line terminator comes before this token
	line int    // the line it starts on, counting LF from 1
}

// failure is a reason the scan gives up on a file; it is raised with panic
// inside the scan and recovered at its entry points.
type failure struct {
	r    Reason
	line int // the line the failure is on (counting LF from 1); 0 until known
}

func fail(r Reason) { panic(failure{r: r}) }

// lineAt is the line of src[i], counting LF from 1.
func lineAt(src []byte, i int) int {
	if i > len(src) {
		i = len(src)
	}
	n := 1
	for _, c := range src[:i] {
		if c == '\n' {
			n++
		}
	}
	return n
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// lineEnd says whether src[i:] begins a JavaScript line terminator: LF, CR,
// U+2028 or U+2029 (so a "//" comment ends at each of them).
func lineEnd(src []byte, i int) int {
	switch src[i] {
	case '\n', '\r':
		return 1
	case 0xE2:
		if i+2 < len(src) && src[i+1] == 0x80 && (src[i+2] == 0xA8 || src[i+2] == 0xA9) {
			return 3
		}
	}
	return 0
}

const punct1 = "{}()[];,.<>=!+-*%&|^~?:"

// tokenize reads src.
func tokenize(src []byte) []token {
	var toks []token
	nl := false
	line := 1
	i := 0
	defer func() {
		// a failure carries the line it happened on
		if e := recover(); e != nil {
			if f, ok := e.(failure); ok && f.line == 0 {
				f.line = lineAt(src, i)
				panic(f)
			}
			panic(e)
		}
	}()
	for i < len(src) {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\v' || c == '\f':
			i++
		case c == '\n' || c == '\r':
			nl = true
			if c == '\n' {
				line++
			}
			i++
		case c == 0xE2 && lineEnd(src, i) > 0: // U+2028, U+2029
			nl = true
			i += 3
		case c == '/':
			if i+1 >= len(src) {
				fail(ReasonRegex)
			}
			switch src[i+1] {
			case '/':
				for i += 2; i < len(src); {
					if n := lineEnd(src, i); n > 0 {
						break
					}
					i++
				}
			case '*':
				end := -1
				for j := i + 2; j+1 < len(src); j++ {
					if src[j] == '*' && src[j+1] == '/' {
						end = j
						break
					}
					if lineEnd(src, j) > 0 {
						nl = true
					}
					if src[j] == '\n' {
						line++
					}
				}
				if end < 0 {
					fail(ReasonUnterminated)
				}
				i = end + 2
			default:
				fail(ReasonRegex) // a regular expression, or a division: the whitelist has neither
			}
		case c == '"' || c == '\'':
			j, esc := i+1, false
			for {
				if j >= len(src) || src[j] == '\n' || src[j] == '\r' {
					fail(ReasonUnterminated)
				}
				if src[j] == c {
					break
				}
				if lineEnd(src, j) == 3 {
					fail(ReasonEncoding) // U+2028 or U+2029 in a string: engines differ
				}
				if src[j] == '\\' {
					esc = true
					j++
					if j >= len(src) {
						fail(ReasonUnterminated)
					}
				}
				j++
			}
			toks = append(toks, token{kind: tStr, s: string(src[i+1 : j]), esc: esc, nl: nl, line: line})
			nl = false
			i = j + 1
		case c == '`':
			fail(ReasonTemplate)
		case c == '\\':
			fail(ReasonEscape) // a unicode escape in an identifier
		case isIdentStart(c):
			j := i + 1
			for j < len(src) && (isIdentStart(src[j]) || isDigit(src[j])) {
				j++
			}
			if j < len(src) && (src[j] == '\\' || src[j] >= 0x80) {
				fail(ReasonEscape)
			}
			toks = append(toks, token{kind: tIdent, s: string(src[i:j]), nl: nl, line: line})
			nl = false
			i = j
		case isDigit(c):
			j := numberEnd(src, i)
			if j < len(src) && (isIdentStart(src[j]) || isDigit(src[j]) || src[j] == '\\' || src[j] >= 0x80) {
				fail(ReasonUnknownToken) // a name run into a number: JavaScript refuses it
			}
			toks = append(toks, token{kind: tNum, s: string(src[i:j]), nl: nl, line: line})
			nl = false
			i = j
		default:
			// The engine reads "<!--" anywhere and "-->" at the start of a
			// line as the start of a line comment (HTML-like comments, ECMAScript
			// Annex B). They hide code from a tokenizer that doesn't know them, so a
			// file with either outside a string or a comment is refused.
			if hasPrefix(src[i:], "<!--") || hasPrefix(src[i:], "-->") {
				fail(ReasonHTMLComment)
			}
			op := ""
			for _, o := range []string{"===", "!==", "==", "!=", "&&", "||", "++", "--"} {
				if len(src)-i >= len(o) && string(src[i:i+len(o)]) == o {
					op = o
					break
				}
			}
			if op == "" {
				if c >= 0x80 {
					fail(ReasonUnicode)
				}
				if !containsByte(punct1, c) {
					fail(ReasonUnknownToken) // control characters, '#', '@' and the like
				}
				op = string(c)
			}
			toks = append(toks, token{kind: tPunct, s: op, nl: nl, line: line})
			nl = false
			i += len(op)
		}
	}
	return toks
}

func containsByte(s string, c byte) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return true
		}
	}
	return false
}

// numberEnd is the end of the number literal at src[i]: hexadecimal, or
// decimal digits with an optional fraction and exponent.
func numberEnd(src []byte, i int) int {
	j := i
	if src[j] == '0' && j+1 < len(src) && (src[j+1] == 'x' || src[j+1] == 'X') {
		for j += 2; j < len(src) && (isDigit(src[j]) || src[j]|0x20 >= 'a' && src[j]|0x20 <= 'f'); j++ {
		}
		return j
	}
	for j < len(src) && isDigit(src[j]) {
		j++
	}
	if j < len(src) && src[j] == '.' {
		for j++; j < len(src) && isDigit(src[j]); j++ {
		}
	}
	if j+1 < len(src) && (src[j] == 'e' || src[j] == 'E') {
		k := j + 1
		if src[k] == '+' || src[k] == '-' {
			k++
		}
		if k < len(src) && isDigit(src[k]) {
			for j = k; j < len(src) && isDigit(src[j]); j++ {
			}
		}
	}
	return j
}

func hasPrefix(b []byte, p string) bool { return len(b) >= len(p) && string(b[:len(p)]) == p }
