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
	tRegex // a regular expression literal (loose mode only); s is empty
)

type token struct {
	kind tokKind
	s    string // the text; for a string, what is between the quotes, raw
	esc  bool   // a string with a backslash in it
	nl   bool   // a line terminator comes before this token
}

// failure is a reason the scan gives up on a file; it is raised with panic
// inside the scan and recovered at its entry points.
type failure struct{ r Reason }

func fail(r Reason) { panic(failure{r}) }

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

// tokenize reads src. In loose mode (the extended scan) it also reads regular
// expression literals as inert tokens, and a "/" that is a division: after a
// name that is not a keyword, a number, a string or a regular expression a
// "/" is a division, after an operator, "(", "{", "," or ";" or a keyword like
// return it starts a regular expression, and after ")", "]" or "}" JavaScript
// can't be told apart by a tokenizer, so that is a failure.
func tokenize(src []byte, loose bool) []token {
	var toks []token
	nl := false
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\v' || c == '\f':
			i++
		case c == '\n' || c == '\r':
			nl = true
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
				}
				if end < 0 {
					fail(ReasonUnterminated)
				}
				i = end + 2
			default:
				if !loose {
					fail(ReasonRegex) // a regular expression, or a division
				}
				i = slash(src, i, &toks, nl)
				nl = false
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
				if src[j] == '\\' {
					esc = true
					j++
					if j >= len(src) {
						fail(ReasonUnterminated)
					}
				}
				j++
			}
			toks = append(toks, token{kind: tStr, s: string(src[i+1 : j]), esc: esc, nl: nl})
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
			toks = append(toks, token{kind: tIdent, s: string(src[i:j]), nl: nl})
			nl = false
			i = j
		case isDigit(c):
			j := numberEnd(src, i)
			if j < len(src) && (isIdentStart(src[j]) || isDigit(src[j]) || src[j] == '\\' || src[j] >= 0x80) {
				fail(ReasonUnknownToken) // a name run into a number: JavaScript refuses it
			}
			toks = append(toks, token{kind: tNum, s: string(src[i:j]), nl: nl})
			nl = false
			i = j
		default:
			op := ""
			for _, o := range []string{"===", "!==", "==", "!=", "&&", "||"} {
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
			toks = append(toks, token{kind: tPunct, s: op, nl: nl})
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

// slash reads a "/" that is not a comment, in loose mode, at src[i], and
// returns the index after it.
func slash(src []byte, i int, toks *[]token, nl bool) int {
	var prev token
	if n := len(*toks); n > 0 {
		prev = (*toks)[n-1]
	}
	switch {
	case prev.kind == tNum || prev.kind == tStr || prev.kind == tRegex,
		prev.kind == tIdent && !beforeArray[prev.s]:
		*toks = append(*toks, token{kind: tPunct, s: "/", nl: nl}) // a division
		return i + 1
	case prev.kind == tPunct && (prev.s == ")" || prev.s == "]" || prev.s == "}"):
		fail(ReasonRegex)
	}
	inClass := false
	j := i + 1
	for ; ; j++ {
		if j >= len(src) || src[j] == '\n' || src[j] == '\r' || lineEnd(src, j) > 0 {
			fail(ReasonUnterminated)
		}
		c := src[j]
		if c == '\\' {
			j++
			if j >= len(src) {
				fail(ReasonUnterminated)
			}
			continue
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		} else if c == '/' && !inClass {
			break
		}
	}
	j++
	for j < len(src) && (isIdentStart(src[j]) || isDigit(src[j])) {
		j++ // the flags
	}
	if j < len(src) && (src[j] == '\\' || src[j] >= 0x80) {
		fail(ReasonEscape)
	}
	*toks = append(*toks, token{kind: tRegex, nl: nl})
	return j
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
