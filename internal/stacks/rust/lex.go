package rust

import "unicode/utf8"

type tokKind byte

const (
	tIdent tokKind = iota
	tPunct
	tLit // string, char, number
)

type token struct {
	kind       tokKind
	text       string
	start, end int
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func isIdentPart(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' }

// lex tokenizes Rust source. Comments (nested block comments too), string
// literals, raw strings and character literals never yield identifiers.
func lex(d []byte) []token {
	var out []token
	i := 0
	quoted := func(j int) int { // j is at the opening quote
		for j++; j < len(d); j++ {
			if d[j] == '\\' {
				j++
			} else if d[j] == '"' {
				return j + 1
			}
		}
		return len(d)
	}
	raw := func(j int) (int, bool) { // j is after the 'r'
		h := 0
		for j < len(d) && d[j] == '#' {
			h++
			j++
		}
		if j >= len(d) || d[j] != '"' {
			return 0, false
		}
		for j++; j < len(d); j++ {
			if d[j] != '"' {
				continue
			}
			k := 0
			for k < h && j+1+k < len(d) && d[j+1+k] == '#' {
				k++
			}
			if k == h {
				return j + 1 + h, true
			}
		}
		return len(d), true
	}
	for i < len(d) {
		c := d[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < len(d) && d[i+1] == '/':
			for i < len(d) && d[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(d) && d[i+1] == '*':
			depth := 1
			i += 2
			for i < len(d) && depth > 0 {
				switch {
				case d[i] == '/' && i+1 < len(d) && d[i+1] == '*':
					depth++
					i += 2
				case d[i] == '*' && i+1 < len(d) && d[i+1] == '/':
					depth--
					i += 2
				default:
					i++
				}
			}
		case c == '"':
			e := quoted(i)
			out = append(out, token{tLit, "", i, e})
			i = e
		case c == '\'':
			// A character literal or a lifetime.
			e := -1
			if i+1 < len(d) && d[i+1] == '\\' {
				for j := i + 2; j < len(d) && d[j] != '\n'; j++ {
					if d[j] == '\\' {
						j++
					} else if d[j] == '\'' {
						e = j + 1
						break
					}
				}
			} else if i+1 < len(d) {
				_, n := utf8.DecodeRune(d[i+1:])
				if i+1+n < len(d) && d[i+1+n] == '\'' {
					e = i + 2 + n
				}
			}
			if e < 0 {
				e = i + 1
				for e < len(d) && isIdentPart(d[e]) {
					e++
				}
			}
			out = append(out, token{tLit, "", i, e})
			i = e
		case isIdentStart(c):
			j := i
			for j < len(d) && isIdentPart(d[j]) {
				j++
			}
			word := string(d[i:j])
			if word == "r" || word == "br" || word == "cr" {
				if e, ok := raw(j); ok {
					out = append(out, token{tLit, "", i, e})
					i = e
					continue
				}
			}
			if (word == "b" || word == "c") && j < len(d) && d[j] == '"' {
				e := quoted(j)
				out = append(out, token{tLit, "", i, e})
				i = e
				continue
			}
			out = append(out, token{tIdent, word, i, j})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < len(d) && (isIdentPart(d[j]) || d[j] == '.' && j+1 < len(d) && d[j+1] >= '0' && d[j+1] <= '9') {
				j++
			}
			out = append(out, token{tLit, "", i, j})
			i = j
		default:
			out = append(out, token{tPunct, string(c), i, i + 1})
			i++
		}
	}
	return out
}

// dropTestCode removes the items guarded by #[cfg(test)] and #[test]: what
// they configure never serves a connection.
func dropTestCode(toks []token) []token {
	is := func(i int, texts ...string) bool {
		for k, t := range texts {
			if i+k >= len(toks) || toks[i+k].text != t || toks[i+k].kind == tLit {
				return false
			}
		}
		return true
	}
	var out []token
	for i := 0; i < len(toks); i++ {
		if !is(i, "#", "[", "cfg", "(", "test", ")", "]") && !is(i, "#", "[", "test", "]") {
			out = append(out, toks[i])
			continue
		}
		// Skip to the end of the item: its block, or a semicolon first.
		depth := 0
		for i++; i < len(toks); i++ {
			if toks[i].kind != tPunct {
				continue
			}
			if t := toks[i].text; t == "{" {
				depth++
			} else if t == "}" {
				depth--
				if depth <= 0 {
					break
				}
			} else if t == ";" && depth == 0 {
				break
			}
		}
	}
	return out
}
