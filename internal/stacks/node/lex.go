// Package node finds TLS settings in Node.js code: the options passed to the
// tls, https and http2 modules, command-line flags, and the Node.js version
// that decides which OpenSSL is bundled.
package node

import "strings"

// Token kinds.
const (
	tIdent    = 'i'
	tString   = 's' // '...' or "..."
	tTemplate = 't' // `...`
	tNumber   = 'n'
	tPunct    = 'p'
	tRegex    = 'r'
)

// token is one lexical element with its byte range in the file.
type token struct {
	kind  byte
	start int
	end   int
	text  string // identifiers and punctuation as written; strings without quotes
}

// lex splits JavaScript or TypeScript source into tokens. Comments are
// dropped; strings, template literals and regular expressions each become one
// token, so nothing inside them is ever mistaken for code.
func lex(src []byte) []token {
	var toks []token
	n := len(src)
	i := 0
	if n > 1 && src[0] == '#' && src[1] == '!' {
		for i < n && src[i] != '\n' {
			i++
		}
	}
	regexAllowed := func() bool {
		if len(toks) == 0 {
			return true
		}
		p := toks[len(toks)-1]
		switch p.kind {
		case tPunct:
			return p.text != ")" && p.text != "]" && p.text != "}"
		case tIdent:
			switch p.text {
			case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "yield", "await":
				return true
			}
			return false
		}
		return false
	}
	for i < n {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < n && src[i+1] == '/':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && src[i+1] == '*':
			j := strings.Index(string(src[i+2:]), "*/")
			if j < 0 {
				i = n
			} else {
				i += j + 4
			}
		case c == '\'' || c == '"':
			j := i + 1
			for j < n && src[j] != c && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			end := min(j+1, n)
			toks = append(toks, token{tString, i, end, string(src[i+1 : min(j, n)])})
			i = end
		case c == '`':
			j := i + 1
			depth := 0
			for j < n {
				switch {
				case src[j] == '\\':
					j++
				case src[j] == '$' && j+1 < n && src[j+1] == '{':
					depth++
					j++
				case src[j] == '}' && depth > 0:
					depth--
				}
				if src[j] == '`' && depth == 0 {
					break
				}
				j++
			}
			end := min(j+1, n)
			toks = append(toks, token{tTemplate, i, end, string(src[i+1 : min(j, n)])})
			i = end
		case c == '/' && regexAllowed():
			j := i + 1
			class := false
			for j < n && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				} else if src[j] == '[' {
					class = true
				} else if src[j] == ']' {
					class = false
				} else if src[j] == '/' && !class {
					break
				}
				j++
			}
			j++
			for j < n && isIdentChar(src[j]) {
				j++
			}
			j = min(j, n)
			toks = append(toks, token{tRegex, i, j, ""})
			i = j
		case isIdentStart(c):
			j := i + 1
			for j < n && isIdentChar(src[j]) {
				j++
			}
			toks = append(toks, token{tIdent, i, j, string(src[i:j])})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < n && (isIdentChar(src[j]) || src[j] == '.') {
				j++
			}
			toks = append(toks, token{tNumber, i, j, string(src[i:j])})
			i = j
		case c == '.' && i+2 < n && src[i+1] == '.' && src[i+2] == '.':
			toks = append(toks, token{tPunct, i, i + 3, "..."})
			i += 3
		case c == '=' && i+1 < n && src[i+1] == '>':
			toks = append(toks, token{tPunct, i, i + 2, "=>"})
			i += 2
		case c == '=' && i+1 < n && src[i+1] == '=':
			j := i + 2
			if j < n && src[j] == '=' {
				j++
			}
			toks = append(toks, token{tPunct, i, j, string(src[i:j])})
			i = j
		default:
			toks = append(toks, token{tPunct, i, i + 1, string(src[i : i+1])})
			i++
		}
	}
	return toks
}

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// pairs maps every opening bracket token index to its closing one and back.
func pairs(toks []token) map[int]int {
	m := map[int]int{}
	var stack []int
	for i, t := range toks {
		if t.kind != tPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			stack = append(stack, i)
		case ")", "]", "}":
			if len(stack) > 0 {
				o := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				m[o], m[i] = i, o
			}
		}
	}
	return m
}

func (t token) is(kind byte, text string) bool { return t.kind == kind && t.text == text }
