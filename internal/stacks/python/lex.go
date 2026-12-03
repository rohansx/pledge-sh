// Package python finds TLS settings in Python code: calls on ssl.SSLContext
// objects, server command lines that pin a TLS version, and the Python
// version that decides whether SSLContext.set_groups exists.
package python

import "strings"

// Token kinds.
const (
	tIdent  = 'i'
	tString = 's'
	tNumber = 'n'
	tPunct  = 'p'
)

// token is one lexical element with its byte range in the file.
type token struct {
	kind  byte
	start int
	end   int
	text  string // strings: the content between the quotes
	// inner is the byte offset of a string's content.
	inner int
	fmt   bool // an f-string or bytes literal: not a plain text value
}

func (t token) is(kind byte, text string) bool { return t.kind == kind && t.text == text }

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// lex splits Python source into tokens. Comments are dropped and every
// string literal, whatever its prefix or quoting, is one token, so nothing
// inside a string or docstring is mistaken for code.
func lex(src []byte) []token {
	var toks []token
	n := len(src)
	str := func(i, q int, prefix string) int {
		quote := src[q]
		raw := strings.ContainsAny(prefix, "rR")
		special := strings.ContainsAny(prefix, "fFbBtT")
		if q+2 < n && src[q+1] == quote && src[q+2] == quote {
			j := q + 3
			for j < n {
				if src[j] == '\\' {
					j += 2
					continue
				}
				if src[j] == quote && j+2 < n && src[j+1] == quote && src[j+2] == quote {
					break
				}
				j++
			}
			j = min(j, n)
			end := min(j+3, n)
			toks = append(toks, token{kind: tString, start: i, end: end, text: string(src[q+3 : j]), inner: q + 3, fmt: special})
			return end
		}
		j := q + 1
		for j < n && src[j] != quote && src[j] != '\n' {
			if src[j] == '\\' && !raw {
				j++
			}
			j++
		}
		j = min(j, n)
		end := min(j+1, n)
		toks = append(toks, token{kind: tString, start: i, end: end, text: string(src[q+1 : j]), inner: q + 1, fmt: special})
		return end
	}
	for i := 0; i < n; {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\\':
			i++
		case c == '#':
			for i < n && src[i] != '\n' {
				i++
			}
		case c == '\'' || c == '"':
			i = str(i, i, "")
		case isIdentStart(c):
			j := i + 1
			for j < n && isIdentChar(src[j]) {
				j++
			}
			word := string(src[i:j])
			if j < n && (src[j] == '\'' || src[j] == '"') && len(word) <= 3 && strings.Trim(strings.ToLower(word), "rbfut") == "" {
				i = str(i, j, word)
				continue
			}
			toks = append(toks, token{kind: tIdent, start: i, end: j, text: word})
			i = j
		case c >= '0' && c <= '9':
			j := i + 1
			for j < n && (isIdentChar(src[j]) || src[j] == '.') {
				j++
			}
			toks = append(toks, token{kind: tNumber, start: i, end: j, text: string(src[i:j])})
			i = j
		case c == '|' && i+1 < n && src[i+1] == '=':
			toks = append(toks, token{kind: tPunct, start: i, end: i + 2, text: "|="})
			i += 2
		case c == '=' && i+1 < n && src[i+1] == '=':
			toks = append(toks, token{kind: tPunct, start: i, end: i + 2, text: "=="})
			i += 2
		default:
			toks = append(toks, token{kind: tPunct, start: i, end: i + 1, text: string(src[i : i+1])})
			i++
		}
	}
	return toks
}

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
