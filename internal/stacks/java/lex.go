// Package java finds JSSE key exchange settings: jdk.tls.namedGroups as a JVM
// flag, in security property files and in code, the protocol properties next
// to it, and the JDK version that decides whether a hybrid group exists.
package java

import (
	"path"
	"strings"
)

// Token kinds for Java, Kotlin and Gradle sources.
const (
	tIdent  = 'i'
	tString = 's'
	tNumber = 'n'
	tPunct  = 'p'
)

type token struct {
	kind       byte
	start, end int
	text       string // strings: the content between the quotes, as written
}

func (t token) is(kind byte, text string) bool { return t.kind == kind && t.text == text }

func isIdentStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentChar(c byte) bool { return isIdentStart(c) || (c >= '0' && c <= '9') }

// lex splits source into tokens. Comments are dropped; string literals, text
// blocks and character literals are single tokens.
func lex(src []byte) []token {
	var toks []token
	n := len(src)
	for i := 0; i < n; {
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
		case c == '"' && i+2 < n && src[i+1] == '"' && src[i+2] == '"':
			j := strings.Index(string(src[i+3:]), `"""`)
			end := n
			if j >= 0 {
				end = i + 3 + j + 3
			}
			toks = append(toks, token{tString, i, end, string(src[min(i+3, end):max(end-3, min(i+3, end))])})
			i = end
		case c == '"' || c == '\'':
			j := i + 1
			for j < n && src[j] != c && src[j] != '\n' {
				if src[j] == '\\' {
					j++
				}
				j++
			}
			j = min(j, n)
			end := min(j+1, n)
			toks = append(toks, token{tString, i, end, string(src[i+1 : j])})
			i = end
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
		default:
			toks = append(toks, token{tPunct, i, i + 1, string(src[i : i+1])})
			i++
		}
	}
	return toks
}

// closing returns the index of the bracket that closes the one at open.
func closing(toks []token, open int) int {
	depth := 0
	for i := open; i < len(toks); i++ {
		if toks[i].kind != tPunct {
			continue
		}
		switch toks[i].text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(toks) - 1
}

// Comment styles of the text files that carry JVM flags.
const (
	cHash  = '#'
	cSlash = '/'
	cXML   = '<'
)

// commentStyle says how a file marks comments, or 0 when the file is not one
// that carries JVM flags.
func commentStyle(rel string) byte {
	b := strings.ToLower(path.Base(rel))
	ext := path.Ext(b)
	switch {
	case b == "dockerfile" || strings.HasPrefix(b, "dockerfile.") || ext == ".dockerfile" || b == "containerfile":
		return cHash
	case ext == ".sh" || ext == ".bash" || ext == ".yml" || ext == ".yaml" || ext == ".properties" || ext == ".conf" || ext == ".config" ||
		ext == ".service" || ext == ".security" || b == "procfile" || b == ".jvmopts" || b == ".sbtopts" || b == "jvm.options":
		return cHash
	case ext == ".gradle" || ext == ".kts":
		return cSlash
	case ext == ".xml":
		return cXML
	}
	return 0
}

// mask returns the file with every comment blanked out, byte for byte, so
// that offsets in the result are offsets in the file.
func mask(data []byte, style byte) []byte {
	out := append([]byte{}, data...)
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	n := len(data)
	switch style {
	case cHash:
		quote := byte(0)
		for i := 0; i < n; i++ {
			c := data[i]
			switch {
			case c == '\n':
				quote = 0
			case quote != 0:
				if c == quote {
					quote = 0
				}
			case c == '"' || c == '\'':
				quote = c
			case c == '#' && (i == 0 || data[i-1] == ' ' || data[i-1] == '\t' || data[i-1] == '\n'):
				j := i
				for j < n && data[j] != '\n' {
					j++
				}
				blank(i, j)
				i = j - 1
			}
		}
	case cSlash:
		for i := 0; i+1 < n; i++ {
			switch {
			case data[i] == '"' || data[i] == '\'':
				q := data[i]
				for i++; i < n && data[i] != q && data[i] != '\n'; i++ {
					if data[i] == '\\' {
						i++
					}
				}
			case data[i] == '/' && data[i+1] == '/':
				j := i
				for j < n && data[j] != '\n' {
					j++
				}
				blank(i, j)
				i = j - 1
			case data[i] == '/' && data[i+1] == '*':
				j := strings.Index(string(data[i+2:]), "*/")
				end := n
				if j >= 0 {
					end = i + j + 4
				}
				blank(i, end)
				i = end - 1
			}
		}
	case cXML:
		for i := 0; i < n; {
			j := strings.Index(string(data[i:]), "<!--")
			if j < 0 {
				break
			}
			start := i + j
			end := n
			if k := strings.Index(string(data[start:]), "-->"); k >= 0 {
				end = start + k + 3
			}
			blank(start, end)
			i = end
		}
	}
	return out
}

// flag is one -Dname=value JVM flag in a text file.
type flag struct {
	name       string
	value      string
	start, end int // byte range of the value
	templated  bool
}

func isValueChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ',' || c == '.' || c == '-' || c == ':'
}

// findFlags reads every -D<name>= flag for the given property names from
// comment-masked text.
func findFlags(masked []byte, names ...string) []flag {
	var out []flag
	text := string(masked)
	for _, name := range names {
		needle := "-D" + name + "="
		for from := 0; ; {
			i := strings.Index(text[from:], needle)
			if i < 0 {
				break
			}
			p := from + i + len(needle)
			from = p
			f := flag{name: name}
			quote := ""
			switch {
			case strings.HasPrefix(text[p:], `\"`):
				quote = `\"`
			case p < len(text) && (text[p] == '"' || text[p] == '\''):
				quote = text[p : p+1]
			}
			if quote != "" {
				p += len(quote)
				end := strings.Index(text[p:], quote)
				if nl := strings.IndexByte(text[p:], '\n'); end < 0 || (nl >= 0 && nl < end) {
					continue
				}
				f.start, f.end = p, p+end
			} else {
				e := p
				for e < len(text) && isValueChar(text[e]) {
					e++
				}
				if e < len(text) && (text[e] == '$' || text[e] == '{' || text[e] == '%') {
					// a shell, Helm or Maven variable
					for e < len(text) && !strings.ContainsRune(" \t\r\n\"'", rune(text[e])) {
						e++
					}
					f.templated = true
				}
				for e > p && text[e-1] == ',' {
					e--
				}
				f.start, f.end = p, e
			}
			f.value = text[f.start:f.end]
			if strings.ContainsAny(f.value, "${") {
				f.templated = true
			}
			out = append(out, f)
		}
	}
	return out
}
