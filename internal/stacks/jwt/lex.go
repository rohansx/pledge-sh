package jwt

// A small tokenizer shared by the language scanners. It knows just enough
// of each language to skip comments and to tell strings from code, so that
// an algorithm name in a comment or in prose is never mistaken for a
// setting.

type tokKind byte

const (
	tIdent tokKind = iota
	tString
	tNumber
	tPunct
)

type token struct {
	kind tokKind
	text string // identifier, string content without quotes, or one punctuation byte
	line int
}

type style struct {
	lineComment  []string // e.g. "//", "#"
	blockComment bool     // /* ... */
	backtick     bool     // `...` is a string
	tripleQuote  bool     // Python """...""" and '''...'''
	charLiteral  bool     // '...' is a character, not a string (Go, Java)
}

var (
	styleJS   = style{lineComment: []string{"//"}, blockComment: true, backtick: true}
	styleGo   = style{lineComment: []string{"//"}, blockComment: true, backtick: true, charLiteral: true}
	styleJava = style{lineComment: []string{"//"}, blockComment: true, charLiteral: true}
	stylePy   = style{lineComment: []string{"#"}, tripleQuote: true}
)

func identStart(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func identPart(c byte) bool { return identStart(c) || c >= '0' && c <= '9' }

func hasPrefixAt(data []byte, i int, p string) bool {
	return i+len(p) <= len(data) && string(data[i:i+len(p)]) == p
}

func lex(data []byte, st style) []token {
	var out []token
	line := 1
	n := len(data)
	for i := 0; i < n; {
		c := data[i]
		switch {
		case c == '\n':
			line++
			i++
			continue
		case c == ' ' || c == '\t' || c == '\r':
			i++
			continue
		}
		comment := false
		for _, lc := range st.lineComment {
			if hasPrefixAt(data, i, lc) {
				for i < n && data[i] != '\n' {
					i++
				}
				comment = true
				break
			}
		}
		if comment {
			continue
		}
		if st.blockComment && hasPrefixAt(data, i, "/*") {
			i += 2
			for i < n && !hasPrefixAt(data, i, "*/") {
				if data[i] == '\n' {
					line++
				}
				i++
			}
			i += 2
			continue
		}
		if st.tripleQuote && (hasPrefixAt(data, i, `"""`) || hasPrefixAt(data, i, `'''`)) {
			q := string(data[i : i+3])
			start, startLine := i+3, line
			i += 3
			for i < n && !hasPrefixAt(data, i, q) {
				if data[i] == '\n' {
					line++
				}
				i++
			}
			out = append(out, token{tString, string(data[start:min(i, n)]), startLine})
			i += 3
			continue
		}
		if c == '"' || c == '\'' || c == '`' && st.backtick {
			start, startLine := i+1, line
			i++
			for i < n && data[i] != c {
				if data[i] == '\\' && c != '`' {
					i++
				}
				if i < n && data[i] == '\n' {
					if c != '`' {
						break // an unterminated string ends at the line
					}
					line++
				}
				i++
			}
			text := string(data[start:min(i, n)])
			if i < n && data[i] == c {
				i++
			}
			if c == '\'' && st.charLiteral {
				continue
			}
			out = append(out, token{tString, text, startLine})
			continue
		}
		if identStart(c) {
			start := i
			for i < n && identPart(data[i]) {
				i++
			}
			out = append(out, token{tIdent, string(data[start:i]), line})
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			for i < n && (identPart(data[i]) || data[i] == '.') {
				i++
			}
			out = append(out, token{tNumber, string(data[start:i]), line})
			continue
		}
		out = append(out, token{tPunct, string(c), line})
		i++
	}
	return out
}
