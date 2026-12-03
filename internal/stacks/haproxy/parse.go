// Package haproxy locates TLS key exchange settings in HAProxy configuration,
// rewrites them with structured edits, and describes how to run them.
package haproxy

import (
	"sort"
	"strings"
)

// Line is one configuration line split into words, each with its exact
// position in the file, so edits replace only the bytes that must change.
type Line struct {
	Tokens  []string
	Spans   [][2]int // byte range of each word, quotes included
	Start   int      // offset of the first word
	End     int      // offset just past the last word
	LineEnd int      // offset of the terminating newline, or the end of the file
	Num     int      // 1-based line number
	Section *Section // nil for lines before the first section
}

// Section is a global, defaults, frontend, backend or listen block.
type Section struct {
	Kind  string
	Name  string
	Head  *Line
	Lines []*Line
}

// Config is a parsed file.
type Config struct {
	Data     []byte
	Lines    []*Line // every line, section headers included
	Sections []*Section
}

// sectionWords start a new section wherever they open a line.
var sectionWords = map[string]bool{
	"global": true, "defaults": true, "frontend": true, "backend": true, "listen": true,
	"userlist": true, "peers": true, "resolvers": true, "mailers": true, "cache": true,
	"program": true, "ring": true, "http-errors": true, "crt-store": true, "fcgi-app": true,
	"log-forward": true, "traces": true, "acme": true, "log-profile": true, "aggregate-counters": true,
}

func templated(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "${") || strings.Contains(s, "<%")
}

// Templated reports whether any word on the line contains template syntax.
func (l *Line) Templated() bool {
	for _, t := range l.Tokens {
		if templated(t) {
			return true
		}
	}
	return false
}

// Is reports whether the line is the named directive.
func (l *Line) Is(name string) bool { return len(l.Tokens) > 0 && l.Tokens[0] == name }

// Arg returns the index of the word that follows the named parameter, or -1.
// Parameters are searched after the first two words (directive and address).
func (l *Line) Arg(param string, from int) int {
	for i := from; i+1 < len(l.Tokens); i++ {
		if l.Tokens[i] == param {
			return i + 1
		}
	}
	return -1
}

// Has reports whether a bare word appears on the line at or after from.
func (l *Line) Has(word string, from int) bool {
	for i := from; i < len(l.Tokens); i++ {
		if l.Tokens[i] == word {
			return true
		}
	}
	return false
}

func hasPrefix(b []byte, s string) bool { return len(b) >= len(s) && string(b[:len(s)]) == s }

// Parse splits HAProxy configuration into sections and lines. It tolerates
// Jinja, ERB, Helm and placeholder syntax, because the file that controls a
// setting is often a template: statement lines are skipped and expressions
// inside a word stay part of that word.
func Parse(data []byte) *Config {
	cfg := &Config{Data: data}
	var cur *Section
	pos, num := 0, 1
	for pos <= len(data) {
		end := pos
		for end < len(data) && data[end] != '\n' {
			end++
		}
		l := parseLine(data, pos, end)
		if l != nil {
			l.Num = num
			if sectionWords[l.Tokens[0]] {
				cur = &Section{Kind: l.Tokens[0], Head: l}
				if len(l.Tokens) > 1 {
					cur.Name = l.Tokens[1]
				}
				cfg.Sections = append(cfg.Sections, cur)
			} else if cur != nil {
				cur.Lines = append(cur.Lines, l)
			}
			l.Section = cur
			cfg.Lines = append(cfg.Lines, l)
		}
		if end >= len(data) {
			break
		}
		pos, num = end+1, num+1
	}
	return cfg
}

// parseLine tokenises data[start:end]. It returns nil for blank lines,
// comments and lines that hold only template statements.
func parseLine(data []byte, start, end int) *Line {
	p := start
	for p < end && (data[p] == ' ' || data[p] == '\t' || data[p] == '\r') {
		p++
	}
	l := &Line{LineEnd: end}
	for p < end {
		c := data[p]
		if c == ' ' || c == '\t' || c == '\r' {
			p++
			continue
		}
		if c == '#' {
			break
		}
		// Template statements and comments carry no directive: skip them.
		if stmt, closer := statement(data[p:end]); stmt {
			i := strings.Index(string(data[p:end]), closer)
			if i < 0 {
				break
			}
			p += i + len(closer)
			continue
		}
		tokStart := p
		var sb strings.Builder
	word:
		for p < end {
			c := data[p]
			switch {
			case c == ' ' || c == '\t' || c == '\r' || c == '#':
				break word
			case hasPrefix(data[p:end], "{%"):
				break word
			case hasPrefix(data[p:end], "{{"):
				p = copyThrough(&sb, data, p, end, "}}")
			case hasPrefix(data[p:end], "<%"):
				p = copyThrough(&sb, data, p, end, "%>")
			case hasPrefix(data[p:end], "${"):
				p = copyThrough(&sb, data, p, end, "}")
			case c == '\\' && p+1 < end:
				sb.WriteByte(data[p+1])
				p += 2
			case c == '"':
				p++
				for p < end && data[p] != '"' {
					if data[p] == '\\' && p+1 < end {
						sb.WriteByte(data[p+1])
						p += 2
						continue
					}
					sb.WriteByte(data[p])
					p++
				}
				if p < end {
					p++
				}
			case c == '\'':
				p++
				for p < end && data[p] != '\'' {
					sb.WriteByte(data[p])
					p++
				}
				if p < end {
					p++
				}
			default:
				sb.WriteByte(c)
				p++
			}
		}
		l.Tokens = append(l.Tokens, sb.String())
		l.Spans = append(l.Spans, [2]int{tokStart, p})
	}
	if len(l.Tokens) == 0 {
		return nil
	}
	l.Start, l.End = l.Spans[0][0], l.Spans[len(l.Spans)-1][1]
	return l
}

// statement reports whether b opens a template statement or comment (Jinja
// {% %} and {# #}, ERB <% %>), as opposed to an expression that yields a value.
func statement(b []byte) (bool, string) {
	switch {
	case hasPrefix(b, "{%"):
		return true, "%}"
	case hasPrefix(b, "{#"):
		return true, "#}"
	case hasPrefix(b, "<%") && !hasPrefix(b, "<%="):
		return true, "%>"
	}
	return false, ""
}

func copyThrough(sb *strings.Builder, data []byte, p, end int, closer string) int {
	i := strings.Index(string(data[p:end]), closer)
	if i < 0 {
		sb.Write(data[p:end])
		return end
	}
	sb.Write(data[p : p+i+len(closer)])
	return p + i + len(closer)
}

// Find returns every line of the named directive in sections of one kind
// ("" matches every section).
func (c *Config) Find(kind, name string) []*Line {
	var out []*Line
	for _, l := range c.Lines {
		if !l.Is(name) || l.Section == nil || l == l.Section.Head {
			continue
		}
		if kind == "" || l.Section.Kind == kind {
			out = append(out, l)
		}
	}
	return out
}

// Section returns the first section of a kind, or nil.
func (c *Config) Section(kind string) *Section {
	for _, s := range c.Sections {
		if s.Kind == kind {
			return s
		}
	}
	return nil
}

// indentOf returns the whitespace that starts the line containing offset.
func indentOf(data []byte, offset int) string {
	ls := offset
	for ls > 0 && data[ls-1] != '\n' {
		ls--
	}
	return string(data[ls:offset])
}

// edit replaces data[from:to] with text.
type edit struct {
	from, to int
	with     string
	seq      int
}

// edits collects byte-range changes against one parsed file and applies them
// together, so positions always refer to the file as it was parsed.
type edits struct {
	list []edit
}

func (e *edits) replace(span [2]int, with string) {
	e.list = append(e.list, edit{span[0], span[1], with, len(e.list)})
}

// insertAfter adds a new line below l, at the given indentation.
func (e *edits) insertAfter(l *Line, indent, text string) {
	e.list = append(e.list, edit{l.LineEnd, l.LineEnd, "\n" + indent + text, len(e.list)})
}

// appendWords adds words at the end of l, before any trailing comment.
func (e *edits) appendWords(l *Line, text string) {
	e.list = append(e.list, edit{l.End, l.End, " " + text, len(e.list)})
}

// removeToken deletes word i of l together with the space before it.
func (e *edits) removeToken(l *Line, i int) {
	from := l.Spans[i][0]
	if i > 0 {
		from = l.Spans[i-1][1]
	}
	e.list = append(e.list, edit{from, l.Spans[i][1], "", len(e.list)})
}

// removeLine deletes the whole line l, its newline included.
func (e *edits) removeLine(data []byte, l *Line) {
	from := l.Start - len(indentOf(data, l.Start))
	to := l.LineEnd
	if to < len(data) {
		to++
	}
	e.list = append(e.list, edit{from, to, "", len(e.list)})
}

// apply returns data with every edit made. Edits are applied from the end of
// the file backwards; among insertions at one position the first added ends
// up first.
func (e *edits) apply(data []byte) []byte {
	list := append([]edit{}, e.list...)
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].from != list[j].from {
			return list[i].from > list[j].from
		}
		return list[i].seq > list[j].seq
	})
	out := append([]byte{}, data...)
	for _, ed := range list {
		next := make([]byte, 0, len(out)+len(ed.with))
		next = append(next, out[:ed.from]...)
		next = append(next, ed.with...)
		out = append(next, out[ed.to:]...)
	}
	return out
}
