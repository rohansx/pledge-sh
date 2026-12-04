// Package apache locates TLS key exchange settings in Apache httpd
// configuration, rewrites them with structured edits, and describes how to
// run them.
package apache

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Directive is one directive or section with its exact position in the file,
// so edits replace only the bytes that must change.
type Directive struct {
	Name     string   // as written; compare with Is
	Args     []string // unquoted
	ArgSpans [][2]int // byte range of each argument, quotes included
	Start    int      // offset of the name (of '<' for a section)
	End      int      // offset just past the last argument (past '>' for a section)
	LineEnd  int      // offset of the terminating newline, or the end of the file
	Line     int
	Section  bool
	Block    []*Directive
	Parent   *Directive
	// Alt lists the template conditionals the directive sits in, outermost
	// first. Two directives in different arms of one conditional are
	// alternatives: a rendered file holds one of them, never both.
	Alt []AltArm
}

// AltArm is one arm of a template conditional ({% if %} / {% elif %} / {% else %}).
type AltArm struct {
	ID   int    // which conditional, unique within the file
	Arm  int    // 0 for the if arm, counting up
	Cond string // the arm's condition as written; "else of <if condition>" for an else arm
	Line int
}

// Exclusive reports whether a and b sit in different arms of the same
// template conditional.
func Exclusive(a, b *Directive) bool {
	for _, x := range a.Alt {
		for _, y := range b.Alt {
			if x.ID == y.ID && x.Arm != y.Arm {
				return true
			}
		}
	}
	return false
}

var jinjaStmt = regexp.MustCompile(`\{%[-+]?\s*(\w+)\s*(.*?)\s*[-+]?%\}`)

// trackAlts follows the Jinja conditionals opened and closed on one line.
func trackAlts(alts []AltArm, n *int, text string, line int) []AltArm {
	for _, m := range jinjaStmt.FindAllStringSubmatch(text, -1) {
		switch m[1] {
		case "if":
			*n++
			alts = append(alts[:len(alts):len(alts)], AltArm{ID: *n, Cond: "if " + m[2], Line: line})
		case "elif", "else":
			if len(alts) == 0 {
				continue
			}
			top := alts[len(alts)-1]
			cond := "elif " + m[2]
			if m[1] == "else" {
				first := strings.TrimPrefix(strings.TrimPrefix(top.Cond, "else of "), "elif ")
				cond = "else of " + first
			}
			alts = append(alts[:len(alts)-1:len(alts)-1], AltArm{ID: top.ID, Arm: top.Arm + 1, Cond: cond, Line: line})
		case "endif":
			if len(alts) > 0 {
				alts = alts[: len(alts)-1 : len(alts)-1]
			}
		}
	}
	return alts
}

// Config is a parsed file.
type Config struct {
	Data []byte
	Dirs []*Directive
}

// Is reports whether the directive has the given name. Apache directive
// names are case-insensitive.
func (d *Directive) Is(name string) bool { return strings.EqualFold(d.Name, name) }

func templated(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "${") || strings.Contains(s, "<%")
}

// Templated reports whether any argument contains template syntax.
func (d *Directive) Templated() bool {
	for _, a := range d.Args {
		if templated(a) {
			return true
		}
	}
	return false
}

// Walk visits every directive depth-first.
func (c *Config) Walk(fn func(*Directive)) { walk(c.Dirs, fn) }

func walk(ds []*Directive, fn func(*Directive)) {
	for _, d := range ds {
		fn(d)
		walk(d.Block, fn)
	}
}

func hasPrefix(b []byte, s string) bool { return len(b) >= len(s) && string(b[:len(s)]) == s }

// Parse reads Apache configuration: one directive per line, "\" at the end
// of a line continues it, <Name args> ... </Name> nest. It tolerates Jinja,
// ERB and Helm syntax, because the file that controls a setting is often a
// template: statement lines are skipped and expressions inside an argument
// stay part of it.
func Parse(data []byte) (*Config, error) {
	cfg := &Config{Data: data}
	var stack []*Directive
	add := func(d *Directive) {
		if len(stack) > 0 {
			d.Parent = stack[len(stack)-1]
			d.Parent.Block = append(d.Parent.Block, d)
		} else {
			cfg.Dirs = append(cfg.Dirs, d)
		}
	}
	pos, line := 0, 1
	var alts []AltArm
	nAlt := 0
	for pos < len(data) {
		// A logical line ends at the first newline not preceded by a backslash.
		end := pos
		for end < len(data) && !(data[end] == '\n' && !(end > pos && data[end-1] == '\\')) {
			end++
		}
		startLine := line
		line += strings.Count(string(data[pos:end]), "\n") + 1
		p := pos
		next := end + 1
		for p < end && (data[p] == ' ' || data[p] == '\t' || data[p] == '\r') {
			p++
		}
		rest := data[p:end]
		pos = next
		switch {
		case len(rest) == 0 || rest[0] == '#':
			continue
		case hasPrefix(rest, "{%") || hasPrefix(rest, "{#") || (hasPrefix(rest, "<%") && !hasPrefix(rest, "<%=")):
			if hasPrefix(rest, "{%") {
				alts = trackAlts(alts, &nAlt, string(rest), startLine)
			}
			continue // a template statement or comment
		case hasPrefix(rest, "</"):
			name := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(string(rest[2:])), ">"))
			if len(stack) == 0 || !stack[len(stack)-1].Is(name) {
				return nil, fmt.Errorf("apache: unexpected </%s> on line %d", name, startLine)
			}
			stack = stack[:len(stack)-1]
			continue
		}
		d := &Directive{Start: p, Line: startLine, LineEnd: end, Alt: alts}
		stop := end
		if rest[0] == '<' && !hasPrefix(rest, "<%") {
			d.Section = true
			p++
			// The section header ends at the last '>' on the line.
			stop = p
			for i := end - 1; i >= p; i-- {
				if data[i] == '>' {
					stop = i
					break
				}
			}
			if stop == p {
				return nil, fmt.Errorf("apache: section on line %d is not closed with '>'", startLine)
			}
		}
		words, spans := tokens(data, p, stop)
		if len(words) == 0 {
			continue
		}
		d.Name, d.Args, d.ArgSpans = words[0], words[1:], spans[1:]
		d.End = spans[len(spans)-1][1]
		if d.Section {
			d.End = stop + 1
		}
		add(d)
		if d.Section {
			stack = append(stack, d)
		}
	}
	if len(stack) > 0 {
		return nil, fmt.Errorf("apache: <%s> on line %d is never closed", stack[len(stack)-1].Name, stack[len(stack)-1].Line)
	}
	return cfg, nil
}

// tokens splits data[p:end] into words, honouring quotes, line continuations
// and template expressions.
func tokens(data []byte, p, end int) (words []string, spans [][2]int) {
	for p < end {
		c := data[p]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			p++
			continue
		}
		if c == '\\' && p+1 < end && (data[p+1] == '\n' || data[p+1] == '\r') {
			p++
			continue
		}
		start := p
		var sb strings.Builder
		if c == '"' || c == '\'' {
			quote := c
			p++
			for p < end && data[p] != quote {
				if data[p] == '\\' && p+1 < end && (data[p+1] == quote || data[p+1] == '\\') {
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
		} else {
		word:
			for p < end {
				c := data[p]
				switch {
				case c == ' ' || c == '\t' || c == '\r' || c == '\n':
					break word
				case c == '\\' && p+1 < end && data[p+1] == '\n':
					break word
				case hasPrefix(data[p:end], "{{"):
					p = copyThrough(&sb, data, p, end, "}}")
				case hasPrefix(data[p:end], "<%"):
					p = copyThrough(&sb, data, p, end, "%>")
				case hasPrefix(data[p:end], "${"):
					p = copyThrough(&sb, data, p, end, "}")
				default:
					sb.WriteByte(c)
					p++
				}
			}
		}
		words = append(words, sb.String())
		spans = append(spans, [2]int{start, p})
	}
	return words, spans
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

// indentOf returns the whitespace that starts the line containing offset.
func indentOf(data []byte, offset int) string {
	ls := offset
	for ls > 0 && data[ls-1] != '\n' {
		ls--
	}
	i := ls
	for i < offset && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	return string(data[ls:i])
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

// replaceArgs replaces arguments from index i to the last one.
func (e *edits) replaceArgs(d *Directive, i int, with string) {
	e.replace([2]int{d.ArgSpans[i][0], d.ArgSpans[len(d.ArgSpans)-1][1]}, with)
}

// insertAfter adds a new line below d, at d's indentation.
func (e *edits) insertAfter(data []byte, d *Directive, text string) {
	e.list = append(e.list, edit{d.LineEnd, d.LineEnd, "\n" + indentOf(data, d.Start) + text, len(e.list)})
}

// insertBefore adds a new line above d, at d's indentation.
func (e *edits) insertBefore(data []byte, d *Directive, text string) {
	e.list = append(e.list, edit{d.Start, d.Start, text + "\n" + indentOf(data, d.Start), len(e.list)})
}

// appendArgs adds words after d's last argument.
func (e *edits) appendArgs(d *Directive, text string) {
	e.list = append(e.list, edit{d.End, d.End, " " + text, len(e.list)})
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
