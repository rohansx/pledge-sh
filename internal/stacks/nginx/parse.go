// Package nginx locates TLS key exchange settings in nginx configuration,
// rewrites them with structured edits, and describes how to run them.
package nginx

import (
	"fmt"
	"strings"
)

// Directive is one nginx directive with its exact position in the file, so
// edits replace only the bytes that must change.
type Directive struct {
	Name     string
	Args     []string
	ArgSpans [][2]int // byte ranges of each argument, quotes included
	Start    int      // offset of the directive name
	End      int      // offset just past the terminating ';' or '}'
	Line     int
	HasBlock bool
	Block    []*Directive
	BlockEnd int // offset of the closing '}' when HasBlock
	Parent   *Directive
}

// Config is a parsed file.
type Config struct {
	Data []byte
	Dirs []*Directive
}

// Templated reports whether any argument contains template syntax.
func (d *Directive) Templated() bool {
	for _, a := range d.Args {
		if strings.Contains(a, "{{") || strings.Contains(a, "${") || strings.Contains(a, "<%") {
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

// Find returns all directives with the given name.
func (c *Config) Find(name string) []*Directive {
	var out []*Directive
	c.Walk(func(d *Directive) {
		if d.Name == name {
			out = append(out, d)
		}
	})
	return out
}

type parser struct {
	data []byte
	pos  int
	line int
}

// Parse tokenises nginx configuration. It tolerates Helm, Jinja, ERB and
// envsubst template syntax inside arguments, because the file that controls a
// setting is often a template.
func Parse(data []byte) (*Config, error) {
	p := &parser{data: data, line: 1}
	dirs, err := p.block(nil, false)
	if err != nil {
		return nil, err
	}
	return &Config{Data: data, Dirs: dirs}, nil
}

func (p *parser) skipSpace() {
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == '\n':
			p.line++
			p.pos++
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '#':
			for p.pos < len(p.data) && p.data[p.pos] != '\n' {
				p.pos++
			}
		case c == '{' && p.pos+1 < len(p.data) && (p.data[p.pos+1] == '%' || p.data[p.pos+1] == '#'):
			// Jinja statement or comment: {% ... %} / {# ... #}
			end := strings.Index(string(p.data[p.pos:]), string([]byte{p.data[p.pos+1], '}'}))
			if end < 0 {
				p.pos = len(p.data)
				return
			}
			p.line += strings.Count(string(p.data[p.pos:p.pos+end+2]), "\n")
			p.pos += end + 2
		default:
			return
		}
	}
}

// token reads one word, honouring quotes and template expressions.
func (p *parser) token() (string, [2]int, bool) {
	start := p.pos
	var sb strings.Builder
	if c := p.data[p.pos]; c == '"' || c == '\'' {
		quote := c
		p.pos++
		for p.pos < len(p.data) && p.data[p.pos] != quote {
			if p.data[p.pos] == '\\' && p.pos+1 < len(p.data) {
				sb.WriteByte(p.data[p.pos+1])
				p.pos += 2
				continue
			}
			if p.data[p.pos] == '\n' {
				p.line++
			}
			sb.WriteByte(p.data[p.pos])
			p.pos++
		}
		if p.pos >= len(p.data) {
			return "", [2]int{}, false
		}
		p.pos++
		return sb.String(), [2]int{start, p.pos}, true
	}
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		rest := p.data[p.pos:]
		switch {
		case hasPrefix(rest, "{{"):
			p.copyThrough(&sb, "}}")
		case hasPrefix(rest, "${"):
			p.copyThrough(&sb, "}")
		case hasPrefix(rest, "<%"):
			p.copyThrough(&sb, "%>")
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '{' || c == '}':
			return sb.String(), [2]int{start, p.pos}, sb.Len() > 0
		case c == '\\' && p.pos+1 < len(p.data):
			sb.WriteByte(c)
			sb.WriteByte(p.data[p.pos+1])
			p.pos += 2
		default:
			sb.WriteByte(c)
			p.pos++
		}
	}
	return sb.String(), [2]int{start, p.pos}, sb.Len() > 0
}

func hasPrefix(b []byte, s string) bool { return len(b) >= len(s) && string(b[:len(s)]) == s }

func (p *parser) copyThrough(sb *strings.Builder, closer string) {
	end := strings.Index(string(p.data[p.pos:]), closer)
	if end < 0 {
		sb.Write(p.data[p.pos:])
		p.pos = len(p.data)
		return
	}
	chunk := p.data[p.pos : p.pos+end+len(closer)]
	p.line += strings.Count(string(chunk), "\n")
	sb.Write(chunk)
	p.pos += len(chunk)
}

// skipExprLine skips a template expression that stands alone on its line,
// such as a Jinja macro call: it renders to directives this parser cannot
// see, and it is not a directive missing its semicolon.
func (p *parser) skipExprLine() bool {
	rest := p.data[p.pos:]
	if !hasPrefix(rest, "{{") {
		return false
	}
	end := strings.Index(string(rest), "}}")
	if end < 0 {
		return false
	}
	end += 2
	for i := end; i < len(rest) && rest[i] != '\n'; i++ {
		if rest[i] != ' ' && rest[i] != '\t' && rest[i] != '\r' {
			return false
		}
	}
	p.line += strings.Count(string(rest[:end]), "\n")
	p.pos += end
	return true
}

func (p *parser) block(parent *Directive, nested bool) ([]*Directive, error) {
	var out []*Directive
	for {
		p.skipSpace()
		if p.pos >= len(p.data) {
			if nested {
				return nil, fmt.Errorf("nginx: unexpected end of file, missing '}'")
			}
			return out, nil
		}
		if p.data[p.pos] == '}' {
			if !nested {
				return nil, fmt.Errorf("nginx: unexpected '}' on line %d", p.line)
			}
			return out, nil
		}
		if p.data[p.pos] == ';' {
			p.pos++
			continue
		}
		if p.skipExprLine() {
			continue
		}
		d := &Directive{Start: p.pos, Line: p.line, Parent: parent}
		name, _, ok := p.token()
		if !ok {
			return nil, fmt.Errorf("nginx: cannot read directive on line %d", p.line)
		}
		d.Name = name
		for {
			p.skipSpace()
			if p.pos >= len(p.data) {
				return nil, fmt.Errorf("nginx: directive %q on line %d is not terminated", d.Name, d.Line)
			}
			c := p.data[p.pos]
			if c == ';' {
				p.pos++
				d.End = p.pos
				break
			}
			if c == '{' && !hasPrefix(p.data[p.pos:], "{{") {
				p.pos++
				d.HasBlock = true
				inner, err := p.block(d, true)
				if err != nil {
					return nil, err
				}
				d.Block = inner
				d.BlockEnd = p.pos
				p.pos++ // closing brace
				d.End = p.pos
				break
			}
			if c == '}' {
				return nil, fmt.Errorf("nginx: directive %q on line %d is not terminated", d.Name, d.Line)
			}
			arg, span, ok := p.token()
			if !ok {
				return nil, fmt.Errorf("nginx: cannot read argument of %q on line %d", d.Name, d.Line)
			}
			d.Args = append(d.Args, arg)
			d.ArgSpans = append(d.ArgSpans, span)
		}
		out = append(out, d)
	}
}

// indentOf returns the whitespace that starts the line containing offset.
func indentOf(data []byte, offset int) string {
	ls := offset
	for ls > 0 && data[ls-1] != '\n' {
		ls--
	}
	i := ls
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	if i > offset {
		i = offset
	}
	return string(data[ls:i])
}

// ReplaceArgs returns data with the directive's arguments replaced.
func ReplaceArgs(data []byte, d *Directive, args string) []byte {
	if len(d.ArgSpans) == 0 {
		at := d.Start + len(d.Name)
		return splice(data, at, at, " "+args)
	}
	return splice(data, d.ArgSpans[0][0], d.ArgSpans[len(d.ArgSpans)-1][1], args)
}

// InsertAfter returns data with a new line placed after the directive, at
// the same indentation.
func InsertAfter(data []byte, d *Directive, line string) []byte {
	indent := indentOf(data, d.Start)
	at := d.End
	// Keep a trailing comment on the directive's own line.
	for at < len(data) && data[at] != '\n' {
		at++
	}
	return splice(data, at, at, "\n"+indent+line)
}

// InsertBefore returns data with a new line placed before the directive.
func InsertBefore(data []byte, d *Directive, line string) []byte {
	indent := indentOf(data, d.Start)
	return splice(data, d.Start, d.Start, line+"\n"+indent)
}

// InsertInBlock returns data with a new line placed first inside the block.
func InsertInBlock(data []byte, d *Directive, line string) []byte {
	indent := indentOf(data, d.Start) + "    "
	if len(d.Block) > 0 {
		indent = indentOf(data, d.Block[0].Start)
		return splice(data, d.Block[0].Start, d.Block[0].Start, line+"\n"+indent)
	}
	return splice(data, d.BlockEnd, d.BlockEnd, "\n"+indent+line+"\n"+indentOf(data, d.Start))
}

// Remove returns data without the directive and its line when it stood alone.
func Remove(data []byte, d *Directive) []byte {
	start, end := d.Start, d.End
	ls := start
	for ls > 0 && (data[ls-1] == ' ' || data[ls-1] == '\t') {
		ls--
	}
	le := end
	for le < len(data) && (data[le] == ' ' || data[le] == '\t') {
		le++
	}
	if (ls == 0 || data[ls-1] == '\n') && le < len(data) && data[le] == '\n' {
		return splice(data, ls, le+1, "")
	}
	return splice(data, start, end, "")
}

func splice(data []byte, from, to int, with string) []byte {
	out := make([]byte, 0, len(data)+len(with))
	out = append(out, data[:from]...)
	out = append(out, with...)
	return append(out, data[to:]...)
}
