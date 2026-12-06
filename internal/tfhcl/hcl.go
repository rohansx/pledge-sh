// Package tfhcl reads Terraform files for the cloud load balancer stacks:
// the block structure of each file, and the trace from an attribute to the
// literal a variable default or a local gives it. The parser is the one the
// AWS stack carries (internal/stacks/aws/hcl.go), exported.
package tfhcl

// A small reader for Terraform's HCL: blocks, labels, attributes and the
// byte range of every attribute's expression. It understands enough of the
// expression grammar (strings with interpolation, heredocs, brackets,
// comments) to know where an expression ends; it does not evaluate anything.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Attr is one "name = expression" with the byte range of the expression.
type Attr struct {
	Name      string
	Start     int // first byte of the name
	EqCol     int // column of "=", counted from the start of the line
	ExprStart int
	ExprEnd   int // exclusive, trailing space trimmed
	Line      int
}

// Block is one block with its labels, attributes and nested blocks.
type Block struct {
	Type      string
	Labels    []string
	Start     int // first byte of the block type
	BodyStart int // just after "{"
	End       int // just after "}"
	Line      int
	Attrs     []*Attr
	Blocks    []*Block
}

// Attr returns the named attribute, or nil.
func (b *Block) Attr(name string) *Attr {
	for _, a := range b.Attrs {
		if a.Name == name {
			return a
		}
	}
	return nil
}

type hclParser struct {
	data []byte
	pos  int
}

func (p *hclParser) errf(format string, args ...any) error {
	return fmt.Errorf("hcl: line %d: %s", 1+strings.Count(string(p.data[:min(p.pos, len(p.data))]), "\n"), fmt.Sprintf(format, args...))
}

func (p *hclParser) line(o int) int { return 1 + strings.Count(string(p.data[:o]), "\n") }

// skipComment consumes a comment starting at pos, if there is one.
func (p *hclParser) skipComment() bool {
	d := p.data
	switch {
	case p.pos < len(d) && d[p.pos] == '#', p.pos+1 < len(d) && d[p.pos] == '/' && d[p.pos+1] == '/':
		for p.pos < len(d) && d[p.pos] != '\n' {
			p.pos++
		}
		return true
	case p.pos+1 < len(d) && d[p.pos] == '/' && d[p.pos+1] == '*':
		end := strings.Index(string(d[p.pos+2:]), "*/")
		if end < 0 {
			p.pos = len(d)
		} else {
			p.pos += end + 4
		}
		return true
	}
	return false
}

// skipSpace consumes whitespace and comments; newlines too when nl is set.
func (p *hclParser) skipSpace(nl bool) {
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == ' ' || c == '\t' || c == '\r' || (nl && c == '\n') {
			p.pos++
			continue
		}
		if !p.skipComment() {
			return
		}
	}
}

func isIdent(c byte, first bool) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (!first && (c == '-' || (c >= '0' && c <= '9')))
}

func (p *hclParser) ident() string {
	start := p.pos
	for p.pos < len(p.data) && isIdent(p.data[p.pos], p.pos == start) {
		p.pos++
	}
	return string(p.data[start:p.pos])
}

// str consumes a quoted string, including ${...} interpolations that may
// themselves hold strings.
func (p *hclParser) str() error {
	p.pos++ // opening quote
	for p.pos < len(p.data) {
		switch c := p.data[p.pos]; {
		case c == '\\':
			p.pos += 2
		case c == '"':
			p.pos++
			return nil
		case (c == '$' || c == '%') && p.pos+1 < len(p.data) && p.data[p.pos+1] == '{':
			p.pos += 2
			if err := p.balanced('}'); err != nil {
				return err
			}
		case c == '\n':
			return p.errf("unterminated string")
		default:
			p.pos++
		}
	}
	return p.errf("unterminated string")
}

// balanced consumes input up to and including the closing bracket.
func (p *hclParser) balanced(closer byte) error {
	for p.pos < len(p.data) {
		if p.skipComment() {
			continue
		}
		c := p.data[p.pos]
		switch {
		case c == closer:
			p.pos++
			return nil
		case c == '"':
			if err := p.str(); err != nil {
				return err
			}
		case c == '<' && p.heredoc():
		case c == '(' || c == '[' || c == '{':
			p.pos++
			if err := p.balanced(map[byte]byte{'(': ')', '[': ']', '{': '}'}[c]); err != nil {
				return err
			}
		default:
			p.pos++
		}
	}
	return p.errf("missing %q", closer)
}

var heredocRE = regexp.MustCompile(`^<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\r?\n`)

// heredoc consumes a heredoc starting at pos, if there is one.
func (p *hclParser) heredoc() bool {
	m := heredocRE.FindSubmatch(p.data[p.pos:])
	if m == nil {
		return false
	}
	p.pos += len(m[0])
	for p.pos < len(p.data) {
		end := strings.IndexByte(string(p.data[p.pos:]), '\n')
		line := p.data[p.pos:]
		if end >= 0 {
			line = p.data[p.pos : p.pos+end]
		}
		p.pos += len(line)
		if strings.TrimSpace(string(line)) == string(m[1]) {
			return true
		}
		if end < 0 {
			break
		}
		p.pos++
	}
	return true
}

// expr consumes one attribute expression: everything up to the end of the
// line, with brackets, strings and heredocs kept whole.
func (p *hclParser) expr() error {
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == '\n' || c == '}':
			return nil
		case c == '#' || (c == '/' && p.pos+1 < len(p.data) && (p.data[p.pos+1] == '/' || p.data[p.pos+1] == '*')):
			if c == '/' && p.data[p.pos+1] == '*' {
				p.skipComment()
				continue
			}
			return nil
		case c == '"':
			if err := p.str(); err != nil {
				return err
			}
		case c == '<' && p.heredoc():
			return nil
		case c == '(' || c == '[' || c == '{':
			p.pos++
			if err := p.balanced(map[byte]byte{'(': ')', '[': ']', '{': '}'}[c]); err != nil {
				return err
			}
		default:
			p.pos++
		}
	}
	return nil
}

// body parses attributes and blocks until the closing brace (or the end of
// the file at the top level).
func (p *hclParser) body(top bool) ([]*Attr, []*Block, error) {
	var attrs []*Attr
	var blocks []*Block
	for {
		p.skipSpace(true)
		if p.pos >= len(p.data) {
			if top {
				return attrs, blocks, nil
			}
			return nil, nil, p.errf("missing closing brace")
		}
		if p.data[p.pos] == '}' && !top {
			p.pos++
			return attrs, blocks, nil
		}
		start := p.pos
		var name string
		if p.data[p.pos] == '"' {
			// Quoted keys appear in object-style bodies; treat them as names.
			if err := p.str(); err != nil {
				return nil, nil, err
			}
			name = strings.Trim(string(p.data[start:p.pos]), `"`)
		} else if name = p.ident(); name == "" {
			return nil, nil, p.errf("unexpected %q", p.data[p.pos])
		}
		p.skipSpace(false)
		if p.pos < len(p.data) && p.data[p.pos] == '=' && !(p.pos+1 < len(p.data) && p.data[p.pos+1] == '=') {
			a := &Attr{Name: name, Start: start, Line: p.line(start), EqCol: p.pos - (strings.LastIndexByte(string(p.data[:p.pos]), '\n') + 1)}
			p.pos++
			p.skipSpace(false)
			a.ExprStart = p.pos
			if err := p.expr(); err != nil {
				return nil, nil, err
			}
			a.ExprEnd = a.ExprStart + len(strings.TrimRight(string(p.data[a.ExprStart:p.pos]), " \t\r"))
			attrs = append(attrs, a)
			continue
		}
		b := &Block{Type: name, Start: start, Line: p.line(start)}
		for {
			p.skipSpace(false)
			if p.pos >= len(p.data) {
				return nil, nil, p.errf("block %q has no body", name)
			}
			if p.data[p.pos] == '{' {
				break
			}
			ls := p.pos
			if p.data[p.pos] == '"' {
				if err := p.str(); err != nil {
					return nil, nil, err
				}
				b.Labels = append(b.Labels, strings.Trim(string(p.data[ls:p.pos]), `"`))
			} else if l := p.ident(); l != "" {
				b.Labels = append(b.Labels, l)
			} else {
				return nil, nil, p.errf("unexpected %q after %q", p.data[p.pos], name)
			}
		}
		p.pos++
		b.BodyStart = p.pos
		var err error
		if b.Attrs, b.Blocks, err = p.body(false); err != nil {
			return nil, nil, err
		}
		b.End = p.pos
		blocks = append(blocks, b)
	}
}

// ParseAttrs returns the top-level attributes of a variable definitions
// (.tfvars) file.
func ParseAttrs(data []byte) ([]*Attr, error) {
	p := &hclParser{data: data}
	attrs, _, err := p.body(true)
	return attrs, err
}

var indexRefRE = regexp.MustCompile(`^(var|local)\.([A-Za-z_][A-Za-z0-9_-]*)\[(\d+)\]$`)

// IndexRef recognises what hclRef does, and var.NAME[N]; idx is -1
// without an index.
func IndexRef(expr string) (kind, name string, idx int, ok bool) {
	if k, n, ok := Ref(expr); ok {
		return k, n, -1, true
	}
	if m := indexRefRE.FindStringSubmatch(expr); m != nil {
		i, _ := strconv.Atoi(m[3])
		return m[1], m[2], i, true
	}
	return "", "", -1, false
}

// listElem finds element i of a list of simple values, ["a", "b"], and
// returns its byte range in expr.
func listElem(expr string, i int) (start, end int, ok bool) {
	t := strings.TrimSpace(expr)
	if !strings.HasPrefix(t, "[") || !strings.HasSuffix(t, "]") {
		return 0, 0, false
	}
	off := strings.Index(expr, "[") + 1
	n, depth, inStr, from := 0, 0, false, off
	for j := off; j < len(expr); j++ {
		c := expr[j]
		switch {
		case inStr:
			if c == '\\' {
				j++
			} else if c == '"' {
				inStr = false
			}
			continue
		case c == '"':
			inStr = true
		case c == '[' || c == '{' || c == '(':
			depth++
		case (c == ']' || c == '}' || c == ')') && depth > 0:
			depth--
		case (c == ',' || c == ']') && depth == 0:
			if n == i {
				s, e := from, j
				for s < e && strings.ContainsRune(" \t\r\n", rune(expr[s])) {
					s++
				}
				for e > s && strings.ContainsRune(" \t\r\n", rune(expr[e-1])) {
					e--
				}
				return s, e, s < e
			}
			n++
			from = j + 1
			if c == ']' {
				return 0, 0, false
			}
		}
	}
	return 0, 0, false
}

// Parse returns the top-level blocks of a Terraform file.
func Parse(data []byte) ([]*Block, error) {
	p := &hclParser{data: data}
	_, blocks, err := p.body(true)
	return blocks, err
}

var (
	hclStringRE = regexp.MustCompile(`^"([^"\\$%]*)"$`)
	hclRefRE    = regexp.MustCompile(`^(?:"\$\{\s*)?(var|local)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\s*\}")?$`)
)

// Literal returns the value of a plain quoted string expression.
func Literal(expr string) (string, bool) {
	if m := hclStringRE.FindStringSubmatch(expr); m != nil {
		return m[1], true
	}
	return "", false
}

// Ref recognises var.NAME and local.NAME, bare or as "${...}".
func Ref(expr string) (kind, name string, ok bool) {
	if m := hclRefRE.FindStringSubmatch(expr); m != nil && strings.HasPrefix(expr, `"`) == strings.HasSuffix(expr, `"`) {
		return m[1], m[2], true
	}
	return "", "", false
}
