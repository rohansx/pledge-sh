package pki

import "strings"

// A minimal reader for the parts of Terraform's HCL this stack needs:
// blocks, labels, and attributes with the exact byte range of each value.
// It does not evaluate expressions.

type hclAttr struct {
	name       string
	start, end int    // byte range of the whole expression
	raw        string // the expression as written
	// For a plain quoted string or a bare number: the content and its range.
	literal      bool
	value        string
	vstart, vend int
}

type hclBlock struct {
	typ        string
	labels     []string
	attrs      []*hclAttr
	blocks     []*hclBlock
	start      int // offset of the block's first byte
	bodyStart  int // just past "{"
	bodyEnd    int // offset of the closing "}"
	singleLine bool
}

func (b *hclBlock) attr(name string) *hclAttr {
	for _, a := range b.attrs {
		if a.name == name {
			return a
		}
	}
	return nil
}

func (b *hclBlock) child(typ string) *hclBlock {
	for _, c := range b.blocks {
		if c.typ == typ {
			return c
		}
	}
	return nil
}

type hclParser struct {
	data []byte
	pos  int
}

func isIdent(c byte) bool {
	return c == '_' || c == '-' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// skip moves past whitespace and comments. With newlines false it stops at
// a line break.
func (p *hclParser) skip(newlines bool) {
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r':
			p.pos++
		case c == '\n':
			if !newlines {
				return
			}
			p.pos++
		case c == '#' || c == '/' && p.pos+1 < len(p.data) && p.data[p.pos+1] == '/':
			for p.pos < len(p.data) && p.data[p.pos] != '\n' {
				p.pos++
			}
		case c == '/' && p.pos+1 < len(p.data) && p.data[p.pos+1] == '*':
			end := strings.Index(string(p.data[p.pos+2:]), "*/")
			if end < 0 {
				p.pos = len(p.data)
				return
			}
			p.pos += end + 4
		default:
			return
		}
	}
}

func (p *hclParser) quoted() (string, bool) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", false
	}
	start := p.pos + 1
	for i := start; i < len(p.data); i++ {
		switch p.data[i] {
		case '\\':
			i++
		case '"':
			p.pos = i + 1
			return string(p.data[start:i]), true
		case '\n':
			return "", false
		}
	}
	return "", false
}

// expression consumes one attribute value: up to the end of the line at
// bracket depth zero, honouring strings, heredocs and comments.
func (p *hclParser) expression() {
	depth := 0
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == '"':
			if _, ok := p.quoted(); !ok {
				p.pos++
			}
			continue
		case c == '<' && p.pos+1 < len(p.data) && p.data[p.pos+1] == '<':
			// Heredoc: <<EOT or <<-EOT up to a line holding only the marker.
			i := p.pos + 2
			if i < len(p.data) && p.data[i] == '-' {
				i++
			}
			j := i
			for j < len(p.data) && isIdent(p.data[j]) {
				j++
			}
			marker := string(p.data[i:j])
			rest := string(p.data[j:])
			found := false
			off := 0
			for _, line := range strings.SplitAfter(rest, "\n") {
				if off > 0 && strings.TrimSpace(line) == marker && marker != "" {
					p.pos = j + off + len(strings.TrimRight(line, "\n"))
					found = true
					break
				}
				off += len(line)
			}
			if !found {
				p.pos = len(p.data)
			}
			continue
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				return
			}
			depth--
		case c == '\n' && depth == 0:
			return
		case c == '#' || c == '/' && p.pos+1 < len(p.data) && (p.data[p.pos+1] == '/' || p.data[p.pos+1] == '*'):
			if depth == 0 {
				return
			}
			p.skip(true)
			continue
		}
		p.pos++
	}
}

func (p *hclParser) body(top bool) (attrs []*hclAttr, blocks []*hclBlock, ok bool) {
	for {
		p.skip(true)
		if p.pos >= len(p.data) {
			return attrs, blocks, top
		}
		if p.data[p.pos] == '}' {
			return attrs, blocks, !top
		}
		start := p.pos
		for p.pos < len(p.data) && isIdent(p.data[p.pos]) {
			p.pos++
		}
		if p.pos == start {
			return nil, nil, false
		}
		name := string(p.data[start:p.pos])
		p.skip(false)
		if p.pos < len(p.data) && p.data[p.pos] == '=' && !(p.pos+1 < len(p.data) && p.data[p.pos+1] == '=') {
			p.pos++
			p.skip(false)
			a := &hclAttr{name: name, start: p.pos}
			p.expression()
			a.end = p.pos
			for a.end > a.start && (p.data[a.end-1] == ' ' || p.data[a.end-1] == '\t' || p.data[a.end-1] == '\r') {
				a.end--
			}
			a.raw = string(p.data[a.start:a.end])
			switch {
			case len(a.raw) >= 2 && a.raw[0] == '"' && strings.Count(a.raw, `"`) == 2 && a.raw[len(a.raw)-1] == '"' && !strings.Contains(a.raw, "${"):
				a.literal, a.value, a.vstart, a.vend = true, a.raw[1:len(a.raw)-1], a.start+1, a.end-1
			case a.raw != "" && strings.Trim(a.raw, "0123456789") == "":
				a.literal, a.value, a.vstart, a.vend = true, a.raw, a.start, a.end
			}
			attrs = append(attrs, a)
			continue
		}
		b := &hclBlock{typ: name, start: start}
		for {
			p.skip(false)
			if p.pos >= len(p.data) {
				return nil, nil, false
			}
			if p.data[p.pos] == '{' {
				break
			}
			if l, ok := p.quoted(); ok {
				b.labels = append(b.labels, l)
				continue
			}
			ls := p.pos
			for p.pos < len(p.data) && isIdent(p.data[p.pos]) {
				p.pos++
			}
			if p.pos == ls {
				return nil, nil, false
			}
			b.labels = append(b.labels, string(p.data[ls:p.pos]))
		}
		p.pos++
		b.bodyStart = p.pos
		var ok bool
		b.attrs, b.blocks, ok = p.body(false)
		if !ok || p.pos >= len(p.data) {
			return nil, nil, false
		}
		b.bodyEnd = p.pos
		b.singleLine = !strings.Contains(string(p.data[b.bodyStart:b.bodyEnd]), "\n")
		p.pos++
		blocks = append(blocks, b)
	}
}

// parseHCL returns the top-level blocks of a Terraform file.
func parseHCL(data []byte) ([]*hclBlock, bool) {
	p := &hclParser{data: data}
	_, blocks, ok := p.body(true)
	return blocks, ok
}
