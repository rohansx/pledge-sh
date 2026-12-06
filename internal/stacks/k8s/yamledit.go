package k8s

// Structured YAML edits: locate a node with yaml.v3, change its exact byte
// range, and let the caller re-parse the result. Nothing here re-serialises a
// document, so bytes outside the edited range never change.
//
// This file is kept identical in the envoy, k8s and aws stacks (each stack is
// one self-contained package); only the package clause differs.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ydoc is a parsed YAML (or JSON) stream with the offsets needed for edits.
type ydoc struct {
	data  []byte
	orig  []byte       // the file before maskTemplate, or nil
	lines []int        // byte offset of the start of each line
	docs  []*yaml.Node // one DocumentNode per document in the stream
}

func parseYAML(data []byte) (*ydoc, error) {
	d := &ydoc{data: data, lines: []int{0}}
	for i, b := range data {
		if b == '\n' {
			d.lines = append(d.lines, i+1)
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
			d.docs = append(d.docs, &n)
		}
	}
	return d, nil
}

// roots returns the top-level node of every document.
func (d *ydoc) roots() []*yaml.Node {
	out := make([]*yaml.Node, 0, len(d.docs))
	for _, doc := range d.docs {
		out = append(out, doc.Content[0])
	}
	return out
}

// off converts a node's line and column to a byte offset. yaml.v3 counts
// columns in characters, so multi-byte text earlier on the line is walked.
func (d *ydoc) off(n *yaml.Node) int {
	if n.Line < 1 || n.Line > len(d.lines) {
		return -1
	}
	o := d.lines[n.Line-1]
	for c := 1; c < n.Column && o < len(d.data); c++ {
		_, size := utf8.DecodeRune(d.data[o:])
		o += size
	}
	return o
}

// lineStart returns the offset of the first byte of the line holding o.
func (d *ydoc) lineStart(o int) int {
	return bytes.LastIndexByte(d.data[:o], '\n') + 1
}

// standalone reports whether only indentation precedes offset o on its line.
func (d *ydoc) standalone(o int) bool {
	return strings.TrimLeft(string(d.data[d.lineStart(o):o]), " \t") == ""
}

// deref follows an alias to the node it names.
func deref(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

// mapGet returns the key and value nodes of a mapping entry. The value is
// returned as written: an alias is not followed.
func mapGet(m *yaml.Node, key string) (k, v *yaml.Node) {
	m = deref(m)
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}

// mapPath follows keys through nested mappings, resolving aliases.
func mapPath(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		_, v := mapGet(n, k)
		if v == nil {
			return nil
		}
		n = deref(v)
	}
	return n
}

// scalarText returns a scalar's value, or "" for anything else.
func scalarText(n *yaml.Node) string {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// skipProps moves past a tag ("!Ref") or anchor ("&name") that precedes a
// node's content.
func (d *ydoc) skipProps(o int) int {
	for o < len(d.data) && (d.data[o] == '!' || d.data[o] == '&') {
		for o < len(d.data) && !strings.ContainsRune(" \t\r\n", rune(d.data[o])) {
			o++
		}
		for o < len(d.data) && (d.data[o] == ' ' || d.data[o] == '\t') {
			o++
		}
	}
	return o
}

// scalarSpan returns the byte range of a scalar's content, without quotes.
// It fails for block scalars, multi-line scalars and quoted text with
// escapes, where the bytes in the file are not the value itself.
func (d *ydoc) scalarSpan(n *yaml.Node) (start, end int, ok bool) {
	if n == nil || n.Kind != yaml.ScalarNode {
		return 0, 0, false
	}
	start = d.off(n)
	if start < 0 || start > len(d.data) {
		return 0, 0, false
	}
	start = d.skipProps(start)
	if start < len(d.data) && (d.data[start] == '"' || d.data[start] == '\'') {
		start++
	}
	end = start + len(n.Value)
	if end > len(d.data) || string(d.data[start:end]) != n.Value {
		return 0, 0, false
	}
	return start, end, true
}

// nodeSpan returns the byte range of a whole node: a scalar with its quotes,
// a flow collection with its brackets, or a block collection from its first
// entry to the end of its last scalar.
func (d *ydoc) nodeSpan(n *yaml.Node) (start, end int, ok bool) {
	if n == nil {
		return 0, 0, false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		s, e, ok := d.scalarSpan(n)
		if !ok {
			return 0, 0, false
		}
		if s > 0 && (d.data[s-1] == '"' || d.data[s-1] == '\'') && e < len(d.data) && d.data[e] == d.data[s-1] {
			return s - 1, e + 1, true
		}
		return s, e, true
	case yaml.SequenceNode, yaml.MappingNode:
		start = d.off(n)
		if start < 0 {
			return 0, 0, false
		}
		if n.Style&yaml.FlowStyle != 0 {
			start = d.skipProps(start)
			end, ok = d.flowEnd(start)
			return start, end, ok
		}
		if len(n.Content) == 0 {
			return 0, 0, false
		}
		_, end, ok = d.nodeSpan(n.Content[len(n.Content)-1])
		return start, end, ok
	}
	return 0, 0, false
}

// flowEnd returns the offset just past the bracket matching the one at o.
func (d *ydoc) flowEnd(o int) (int, bool) {
	if o >= len(d.data) || (d.data[o] != '[' && d.data[o] != '{') {
		return 0, false
	}
	depth := 0
	for i := o; i < len(d.data); i++ {
		switch c := d.data[i]; c {
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 {
				return i + 1, true
			}
		case '"':
			for i++; i < len(d.data) && d.data[i] != '"'; i++ {
				if d.data[i] == '\\' {
					i++
				}
			}
		case '\'':
			for i++; i < len(d.data); i++ {
				if d.data[i] == '\'' {
					if i+1 < len(d.data) && d.data[i+1] == '\'' {
						i++
						continue
					}
					break
				}
			}
		}
	}
	return 0, false
}

// splice returns the data with [start,end) replaced by text.
func (d *ydoc) splice(start, end int, text string) []byte {
	src := d.data
	if d.orig != nil {
		src = d.orig // write the template text, not its mask
	}
	out := make([]byte, 0, len(src)+len(text))
	out = append(out, src[:start]...)
	out = append(out, text...)
	return append(out, src[end:]...)
}

// isChartTemplate reports whether a file is Helm template text: under a
// templates directory, with template actions in it.
func isChartTemplate(rel string, data []byte) bool {
	return (strings.HasPrefix(rel, "templates/") || strings.Contains(rel, "/templates/")) && bytes.Contains(data, []byte("{{"))
}

// maskTemplate hides Helm template actions so the text parses as YAML,
// keeping every byte offset and line: an action alone on its line becomes a
// comment, and one inside a line becomes as many x's. What the template
// would render there is not known; the YAML around it is.
func maskTemplate(data []byte) []byte {
	out := append([]byte(nil), data...)
	for i := 0; i+1 < len(out); i++ {
		if out[i] != '{' || out[i+1] != '{' {
			continue
		}
		end := bytes.Index(out[i:], []byte("}}"))
		if end < 0 {
			break
		}
		end += i + 2
		ls := bytes.LastIndexByte(out[:i], '\n') + 1
		le := bytes.IndexByte(out[end:], '\n')
		if le < 0 {
			le = len(out)
		} else {
			le += end
		}
		alone := len(bytes.TrimSpace(out[ls:i])) == 0 && len(bytes.TrimSpace(out[end:le])) == 0
		for j := i; j < end; j++ {
			if out[j] == '\n' {
				continue
			}
			switch {
			case alone && j == i:
				out[j] = '#'
			case alone:
				out[j] = ' '
			default:
				out[j] = 'x'
			}
		}
		i = end - 1
	}
	return out
}

// parseTemplate parses Helm template text through maskTemplate; edits are
// spliced into the original text.
func parseTemplate(data []byte) (*ydoc, error) {
	d, err := parseYAML(maskTemplate(data))
	if err != nil {
		return nil, err
	}
	d.orig = data
	return d, nil
}

// setScalar replaces a scalar's content, keeping its quoting.
func (d *ydoc) setScalar(n *yaml.Node, value string) ([]byte, error) {
	s, e, ok := d.scalarSpan(n)
	if !ok {
		return nil, fmt.Errorf("line %d: the value is not a simple scalar that can be edited in place", n.Line)
	}
	return d.splice(s, e, value), nil
}

// quoteOf returns the quote character a scalar is written with, or 0.
func (d *ydoc) quoteOf(n *yaml.Node) byte {
	if n == nil || n.Kind != yaml.ScalarNode {
		return 0
	}
	switch n.Style {
	case yaml.DoubleQuotedStyle:
		return '"'
	case yaml.SingleQuotedStyle:
		return '\''
	}
	return 0
}

func quoted(s string, q byte) string {
	if q == 0 {
		return s
	}
	return string(q) + s + string(q)
}

// setList replaces a list of scalars with new items, keeping the list's
// style (flow or block) and the quoting of its first item. A scalar where a
// list was expected becomes a flow list.
func (d *ydoc) setList(n *yaml.Node, items []string) ([]byte, error) {
	s, e, ok := d.nodeSpan(n)
	if !ok {
		return nil, fmt.Errorf("line %d: the list cannot be edited in place", n.Line)
	}
	var q byte
	switch {
	case n.Kind == yaml.ScalarNode:
		q = d.quoteOf(n)
	case n.Kind == yaml.SequenceNode && len(n.Content) > 0:
		q = d.quoteOf(n.Content[0])
	}
	qs := make([]string, len(items))
	for i, it := range items {
		qs[i] = quoted(it, q)
	}
	if n.Kind == yaml.SequenceNode && n.Style&yaml.FlowStyle == 0 {
		indent := strings.Repeat(" ", n.Column-1)
		return d.splice(s, e, "- "+strings.Join(qs, "\n"+indent+"- ")), nil
	}
	return d.splice(s, e, "["+strings.Join(qs, ", ")+"]"), nil
}

// yval is a small value tree for text that an edit inserts.
type yval struct {
	scalar string
	quote  byte     // quote character for a scalar, or 0
	list   []string // a list of plain scalars, rendered in flow style
	keys   []string // a mapping, in order
	vals   []yval
	kind   byte // 's' scalar, 'l' list, 'm' mapping
}

func ys(v string) yval           { return yval{kind: 's', scalar: v} }
func yq(v string, q byte) yval   { return yval{kind: 's', scalar: v, quote: q} }
func yl(items ...string) yval    { return yval{kind: 'l', list: items} }
func ym(key string, v yval) yval { return yval{kind: 'm', keys: []string{key}, vals: []yval{v}} }
func (v yval) with(k string, x yval) yval {
	v.keys, v.vals = append(v.keys, k), append(v.vals, x)
	return v
}

// flow renders a value on one line. With json set, keys and strings are
// double-quoted so the text is valid in a JSON document.
func (v yval) flow(json bool) string {
	q := func(s string, own byte) string {
		if json {
			return `"` + s + `"`
		}
		return quoted(s, own)
	}
	switch v.kind {
	case 'l':
		items := make([]string, len(v.list))
		for i, it := range v.list {
			items[i] = q(it, 0)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case 'm':
		parts := make([]string, len(v.keys))
		for i, k := range v.keys {
			parts[i] = q(k, 0) + ": " + v.vals[i].flow(json)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return q(v.scalar, v.quote)
}

// block renders "key: value" lines at the given indentation, without a
// trailing newline.
func (v yval) block(key, indent string) string {
	if v.kind != 'm' {
		return indent + key + ": " + v.flow(false)
	}
	lines := []string{indent + key + ":"}
	for i, k := range v.keys {
		lines = append(lines, v.vals[i].block(k, indent+"  "))
	}
	return strings.Join(lines, "\n")
}

// addKey inserts a new entry into a mapping. In a block mapping the entry
// becomes a new line above the first key that starts its own line; in a flow
// mapping (including JSON) it becomes the first entry.
func (d *ydoc) addKey(m *yaml.Node, key string, v yval) ([]byte, error) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, errors.New("not a mapping")
	}
	if m.Style&yaml.FlowStyle != 0 {
		open := d.skipProps(d.off(m))
		if open < 0 || open >= len(d.data) || d.data[open] != '{' {
			return nil, fmt.Errorf("line %d: cannot find the mapping's opening brace", m.Line)
		}
		if len(m.Content) == 0 {
			return d.splice(open+1, open+1, key+": "+v.flow(false)), nil
		}
		first := m.Content[0]
		at := d.off(first)
		json := d.quoteOf(first) == '"'
		k := key
		if json {
			k = `"` + key + `"`
		}
		if first.Line > m.Line && d.standalone(at) {
			indent := string(d.data[d.lineStart(at):at])
			return d.splice(at, at, k+": "+v.flow(json)+",\n"+indent), nil
		}
		return d.splice(at, at, k+": "+v.flow(json)+", "), nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		at := d.off(m.Content[i])
		if at < 0 || !d.standalone(at) {
			continue
		}
		ls := d.lineStart(at)
		return d.splice(ls, ls, v.block(key, string(d.data[ls:at]))+"\n"), nil
	}
	return nil, fmt.Errorf("line %d: no place to add %q without reformatting the mapping", m.Line, key)
}

// walk visits every node below n, parents first. Aliases are not followed,
// so a node shared through an anchor is visited once, where it is defined.
func walk(n *yaml.Node, fn func(n *yaml.Node, path []*yaml.Node)) {
	var rec func(n *yaml.Node, path []*yaml.Node)
	rec = func(n *yaml.Node, path []*yaml.Node) {
		fn(n, path)
		if n.Kind == yaml.AliasNode {
			return
		}
		path = append(path, n)
		for _, c := range n.Content {
			rec(c, path)
		}
	}
	rec(n, nil)
}
