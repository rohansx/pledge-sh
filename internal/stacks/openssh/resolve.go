package openssh

import (
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// yamlList is a top-level YAML sequence of scalars, such as an Ansible role
// default, with the byte range of its items for structured edits.
type yamlList struct {
	File    string
	Name    string
	Items   []string
	KeyLine int
	// start and end delimit the item lines (block style) in the file; for an
	// inline value ("[]" or "[a, b]") they delimit the value itself.
	start, end int
	inline     bool
	indent     string
}

var (
	joinExprRE = regexp.MustCompile(`^\{\{\s*\(?\s*([A-Za-z_]\w*(?:\s*\+\s*[A-Za-z_]\w*)*)\s*\)?\s*\|\s*join\(\s*['"],['"]\s*\)\s*\}\}$`)
	loopVarRE  = regexp.MustCompile(`^\{\{\s*([A-Za-z_]\w*)\s*\}\}$`)
)

// roleVarFiles lists where an Ansible role defines the variables a template
// under <role>/templates uses.
func roleVarFiles(templateRel string) []string {
	dir := path.Dir(templateRel)
	for dir != "." && path.Base(dir) != "templates" {
		dir = path.Dir(dir)
	}
	if path.Base(dir) != "templates" {
		return nil
	}
	role := path.Dir(dir)
	return []string{path.Join(role, "vars/main.yml"), path.Join(role, "defaults/main.yml"), path.Join(role, "vars/main.yaml"), path.Join(role, "defaults/main.yaml")}
}

func (sc *scanResult) lookupList(templateRel, name string) *yamlList {
	for _, f := range roleVarFiles(templateRel) {
		data, err := sc.r.Read(f)
		if err != nil {
			continue
		}
		if l := findYAMLList(f, data, name); l != nil {
			return l
		}
	}
	return nil
}

// resolveLists traces `{{ (a + b) | join(',') }}` to the lists it joins.
// It returns nil unless every variable is a list of plain strings.
func (sc *scanResult) resolveLists(templateRel, value string) []*yamlList {
	m := joinExprRE.FindStringSubmatch(strings.TrimSpace(value))
	if m == nil {
		return nil
	}
	var out []*yamlList
	for _, name := range strings.Split(m[1], "+") {
		l := sc.lookupList(templateRel, strings.TrimSpace(name))
		if l == nil {
			return nil
		}
		out = append(out, l)
	}
	return out
}

// resolveLoopList traces `HostKey {{ key }}` inside `{% for key in var %}`.
func (sc *scanResult) resolveLoopList(s *source, d *Directive) *yamlList {
	m := loopVarRE.FindStringSubmatch(strings.TrimSpace(d.Value))
	if m == nil {
		return nil
	}
	loop := regexp.MustCompile(`\{%-?\s*for\s+` + regexp.QuoteMeta(m[1]) + `\s+in\s+([A-Za-z_]\w*)\s*-?%\}`).FindSubmatch(s.cfg.Data[:d.Start])
	if loop == nil {
		return nil
	}
	return sc.lookupList(s.rel, string(loop[1]))
}

// findYAMLList finds a top-level key whose value is a sequence of scalars.
func findYAMLList(file string, data []byte, name string) *yamlList {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil
	}
	m := doc.Content[0]
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Value != name || v.Kind != yaml.SequenceNode {
			continue
		}
		l := &yamlList{File: file, Name: name, KeyLine: k.Line}
		for _, it := range v.Content {
			if it.Kind != yaml.ScalarNode {
				return nil
			}
			l.Items = append(l.Items, it.Value)
		}
		lineStart := func(n int) int { // byte offset of 1-based line n
			pos := 0
			for line := 1; line < n && pos < len(data); line++ {
				i := strings.IndexByte(string(data[pos:]), '\n')
				if i < 0 {
					return len(data)
				}
				pos += i + 1
			}
			return pos
		}
		if v.Style&yaml.FlowStyle != 0 || len(v.Content) == 0 {
			// Inline: the value runs from its column to the end of the line.
			l.inline = true
			l.start = lineStart(v.Line) + v.Column - 1
			l.end = lineStart(v.Line + 1)
			if l.end > l.start && data[l.end-1] == '\n' {
				l.end--
			}
			if i := strings.Index(string(data[l.start:l.end]), "]"); i >= 0 {
				l.end = l.start + i + 1
			} else {
				return nil // a flow sequence spanning lines: leave it alone
			}
			return l
		}
		first, last := v.Content[0], v.Content[len(v.Content)-1]
		l.start, l.end = lineStart(first.Line), lineStart(last.Line+1)
		line := string(data[l.start:lineStart(first.Line+1)])
		l.indent = line[:len(line)-len(strings.TrimLeft(line, " "))]
		// Every item must sit on its own "- value" line.
		if last.Line-first.Line+1 != len(v.Content) {
			return nil
		}
		return l
	}
	return nil
}

// render writes the list's items in the file's own style.
func (l *yamlList) render(items []string) string {
	if l.inline {
		return "[" + strings.Join(items, ", ") + "]"
	}
	var sb strings.Builder
	for _, it := range items {
		sb.WriteString(l.indent + "- " + it + "\n")
	}
	return sb.String()
}
