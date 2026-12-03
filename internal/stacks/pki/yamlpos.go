package pki

import (
	"bytes"
	"io"

	"gopkg.in/yaml.v3"
)

// yamlFile is a YAML stream parsed with positions. Go template actions
// (Helm) are blanked out first, byte for byte, so offsets in the parsed
// tree are offsets in the real file.
type yamlFile struct {
	data    []byte
	lines   []int
	docs    []*yaml.Node
	actions map[int]string // offset of a placeholder -> the template action it stands for
}

// blankTemplates replaces every {{ ... }} action with text of the same
// length: spaces when the action is alone on its line (control flow), a
// placeholder word when it stands for a value.
func blankTemplates(data []byte) ([]byte, map[int]string) {
	if !bytes.Contains(data, []byte("{{")) {
		return data, nil
	}
	type span struct{ start, end int }
	var spans []span
	inside := make([]bool, len(data))
	for i := 0; i+1 < len(data); {
		if data[i] != '{' || data[i+1] != '{' {
			i++
			continue
		}
		j := bytes.Index(data[i+2:], []byte("}}"))
		if j < 0 {
			break
		}
		end := i + 2 + j + 2
		spans = append(spans, span{i, end})
		for k := i; k < end; k++ {
			inside[k] = true
		}
		i = end
	}
	// A line is control flow when nothing but actions is written on it.
	lineOnlyActions := func(at int) bool {
		ls := bytes.LastIndexByte(data[:at], '\n') + 1
		for k := ls; k < len(data) && data[k] != '\n'; k++ {
			if !inside[k] && data[k] != ' ' && data[k] != '\t' && data[k] != '\r' {
				return false
			}
		}
		return true
	}
	out := append([]byte{}, data...)
	actions := map[int]string{}
	for _, sp := range spans {
		alone := lineOnlyActions(sp.start) && lineOnlyActions(sp.end-1)
		for k := sp.start; k < sp.end; k++ {
			switch {
			case data[k] == '\n':
			case alone:
				out[k] = ' '
			default:
				out[k] = 'T'
			}
		}
		if !alone {
			actions[sp.start] = string(data[sp.start:sp.end])
		}
	}
	return out, actions
}

func parseYAML(data []byte) (*yamlFile, bool) {
	clean, actions := blankTemplates(data)
	f := &yamlFile{data: data, lines: lineStarts(data), actions: actions}
	dec := yaml.NewDecoder(bytes.NewReader(clean))
	for {
		var n yaml.Node
		err := dec.Decode(&n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		if len(n.Content) > 0 {
			f.docs = append(f.docs, n.Content[0])
		}
	}
	return f, len(f.docs) > 0
}

func (f *yamlFile) offset(n *yaml.Node) int {
	if n.Line < 1 || n.Line > len(f.lines) {
		return -1
	}
	return f.lines[n.Line-1] + n.Column - 1
}

// span returns the byte range of a scalar's content, without quotes.
func (f *yamlFile) span(n *yaml.Node) (start, end int, ok bool) {
	start = f.offset(n)
	if n.Kind != yaml.ScalarNode || start < 0 || start >= len(f.data) {
		return 0, 0, false
	}
	if f.data[start] == '"' || f.data[start] == '\'' {
		start++
	}
	end = start + len(n.Value)
	if _, templated := f.actions[start]; templated {
		return start, end, end <= len(f.data)
	}
	if end > len(f.data) || string(f.data[start:end]) != n.Value {
		return 0, 0, false
	}
	return start, end, true
}

// action returns the template action a scalar stands for, if it is one.
func (f *yamlFile) action(n *yaml.Node) (string, bool) {
	a, ok := f.actions[f.offset(n)]
	if !ok {
		return "", false
	}
	// The whole value must be the action: "x-{{ .y }}" is not resolvable.
	return a, len(a) == len(n.Value)
}

func (f *yamlFile) templated(n *yaml.Node) bool {
	if n == nil || n.Kind != yaml.ScalarNode {
		return false
	}
	start := f.offset(n)
	for off := range f.actions {
		if off >= start && off < start+len(n.Value)+1 {
			return true
		}
	}
	return false
}

func ymap(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func ykey(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i]
		}
	}
	return nil
}

func ystr(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}
