package gosvc

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// godebugSetting is one GODEBUG key=value found in the repository.
type godebugSetting struct {
	file  string
	where string // go.mod | go:debug | dockerfile | yaml
	key   string
	value string
	full  string // the whole GODEBUG value this setting is part of
	line  int
	// start and end delimit what the recipe edits: the whole directive for
	// go.mod and //go:debug, the GODEBUG value elsewhere.
	start, end int
}

func (g godebugSetting) String() string { return g.key + "=" + g.value }

// disablesHybrid reports whether a setting switches post-quantum key
// exchange off: tlsmlkem=0 (Go 1.24+) or tlskyber=0 (Go 1.23).
func (g godebugSetting) disablesHybrid() bool {
	return (g.key == "tlsmlkem" || g.key == "tlskyber") && g.value == "0"
}

func splitGodebug(full string) (out [][2]string) {
	for _, kv := range strings.Split(full, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}

// withoutKey removes one key from a comma-separated GODEBUG value.
func withoutKey(full, key string) string {
	var keep []string
	for _, kv := range strings.Split(full, ",") {
		if k, _, _ := strings.Cut(strings.TrimSpace(kv), "="); k != key && strings.TrimSpace(kv) != "" {
			keep = append(keep, strings.TrimSpace(kv))
		}
	}
	return strings.Join(keep, ",")
}

// goMod is the part of a go.mod file this package needs.
type goMod struct {
	rel, dir  string
	data      []byte
	goVer     string
	toolchain string // without the "go" prefix
	goLine    int
	goStart   int // byte range of the go version
	goEnd     int
	tcLine    int
	tcStart   int // byte range of the toolchain version, e.g. "go1.22.1"
	tcEnd     int
	requires  bool
	godebug   []godebugSetting
}

func parseGoMod(rel string, data []byte) *goMod {
	m := &goMod{rel: rel, dir: path.Dir(rel), data: data}
	block := ""
	offset := 0
	for i, raw := range strings.SplitAfter(string(data), "\n") {
		lineStart := offset
		offset += len(raw)
		line := raw
		if j := strings.Index(line, "//"); j >= 0 {
			line = line[:j]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if block != "" {
			if f[0] == ")" {
				block = ""
				continue
			}
			f = append([]string{block}, f...)
		} else if len(f) >= 2 && f[1] == "(" {
			block = f[0]
			continue
		}
		switch f[0] {
		case "go":
			if len(f) >= 2 {
				m.goVer, m.goLine = f[1], i+1
				m.goStart = lineStart + strings.Index(raw, f[1])
				m.goEnd = m.goStart + len(f[1])
			}
		case "toolchain":
			if len(f) >= 2 {
				m.toolchain, m.tcLine = strings.TrimPrefix(f[1], "go"), i+1
				m.tcStart = lineStart + strings.Index(raw, f[1])
				m.tcEnd = m.tcStart + len(f[1])
			}
		case "require":
			m.requires = true
		case "godebug":
			if len(f) >= 2 {
				if k, v, ok := strings.Cut(f[1], "="); ok {
					m.godebug = append(m.godebug, godebugSetting{file: rel, where: "go.mod", key: k, value: v, full: f[1],
						line: i + 1, start: lineStart, end: lineStart + len(raw)})
				}
			}
		}
	}
	return m
}

var (
	instrRE     = regexp.MustCompile(`^\s*([A-Za-z]+)\s`)
	envGodebug  = regexp.MustCompile(`\bGODEBUG=("?)([^"\s\\]*)("?)`)
	envGodebug2 = regexp.MustCompile(`(?i)^\s*ENV\s+GODEBUG\s+("?)([^"\s\\=]+=[^"\s\\]*)("?)\s*$`)
)

// dockerGodebug finds GODEBUG in the ENV instructions of a Dockerfile.
func dockerGodebug(rel string, data []byte) []godebugSetting {
	var out []godebugSetting
	offset := 0
	instr, cont := "", false
	for i, raw := range strings.SplitAfter(string(data), "\n") {
		lineStart := offset
		offset += len(raw)
		line := strings.TrimRight(raw, "\r\n")
		if !cont {
			instr = ""
			if m := instrRE.FindStringSubmatch(line); m != nil {
				instr = strings.ToUpper(m[1])
			}
		}
		cont = strings.HasSuffix(strings.TrimSpace(line), `\`)
		if instr != "ENV" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		m := envGodebug.FindStringSubmatchIndex(line)
		if m == nil {
			m = envGodebug2.FindStringSubmatchIndex(line)
		}
		if m == nil {
			continue
		}
		full := line[m[4]:m[5]]
		for _, kv := range splitGodebug(full) {
			out = append(out, godebugSetting{file: rel, where: "dockerfile", key: kv[0], value: kv[1], full: full,
				line: i + 1, start: lineStart + m[4], end: lineStart + m[5]})
		}
	}
	return out
}

// yamlGodebug finds GODEBUG in docker-compose and Kubernetes environment
// definitions: "GODEBUG: v", "- GODEBUG=v", and "{name: GODEBUG, value: v}".
func yamlGodebug(rel string, data []byte) []godebugSetting {
	if !bytes.Contains(data, []byte("GODEBUG")) {
		return nil
	}
	var lineStarts []int
	lineStarts = append(lineStarts, 0)
	for i, b := range data {
		if b == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	var out []godebugSetting
	add := func(n *yaml.Node, full string) {
		if n.Line < 1 || n.Line > len(lineStarts) || full == "" {
			return
		}
		from := lineStarts[n.Line-1] + n.Column - 1
		if from > len(data) {
			return
		}
		lineEnd := len(data)
		if n.Line < len(lineStarts) {
			lineEnd = lineStarts[n.Line]
		}
		idx := strings.Index(string(data[from:lineEnd]), full)
		if idx < 0 {
			return
		}
		for _, kv := range splitGodebug(full) {
			out = append(out, godebugSetting{file: rel, where: "yaml", key: kv[0], value: kv[1], full: full,
				line: n.Line, start: from + idx, end: from + idx + len(full)})
		}
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		switch n.Kind {
		case yaml.MappingNode:
			var name, value *yaml.Node
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Value == "GODEBUG" && v.Kind == yaml.ScalarNode {
					add(v, v.Value)
				}
				if k.Value == "name" && v.Value == "GODEBUG" {
					name = v
				}
				if k.Value == "value" && v.Kind == yaml.ScalarNode {
					value = v
				}
			}
			if name != nil && value != nil {
				add(value, value.Value)
			}
		case yaml.SequenceNode:
			for _, it := range n.Content {
				if it.Kind == yaml.ScalarNode && strings.HasPrefix(it.Value, "GODEBUG=") {
					add(it, strings.TrimPrefix(it.Value, "GODEBUG="))
				}
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		walk(&doc)
	}
	return out
}

// removeGodebug returns the file with one GODEBUG key removed, and a
// sentence describing the edit.
func removeGodebug(data []byte, g godebugSetting) ([]byte, string, error) {
	if g.start < 0 || g.end > len(data) || g.start > g.end {
		return nil, "", fmt.Errorf("go: GODEBUG setting in %s moved", g.file)
	}
	cut := func(start, end int, repl string) []byte {
		out := append([]byte{}, data[:start]...)
		out = append(out, repl...)
		return append(out, data[end:]...)
	}
	switch g.where {
	case "go.mod":
		if !strings.Contains(string(data[g.start:g.end]), g.String()) {
			return nil, "", fmt.Errorf("go: godebug directive in %s moved", g.file)
		}
		return cut(g.start, g.end, ""), fmt.Sprintf("Removed `godebug %s` from `%s`.", g, g.file), nil
	case "go:debug":
		end := g.end
		if end < len(data) && data[end] == '\n' {
			end++
		}
		if string(data[g.start:g.end]) != "//go:debug "+g.String() {
			return nil, "", fmt.Errorf("go: //go:debug directive in %s moved", g.file)
		}
		return cut(g.start, end, ""), fmt.Sprintf("Removed `//go:debug %s` from `%s`.", g, g.file), nil
	}
	if string(data[g.start:g.end]) != g.full {
		return nil, "", fmt.Errorf("go: GODEBUG value in %s moved", g.file)
	}
	rest := withoutKey(g.full, g.key)
	if rest != "" {
		return cut(g.start, g.end, rest), fmt.Sprintf("Removed `%s` from GODEBUG in `%s` (now `%s`).", g, g.file, rest), nil
	}
	if g.where == "dockerfile" {
		// Nothing is left: drop the variable, and the instruction if it sets nothing else.
		ls := bytes.LastIndexByte(data[:g.start], '\n') + 1
		le := len(data)
		if i := bytes.IndexByte(data[g.end:], '\n'); i >= 0 {
			le = g.end + i + 1
		}
		line := strings.TrimSpace(string(data[ls:le]))
		if m := regexp.MustCompile(`(?i)^ENV\s+GODEBUG[= ]"?` + regexp.QuoteMeta(g.full) + `"?$`).FindString(line); m != "" {
			return cut(ls, le, ""), fmt.Sprintf("Removed `%s` from `%s`.", line, g.file), nil
		}
		// ENV A=1 GODEBUG=x B=2: remove the one assignment.
		s, e := g.start, g.end
		if e < len(data) && data[e] == '"' {
			e++
		}
		if s > 0 && data[s-1] == '"' {
			s--
		}
		s -= len("GODEBUG=")
		if s < ls || string(data[s:s+len("GODEBUG=")]) != "GODEBUG=" {
			return nil, "", fmt.Errorf("go: cannot remove GODEBUG from %s line %d mechanically", g.file, g.line)
		}
		if e < len(data) && data[e] == ' ' {
			e++
		} else if s > 0 && data[s-1] == ' ' {
			s--
		}
		return cut(s, e, ""), fmt.Sprintf("Removed `GODEBUG=%s` from `%s`.", g.full, g.file), nil
	}
	// YAML: leave the variable defined and empty, which sets nothing.
	repl := ""
	if g.start == 0 || (data[g.start-1] != '"' && data[g.start-1] != '\'' && data[g.start-1] != '=') {
		repl = `""`
	}
	return cut(g.start, g.end, repl), fmt.Sprintf("Emptied GODEBUG in `%s` (was `%s`).", g.file, g.full), nil
}
