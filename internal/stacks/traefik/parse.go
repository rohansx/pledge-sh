// Package traefik finds Traefik TLS options (curvePreferences, minVersion,
// maxVersion) in file-provider YAML and TOML and in Kubernetes TLSOption
// resources, rewrites them, and describes how to run the result.
//
// Verified with the handshake harness on the official image traefik:v3
// (Traefik 3.8.0, built with go1.27.4):
//
//   - With no curvePreferences Traefik uses crypto/tls defaults: it
//     negotiates X25519MLKEM768, asks a client that sent only a classical
//     share to retry with it, and accepts X25519, P-256 and P-384 clients.
//   - curvePreferences [CurveP256, X25519] negotiates X25519 with a modern client.
//   - curvePreferences [X25519MLKEM768, CurveP384] passes the aligned
//     profile. Order is ignored, and the lower-case spellings secp384r1 and
//     x25519mlkem768 are accepted too.
//   - maxVersion VersionTLS12 switches TLS 1.3 off.
package traefik

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"
)

// value is a setting with the byte range the recipe may replace.
type value struct {
	start, end int // the value itself
	lineStart  int // the whole line(s) holding key and value
	lineEnd    int
	line       int
	text       string   // scalar value
	items      []string // list items
	flow       bool     // list written as [a, b]
	itemPrefix string   // YAML block list: what precedes each item, e.g. "      - "
}

// option is one named set of TLS options.
type option struct {
	name     string
	id       string // position-independent discriminator
	line     int
	format   string // toml | yaml
	curves   *value
	minV     *value
	maxV     *value
	insertAt int    // where a new key line goes
	indent   string // indentation of keys in this option
}

func lineStarts(data []byte) []int {
	out := []int{0}
	for i, b := range data {
		if b == '\n' {
			out = append(out, i+1)
		}
	}
	return out
}

func endOfLine(data []byte, off int) int {
	if i := bytes.IndexByte(data[off:], '\n'); i >= 0 {
		return off + i + 1
	}
	return len(data)
}

// ---- TOML: just enough for [tls.options.<name>] tables ----

func tomlPath(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ".") {
		out = append(out, strings.Trim(strings.TrimSpace(p), `"'`))
	}
	return out
}

func tomlStrings(s string) []string {
	var out []string
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case '"', '\'':
			j := i + 1
			for j < len(s) && s[j] != c {
				if c == '"' && s[j] == '\\' {
					j++
				}
				j++
			}
			if j <= len(s) {
				out = append(out, s[i+1:min(j, len(s))])
			}
			i = j
		}
	}
	return out
}

// tomlValueEnd returns the offset just past the value that starts at off.
func tomlValueEnd(data []byte, off int) int {
	depth := 0
	for i := off; i < len(data); i++ {
		switch c := data[i]; c {
		case '"', '\'':
			for i++; i < len(data) && data[i] != c && data[i] != '\n'; i++ {
				if c == '"' && data[i] == '\\' {
					i++
				}
			}
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		case '#':
			if depth == 0 {
				return len(bytes.TrimRight(data[off:i], " \t")) + off
			}
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case '\n':
			if depth == 0 {
				return len(bytes.TrimRight(data[off:i], " \t\r")) + off
			}
		}
	}
	return len(data)
}

func parseTOML(data []byte) []*option {
	var opts []*option
	byName := map[string]*option{}
	var table []string
	var cur *option
	line := 0
	for off := 0; off < len(data); {
		line++
		le := endOfLine(data, off)
		raw := string(data[off:le])
		trim := strings.TrimSpace(raw)
		indent := raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))]
		switch {
		case trim == "" || strings.HasPrefix(trim, "#"):
		case strings.HasPrefix(trim, "["):
			h := trim
			if i := strings.Index(h, "]"); i >= 0 {
				h = h[:i]
			}
			table = tomlPath(strings.TrimLeft(h, "["))
			cur = nil
			if len(table) >= 3 && table[0] == "tls" && table[1] == "options" && !strings.HasPrefix(trim, "[[") {
				cur = byName[table[2]]
				if cur == nil {
					cur = &option{name: table[2], id: "options:" + table[2], line: line, format: "toml", insertAt: le, indent: indent + "  "}
					byName[table[2]] = cur
					opts = append(opts, cur)
				}
				if len(table) > 3 {
					cur = nil // a sub-table such as clientAuth
				}
			}
		default:
			eq := strings.Index(raw, "=")
			if eq < 0 {
				break
			}
			keyPath := tomlPath(raw[:eq])
			vstart := off + eq + 1
			for vstart < le && (data[vstart] == ' ' || data[vstart] == '\t') {
				vstart++
			}
			vend := tomlValueEnd(data, vstart)
			valLines := bytes.Count(data[off:vend], []byte("\n"))
			o := cur
			key := keyPath[len(keyPath)-1]
			if full := append(append([]string{}, table...), keyPath...); o == nil && len(table) < 3 && len(full) == 4 && full[0] == "tls" && full[1] == "options" {
				// Dotted form: tls.options.default.minVersion = "..."
				if o = byName[full[2]]; o == nil {
					o = &option{name: full[2], id: "options:" + full[2], line: line, format: "toml", insertAt: off, indent: indent}
					byName[full[2]] = o
					opts = append(opts, o)
				}
			} else if o != nil && len(keyPath) != 1 {
				o = nil
			}
			if o != nil {
				if o == cur && o.curves == nil && o.minV == nil && o.maxV == nil {
					o.indent = indent
				}
				v := &value{start: vstart, end: vend, lineStart: off, lineEnd: endOfLine(data, vend), line: line}
				text := string(data[vstart:vend])
				switch strings.ToLower(key) {
				case "curvepreferences":
					v.items, v.flow = tomlStrings(text), true
					o.curves = v
				case "minversion":
					v.text = strings.Trim(text, `"'`)
					o.minV = v
				case "maxversion":
					v.text = strings.Trim(text, `"'`)
					o.maxV = v
				}
			}
			line += valLines
			le = endOfLine(data, vend)
		}
		off = le
	}
	return opts
}

// ---- YAML ----

func mapGet(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if strings.EqualFold(n.Content[i].Value, key) {
			return n.Content[i+1]
		}
	}
	return nil
}

func mapKey(n *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if strings.EqualFold(n.Content[i].Value, key) {
			return n.Content[i]
		}
	}
	return nil
}

func parseYAML(data []byte) []*option {
	ls := lineStarts(data)
	off := func(n *yaml.Node) int {
		if n.Line < 1 || n.Line > len(ls) {
			return 0
		}
		return ls[n.Line-1] + n.Column - 1
	}
	scalar := func(k, v *yaml.Node) *value {
		st := off(v)
		le := endOfLine(data, st)
		end := st + len(strings.TrimRight(string(data[st:le]), " \t\r\n"))
		if i := strings.Index(string(data[st:end]), " #"); i >= 0 {
			end = st + len(strings.TrimRight(string(data[st:st+i]), " \t"))
		}
		return &value{start: st, end: end, lineStart: ls[k.Line-1], lineEnd: le, line: k.Line, text: v.Value}
	}
	build := func(m *yaml.Node, name, id string, line int) *option {
		if m == nil || m.Kind != yaml.MappingNode {
			return nil
		}
		o := &option{name: name, id: id, line: line, format: "yaml"}
		if len(m.Content) > 0 && m.Style&yaml.FlowStyle == 0 {
			first := m.Content[0]
			o.insertAt = ls[first.Line-1]
			o.indent = strings.Repeat(" ", first.Column-1)
		} else {
			o.insertAt = -1
		}
		if c := mapGet(m, "curvePreferences"); c != nil && c.Kind == yaml.SequenceNode {
			k := mapKey(m, "curvePreferences")
			v := &value{line: k.Line, lineStart: ls[k.Line-1]}
			for _, it := range c.Content {
				v.items = append(v.items, it.Value)
			}
			if c.Style&yaml.FlowStyle != 0 {
				v.flow = true
				v.start = off(c)
				if i := bytes.IndexByte(data[v.start:], ']'); i >= 0 {
					v.end = v.start + i + 1
				}
				v.lineEnd = endOfLine(data, v.end)
				o.curves = v
			} else if len(c.Content) > 0 {
				first, last := c.Content[0], c.Content[len(c.Content)-1]
				v.start = ls[first.Line-1]
				v.end = endOfLine(data, off(last))
				v.lineEnd = v.end
				v.itemPrefix = string(data[v.start:off(first)])
				if q := strings.TrimLeft(v.itemPrefix, " -"); q != "" {
					v.itemPrefix = strings.TrimSuffix(v.itemPrefix, q) // a quote character
				}
				o.curves = v
			}
		}
		if v := mapGet(m, "minVersion"); v != nil && v.Kind == yaml.ScalarNode {
			o.minV = scalar(mapKey(m, "minVersion"), v)
		}
		if v := mapGet(m, "maxVersion"); v != nil && v.Kind == yaml.ScalarNode {
			o.maxV = scalar(mapKey(m, "maxVersion"), v)
		}
		return o
	}
	var opts []*option
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if len(doc.Content) == 0 {
			continue
		}
		root := doc.Content[0]
		if kind := mapGet(root, "kind"); kind != nil && kind.Value == "TLSOption" {
			api := mapGet(root, "apiVersion")
			if api == nil || !strings.Contains(api.Value, "traefik") {
				continue
			}
			name, ns := "", "default"
			if md := mapGet(root, "metadata"); md != nil {
				if n := mapGet(md, "name"); n != nil {
					name = n.Value
				}
				if n := mapGet(md, "namespace"); n != nil {
					ns = n.Value
				}
			}
			if o := build(mapGet(root, "spec"), name, "tlsoption:"+ns+"/"+name, kind.Line); o != nil {
				opts = append(opts, o)
			}
			continue
		}
		om := mapGet(mapGet(root, "tls"), "options")
		if om == nil || om.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(om.Content); i += 2 {
			k := om.Content[i]
			if o := build(om.Content[i+1], k.Value, "options:"+k.Value, k.Line); o != nil {
				opts = append(opts, o)
			}
		}
	}
	return opts
}
