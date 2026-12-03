// Package resolve traces a templated setting to the place it is really
// defined: a Helm value, an environment variable, an Ansible default.
//
// Tracing is deterministic for the common chains. When it fails, the model
// proposes a location, and Validate decides whether to believe it.
package resolve

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/repo"
)

// Resolution is where a templated value is defined.
type Resolution struct {
	Expr  string // the template expression, e.g. "{{ .Values.tls.curves }}"
	Name  string // the variable's own name, e.g. "curves" or "KX_GROUPS"
	Value string // current value
	File  string
	Line  int
	Start int // byte range of Value inside File
	End   int
	Via   string // how the chain was followed
}

var (
	helmRE  = regexp.MustCompile(`\{\{-?\s*(?:[a-zA-Z]+\s+)?\.Values\.([A-Za-z0-9_.]+)[^}]*\}\}`)
	envRE   = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?-([^}]*))?\}|\$([A-Z_][A-Z0-9_]*)`)
	jinjaRE = regexp.MustCompile(`\{\{-?\s*([a-z_][a-z0-9_]*)\s*(?:\|[^}]*)?-?\}\}`)
)

// Name extracts the variable name a template expression refers to.
func Name(expr string) string {
	if m := helmRE.FindStringSubmatch(expr); m != nil {
		parts := strings.Split(m[1], ".")
		return parts[len(parts)-1]
	}
	if m := envRE.FindStringSubmatch(expr); m != nil {
		if m[1] != "" {
			return m[1]
		}
		return m[3]
	}
	if m := jinjaRE.FindStringSubmatch(expr); m != nil {
		return m[1]
	}
	return ""
}

// Deterministic follows the chains that need no model.
func Deterministic(r *repo.Repo, file, expr string) (*Resolution, bool) {
	if m := helmRE.FindStringSubmatch(expr); m != nil {
		if res, ok := helmValue(r, file, m[1]); ok {
			res.Expr = expr
			return res, true
		}
		return nil, false
	}
	if m := envRE.FindStringSubmatchIndex(expr); m != nil {
		sub := envRE.FindStringSubmatch(expr)
		name := sub[1]
		if name == "" {
			name = sub[3]
		}
		if res, ok := envDefinition(r, name); ok {
			res.Expr = expr
			return res, true
		}
		// ${VAR:-default}: the default lives in the template itself.
		if sub[2] != "" {
			data, err := r.Read(file)
			if err == nil {
				if i := strings.Index(string(data), expr); i >= 0 {
					start := i + m[4]
					return &Resolution{Expr: expr, Name: name, Value: sub[2], File: file, Line: repo.LineOf(data, start),
						Start: start, End: i + m[5], Via: "default inside ${" + name + ":-...}"}, true
				}
			}
		}
		return nil, false
	}
	if m := jinjaRE.FindStringSubmatch(expr); m != nil {
		if res, ok := yamlTopLevel(r, file, m[1]); ok {
			res.Expr = expr
			return res, true
		}
	}
	return nil, false
}

// helmValue finds .Values.<keyPath> in the chart's values.yaml.
func helmValue(r *repo.Repo, templateFile, keyPath string) (*Resolution, bool) {
	for dir := path.Dir(templateFile); ; dir = path.Dir(dir) {
		for _, name := range []string{"values.yaml", "values.yml"} {
			vf := path.Join(dir, name)
			if !r.Exists(vf) {
				continue
			}
			data, err := r.Read(vf)
			if err != nil {
				continue
			}
			if res, ok := yamlPath(data, strings.Split(keyPath, ".")); ok {
				res.File = vf
				res.Via = "helm value .Values." + keyPath
				return res, true
			}
		}
		if dir == "." || dir == "/" {
			return nil, false
		}
	}
}

// yamlPath locates a scalar by key path and returns its exact byte range.
func yamlPath(data []byte, keys []string) (*Resolution, bool) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) == 0 {
		return nil, false
	}
	node := doc.Content[0]
	for _, k := range keys {
		if node.Kind != yaml.MappingNode {
			return nil, false
		}
		var next *yaml.Node
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i].Value == k {
				next = node.Content[i+1]
			}
		}
		if next == nil {
			return nil, false
		}
		node = next
	}
	if node.Kind != yaml.ScalarNode {
		return nil, false
	}
	start, end, ok := scalarSpan(data, node)
	if !ok {
		return nil, false
	}
	return &Resolution{Name: keys[len(keys)-1], Value: node.Value, Line: node.Line, Start: start, End: end}, true
}

// scalarSpan converts a yaml node position to the byte range of its content,
// excluding quotes.
func scalarSpan(data []byte, node *yaml.Node) (int, int, bool) {
	offset := 0
	for line := 1; line < node.Line; line++ {
		i := strings.IndexByte(string(data[offset:]), '\n')
		if i < 0 {
			return 0, 0, false
		}
		offset += i + 1
	}
	start := offset + node.Column - 1
	if start >= len(data) {
		return 0, 0, false
	}
	if data[start] == '"' || data[start] == '\'' {
		start++
	}
	end := start + len(node.Value)
	if end > len(data) || string(data[start:end]) != node.Value {
		return 0, 0, false
	}
	return start, end, true
}

// yamlTopLevel finds an Ansible-style variable in defaults, vars or group_vars.
func yamlTopLevel(r *repo.Repo, templateFile, name string) (*Resolution, bool) {
	for _, f := range r.Files() {
		if !(strings.HasSuffix(f, ".yml") || strings.HasSuffix(f, ".yaml")) {
			continue
		}
		if !(strings.Contains(f, "defaults/") || strings.Contains(f, "vars/") || strings.Contains(f, "group_vars/") || strings.Contains(f, "host_vars/")) {
			continue
		}
		data, err := r.Read(f)
		if err != nil {
			continue
		}
		if res, ok := yamlPath(data, []string{name}); ok {
			res.File = f
			res.Via = "ansible variable " + name
			return res, true
		}
	}
	return nil, false
}

// envDefinition finds where an environment variable gets its value: a
// Dockerfile ENV, a compose or Kubernetes manifest, a shell export.
func envDefinition(r *repo.Repo, name string) (*Resolution, bool) {
	q := regexp.QuoteMeta(name)
	patterns := []*regexp.Regexp{
		// ENV NAME=value, export NAME=value, NAME=value, - NAME=value, NAME: value
		regexp.MustCompile(`(?m)^[ \t]*(?:ENV[ \t]+|export[ \t]+|-[ \t]+)?` + q + `[ \t]*[=:][ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s"'#][^\n#]*?))[ \t]*(?:#.*)?$`),
		// ENV NAME value
		regexp.MustCompile(`(?m)^[ \t]*ENV[ \t]+` + q + `[ \t]+(?:"([^"\n]*)"|'([^'\n]*)'|(\S+))[ \t]*$`),
		// Kubernetes: - name: NAME \n value: "..."
		regexp.MustCompile(`(?m)name:[ \t]*["']?` + q + `["']?[ \t]*\n[ \t]*value:[ \t]*(?:"([^"\n]*)"|'([^'\n]*)'|([^\s"'#][^\n#]*?))[ \t]*$`),
	}
	var best *Resolution
	for _, f := range r.Files() {
		data, err := r.Read(f)
		if err != nil || !strings.Contains(string(data), name) {
			continue
		}
		for _, re := range patterns {
			m := re.FindSubmatchIndex(data)
			if m == nil {
				continue
			}
			for g := 1; g <= 3; g++ {
				if m[2*g] >= 0 {
					res := &Resolution{Name: name, Value: string(data[m[2*g]:m[2*g+1]]), File: f,
						Line: repo.LineOf(data, m[2*g]), Start: m[2*g], End: m[2*g+1], Via: "environment variable " + name}
					// Prefer deployment manifests and Dockerfiles over examples and docs.
					if best == nil || rank(f) < rank(best.File) {
						best = res
					}
					break
				}
			}
			break
		}
	}
	return best, best != nil
}

func rank(f string) int {
	l := strings.ToLower(f)
	switch {
	case strings.Contains(l, "example") || strings.Contains(l, "sample") || strings.HasSuffix(l, ".md"):
		return 5
	case strings.Contains(l, "dockerfile"):
		return 1
	case strings.Contains(l, "compose") || strings.HasSuffix(l, ".yaml") || strings.HasSuffix(l, ".yml"):
		return 2
	}
	return 3
}

// Validate decides whether to believe a location proposed by the model. The
// claimed value must occur exactly once in the file, on a line that also
// names the variable. A proposal that fails is discarded: repository content
// can be written to mislead a model, so its answer is never taken on trust.
func Validate(r *repo.Repo, expr, file, value string) (*Resolution, error) {
	name := Name(expr)
	if name == "" {
		return nil, fmt.Errorf("resolve: cannot tell which variable %q refers to", expr)
	}
	if value == "" {
		return nil, fmt.Errorf("resolve: empty value proposed for %s", name)
	}
	data, err := r.Read(file)
	if err != nil {
		return nil, fmt.Errorf("resolve: %s: %w", file, err)
	}
	text := string(data)
	var hits []int
	for from := 0; ; {
		i := strings.Index(text[from:], value)
		if i < 0 {
			break
		}
		at := from + i
		ls := strings.LastIndexByte(text[:at], '\n') + 1
		le := strings.IndexByte(text[at:], '\n')
		if le < 0 {
			le = len(text) - at
		}
		if strings.Contains(text[ls:at+le], name) {
			hits = append(hits, at)
		}
		from = at + len(value)
	}
	if len(hits) != 1 {
		return nil, fmt.Errorf("resolve: %s does not define %s as %q on exactly one line (found %d)", file, name, value, len(hits))
	}
	return &Resolution{Expr: expr, Name: name, Value: value, File: file, Line: repo.LineOf(data, hits[0]),
		Start: hits[0], End: hits[0] + len(value), Via: "traced by the model, validated against the file"}, nil
}

// Apply writes a new value at the resolved location.
func Apply(r *repo.Repo, res *Resolution, value string) error {
	data, err := r.Read(res.File)
	if err != nil {
		return err
	}
	if res.End > len(data) || string(data[res.Start:res.End]) != res.Value {
		return fmt.Errorf("resolve: %s changed since it was traced", res.File)
	}
	out := append(append(append([]byte{}, data[:res.Start]...), value...), data[res.End:]...)
	return r.Write(res.File, out)
}

// Current re-reads the value at a resolved location's line, so tests run
// against what the file says now rather than what anyone claims it says.
func Current(r *repo.Repo, res *Resolution, newLen int) (string, error) {
	data, err := r.Read(res.File)
	if err != nil {
		return "", err
	}
	end := res.Start + newLen
	if end > len(data) {
		return "", fmt.Errorf("resolve: %s is shorter than expected", res.File)
	}
	return string(data[res.Start:end]), nil
}
