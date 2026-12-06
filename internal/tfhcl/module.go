package tfhcl

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/repo"
)

// File is one parsed Terraform file.
type File struct {
	Rel    string
	Data   []byte
	Blocks []*Block
}

// Expr returns the text of an attribute's expression.
func (f *File) Expr(a *Attr) string { return string(f.Data[a.ExprStart:a.ExprEnd]) }

// Module is the Terraform files of one directory.
type Module struct {
	Dir    string
	Files  []*File
	TFVars []*VarsFile        // terraform.tfvars and *.auto.tfvars in Dir
	all    map[string]*Module // every module of the repository, by Dir
}

// VarsFile is a variable definitions file: top-level attributes only.
type VarsFile struct {
	Rel   string
	Data  []byte
	Attrs []*Attr
}

// caller is a module block that calls a module through a local source.
type caller struct {
	m    *Module
	f    *File
	b    *Block
	name string
}

// callers lists the module blocks in the repository whose local source
// ("../modules/lb") is this module's directory.
func (m *Module) callers() []caller {
	var out []caller
	dirs := make([]string, 0, len(m.all))
	for d := range m.all {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	for _, d := range dirs {
		cm := m.all[d]
		for _, f := range cm.Files {
			for _, b := range f.Blocks {
				if b.Type != "module" || len(b.Labels) != 1 {
					continue
				}
				src := b.Attr("source")
				if src == nil {
					continue
				}
				v, ok := Literal(f.Expr(src))
				if !ok || !(strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../")) {
					continue
				}
				if path.Clean(path.Join(d, v)) == m.Dir {
					out = append(out, caller{cm, f, b, b.Labels[0]})
				}
			}
		}
	}
	return out
}

// Load parses every .tf file of the repository, grouped by directory in the
// order the repository lists them. Files that do not parse are skipped.
func Load(r *repo.Repo) []*Module {
	byDir := map[string]*Module{}
	var out []*Module
	for _, rel := range r.Files() {
		if !strings.HasSuffix(rel, ".tf") {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		blocks, err := Parse(data)
		if err != nil {
			continue
		}
		dir := path.Dir(rel)
		if byDir[dir] == nil {
			byDir[dir] = &Module{Dir: dir, all: byDir}
			out = append(out, byDir[dir])
		}
		byDir[dir].Files = append(byDir[dir].Files, &File{rel, data, blocks})
	}
	for _, rel := range r.Files() {
		b := path.Base(rel)
		if m := byDir[path.Dir(rel)]; m != nil && (b == "terraform.tfvars" || strings.HasSuffix(b, ".auto.tfvars")) {
			data, err := r.Read(rel)
			if err != nil {
				continue
			}
			if attrs, err := ParseAttrs(data); err == nil {
				m.TFVars = append(m.TFVars, &VarsFile{rel, data, attrs})
			}
		}
	}
	return out
}

// Children returns the nested blocks of one type: those written out, and the
// content of `dynamic "type"` blocks, which Terraform expands into them.
func (b *Block) Children(typ string) (static, dynamic []*Block) {
	for _, c := range b.Blocks {
		switch {
		case c.Type == typ:
			static = append(static, c)
		case c.Type == "dynamic" && len(c.Labels) == 1 && c.Labels[0] == typ:
			for _, cc := range c.Blocks {
				if cc.Type == "content" {
					dynamic = append(dynamic, cc)
				}
			}
		}
	}
	return static, dynamic
}

// Resource finds a resource block in the module.
func (m *Module) Resource(typ, name string) (*File, *Block) {
	for _, f := range m.Files {
		for _, b := range f.Blocks {
			if b.Type == "resource" && len(b.Labels) == 2 && b.Labels[0] == typ && b.Labels[1] == name {
				return f, b
			}
		}
	}
	return nil, nil
}

// Lit is one place a value is written: the byte range to replace.
type Lit struct {
	File       string
	Start, End int
	Line       int
	Value      string // "" when the text is null
	Bare       bool   // the range is a whole expression (null); write a quoted string
	Via        string // how the attribute reaches it; "" when written in place
}

func (m *Module) lookup(kind, name string) (*File, *Attr, bool) {
	for _, f := range m.Files {
		for _, b := range f.Blocks {
			switch {
			case kind == "var" && b.Type == "variable" && len(b.Labels) == 1 && b.Labels[0] == name:
				return f, b.Attr("default"), true
			case kind == "local" && b.Type == "locals":
				if a := b.Attr(name); a != nil {
					return f, a, true
				}
			}
		}
	}
	return nil, nil, false
}

// Resolve traces an attribute to the literal it evaluates to. It follows
// local.NAME to its definition and var.NAME the way Terraform sets it: the
// argument of the module block that calls this module through a local
// source (when exactly one does), else, in a root module, a
// terraform.tfvars or *.auto.tfvars value, else the variable's default.
// var.NAME[N] takes element N of a list. It gives a reason when it cannot go
// further. Nothing is evaluated.
func (m *Module) Resolve(f *File, a *Attr) (Lit, string) {
	return m.resolveAt(f.Rel, f.Data, a, "", -1, 0)
}

func (m *Module) resolveAt(rel string, data []byte, a *Attr, via string, idx, depth int) (Lit, string) {
	expr := string(data[a.ExprStart:a.ExprEnd])
	start, end := a.ExprStart, a.ExprEnd
	if idx >= 0 {
		s, e, ok := listElem(expr, idx)
		if !ok {
			return Lit{}, fmt.Sprintf("`%s` in %s line %d is not a list Pledge can index", expr, rel, a.Line)
		}
		expr, start, end = expr[s:e], a.ExprStart+s, a.ExprStart+e
	}
	line := 1 + strings.Count(string(data[:start]), "\n")
	if v, ok := Literal(expr); ok {
		return Lit{File: rel, Start: start + 1, End: end - 1, Line: line, Value: v, Via: via}, ""
	}
	if expr == "null" {
		return Lit{File: rel, Start: start, End: end, Line: line, Bare: true, Via: via}, ""
	}
	kind, name, ix, ok := IndexRef(expr)
	if !ok || depth > 6 || (idx >= 0 && ix >= 0) {
		return Lit{}, fmt.Sprintf("`%s` in %s line %d is an expression Pledge does not evaluate", expr, rel, a.Line)
	}
	if ix < 0 {
		ix = idx
	}
	step := kind + "." + name
	if ix >= 0 {
		step += fmt.Sprintf("[%d]", ix)
	}
	if via != "" {
		step = via + " -> " + step
	}
	df, def, found := m.lookup(kind, name)
	if !found {
		return Lit{}, fmt.Sprintf("`%s.%s` is not defined in the module at %s", kind, name, m.Dir)
	}
	if kind == "var" {
		switch cs := m.callers(); {
		case len(cs) > 1:
			var where []string
			for _, c := range cs {
				where = append(where, c.f.Rel)
			}
			return Lit{}, fmt.Sprintf("variable `%s` is set by whoever calls this module, and it is called from %d modules (%s); which one applies is not guessed", name, len(cs), strings.Join(where, ", "))
		case len(cs) == 1:
			c := cs[0]
			if arg := c.b.Attr(name); arg != nil {
				return c.m.resolveAt(c.f.Rel, c.f.Data, arg, step+fmt.Sprintf(" -> module %q in %s", c.name, c.f.Rel), ix, depth+1)
			}
			if def == nil {
				return Lit{}, fmt.Sprintf("followed %s: variable `%s` has no default in this module, and module %q in %s does not set it", step, name, c.name, c.f.Rel)
			}
		default:
			for _, tv := range m.TFVars {
				for _, va := range tv.Attrs {
					if va.Name == name {
						return m.resolveAt(tv.Rel, tv.Data, va, step+" -> "+tv.Rel, ix, depth+1)
					}
				}
			}
		}
	}
	if def == nil {
		if kind == "var" {
			return Lit{}, fmt.Sprintf("followed %s: variable `%s` has no default in the module at %s, and nothing in this repository sets it (no module block calls it with that argument, and no terraform.tfvars or *.auto.tfvars does), so the value is passed in when Terraform runs", step, name, m.Dir)
		}
		return Lit{}, fmt.Sprintf("`%s.%s` has no value in the module at %s", kind, name, m.Dir)
	}
	return m.resolveAt(df.Rel, df.Data, def, step, ix, depth+1)
}

// InsertAttr adds `name = "value"` to a block, on the line after the first of
// the anchor attributes that exists (else as the first line of the body),
// with that attribute's indentation and "=" column. Only that line is added.
func InsertAttr(data []byte, b *Block, name, value string, anchors ...string) []byte {
	var anchor *Attr
	for _, n := range anchors {
		if anchor = b.Attr(n); anchor != nil {
			break
		}
	}
	lineEnd := func(o int) int {
		if i := strings.IndexByte(string(data[o:]), '\n'); i >= 0 {
			return o + i + 1
		}
		return len(data)
	}
	indent, eq, at := "  ", 0, lineEnd(b.BodyStart)
	if anchor != nil {
		ls := strings.LastIndexByte(string(data[:anchor.Start]), '\n') + 1
		indent, eq, at = string(data[ls:anchor.Start]), anchor.EqCol, lineEnd(anchor.ExprEnd)
	}
	key := indent + name
	for len(key) < eq-1 {
		key += " "
	}
	line := fmt.Sprintf("%s = %q\n", key, value)
	out := append([]byte{}, data[:at]...)
	if at > 0 && data[at-1] != '\n' {
		out = append(out, '\n')
	}
	return append(append(out, line...), data[at:]...)
}
