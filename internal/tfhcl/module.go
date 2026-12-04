package tfhcl

import (
	"fmt"
	"path"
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
	Dir   string
	Files []*File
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
			byDir[dir] = &Module{Dir: dir}
			out = append(out, byDir[dir])
		}
		byDir[dir].Files = append(byDir[dir].Files, &File{rel, data, blocks})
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
// var.NAME to the variable's default and local.NAME to its definition, and
// gives a reason when it cannot go further. Nothing is evaluated.
func (m *Module) Resolve(f *File, a *Attr) (Lit, string) { return m.resolve(f, a, "", 0) }

func (m *Module) resolve(f *File, a *Attr, via string, depth int) (Lit, string) {
	expr := f.Expr(a)
	if v, ok := Literal(expr); ok {
		return Lit{File: f.Rel, Start: a.ExprStart + 1, End: a.ExprEnd - 1, Line: a.Line, Value: v, Via: via}, ""
	}
	if expr == "null" {
		return Lit{File: f.Rel, Start: a.ExprStart, End: a.ExprEnd, Line: a.Line, Bare: true, Via: via}, ""
	}
	kind, name, ok := Ref(expr)
	if !ok || depth > 4 {
		return Lit{}, fmt.Sprintf("`%s` in %s line %d is an expression Pledge does not evaluate", expr, f.Rel, a.Line)
	}
	df, def, found := m.lookup(kind, name)
	switch {
	case !found:
		return Lit{}, fmt.Sprintf("`%s.%s` is not defined in the module at %s", kind, name, m.Dir)
	case def == nil:
		return Lit{}, fmt.Sprintf("variable `%s` has no default in this module, so the value is passed in by whoever calls it", name)
	}
	step := kind + "." + name
	if via != "" {
		step = via + " -> " + step
	}
	return m.resolve(df, def, step, depth+1)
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
