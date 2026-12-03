// Package gosvc finds crypto/tls key exchange settings in Go services,
// rewrites them, and describes how to run the result.
//
// Facts this package relies on, read from the Go 1.27 crypto/tls source and
// re-checked with handshakes (go1.24.13 and go1.27.0):
//
//   - The order of Config.CurvePreferences is ignored. The library keeps its
//     own order, post-quantum groups first, and uses the list as a filter.
//   - A Go server prefers a post-quantum group even when that costs a
//     HelloRetryRequest, so there is no silent classical fallback.
//   - With CurvePreferences nil a server accepts X25519MLKEM768, X25519,
//     P-256, P-384 and P-521.
//   - X25519MLKEM768 exists from Go 1.24, SecP384r1MLKEM1024 from Go 1.26.
//   - GODEBUG tlsmlkem=0 removes the hybrid from the defaults. A main module
//     whose go.mod says "go 1.23" or older gets that setting implicitly, even
//     when built with a newer toolchain. Whether an explicit CurvePreferences
//     list that names the hybrid overrides the setting depends on the
//     toolchain: it does on go1.27.0 and does not on go1.24.13 (both observed
//     with handshakes). The recipe therefore sets the list first and removes
//     the setting, or raises the go line, only when the harness shows the
//     hybrid is still missing.
package gosvc

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
)

// field is one tls.Config setting as written in the source.
type field struct {
	start, end   int // the whole key: value pair, or the whole assignment
	vstart, vend int // the value expression
	line         int
	assign       bool   // written as cfg.Field = value
	raw          string // the value as written
	literal      bool   // the value is fully understood
	ids          []uint16
	version      uint16
}

// config is one tls.Config found in a file.
type config struct {
	fn       string // enclosing function, "" at package level
	ord      int    // position among the configs of that function
	discr    string
	line     int
	hasLit   bool
	lbrace   int // byte offsets of the literal's braces
	rbrace   int
	nElts    int
	firstElt int // offset of the first element
	typeText string

	curves, minV, maxV *field

	varName  string
	inbound  []string // why it is a server config
	outbound []string // why it is a client config
	unknown  []string
}

// goFile is what one Go source file contributes.
type goFile struct {
	rel       string
	data      []byte
	pkg       string
	tlsName   string
	configs   []*config
	listens   bool
	listenLn  int
	selfCerts bool   // ListenAndServeTLS("", ""): the config carries its own certificates
	certLit   string // certificate and key paths when written as string literals
	keyLit    string
	addr      string // first literal listen address
	godebug   []godebugSetting
}

var versionConst = map[string]uint16{"VersionSSL30": 0x0300, "VersionTLS10": 0x0301, "VersionTLS11": 0x0302,
	"VersionTLS12": 0x0303, "VersionTLS13": 0x0304}

var curveConst = map[string]uint16{"CurveP256": 23, "CurveP384": 24, "CurveP521": 25, "X25519": 29,
	"SecP256r1MLKEM768": 4587, "X25519MLKEM768": 4588, "SecP384r1MLKEM1024": 4589, "X25519Kyber768Draft00": 0x6399}

func versionName(v uint16) string {
	switch v {
	case 0x0300:
		return "SSLv3"
	case 0x0301:
		return "TLSv1.0"
	case 0x0302:
		return "TLSv1.1"
	case 0x0303:
		return "TLSv1.2"
	case 0x0304:
		return "TLSv1.3"
	}
	return ""
}

type walker struct {
	fset  *token.FileSet
	gf    *goFile
	stack []ast.Node
	fn    string
	count map[string]int
	// byVar maps function + variable name to the config bound to it.
	byVar map[string]*config
	byLit map[*ast.CompositeLit]*config
}

func (w *walker) off(p token.Pos) int  { return w.fset.Position(p).Offset }
func (w *walker) line(p token.Pos) int { return w.fset.Position(p).Line }
func (w *walker) text(n ast.Node) string {
	return string(w.gf.data[w.off(n.Pos()):w.off(n.End())])
}

func (w *walker) isTLS(e ast.Expr, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok || s.Sel.Name != name {
		return false
	}
	x, ok := s.X.(*ast.Ident)
	return ok && x.Name == w.gf.tlsName
}

func unwrap(e ast.Expr) ast.Expr {
	for {
		switch v := e.(type) {
		case *ast.ParenExpr:
			e = v.X
		case *ast.UnaryExpr:
			if v.Op != token.AND {
				return e
			}
			e = v.X
		default:
			return e
		}
	}
}

func selName(e ast.Expr) (pkg, name string) {
	switch v := e.(type) {
	case *ast.SelectorExpr:
		if x, ok := v.X.(*ast.Ident); ok {
			return x.Name, v.Sel.Name
		}
		return "", v.Sel.Name
	case *ast.Ident:
		return "", v.Name
	}
	return "", ""
}

func (w *walker) number(e ast.Expr) (uint16, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.INT {
			n, err := strconv.ParseUint(v.Value, 0, 16)
			return uint16(n), err == nil
		}
	case *ast.ParenExpr:
		return w.number(v.X)
	case *ast.CallExpr: // tls.CurveID(4588), uint16(0x0304)
		if len(v.Args) == 1 {
			if _, n := selName(v.Fun); n == "CurveID" || n == "uint16" {
				return w.number(v.Args[0])
			}
		}
	}
	return 0, false
}

func (w *walker) curveField(val ast.Expr) *field {
	f := &field{vstart: w.off(val.Pos()), vend: w.off(val.End()), line: w.line(val.Pos()), raw: w.text(val)}
	cl, ok := val.(*ast.CompositeLit)
	if !ok {
		if id, ok := val.(*ast.Ident); ok && id.Name == "nil" {
			return nil // nil means the library default
		}
		return f
	}
	f.literal = true
	for _, el := range cl.Elts {
		if s, ok := el.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok && x.Name == w.gf.tlsName {
				if id, ok := curveConst[s.Sel.Name]; ok {
					f.ids = append(f.ids, id)
					continue
				}
			}
		}
		if n, ok := w.number(el); ok {
			f.ids = append(f.ids, n)
			continue
		}
		f.literal = false
	}
	return f
}

func (w *walker) versionField(val ast.Expr) *field {
	f := &field{vstart: w.off(val.Pos()), vend: w.off(val.End()), line: w.line(val.Pos()), raw: w.text(val)}
	if s, ok := val.(*ast.SelectorExpr); ok {
		if x, ok := s.X.(*ast.Ident); ok && x.Name == w.gf.tlsName {
			if v, ok := versionConst[s.Sel.Name]; ok {
				f.version, f.literal = v, true
			}
		}
	} else if n, ok := w.number(val); ok {
		f.version, f.literal = n, true
	}
	return f
}

func (w *walker) setField(c *config, name string, val ast.Expr, start, end int, assign bool) {
	var f *field
	switch name {
	case "CurvePreferences":
		if f = w.curveField(val); f == nil {
			return
		}
		c.curves = f
	case "MinVersion":
		f = w.versionField(val)
		c.minV = f
	case "MaxVersion":
		f = w.versionField(val)
		c.maxV = f
	default:
		return
	}
	f.start, f.end, f.assign = start, end, assign
}

func (w *walker) newConfig(pos token.Pos) *config {
	c := &config{fn: w.fn, ord: w.count[w.fn], line: w.line(pos)}
	w.count[w.fn]++
	w.gf.configs = append(w.gf.configs, c)
	return c
}

// parent returns the nearest ancestor that is not "&" or parentheses.
func (w *walker) parent(skip int) ast.Node {
	for i := len(w.stack) - 1 - skip; i >= 0; i-- {
		switch w.stack[i].(type) {
		case *ast.ParenExpr, *ast.UnaryExpr:
			continue
		}
		return w.stack[i]
	}
	return nil
}

func (w *walker) ancestors() []ast.Node {
	var out []ast.Node
	for i := len(w.stack) - 2; i >= 0; i-- {
		switch w.stack[i].(type) {
		case *ast.ParenExpr, *ast.UnaryExpr:
			continue
		}
		out = append(out, w.stack[i])
	}
	return out
}

// use records how a config value is used, given the ancestors of the
// expression that denotes it (nearest first).
func (w *walker) use(c *config, expr ast.Expr, anc []ast.Node) {
	if len(anc) == 0 {
		return
	}
	switch p := anc[0].(type) {
	case *ast.KeyValueExpr:
		if unwrap(p.Value) != expr {
			return
		}
		key, _ := p.Key.(*ast.Ident)
		if key == nil {
			return
		}
		owner := ""
		if len(anc) > 1 {
			if cl, ok := anc[1].(*ast.CompositeLit); ok && cl.Type != nil {
				owner = w.text(cl.Type)
			}
		}
		switch {
		case key.Name == "TLSClientConfig":
			c.outbound = append(c.outbound, "TLSClientConfig of "+owner)
		case key.Name == "TLSConfig" && strings.HasSuffix(owner, ".Server"):
			c.inbound = append(c.inbound, "TLSConfig of "+owner)
		case key.Name == "Config" && strings.HasSuffix(owner, "tls.Dialer"):
			c.outbound = append(c.outbound, "Config of "+owner)
		case key.Name == "TLSConfig" || key.Name == "TLS":
			c.unknown = append(c.unknown, key.Name+" of "+owner)
		}
	case *ast.CallExpr:
		isArg := false
		for _, a := range p.Args {
			if unwrap(a) == expr {
				isArg = true
			}
		}
		if !isArg {
			return
		}
		pkg, name := selName(p.Fun)
		call := strings.TrimPrefix(pkg+"."+name, ".")
		switch {
		case pkg == w.gf.tlsName && (name == "Listen" || name == "NewListener" || name == "Server"):
			c.inbound = append(c.inbound, "passed to "+call)
		case pkg == w.gf.tlsName && (name == "Dial" || name == "DialWithDialer" || name == "Client"):
			c.outbound = append(c.outbound, "passed to "+call)
		case name == "NewTLS":
			// gRPC credentials: the call around it says which side.
			outer := ""
			if len(anc) > 1 {
				if oc, ok := anc[1].(*ast.CallExpr); ok {
					_, outer = selName(oc.Fun)
				}
			}
			switch outer {
			case "Creds":
				c.inbound = append(c.inbound, "gRPC server credentials")
			case "WithTransportCredentials":
				c.outbound = append(c.outbound, "gRPC client credentials")
			default:
				c.unknown = append(c.unknown, "gRPC credentials ("+call+")")
			}
		default:
			c.unknown = append(c.unknown, "passed to "+call)
		}
	case *ast.AssignStmt:
		for i, r := range p.Rhs {
			if unwrap(r) != expr || i >= len(p.Lhs) {
				continue
			}
			switch l := p.Lhs[i].(type) {
			case *ast.Ident:
				if c.varName == "" && c.hasLit {
					c.varName = l.Name
					w.byVar[w.fn+"\x00"+l.Name] = c
				}
			case *ast.SelectorExpr:
				switch l.Sel.Name {
				case "TLSClientConfig":
					c.outbound = append(c.outbound, "assigned to "+w.text(l))
				case "TLSConfig":
					c.inbound = append(c.inbound, "assigned to "+w.text(l))
				default:
					c.unknown = append(c.unknown, "assigned to "+w.text(l))
				}
			}
		}
	case *ast.ValueSpec:
		for i, r := range p.Values {
			if unwrap(r) == expr && i < len(p.Names) && c.varName == "" {
				c.varName = p.Names[i].Name
				w.byVar[w.fn+"\x00"+p.Names[i].Name] = c
			}
		}
	case *ast.ReturnStmt:
		c.unknown = append(c.unknown, "returned from "+w.fn)
	}
}

func (w *walker) lookup(name string) *config {
	if c, ok := w.byVar[w.fn+"\x00"+name]; ok {
		return c
	}
	return w.byVar["\x00"+name]
}

func strLit(e ast.Expr) (string, bool) {
	if b, ok := e.(*ast.BasicLit); ok && b.Kind == token.STRING {
		s, err := strconv.Unquote(b.Value)
		return s, err == nil
	}
	return "", false
}

// pass1 finds tls.Config literals and what they are bound to.
func (w *walker) pass1(n ast.Node) bool {
	if n == nil {
		w.stack = w.stack[:len(w.stack)-1]
		return true
	}
	w.stack = append(w.stack, n)
	cl, ok := n.(*ast.CompositeLit)
	if !ok || cl.Type == nil || !w.isTLS(cl.Type, "Config") {
		return true
	}
	c := w.newConfig(cl.Pos())
	c.hasLit, c.lbrace, c.rbrace, c.nElts = true, w.off(cl.Lbrace), w.off(cl.Rbrace), len(cl.Elts)
	c.typeText = w.text(cl.Type)
	if len(cl.Elts) > 0 {
		c.firstElt = w.off(cl.Elts[0].Pos())
	}
	for _, el := range cl.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			if k, ok := kv.Key.(*ast.Ident); ok {
				w.setField(c, k.Name, kv.Value, w.off(kv.Pos()), w.off(kv.End()), false)
			}
		}
	}
	w.byLit[cl] = c
	w.use(c, cl, w.ancestors())
	return true
}

// pass2 follows variables bound to a config and finds listeners.
func (w *walker) pass2(n ast.Node) bool {
	if n == nil {
		w.stack = w.stack[:len(w.stack)-1]
		return true
	}
	w.stack = append(w.stack, n)
	switch v := n.(type) {
	case *ast.Ident:
		c := w.lookup(v.Name)
		if c == nil {
			return true
		}
		// Skip the binding itself and selector uses (cfg.Field).
		if len(w.stack) > 1 {
			switch p := w.stack[len(w.stack)-2].(type) {
			case *ast.SelectorExpr:
				return true
			case *ast.AssignStmt:
				for _, l := range p.Lhs {
					if l == ast.Expr(v) {
						return true
					}
				}
			case *ast.ValueSpec:
				return true
			case *ast.KeyValueExpr:
				if p.Key == ast.Expr(v) {
					return true
				}
			}
		}
		w.use(c, v, w.ancestors())
	case *ast.AssignStmt:
		// cfg.CurvePreferences = ..., x.TLSConfig.MaxVersion = ...
		for i, l := range v.Lhs {
			sel, ok := l.(*ast.SelectorExpr)
			if !ok || i >= len(v.Rhs) || len(v.Lhs) != len(v.Rhs) {
				continue
			}
			name := sel.Sel.Name
			if name != "CurvePreferences" && name != "MinVersion" && name != "MaxVersion" {
				continue
			}
			var c *config
			if id, ok := sel.X.(*ast.Ident); ok {
				c = w.lookup(id.Name)
			}
			if c == nil {
				// A config this file did not create: only believe it when the
				// value is written in crypto/tls terms.
				probe := &config{}
				w.setField(probe, name, v.Rhs[i], 0, 0, true)
				f := probe.curves
				if f == nil {
					f = probe.minV
				}
				if f == nil {
					f = probe.maxV
				}
				if f == nil || !f.literal || !strings.Contains(f.raw, w.gf.tlsName+".") {
					continue
				}
				target := w.text(sel.X)
				for _, o := range w.gf.configs {
					if !o.hasLit && o.fn == w.fn && o.varName == target {
						c = o
					}
				}
				if c == nil {
					c = w.newConfig(v.Pos())
					c.varName = target
					switch {
					case strings.Contains(target, "TLSClientConfig"):
						c.outbound = append(c.outbound, "field of "+target)
					case strings.HasSuffix(target, ".TLSConfig"):
						c.unknown = append(c.unknown, "field of "+target)
					default:
						c.unknown = append(c.unknown, "set on "+target+", which is created elsewhere")
					}
				}
			}
			w.setField(c, name, v.Rhs[i], w.off(v.Pos()), w.off(v.End()), true)
		}
	case *ast.CallExpr:
		pkg, name := selName(v.Fun)
		listen := name == "ListenAndServeTLS" || name == "ServeTLS" ||
			(pkg == w.gf.tlsName && (name == "Listen" || name == "NewListener"))
		if !listen {
			return true
		}
		if !w.gf.listens {
			w.gf.listens, w.gf.listenLn = true, w.line(v.Pos())
		}
		if name == "ListenAndServeTLS" || name == "ServeTLS" {
			if k := len(v.Args); k >= 2 {
				ci, ki := 0, 1
				if _, isSel := v.Fun.(*ast.SelectorExpr); isSel && pkg == "http" && name == "ListenAndServeTLS" {
					ci, ki = 1, 2
					if a, ok := strLit(v.Args[0]); ok && w.gf.addr == "" {
						w.gf.addr = a
					}
				} else if name == "ServeTLS" && k >= 3 {
					ci, ki = k-2, k-1
				}
				if ki < k {
					cs, ok1 := strLit(v.Args[ci])
					ks, ok2 := strLit(v.Args[ki])
					if ok1 && ok2 {
						if cs == "" && ks == "" {
							w.gf.selfCerts = true
						} else {
							w.gf.certLit, w.gf.keyLit = cs, ks
						}
					}
				}
			}
		} else if name == "Listen" && len(v.Args) >= 2 {
			if a, ok := strLit(v.Args[1]); ok && w.gf.addr == "" {
				w.gf.addr = a
			}
		}
	case *ast.KeyValueExpr:
		// Addr: ":8443" in a server literal.
		if k, ok := v.Key.(*ast.Ident); ok && k.Name == "Addr" {
			if a, ok := strLit(v.Value); ok {
				// Prefer the server that carries a TLS config.
				tlsServer := false
				if len(w.stack) > 1 {
					if cl, ok := w.stack[len(w.stack)-2].(*ast.CompositeLit); ok {
						for _, el := range cl.Elts {
							if kv, ok := el.(*ast.KeyValueExpr); ok {
								if kk, ok := kv.Key.(*ast.Ident); ok && kk.Name == "TLSConfig" {
									tlsServer = true
								}
							}
						}
					}
				}
				if tlsServer || w.gf.addr == "" {
					w.gf.addr = a
				}
			}
		}
	}
	return true
}

func (w *walker) walkDecls(f *ast.File, visit func(ast.Node) bool) {
	for _, d := range f.Decls {
		w.fn = ""
		if fd, ok := d.(*ast.FuncDecl); ok {
			w.fn = fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				t := fd.Recv.List[0].Type
				if s, ok := t.(*ast.StarExpr); ok {
					t = s.X
				}
				if id, ok := t.(*ast.Ident); ok {
					w.fn = id.Name + "." + w.fn
				}
			}
		}
		w.stack = w.stack[:0]
		ast.Inspect(d, visit)
	}
}

// parseGo reads one Go file. ok is false when the file does not parse.
func parseGo(rel string, data []byte) (*goFile, bool) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, data, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, false
	}
	gf := &goFile{rel: rel, data: data, pkg: f.Name.Name}
	for _, imp := range f.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == "crypto/tls" {
			gf.tlsName = "tls"
			if imp.Name != nil {
				gf.tlsName = imp.Name.Name
			}
		}
	}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if !strings.HasPrefix(c.Text, "//go:debug ") || fset.Position(c.Pos()).Column != 1 {
				continue
			}
			start := fset.Position(c.Pos()).Offset
			kv := strings.TrimSpace(strings.TrimPrefix(c.Text, "//go:debug "))
			if key, val, ok := strings.Cut(kv, "="); ok {
				gf.godebug = append(gf.godebug, godebugSetting{file: rel, where: "go:debug", key: key, value: val,
					line: fset.Position(c.Pos()).Line, start: start, end: start + len(c.Text), full: kv})
			}
		}
	}
	if gf.tlsName == "" || gf.tlsName == "_" {
		// Without crypto/tls only http.ListenAndServeTLS matters.
		gf.tlsName = "\x00"
	}
	w := &walker{fset: fset, gf: gf, count: map[string]int{}, byVar: map[string]*config{}, byLit: map[*ast.CompositeLit]*config{}}
	w.walkDecls(f, w.pass1)
	w.walkDecls(f, w.pass2)
	for _, c := range gf.configs {
		if c.hasLit {
			c.discr = "config:" + c.fn + "#" + strconv.Itoa(c.ord)
		} else {
			c.discr = "assign:" + c.fn + ":" + c.varName
		}
	}
	return gf, true
}

// direction decides which side of the connection a config is.
func (c *config) direction(fileListens bool) (finding.Direction, string) {
	switch {
	case len(c.inbound) > 0:
		why := c.inbound[0]
		if len(c.outbound) > 0 {
			why += "; also used as a client config (" + c.outbound[0] + ")"
		}
		return finding.Inbound, why
	case len(c.outbound) > 0:
		return finding.Outbound, c.outbound[0]
	}
	why := "no use of this config was found in the file"
	if len(c.unknown) > 0 {
		why = c.unknown[0]
	}
	if fileListens {
		return finding.Inbound, "unknown: " + why + "; treated as inbound because this file starts a TLS listener"
	}
	return finding.Outbound, "unknown: " + why + "; treated as outbound because this file starts no TLS listener"
}
