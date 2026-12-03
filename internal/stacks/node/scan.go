package node

import (
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
)

// Value kinds of an object property.
const (
	vString = 's' // a string literal, directly or through a const
	vPlain  = 'b' // true, false or a number
	vExpr   = 'e' // anything computed
)

// prop is one property of a TLS options object.
type prop struct {
	name     string
	kind     byte
	text     string // literal content, or the expression as written
	keyStart int    // byte range of the whole property, key to end of value
	valStart int
	valEnd   int
	// strStart and strEnd bound the literal's content (between the quotes),
	// which may sit in a const declaration rather than in the object.
	strStart, strEnd int
	via              string // name of the const the literal was read from
}

// object is an object literal.
type object struct {
	open, close int // byte offsets of the braces
	props       []prop
	name        string // variable it is bound to, when reached through one
}

func (o *object) get(name string) (prop, bool) {
	if o == nil {
		return prop{}, false
	}
	for i := len(o.props) - 1; i >= 0; i-- {
		if o.props[i].name == name {
			return o.props[i], true
		}
	}
	return prop{}, false
}

// sinkKind says which side of the connection a call configures.
var sinkKind = map[string]finding.Direction{
	"https.createServer":       finding.Inbound,
	"tls.createServer":         finding.Inbound,
	"http2.createSecureServer": finding.Inbound,
	"tls.createSecureContext":  "", // used by servers and clients alike
	"https.request":            finding.Outbound,
	"https.get":                finding.Outbound,
	"tls.connect":              finding.Outbound,
	"http2.connect":            finding.Outbound,
	"https.Agent":              finding.Outbound,
}

// sink is one call that takes TLS options.
type sink struct {
	callee     string
	dir        finding.Direction
	pos        int // byte offset of the call
	ordinal    int // position among calls to the same function in the file
	obj        *object
	unresolved string // the options expression, when it is not an object literal
}

type source struct {
	rel   string
	data  []byte
	toks  []token
	pair  map[int]int
	sinks []sink
}

func (s *source) line(off int) int { return repo.LineOf(s.data, off) }

var tlsModules = map[string]bool{"https": true, "tls": true, "http2": true}

func moduleName(s string) (string, bool) {
	s = strings.TrimPrefix(s, "node:")
	return s, tlsModules[s]
}

// aliases finds the names under which the tls, https and http2 modules, or
// single functions of them, are visible in the file.
func (s *source) aliases() (mods map[string]string, funcs map[string]string) {
	mods, funcs = map[string]string{}, map[string]string{}
	t := s.toks
	bind := func(nameIdx int, mod string) {
		if nameIdx < 0 {
			return
		}
		switch {
		case t[nameIdx].kind == tIdent:
			mods[t[nameIdx].text] = mod
		case t[nameIdx].is(tPunct, "}"):
			// { createServer, connect: c } or { createServer as cs }
			open, ok := s.pair[nameIdx]
			if !ok {
				return
			}
			for i := open + 1; i < nameIdx; i++ {
				if t[i].kind != tIdent || t[i].text == "as" {
					continue
				}
				orig, local := t[i].text, t[i].text
				if i+2 < nameIdx && (t[i+1].is(tPunct, ":") || t[i+1].is(tIdent, "as")) && t[i+2].kind == tIdent {
					local = t[i+2].text
					i += 2
				}
				funcs[local] = mod + "." + orig
			}
		}
	}
	for i := range t {
		// X = require('mod')
		if t[i].is(tIdent, "require") && i+3 < len(t) && t[i+1].is(tPunct, "(") && t[i+2].kind == tString && t[i+3].is(tPunct, ")") {
			if mod, ok := moduleName(t[i+2].text); ok && i >= 2 && t[i-1].is(tPunct, "=") {
				bind(i-2, mod)
			}
		}
		// import X from 'mod'; import * as X from 'mod'; import { a } from 'mod'
		if t[i].is(tIdent, "from") && i+1 < len(t) && t[i+1].kind == tString && i >= 2 {
			if mod, ok := moduleName(t[i+1].text); ok {
				for j := i - 1; j >= 0 && j > i-64; j-- {
					if t[j].is(tIdent, "import") {
						if t[i-1].is(tPunct, "}") {
							bind(i-1, mod)
							if open := s.pair[i-1]; open-2 > j && t[open-1].is(tPunct, ",") {
								bind(open-2, mod)
							}
						} else {
							bind(i-1, mod)
						}
						break
					}
				}
			}
		}
	}
	return mods, funcs
}

// args returns the token ranges [from, to) of the top-level arguments of the
// call whose opening parenthesis is at token index open.
func (s *source) args(open int) [][2]int {
	closeIdx, ok := s.pair[open]
	if !ok {
		return nil
	}
	var out [][2]int
	from := open + 1
	for i := open + 1; i <= closeIdx; i++ {
		t := s.toks[i]
		if t.kind == tPunct && (t.text == "(" || t.text == "[" || t.text == "{") && i < closeIdx {
			if c, ok := s.pair[i]; ok {
				i = c
				continue
			}
		}
		if i == closeIdx || t.is(tPunct, ",") {
			if i > from {
				out = append(out, [2]int{from, i})
			}
			from = i + 1
		}
	}
	return out
}

// constString resolves an identifier to the string literal it is declared as.
func (s *source) constString(name string) (token, bool) {
	t := s.toks
	for i := 1; i+2 < len(t); i++ {
		if t[i].is(tIdent, name) && t[i+1].is(tPunct, "=") && (t[i+2].kind == tString || (t[i+2].kind == tTemplate && !strings.Contains(t[i+2].text, "${"))) {
			if p := t[i-1]; p.is(tIdent, "const") || p.is(tIdent, "let") || p.is(tIdent, "var") {
				if i+3 >= len(t) || !t[i+3].is(tPunct, "+") {
					return t[i+2], true
				}
			}
		}
	}
	return token{}, false
}

func (s *source) value(name string, from, to int) prop {
	t := s.toks
	p := prop{name: name, kind: vExpr, valStart: t[from].start, valEnd: t[to-1].end}
	p.text = strings.TrimSpace(string(s.data[p.valStart:p.valEnd]))
	if to-from != 1 {
		return p
	}
	v := t[from]
	switch {
	case v.kind == tString || (v.kind == tTemplate && !strings.Contains(v.text, "${")):
		p.kind, p.text, p.strStart, p.strEnd = vString, v.text, v.start+1, v.end-1
	case v.kind == tNumber || v.is(tIdent, "true") || v.is(tIdent, "false"):
		p.kind = vPlain
	case v.kind == tIdent:
		if lit, ok := s.constString(v.text); ok {
			p.kind, p.text, p.strStart, p.strEnd, p.via = vString, lit.text, lit.start+1, lit.end-1, v.text
		}
	}
	return p
}

// parseObject reads the object literal whose opening brace is at token open.
func (s *source) parseObject(open, depth int) *object {
	closeIdx, ok := s.pair[open]
	if !ok {
		return nil
	}
	t := s.toks
	o := &object{open: t[open].start, close: t[closeIdx].start}
	// end of the property that starts at i: the next top-level comma.
	end := func(i int) int {
		for ; i < closeIdx; i++ {
			if t[i].kind == tPunct {
				if c, ok := s.pair[i]; ok && c > i {
					i = c
					continue
				}
				if t[i].text == "," {
					return i
				}
			}
		}
		return closeIdx
	}
	for i := open + 1; i < closeIdx; {
		e := end(i)
		switch {
		case t[i].is(tPunct, "...") && e == i+2 && t[i+1].kind == tIdent && depth < 2:
			if base := s.objectNamed(t[i+1].text, t[i].start, depth+1); base != nil {
				o.props = append(o.props, base.props...)
			}
		case (t[i].kind == tIdent || t[i].kind == tString) && i+1 < e && t[i+1].is(tPunct, ":"):
			if i+2 < e {
				p := s.value(t[i].text, i+2, e)
				p.keyStart = t[i].start
				o.props = append(o.props, p)
			}
		case t[i].kind == tIdent && e == i+1:
			// shorthand: { ecdhCurve }
			p := s.value(t[i].text, i, e)
			p.keyStart = t[i].start
			o.props = append(o.props, p)
		}
		i = e + 1
	}
	return o
}

// objectNamed finds the object literal a variable is bound to: the last
// declaration before pos, or failing that the first one after it. Later
// assignments of the form name.prop = value are folded in.
func (s *source) objectNamed(name string, pos, depth int) *object {
	t := s.toks
	best := -1
	for i := 0; i+2 < len(t); i++ {
		if !t[i].is(tIdent, name) || (i > 0 && t[i-1].is(tPunct, ".")) {
			continue
		}
		j := i + 1
		if t[j].is(tPunct, ":") {
			// a TypeScript annotation: const o: tls.TlsOptions = {
			for k := j + 1; k < len(t)-1 && k < j+10; k++ {
				if t[k].is(tPunct, "=") {
					j = k
					break
				}
				if t[k].kind == tPunct && t[k].text != "." && t[k].text != "<" && t[k].text != ">" {
					break
				}
			}
		}
		if !t[j].is(tPunct, "=") || j+1 >= len(t) || !t[j+1].is(tPunct, "{") {
			continue
		}
		if t[i].start < pos || best < 0 {
			best = j + 1
		}
		if t[i].start >= pos {
			break
		}
	}
	if best < 0 {
		return nil
	}
	o := s.parseObject(best, depth)
	if o == nil {
		return nil
	}
	o.name = name
	for i := 0; i+4 < len(t); i++ {
		if t[i].is(tIdent, name) && t[i+1].is(tPunct, ".") && t[i+2].kind == tIdent && t[i+3].is(tPunct, "=") && (i == 0 || !t[i-1].is(tPunct, ".")) {
			e := i + 5
			for e < len(t) && !t[e].is(tPunct, ";") && s.line(t[e].start) == s.line(t[i+4].start) {
				if c, ok := s.pair[e]; ok && c > e {
					e = c
				}
				e++
			}
			p := s.value(t[i+2].text, i+4, min(e, len(t)))
			p.keyStart = t[i].start
			o.props = append(o.props, p)
		}
	}
	return o
}

// findSinks locates every call that takes TLS options and resolves the
// options object where the file allows it.
func (s *source) findSinks() {
	t := s.toks
	mods, funcs := s.aliases()
	count := map[string]int{}
	for i := 0; i+1 < len(t); i++ {
		callee, open := "", -1
		switch {
		case t[i].kind == tIdent && i+3 < len(t) && t[i+1].is(tPunct, ".") && t[i+2].kind == tIdent && t[i+3].is(tPunct, "("):
			if mod, ok := mods[t[i].text]; ok && (i == 0 || !t[i-1].is(tPunct, ".")) {
				callee, open = mod+"."+t[i+2].text, i+3
			}
		case t[i].is(tPunct, ")") && i+3 < len(t) && t[i+1].is(tPunct, ".") && t[i+2].kind == tIdent && t[i+3].is(tPunct, "("):
			// require('https').createServer(
			if o := s.pair[i]; o >= 1 && i-o == 2 && t[o-1].is(tIdent, "require") && t[o+1].kind == tString {
				if mod, ok := moduleName(t[o+1].text); ok {
					callee, open = mod+"."+t[i+2].text, i+3
				}
			}
		case t[i].kind == tIdent && t[i+1].is(tPunct, "(") && (i == 0 || !t[i-1].is(tPunct, ".")):
			if full, ok := funcs[t[i].text]; ok && (i == 0 || !t[i-1].is(tIdent, "function")) {
				callee, open = full, i+1
			}
		}
		dir, known := sinkKind[callee]
		if !known {
			continue
		}
		sk := sink{callee: callee, dir: dir, pos: t[i].start, ordinal: count[callee]}
		count[callee]++
		args := s.args(open)
		if dir == finding.Inbound && len(args) > 1 {
			args = args[:1] // the second argument is the request listener
		}
		for _, a := range args {
			first := t[a[0]]
			switch {
			case first.is(tPunct, "{") && s.pair[a[0]] == a[1]-1:
				sk.obj = s.parseObject(a[0], 0)
			case a[1]-a[0] == 1 && first.kind == tIdent:
				sk.obj = s.objectNamed(first.text, sk.pos, 0)
			}
			if sk.obj != nil {
				break
			}
		}
		if sk.obj == nil && dir != finding.Outbound && len(args) > 0 {
			a := args[0]
			isFunc := t[a[0]].is(tIdent, "function") || t[a[0]].is(tIdent, "async")
			for k := a[0]; k < a[1] && !isFunc; k++ {
				if c, ok := s.pair[k]; ok && c > k {
					k = c
					continue
				}
				isFunc = t[k].is(tPunct, "=>")
			}
			if !isFunc {
				sk.unresolved = strings.TrimSpace(string(s.data[t[a[0]].start:t[a[1]-1].end]))
			}
		}
		s.sinks = append(s.sinks, sk)
		i = open
	}
}

func isSourceFile(rel string) bool {
	l := strings.ToLower(rel)
	if strings.HasSuffix(l, ".d.ts") || strings.Contains(l, ".min.") {
		return false
	}
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

func load(r *repo.Repo, rel string) *source {
	data, err := r.Read(rel)
	if err != nil {
		return nil
	}
	s := &source{rel: rel, data: data, toks: lex(data)}
	s.pair = pairs(s.toks)
	s.findSinks()
	return s
}
