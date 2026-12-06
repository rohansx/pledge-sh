package azure

// Bicep templates: an Application Gateway resource's sslPolicy, read the
// same way as in an ARM template. A policy field written as a literal, a
// param with a default or a var with a literal is traced; anything else
// is a Bicep expression Pledge does not evaluate, and is reported as such.

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	bicepResourceRE = regexp.MustCompile(`(?m)^[ \t]*resource\s+(\w+)\s+'` + regexp.QuoteMeta(armGateway) + `@([^']+)'\s+(existing\s*)?=\s*(?:if\s*\([^\n]*?\)\s*)?\{`)
	bicepParamRE    = regexp.MustCompile(`(?m)^[ \t]*param\s+(\w+)\s+\w+(?:\s*=\s*(.*?))?[ \t]*$`)
	bicepVarRE      = regexp.MustCompile(`(?m)^[ \t]*var\s+(\w+)\s*=\s*(.*?)[ \t]*$`)
	bicepLiteralRE  = regexp.MustCompile(`^'((?:[^'\\$]|\\.)*)'$`)
	bicepIdentRE    = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	bicepHTTPSRE    = regexp.MustCompile(`(?i)\bprotocol\s*:\s*'https'`)
)

// bicepSrc is a Bicep file with comments blanked out (offsets and lines
// kept), so that braces and keys inside comments are not read.
type bicepSrc struct {
	text string
}

func newBicepSrc(data []byte) *bicepSrc {
	b := []byte(string(data))
	for i := 0; i < len(b); i++ {
		switch {
		case strings.HasPrefix(string(b[i:]), "'''"):
			if j := strings.Index(string(b[i+3:]), "'''"); j >= 0 {
				i += j + 5
			} else {
				i = len(b)
			}
		case b[i] == '\'':
			for i++; i < len(b) && b[i] != '\'' && b[i] != '\n'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				b[i] = ' '
			}
		case b[i] == '/' && i+1 < len(b) && b[i+1] == '*':
			for ; i < len(b) && !(b[i] == '*' && i+1 < len(b) && b[i+1] == '/'); i++ {
				if b[i] != '\n' {
					b[i] = ' '
				}
			}
			if i+1 < len(b) {
				b[i], b[i+1] = ' ', ' '
				i++
			}
		}
	}
	return &bicepSrc{text: string(b)}
}

func (s *bicepSrc) line(off int) int { return 1 + strings.Count(s.text[:off], "\n") }

// close returns the offset just past the bracket that matches the one at
// open, skipping strings.
func (s *bicepSrc) close(open int) int {
	depth := 0
	for i := open; i < len(s.text); i++ {
		switch c := s.text[i]; c {
		case '\'':
			for i++; i < len(s.text) && s.text[i] != '\'' && s.text[i] != '\n'; i++ {
				if s.text[i] == '\\' {
					i++
				}
			}
		case '{', '[', '(':
			depth++
		case '}', ']', ')':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(s.text)
}

// span is a value in the source: [start, end).
type span struct{ start, end int }

// field finds key directly inside the object whose body is obj (the text
// between its braces) and returns its value and the offset of the key.
func (s *bicepSrc) field(obj span, key string) (val span, keyAt int, ok bool) {
	depth := 0
	lineStart := true
	for i := obj.start; i < obj.end; i++ {
		c := s.text[i]
		switch {
		case c == '\n':
			lineStart = true
			continue
		case c == ' ' || c == '\t':
			continue
		case c == '\'':
			for i++; i < obj.end && s.text[i] != '\'' && s.text[i] != '\n'; i++ {
				if s.text[i] == '\\' {
					i++
				}
			}
		case c == '{' || c == '[' || c == '(':
			depth++
		case c == '}' || c == ']' || c == ')':
			depth--
		case depth == 0 && lineStart && strings.HasPrefix(s.text[i:obj.end], key):
			rest := s.text[i+len(key) : obj.end]
			trimmed := strings.TrimLeft(rest, " \t")
			if strings.HasPrefix(trimmed, ":") {
				v := i + len(key) + (len(rest) - len(trimmed)) + 1
				for v < obj.end && (s.text[v] == ' ' || s.text[v] == '\t') {
					v++
				}
				end := v
				if v < obj.end && (s.text[v] == '{' || s.text[v] == '[') {
					end = s.close(v)
				} else {
					// To the end of the line, or of a bracket opened on it
					// (union({ ... }), a ternary whose arms are objects).
					d := 0
					for ; end < obj.end && (d > 0 || s.text[end] != '\n'); end++ {
						switch s.text[end] {
						case '\'':
							for end++; end < obj.end && s.text[end] != '\'' && s.text[end] != '\n'; end++ {
							}
						case '{', '[', '(':
							d++
						case '}', ']', ')':
							d--
						}
					}
				}
				return span{v, end}, i, true
			}
		}
		lineStart = false
	}
	return span{}, 0, false
}

// inner is the body of an object or array value, between its brackets.
func inner(v span) span { return span{v.start + 1, v.end - 1} }

func (s *bicepSrc) str(v span) string { return strings.TrimSpace(s.text[v.start:v.end]) }

// bicepDecl is a param default or a var value, with its line.
type bicepDecl struct {
	value      string
	line       int
	isParam    bool
	hasDefault bool
}

func (s *bicepSrc) decls() map[string]bicepDecl {
	out := map[string]bicepDecl{}
	for _, m := range bicepParamRE.FindAllStringSubmatchIndex(s.text, -1) {
		name := s.text[m[2]:m[3]]
		d := bicepDecl{isParam: true, line: s.line(m[0])}
		if m[4] >= 0 {
			d.hasDefault, d.value, d.line = true, s.text[m[4]:m[5]], s.line(m[4])
		}
		out[name] = d
	}
	for _, m := range bicepVarRE.FindAllStringSubmatchIndex(s.text, -1) {
		out[s.text[m[2]:m[3]]] = bicepDecl{value: s.text[m[4]:m[5]], line: s.line(m[4]), hasDefault: true}
	}
	return out
}

// value traces a policy field: a string literal, or a param default or var
// holding one.
func (s *bicepSrc) value(v span, decls map[string]bicepDecl) (value string, line int, unresolved string) {
	text, line := s.str(v), s.line(v.start)
	if m := bicepLiteralRE.FindStringSubmatch(text); m != nil {
		return m[1], line, ""
	}
	if bicepIdentRE.MatchString(text) {
		d, ok := decls[text]
		switch {
		case ok && d.isParam && !d.hasDefault:
			return "", line, fmt.Sprintf("parameter `%s` has no default, so the value is supplied when the template is deployed", text)
		case ok:
			if m := bicepLiteralRE.FindStringSubmatch(strings.TrimSpace(d.value)); m != nil {
				return m[1], d.line, ""
			}
		}
	}
	return "", line, fmt.Sprintf("`%s` on line %d is a Bicep expression Pledge does not evaluate", firstLine(text), line)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i]) + " …"
	}
	return s
}

func scanBicep(rel string, data []byte) []*site {
	if !strings.Contains(string(data), armGateway+"@") {
		return nil
	}
	src := newBicepSrc(data)
	decls := src.decls()
	var sites []*site
	seen := map[string]int{}
	for _, m := range bicepResourceRE.FindAllStringSubmatchIndex(src.text, -1) {
		if m[6] >= 0 { // existing: declared elsewhere
			continue
		}
		symbol, api := src.text[m[2]:m[3]], src.text[m[4]:m[5]]
		open := m[1] - 1
		body := inner(span{open, src.close(open)})
		name := symbol
		if v, _, ok := src.field(body, "name"); ok {
			if lit := bicepLiteralRE.FindStringSubmatch(src.str(v)); lit != nil {
				name = lit[1]
			}
		}
		pv, _, hasProps := src.field(body, "properties")
		var pol span
		var polAt int
		hasPol := false
		tls := false
		if hasProps && src.text[pv.start] != '{' {
			// properties: union({ ... }, extra): the first object is read;
			// a later argument could still override what it sets.
			if i := strings.IndexByte(src.text[pv.start:pv.end], '{'); i >= 0 {
				o := pv.start + i
				pv = span{o, src.close(o)}
			} else {
				hasProps = false
			}
		}
		if hasProps {
			props := inner(pv)
			pol, polAt, hasPol = src.field(props, "sslPolicy")
			tls = hasPol || bicepHTTPSRE.MatchString(src.text[props.start:props.end])
			if c, _, ok := src.field(props, "sslCertificates"); ok && strings.ReplaceAll(src.str(c), " ", "") != "[]" {
				tls = true
			}
		}
		if !tls {
			continue
		}
		key := "bicep/" + name
		if seen[key]++; seen[key] > 1 {
			key += fmt.Sprintf("#%d", seen[key])
		}
		s := &site{rel: rel, ep: newEndpoint(rel, key, armGateway+" "+name, "bicep", "application-gateway", src.line(m[0]))}
		s.ep.Attrs["api_version"] = api
		if !hasPol {
			s.ep.Attrs["policy"] = "default"
			sites = append(sites, s)
			continue
		}
		if src.text[pol.start] != '{' {
			text := src.str(pol)
			s.ep.Line, s.unresolved, s.expr = src.line(polAt), fmt.Sprintf("`%s` on line %d is a Bicep expression Pledge does not evaluate", firstLine(text), src.line(polAt)), firstLine(text)
			sites = append(sites, s)
			continue
		}
		p := policyFacts{file: rel, line: src.line(polAt)}
		for _, f := range []string{"policyType", "policyName", "minProtocolVersion"} {
			v, _, ok := src.field(inner(pol), f)
			if !ok {
				continue
			}
			val, line, why := src.value(v, decls)
			if why != "" {
				s.ep.Line, s.unresolved, s.expr = line, why, src.str(v)
				break
			}
			switch f {
			case "policyType":
				p.typ = val
			case "policyName":
				p.name, p.line = val, line
			case "minProtocolVersion":
				p.minVersion = val
			}
		}
		if s.unresolved == "" {
			s.apply(p)
		}
		sites = append(sites, s)
	}
	return sites
}
