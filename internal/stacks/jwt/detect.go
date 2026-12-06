// Package jwt finds where token signing algorithms are chosen: in code that
// signs or verifies JSON Web Tokens, in identity provider configuration,
// and in published key sets. It changes nothing. Its output is an inventory
// and a blocker report (see internal/authreport).
package jwt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the token signing stack.
type Stack struct{}

func init() {
	stack.Register(Stack{})
	authreport.Register()
}

// Name implements stack.Stack.
func (Stack) Name() string { return "jwt" }

// algs are the JWS algorithm names the scanners accept as a value. A string
// that is not one of these is never treated as an algorithm.
var algs = map[string]bool{
	"HS256": true, "HS384": true, "HS512": true,
	"RS256": true, "RS384": true, "RS512": true, "PS256": true, "PS384": true, "PS512": true,
	"ES256": true, "ES384": true, "ES512": true, "ES256K": true, "EdDSA": true, "Ed25519": true,
	"ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true,
}

type hit struct {
	file, language, library, role, alg string
	line                               int
	key                                string // known key type, from key material
	note                               string
	reader                             string // file:line of the JWT module that reads a constant defined elsewhere
}

// testPathRE matches test code and fixtures. Tokens signed there are not
// what a service issues.
var testPathRE = regexp.MustCompile(`(?i)(^|/)(tests?|__tests__|__mocks__|spec|specs|testdata|fixtures|mocks?|e2e)/|_test\.go$|(^|/)test_[^/]*\.py$|_test\.py$|\.(test|spec)\.[cm]?[jt]sx?$|Tests?\.(java|kt)$`)

func isAlgName(name string) bool { return strings.Contains(strings.ToLower(name), "alg") }

// stringList reads `[ "a", "b" ]` (or parentheses) starting at toks[i].
func stringList(toks []token, i int) []token {
	if i >= len(toks) || toks[i].kind != tPunct || (toks[i].text != "[" && toks[i].text != "(" && toks[i].text != "{") {
		return nil
	}
	var out []token
	for i++; i < len(toks); i++ {
		t := toks[i]
		switch {
		case t.kind == tString:
			out = append(out, t)
		case t.kind == tPunct && t.text == ",":
		default:
			return out
		}
	}
	return out
}

func is(t token, kind tokKind, text string) bool { return t.kind == kind && t.text == text }

// code joins the non-string tokens, for import checks that must not match
// text inside strings or comments.
func code(toks []token) string {
	var sb strings.Builder
	for _, t := range toks {
		if t.kind != tString {
			sb.WriteString(t.text)
		}
	}
	return sb.String()
}

func hasString(toks []token, sub string) bool {
	for _, t := range toks {
		if t.kind == tString && strings.Contains(t.text, sub) {
			return true
		}
	}
	return false
}

// settings finds `name <sep> "ALG"` and `names <sep> ["ALG", ...]` pairs,
// and algorithm-named constants. It is the shared shape of the Node and
// Python scanners.
func settings(toks []token, sep string, single, plural []string, assign string) (out []hit) {
	in := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	for i := 0; i+2 < len(toks); i++ {
		t := toks[i]
		if t.kind != tIdent && t.kind != tString {
			continue
		}
		prevDot := i > 0 && is(toks[i-1], tPunct, ".")
		next, val := toks[i+1], toks[i+2]
		switch {
		case in(single, t.text) && is(next, tPunct, sep) && val.kind == tString && algs[val.text]:
			out = append(out, hit{role: "sign", alg: val.text, line: val.line})
		case in(plural, t.text) && is(next, tPunct, sep):
			for _, s := range stringList(toks, i+2) {
				if algs[s.text] {
					out = append(out, hit{role: "verify", alg: s.text, line: s.line})
				}
			}
		case t.kind == tIdent && !prevDot && isAlgName(t.text) && !in(single, t.text) && !in(plural, t.text) &&
			is(next, tPunct, assign) && val.kind == tString && algs[val.text] &&
			(i+3 >= len(toks) || !is(toks[i+3], tPunct, "=")):
			out = append(out, hit{role: "constant", alg: val.text, line: val.line, note: "constant " + t.text})
		}
	}
	return out
}

// nodeExtras finds the default of an environment variable:
// process.env.VAR || 'ALG', process.env['VAR'] ?? 'ALG'. The name it is given
// (NAME = ..., name: ..., or a getter get NAME() { return ... }) lets
// another module's read be traced to it.
func nodeExtras(toks []token) (out []hit) {
	for i := 0; i+5 < len(toks); i++ {
		if toks[i].kind != tIdent || toks[i].text != "process" || !is(toks[i+1], tPunct, ".") || toks[i+2].text != "env" {
			continue
		}
		j, env := i+3, ""
		switch {
		case is(toks[j], tPunct, ".") && toks[j+1].kind == tIdent:
			env, j = toks[j+1].text, j+2
		case is(toks[j], tPunct, "[") && toks[j+1].kind == tString && j+2 < len(toks) && is(toks[j+2], tPunct, "]"):
			env, j = toks[j+1].text, j+3
		default:
			continue
		}
		if j+2 >= len(toks) || !((is(toks[j], tPunct, "|") && is(toks[j+1], tPunct, "|")) || (is(toks[j], tPunct, "?") && is(toks[j+1], tPunct, "?"))) ||
			toks[j+2].kind != tString || !algs[toks[j+2].text] {
			continue
		}
		note := "default of environment variable " + env
		name := ""
		switch {
		case i >= 2 && (is(toks[i-1], tPunct, "=") || is(toks[i-1], tPunct, ":")) && (toks[i-2].kind == tIdent || toks[i-2].kind == tString):
			name = toks[i-2].text
		case i >= 1 && toks[i-1].text == "return":
			for k := i - 2; k >= 1 && k >= i-8; k-- {
				if toks[k-1].kind == tIdent && toks[k-1].text == "get" && toks[k].kind == tIdent && k+1 < len(toks) && is(toks[k+1], tPunct, "(") {
					name = toks[k].text
					break
				}
			}
		}
		if name != "" && isAlgName(name) {
			note = "constant " + name + ", " + note
		}
		out = append(out, hit{role: "default", alg: toks[j+2].text, line: toks[j+2].line, note: note})
	}
	return out
}

// nodeLibrary names the JWT package a JavaScript or TypeScript module
// imports or requires, if any.
func nodeLibrary(toks []token) string {
	for _, l := range []string{"jsonwebtoken", "jose", "fast-jwt", "express-jwt", "passport-jwt", "@nestjs/jwt", "koa-jwt"} {
		for _, t := range toks {
			if t.kind == tString && t.text == l {
				return l
			}
		}
	}
	return ""
}

func scanNode(data []byte) []hit {
	toks := lex(data, styleJS)
	lib := nodeLibrary(toks)
	if lib == "" {
		return nil
	}
	single := []string{"algorithm"}
	if lib == "jose" {
		single = append(single, "alg")
	}
	hits := append(settings(toks, ":", single, []string{"algorithms"}, "="), nodeExtras(toks)...)
	for i := range hits {
		hits[i].language, hits[i].library = "node", lib
	}
	return hits
}

func scanPython(data []byte) []hit {
	toks := lex(data, stylePy)
	lib := pyLibrary(toks)
	if lib == "" {
		return nil
	}
	hits := append(settings(toks, "=", []string{"algorithm"}, []string{"algorithms"}, "="), pyExtras(toks)...)
	for i := range hits {
		hits[i].language, hits[i].library = "python", lib
	}
	return hits
}

// pyExtras finds the two Python shapes settings does not: an annotated
// field or variable (`JWT_ALGORITHM: str = "RS256"`, in a dataclass or a
// pydantic settings class), and the default of an environment variable
// (`os.getenv("JWT_ALGORITHM", "RS256")`, `os.environ.get(...)`), which is
// what runs wherever the variable is unset.
func pyExtras(toks []token) (out []hit) {
	for i := 0; i+3 < len(toks); i++ {
		t := toks[i]
		if t.kind != tIdent {
			continue
		}
		// NAME: type = "ALG"
		if isAlgName(t.text) && (i == 0 || !is(toks[i-1], tPunct, ".")) && is(toks[i+1], tPunct, ":") {
			j := i + 2
			for j < len(toks) && j < i+12 && toks[j].line == t.line && (toks[j].kind == tIdent || is(toks[j], tPunct, ".") || is(toks[j], tPunct, "[") || is(toks[j], tPunct, "]") || is(toks[j], tPunct, "|") || is(toks[j], tPunct, ",")) {
				j++
			}
			if j > i+2 && j+1 < len(toks) && is(toks[j], tPunct, "=") && !is(toks[j+1], tPunct, "=") && toks[j+1].kind == tString && algs[toks[j+1].text] {
				out = append(out, hit{role: "constant", alg: toks[j+1].text, line: toks[j+1].line, note: "constant " + t.text})
			}
			continue
		}
		// os.getenv("VAR", "ALG") and os.environ.get("VAR", "ALG")
		call := (t.text == "getenv" && i > 0 && is(toks[i-1], tPunct, ".")) ||
			(t.text == "get" && i > 1 && is(toks[i-1], tPunct, ".") && toks[i-2].text == "environ")
		if !call || i+5 >= len(toks) || !is(toks[i+1], tPunct, "(") || toks[i+2].kind != tString || !is(toks[i+3], tPunct, ",") ||
			toks[i+4].kind != tString || !algs[toks[i+4].text] {
			continue
		}
		note := "default of environment variable " + toks[i+2].text
		// NAME = os.getenv(...) at the start of the statement names it.
		for k := i - 1; k >= 1 && toks[k].line == t.line; k-- {
			if is(toks[k], tPunct, "=") && toks[k-1].kind == tIdent && isAlgName(toks[k-1].text) && (k-1 == 0 || toks[k-2].line != t.line) {
				note = "constant " + toks[k-1].text + ", " + note
			}
		}
		out = append(out, hit{role: "default", alg: toks[i+4].text, line: toks[i+4].line, note: note})
	}
	return out
}

// pyLibrary names the JWT library a Python module imports, if any.
func pyLibrary(toks []token) string {
	lib := ""
	for i := 0; i+1 < len(toks) && lib == ""; i++ {
		if toks[i].kind != tIdent || (toks[i].text != "import" && toks[i].text != "from") || toks[i+1].kind != tIdent {
			continue
		}
		switch toks[i+1].text {
		case "jwt":
			lib = "PyJWT"
		case "jose":
			lib = "python-jose"
		case "joserfc":
			lib = "joserfc"
		case "authlib":
			lib = "Authlib"
		}
	}
	return lib
}

// crossFile finds algorithm constants defined in modules that
// import no JWT library, and read by name (NAME, or mod.NAME) in a module
// of the same language
// that does: Consts.DEFAULT_JWT_ALGORITHM, settings.JWT_ALGORITHM. The site
// is the definition, which is where the algorithm is decided; each one is
// reported with the first place a JWT module reads it. Every definition of a
// name that is read is reported, since which one is imported is not traced.
// crossLang is one language for crossFile.
type crossLang struct {
	name    string
	st      style
	library func([]token) string
	defs    func([]token) []hit // candidate definitions in a module without a JWT library
}

var (
	pyCross = crossLang{"python", stylePy, pyLibrary, func(toks []token) []hit {
		return append(settings(toks, "=", nil, nil, "="), pyExtras(toks)...)
	}}
	nodeCross = crossLang{"node", styleJS, nodeLibrary, func(toks []token) []hit {
		return append(settings(toks, ":", nil, nil, "="), nodeExtras(toks)...)
	}}
)

func crossFile(lang crossLang, src map[string][]byte) map[string][]hit {
	files := map[string][]token{}
	unindented := map[string]map[int]bool{}
	for rel, data := range src {
		files[rel] = lex(data, lang.st)
		u := map[int]bool{}
		for i, l := range strings.Split(string(data), "\n") {
			u[i+1] = l != "" && l[0] != ' ' && l[0] != '\t'
		}
		unindented[rel] = u
	}
	type def struct {
		rel string
		h   hit
	}
	defs := map[string][]def{}
	var names []string
	for rel, toks := range files {
		if lang.library(toks) != "" {
			continue
		}
		for _, h := range lang.defs(toks) {
			if !strings.HasPrefix(h.note, "constant ") {
				continue
			}
			name, _, _ := strings.Cut(strings.TrimPrefix(h.note, "constant "), ",")
			// Module level, or an upper-case attribute (a settings class, a
			// config object); a lower-case indented name is a local variable.
			if !unindented[rel][h.line] && name != strings.ToUpper(name) {
				continue
			}
			if len(defs[name]) == 0 {
				names = append(names, name)
			}
			defs[name] = append(defs[name], def{rel, h})
		}
	}
	if len(defs) == 0 {
		return nil
	}
	readers := make([]string, 0, len(files))
	for rel := range files {
		readers = append(readers, rel)
	}
	sort.Strings(readers)
	out := map[string][]hit{}
	sort.Strings(names)
	for _, name := range names {
		for _, rel := range readers {
			toks := files[rel]
			lib := lang.library(toks)
			if lib == "" {
				continue
			}
			line := 0
			for i, t := range toks {
				if t.kind != tIdent || t.text != name || inImport(toks, i) {
					continue
				}
				if i+1 < len(toks) && is(toks[i+1], tPunct, "=") && (i+2 >= len(toks) || !is(toks[i+2], tPunct, "=")) {
					continue // an assignment in this module, not a read
				}
				line = t.line
				break
			}
			if line == 0 {
				continue
			}
			for _, d := range defs[name] {
				h := d.h
				h.language, h.library, h.reader = lang.name, lib, fmt.Sprintf("%s:%d", rel, line)
				out[d.rel] = append(out[d.rel], h)
			}
			break
		}
	}
	return out
}

// inImport reports whether toks[i] is part of an import statement.
func inImport(toks []token, i int) bool {
	for j := i - 1; j >= 0 && toks[j].line == toks[i].line; j-- {
		if toks[j].kind == tIdent && (toks[j].text == "import" || toks[j].text == "from") {
			return true
		}
	}
	return false
}

// goLibrary is the Go JWT library a file imports, or "".
func goLibrary(toks []token) string {
	for _, l := range []struct{ path, name string }{{"golang-jwt/jwt", "golang-jwt"}, {"dgrijalva/jwt-go", "dgrijalva/jwt-go"},
		{"go-jose", "go-jose"}, {"square/go-jose", "go-jose"}, {"lestrrat-go/jwx", "lestrrat-go/jwx"}} {
		if hasString(toks, l.path) {
			return l.name
		}
	}
	return ""
}

// goCross traces jwt.GetSigningMethod(x) back to where x is decided, in any
// Go file of the repository: GetSigningMethod(cfg.Alg) to a field or
// constant named Alg given an algorithm string (Alg: "ES256" in a composite
// literal, x.Alg = "RS256", const Alg = "ES384"), and
// GetSigningMethod(viper.GetString("jwt.alg")) to viper.SetDefault("jwt.alg",
// "RS256"). Only names a GetSigningMethod call reads are followed, so the
// match is by the name a Go selector ends in, not by package: every
// definition of a name that is read is reported.
func goCross(src, conf map[string][]byte) map[string][]hit {
	type reader struct{ at, lib string }
	names, keys := map[string]reader{}, map[string]reader{}
	files := map[string][]token{}
	rels := make([]string, 0, len(src))
	for rel, data := range src {
		files[rel] = lex(data, styleGo)
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		toks := files[rel]
		lib := goLibrary(toks)
		if lib == "" {
			continue
		}
		for i := 0; i+1 < len(toks); i++ {
			if toks[i].kind != tIdent || toks[i].text != "GetSigningMethod" || !is(toks[i+1], tPunct, "(") {
				continue
			}
			depth, last, key := 0, "", ""
			for j := i + 1; j < len(toks); j++ {
				t := toks[j]
				if is(t, tPunct, "(") {
					depth++
				} else if is(t, tPunct, ")") {
					if depth--; depth == 0 {
						break
					}
				} else if t.kind == tIdent && (j+1 >= len(toks) || !is(toks[j+1], tPunct, "(")) {
					last = t.text // cfg.Alg, not the method in cfg.Alg.GetString()
				} else if t.kind == tString && key == "" {
					key = t.text
				}
			}
			r := reader{fmt.Sprintf("%s:%d", rel, toks[i].line), lib}
			switch {
			case key != "":
				if _, ok := keys[key]; !ok {
					keys[key] = r
				}
			case last != "":
				if _, ok := names[last]; !ok {
					names[last] = r
				}
			}
		}
	}
	if len(names) == 0 && len(keys) == 0 {
		return nil
	}
	// A name a call reads may stand for a configuration key: a typed key
	// constant (Name K = `service.jwt.alg`, read as Name.GetString()) or
	// a field set from an env read (Name: env.GetString("JWT_ALG")).
	for _, rel := range rels {
		toks := files[rel]
		for i := 0; i+3 < len(toks); i++ {
			r, ok := names[toks[i].text]
			if toks[i].kind != tIdent || !ok {
				continue
			}
			j := i + 1
			if toks[j].kind == tIdent { // the key type in Name K = "..."
				j++
			}
			if j+1 >= len(toks) || !(is(toks[j], tPunct, "=") || is(toks[j], tPunct, ":")) {
				continue
			}
			v := toks[j+1]
			if v.kind == tString {
				if !algs[v.text] && strings.ContainsAny(v.text, "._") && !strings.ContainsAny(v.text, " /") {
					if _, ok := keys[v.text]; !ok {
						keys[v.text] = r
					}
				}
				continue
			}
			k := j + 1
			if k+2 < len(toks) && is(toks[k+1], tPunct, ".") && toks[k+2].kind == tIdent {
				k += 2
			}
			if v.kind == tIdent && k+3 < len(toks) && is(toks[k+1], tPunct, "(") && toks[k+2].kind == tString && is(toks[k+3], tPunct, ")") {
				if _, ok := keys[toks[k+2].text]; !ok {
					keys[toks[k+2].text] = r
				}
			}
		}
	}
	out := map[string][]hit{}
	for _, rel := range rels {
		toks := files[rel]
		for i := 0; i+2 < len(toks); i++ {
			t, next, val := toks[i], toks[i+1], toks[i+2]
			switch {
			case t.kind == tIdent && names[t.text].at != "" && is(next, tPunct, ".") && (val.text == "setDefault" || val.text == "SetDefault") &&
				i+5 < len(toks) && is(toks[i+3], tPunct, "(") && toks[i+4].kind == tString && algs[toks[i+4].text] && is(toks[i+5], tPunct, ")"):
				// Name.setDefault("HS256") on a typed key constant.
				r := names[t.text]
				out[rel] = append(out[rel], hit{language: "go", library: r.lib, role: "default", alg: toks[i+4].text, line: toks[i+4].line,
					note: "default of " + t.text, reader: r.at})
			case t.kind == tIdent && is(next, tPunct, "(") && val.kind == tString && i+5 < len(toks) && is(toks[i+3], tPunct, ",") &&
				toks[i+4].kind == tString && algs[toks[i+4].text] && is(toks[i+5], tPunct, ")"):
				// viper.SetDefault("key", "ALG"), os.Setenv, or an env helper
				// such as getEnv("KEY", "ALG"), for a key a call reads.
				if r, ok := keys[val.text]; ok {
					out[rel] = append(out[rel], hit{language: "go", library: r.lib, role: "default", alg: toks[i+4].text, line: toks[i+4].line,
						note: "default of " + val.text, reader: r.at})
				}
			case t.kind == tIdent && (is(next, tPunct, "=") || is(next, tPunct, ":")) && names[t.text].at != "" && val.kind == tIdent:
				// Name: getEnv("KEY", "ALG") or cfg.Name = env.Or("KEY", "ALG"):
				// the helper's default decides when the variable is unset.
				j := i + 2
				if j+2 < len(toks) && is(toks[j+1], tPunct, ".") && toks[j+2].kind == tIdent {
					j += 2
				}
				if j+5 < len(toks) && is(toks[j+1], tPunct, "(") && toks[j+2].kind == tString && is(toks[j+3], tPunct, ",") &&
					toks[j+4].kind == tString && algs[toks[j+4].text] && is(toks[j+5], tPunct, ")") {
					r := names[t.text]
					out[rel] = append(out[rel], hit{language: "go", library: r.lib, role: "default", alg: toks[j+4].text, line: toks[j+4].line,
						note: "default of " + toks[j+2].text + " for " + t.text, reader: r.at})
				}
			case t.kind == tIdent && (is(next, tPunct, "=") || is(next, tPunct, ":")) && val.kind == tString && algs[val.text] &&
				(i+3 >= len(toks) || !is(toks[i+3], tPunct, "=")):
				// Name := "ALG" lexes as Name, ":", "=" and does not match: a local.
				if r, ok := names[t.text]; ok {
					out[rel] = append(out[rel], hit{language: "go", library: r.lib, role: "constant", alg: val.text, line: val.line,
						note: "constant " + t.text, reader: r.at})
				}
			}
		}
	}
	// Configuration files: a key a call reads (relaxed: signing-method,
	// signing_method and SigningMethod are one key), or, under a key that
	// mentions jwt, one that ends in the name a call reads (a mapstructure
	// field: Jwt.SignMethod for c.SignMethod).
	norm := map[string]reader{}
	for k, r := range keys {
		norm[propKey(k)] = r
	}
	crels := make([]string, 0, len(conf))
	for rel := range conf {
		crels = append(crels, rel)
	}
	sort.Strings(crels)
	for _, rel := range crels {
		for _, kv := range flatConfig(rel, conf[rel]) {
			if !algs[kv.value] {
				continue
			}
			pk := propKey(kv.key)
			r, ok := norm[pk]
			if !ok && strings.Contains(pk, "jwt") {
				segs := strings.Split(pk, ".")
				for _, n := range sortedKeys(names) {
					if propKey(n) == segs[len(segs)-1] {
						r, ok = names[n], true
						break
					}
				}
			}
			if ok {
				out[rel] = append(out[rel], hit{language: "go", library: r.lib, role: "config", alg: kv.value, line: kv.line,
					note: "key " + kv.key, reader: r.at})
			}
		}
	}
	return out
}

type kvLine = struct {
	key, value string
	line       int
}

var tomlTableRE = regexp.MustCompile(`^\s*\[+\s*([A-Za-z0-9_.\-"]+)\s*\]+\s*(#.*)?$`)

// flatConfig lists a configuration file's keys with their values and
// lines: YAML and properties through flatProps, TOML tables, and nested
// JSON objects.
func flatConfig(rel string, data []byte) []kvLine {
	b := strings.ToLower(path.Base(rel))
	switch {
	case strings.Contains(b, ".toml"):
		var out []kvLine
		table := ""
		for i, line := range strings.Split(string(data), "\n") {
			if m := tomlTableRE.FindStringSubmatch(line); m != nil {
				table = strings.ReplaceAll(m[1], `"`, "")
				continue
			}
			if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") {
				continue
			}
			if m := propLineRE.FindStringSubmatch(line); m != nil && strings.Contains(line, "=") {
				v := m[2]
				if j := strings.Index(v, " #"); j >= 0 && !strings.HasPrefix(v, `"`) {
					v = v[:j]
				}
				k := m[1]
				if table != "" {
					k = table + "." + k
				}
				out = append(out, kvLine{k, strings.Trim(strings.TrimSpace(v), `"'`), i + 1})
			}
		}
		return out
	case strings.Contains(b, ".json"):
		return flatJSON(data)
	}
	return flatProps(rel, data)
}

// flatJSON walks a JSON document and lists each string value with its
// dotted key path and line. Arrays are not descended into.
func flatJSON(data []byte) []kvLine {
	dec := json.NewDecoder(bytes.NewReader(data))
	lineAt := func(off int64) int { return 1 + bytes.Count(data[:off], []byte("\n")) }
	type frame struct {
		obj bool
		key string
	}
	var stack []frame
	var out []kvLine
	pending := ""
	expectKey := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return out
		}
		prefix := func() string {
			var ks []string
			for _, f := range stack {
				if f.key != "" {
					ks = append(ks, f.key)
				}
			}
			return strings.Join(ks, ".")
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				stack = append(stack, frame{obj: v == '{', key: pending})
				if len(stack) > 1 && !stack[len(stack)-2].obj {
					stack[len(stack)-1].key = "[]"
				}
				pending = ""
				expectKey = v == '{'
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				expectKey = len(stack) > 0 && stack[len(stack)-1].obj
			}
			continue
		case string:
			if expectKey && len(stack) > 0 && stack[len(stack)-1].obj {
				pending = v
				expectKey = false
				continue
			}
			if pending != "" && !strings.Contains(prefix(), "[]") {
				k := pending
				if p := prefix(); p != "" {
					k = p + "." + k
				}
				out = append(out, kvLine{k, v, lineAt(dec.InputOffset())})
			}
		}
		pending = ""
		expectKey = len(stack) > 0 && stack[len(stack)-1].obj
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// goConfig reports whether a file is read as configuration for Go
// readers: YAML, including example copies, and .env.example (a real .env
// is never read).
func goConfig(rel string) bool {
	b := strings.ToLower(path.Base(rel))
	for _, sfx := range []string{"", ".example", ".sample", ".dist", ".template"} {
		if strings.HasSuffix(b, ".yml"+sfx) || strings.HasSuffix(b, ".yaml"+sfx) || strings.HasSuffix(b, ".toml"+sfx) {
			return true
		}
		// JSON, except package manifests and lock files.
		if strings.HasSuffix(b, ".json"+sfx) && !strings.Contains(b, "package") && !strings.Contains(b, "lock") && !strings.HasPrefix(b, "tsconfig") {
			return true
		}
	}
	return b == ".env.example" || b == ".env.sample" || b == ".env.template"
}

func scanGo(data []byte) []hit {
	toks := lex(data, styleGo)
	lib := goLibrary(toks)
	if lib == "" {
		return nil
	}
	var out []hit
	for i := 1; i < len(toks); i++ {
		t := toks[i]
		if t.kind != tIdent || !is(toks[i-1], tPunct, ".") {
			continue
		}
		alg := ""
		switch {
		case strings.HasPrefix(t.text, "SigningMethod"):
			alg = strings.TrimPrefix(t.text, "SigningMethod")
		case i >= 2 && toks[i-2].kind == tIdent && (toks[i-2].text == "jose" || toks[i-2].text == "jwa"):
			alg = t.text
		}
		// SigningMethodRSA, SigningMethodECDSA and the like are types, not
		// algorithms: they say nothing about which one is used.
		if algs[alg] {
			out = append(out, hit{language: "go", library: lib, role: "sign", alg: alg, line: t.line})
		}
	}
	return out
}

func scanJava(data []byte) []hit {
	toks := lex(data, styleJava)
	lib := javaLibrary(toks)
	if lib == "" {
		return nil
	}
	var out []hit
	for i := 2; i < len(toks); i++ {
		t := toks[i]
		if t.kind != tIdent || !is(toks[i-1], tPunct, ".") || toks[i-2].kind != tIdent {
			continue
		}
		alg := ""
		switch toks[i-2].text {
		case "SignatureAlgorithm", "JWSAlgorithm", "SIG":
			alg = t.text
		case "Algorithm": // com.auth0.jwt: Algorithm.RSA256(...), Algorithm.ECDSA256(...)
			alg = map[string]string{"RSA256": "RS256", "RSA384": "RS384", "RSA512": "RS512", "ECDSA256": "ES256", "ECDSA384": "ES384",
				"ECDSA512": "ES512", "HMAC256": "HS256", "HMAC384": "HS384", "HMAC512": "HS512"}[t.text]
		}
		if algs[alg] {
			out = append(out, hit{language: "java", library: lib, role: "sign", alg: alg, line: t.line})
		}
	}
	// SignatureAlgorithm.forName("RS256"), JWSAlgorithm.parse("ES256").
	for _, r := range javaReaders(toks) {
		if r.literal != "" && algs[r.literal] {
			out = append(out, hit{language: "java", library: r.lib, role: "sign", alg: r.literal, line: r.line})
		}
	}
	return out
}

// javaLibrary is the Java JWT library a source file imports, or "".
// mapGetters read one configuration value by key.
var mapGetters = map[string]bool{"get": true, "getProperty": true, "getString": true, "getValue": true, "getConfig": true}

// valuePlaceholderRE reads a Spring @Value placeholder: ${key} or ${key:default}.
var valuePlaceholderRE = regexp.MustCompile(`^\$\{([^:}]+)(?::([^}]*))?\}$`)

func javaLibrary(toks []token) string {
	src := code(toks)
	switch {
	case strings.Contains(src, "io.jsonwebtoken"):
		return "jjwt"
	case strings.Contains(src, "com.nimbusds"):
		return "nimbus-jose-jwt"
	case strings.Contains(src, "org.springframework.security"):
		return "spring-security"
	case strings.Contains(src, "com.auth0.jwt"):
		return "java-jwt"
	}
	return ""
}

// javaReader is a call that turns a string into an algorithm: jjwt's
// SignatureAlgorithm.forName(x) or nimbus's JWSAlgorithm.parse(x). Its
// argument is a string literal, or read from a name: the getters in it
// (p.getHeader().getAlg() is header, alg) and the last name.
type javaReader struct {
	lib, literal string
	getters      []string
	last         string
	line         int
}

func javaReaders(toks []token) (out []javaReader) {
	springJose := strings.Contains(code(toks), "org.springframework.security.oauth2.jose")
	for i := 2; i+1 < len(toks); i++ {
		t := toks[i]
		lib := ""
		switch {
		case t.text == "forName" && toks[i-2].text == "SignatureAlgorithm":
			lib = "jjwt"
		case (t.text == "valueOf" || t.text == "from") && toks[i-2].text == "SignatureAlgorithm" && springJose:
			lib = "spring-security"
		case t.text == "parse" && toks[i-2].text == "JWSAlgorithm":
			lib = "nimbus-jose-jwt"
		}
		if lib == "" || t.kind != tIdent || !is(toks[i-1], tPunct, ".") || !is(toks[i+1], tPunct, "(") {
			continue
		}
		r := javaReader{lib: lib, line: t.line}
		depth := 0
		var inner []token
		for j := i + 1; j < len(toks); j++ {
			if is(toks[j], tPunct, "(") {
				depth++
			} else if is(toks[j], tPunct, ")") {
				if depth--; depth == 0 {
					break
				}
			}
			inner = append(inner, toks[j])
		}
		inner = inner[1:]
		if len(inner) == 1 && inner[0].kind == tString {
			r.literal = inner[0].text
			out = append(out, r)
			continue
		}
		level := 0
		for j, x := range inner {
			if is(x, tPunct, "(") {
				level++
			} else if is(x, tPunct, ")") {
				level--
			}
			if x.kind != tIdent || level > 0 {
				continue // a name inside a call's arguments (Locale.ROOT) is not the value
			}
			call := j+1 < len(inner) && is(inner[j+1], tPunct, "(")
			switch {
			case call && len(x.text) > 3 && strings.HasPrefix(x.text, "get"):
				name := strings.ToLower(x.text[3:4]) + x.text[4:]
				r.getters = append(r.getters, name)
				r.last = name
			case !call:
				r.last = x.text
			}
		}
		if r.last != "" {
			out = append(out, r)
		}
	}
	return out
}

// propKey normalises a Spring property key for relaxed binding:
// signing-algorithm, signing_algorithm and signingAlgorithm are one key.
func propKey(s string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "").Replace(s))
}

var (
	propLineRE = regexp.MustCompile(`^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*?)\s*$`)
	yamlLineRE = regexp.MustCompile(`^(\s*)([A-Za-z0-9_.\-]+)\s*:\s*(.*?)\s*$`)
)

// flatProps lists the keys of a .properties or Spring YAML file with their
// values and lines: jwt.header.alg = HS256.
func flatProps(rel string, data []byte) (out []struct {
	key, value string
	line       int
}) {
	type level struct {
		indent int
		key    string
	}
	var stack []level
	b := strings.ToLower(path.Base(rel))
	yml := strings.Contains(b, ".yml") || strings.Contains(b, ".yaml")
	for i, line := range strings.Split(string(data), "\n") {
		if yml {
			line = yamlComment.ReplaceAllString(line, "")
			m := yamlLineRE.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			for len(stack) > 0 && stack[len(stack)-1].indent >= len(m[1]) {
				stack = stack[:len(stack)-1]
			}
			key := m[2]
			if len(stack) > 0 {
				key = stack[len(stack)-1].key + "." + key
			}
			if m[3] == "" {
				stack = append(stack, level{len(m[1]), key})
				continue
			}
			out = append(out, struct {
				key, value string
				line       int
			}{key, strings.Trim(m[3], `"'`), i + 1})
			continue
		}
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "#") || strings.HasPrefix(t, "!") {
			continue
		}
		if m := propLineRE.FindStringSubmatch(line); m != nil {
			out = append(out, struct {
				key, value string
				line       int
			}{m[1], strings.Trim(m[2], `"'`), i + 1})
		}
	}
	return out
}

// isSpringConfig reports whether a file is read as Spring configuration:
// any .properties file, and application or bootstrap YAML.
func isSpringConfig(rel string) bool {
	b := strings.ToLower(path.Base(rel))
	if strings.HasSuffix(b, ".properties") {
		return true
	}
	return (strings.HasPrefix(b, "application") || strings.HasPrefix(b, "bootstrap")) && (strings.HasSuffix(b, ".yml") || strings.HasSuffix(b, ".yaml"))
}

// javaCross traces SignatureAlgorithm.forName(x) and JWSAlgorithm.parse(x)
// back to where x is decided: a field or constant with the name x ends in,
// given an algorithm string (private String alg = "ES256" read through
// getAlg(), Consts.JWT_ALG), or a Spring property whose key ends in the
// getter chain (getHeader().getAlg() and jwt.header.alg). A single getter
// matches a property only under a key that mentions jwt. Every definition
// of a name that is read is reported.
func javaCross(java, props map[string][]byte) map[string][]hit {
	type at struct {
		r   javaReader
		pos string
	}
	var readers []at
	rels := make([]string, 0, len(java))
	files := map[string][]token{}
	for rel, data := range java {
		files[rel] = lex(data, styleJava)
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		if javaLibrary(files[rel]) == "" {
			continue
		}
		for _, r := range javaReaders(files[rel]) {
			if r.literal == "" {
				readers = append(readers, at{r, fmt.Sprintf("%s:%d", rel, r.line)})
			}
		}
	}
	if len(readers) == 0 {
		return nil
	}
	out := map[string][]hit{}
	// @Value("${key:ALG}") on a field a call reads: the default is a site,
	// and the key is matched exactly in property files.
	valueKeys := map[string]at{}
	for _, rel := range rels {
		toks := files[rel]
		for i := 0; i+4 < len(toks); i++ {
			if !is(toks[i], tPunct, "@") || toks[i+1].text != "Value" || !is(toks[i+2], tPunct, "(") || toks[i+3].kind != tString {
				continue
			}
			m := valuePlaceholderRE.FindStringSubmatch(toks[i+3].text)
			if m == nil {
				continue
			}
			field := ""
			for j := i + 4; j < len(toks) && j < i+40; j++ {
				if is(toks[j], tPunct, ";") || is(toks[j], tPunct, "=") || is(toks[j], tPunct, "(") && j > i+5 {
					break
				}
				if toks[j].kind == tIdent {
					field = toks[j].text
				}
			}
			for _, a := range readers {
				if a.r.last != field || field == "" {
					continue
				}
				if _, ok := valueKeys[propKey(m[1])]; !ok {
					valueKeys[propKey(m[1])] = a
				}
				if algs[m[2]] {
					out[rel] = append(out[rel], hit{language: "java", library: a.r.lib, role: "default", alg: m[2], line: toks[i+3].line,
						note: "@Value default of " + m[1], reader: a.pos})
				}
				break
			}
		}
	}
	// name = System.getenv().getOrDefault("KEY", "ALG"), Optional of an
	// env read .orElse("ALG"), or System.getProperty("key", "ALG"): the
	// fallback decides where the variable or property is unset.
	for _, rel := range rels {
		toks := files[rel]
		for i := 0; i+2 < len(toks); i++ {
			t := toks[i]
			if t.kind != tIdent || !is(toks[i+1], tPunct, "=") || toks[i+2].kind == tString {
				continue
			}
			var reader *at
			for k := range readers {
				if readers[k].r.last == t.text {
					reader = &readers[k]
					break
				}
			}
			if reader == nil {
				continue
			}
			env, key, alg, line := false, "", "", 0
			for j := i + 2; j < len(toks) && !is(toks[j], tPunct, ";") && j < i+60; j++ {
				x := toks[j]
				switch {
				case x.kind == tIdent && (x.text == "getenv" || x.text == "getProperty"):
					env = true
				case x.kind == tString && algs[x.text]:
					alg, line = x.text, x.line
				case x.kind == tString && key == "":
					key = x.text
				}
			}
			if env && alg != "" {
				out[rel] = append(out[rel], hit{language: "java", library: reader.r.lib, role: "default", alg: alg, line: line,
					note: "fallback for " + key, reader: reader.pos})
				continue
			}
			// name = props.get("signing_algorithm"): a lookup by one key;
			// the key is then matched exactly in property files.
			if alg == "" && i+6 < len(toks) {
				for j := i + 2; j+3 < len(toks) && !is(toks[j], tPunct, ";") && j < i+12; j++ {
					if toks[j].kind == tIdent && mapGetters[toks[j].text] && is(toks[j+1], tPunct, "(") && toks[j+2].kind == tString && is(toks[j+3], tPunct, ")") {
						if _, ok := valueKeys[propKey(toks[j+2].text)]; !ok {
							valueKeys[propKey(toks[j+2].text)] = *reader
						}
						break
					}
				}
			}
		}
	}
	for _, rel := range rels {
		toks := files[rel]
		for i := 0; i+2 < len(toks); i++ {
			t, next, val := toks[i], toks[i+1], toks[i+2]
			if t.kind != tIdent || !is(next, tPunct, "=") || val.kind != tString || !algs[val.text] ||
				(i+3 < len(toks) && !is(toks[i+3], tPunct, ";") && !is(toks[i+3], tPunct, ",")) {
				continue
			}
			for _, a := range readers {
				if a.r.last == t.text {
					out[rel] = append(out[rel], hit{language: "java", library: a.r.lib, role: "constant", alg: val.text, line: val.line,
						note: "constant " + t.text, reader: a.pos})
					break
				}
			}
		}
	}
	prels := make([]string, 0, len(props))
	for rel := range props {
		prels = append(prels, rel)
	}
	sort.Strings(prels)
	for _, rel := range prels {
		for _, kv := range flatProps(rel, props[rel]) {
			if !algs[kv.value] {
				continue
			}
			if a, ok := valueKeys[propKey(kv.key)]; ok {
				out[rel] = append(out[rel], hit{language: "java", library: a.r.lib, role: "config", alg: kv.value, line: kv.line,
					note: "property " + kv.key, reader: a.pos})
				continue
			}
			segs := strings.Split(propKey(kv.key), ".")
			for _, a := range readers {
				g := a.r.getters
				if len(g) == 0 || len(g) > len(segs) || (len(g) == 1 && !strings.Contains(propKey(kv.key), "jwt")) {
					continue
				}
				match := true
				for k := range g {
					if propKey(g[len(g)-1-k]) != segs[len(segs)-1-k] {
						match = false
						break
					}
				}
				if match {
					out[rel] = append(out[rel], hit{language: "java", library: a.r.lib, role: "config", alg: kv.value, line: kv.line,
						note: "property " + kv.key, reader: a.pos})
					break
				}
			}
		}
	}
	return out
}

var (
	configKeyRE = regexp.MustCompile(`["']?\b(jws-algorithms?|id_token_signed_response_alg|userinfo_signed_response_alg|request_object_signing_alg|token_endpoint_auth_signing_alg|authorization_signed_response_alg|defaultSignatureAlgorithm|access\.token\.signed\.response\.alg|id\.token\.signed\.response\.alg)["']?\s*[:=]\s*["']?([A-Za-z0-9-]+)`)
	yamlComment = regexp.MustCompile(`(^|\s)#.*$`)
)

// scanConfig reads identity provider and framework settings line by line.
func scanConfig(rel string, data []byte) []hit {
	ext := path.Ext(rel)
	var out []hit
	for i, line := range strings.Split(string(data), "\n") {
		if ext != ".json" {
			line = yamlComment.ReplaceAllString(line, "")
		}
		for _, m := range configKeyRE.FindAllStringSubmatch(line, -1) {
			if !algs[m[2]] {
				continue
			}
			lib := "oidc-config"
			switch {
			case strings.HasPrefix(m[1], "jws-algorithm"):
				lib = "spring-security"
			case strings.Contains(m[1], ".") || m[1] == "defaultSignatureAlgorithm":
				lib = "keycloak"
			}
			out = append(out, hit{language: "config", library: lib, role: "config", alg: m[2], line: i + 1, note: m[1]})
		}
	}
	return out
}

// scanJWKS inventories a published key set. Only public keys are recorded:
// a key carrying private or symmetric fields is skipped whole.
func scanJWKS(data []byte) []hit {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []hit
	str := func(k map[string]any, f string) string { s, _ := k[f].(string); return s }
	for _, k := range doc.Keys {
		if _, private := k["d"]; private {
			continue
		}
		kty := str(k, "kty")
		if kty == "oct" || kty == "" {
			continue
		}
		if _, symmetric := k["k"]; symmetric {
			continue
		}
		h := hit{language: "config", library: "jwks", role: "jwks", alg: str(k, "alg"), note: "kid " + str(k, "kid"), line: 1}
		switch kty {
		case "EC":
			switch crv := str(k, "crv"); crv {
			case "P-256", "P-384", "P-521":
				h.key = crv
				if h.alg == "" {
					h.alg = map[string]string{"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}[crv]
				}
			default:
				continue
			}
		case "RSA":
			raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(str(k, "n"), "="))
			if err != nil || len(raw) == 0 {
				continue
			}
			for len(raw) > 1 && raw[0] == 0 {
				raw = raw[1:]
			}
			h.key = fmt.Sprintf("RSA-%d", len(raw)*8)
			if h.alg == "" {
				h.alg = "RS256"
				h.note += "; no alg stated, RS256 assumed for display"
			}
		case "OKP":
			if str(k, "crv") != "Ed25519" {
				continue
			}
			h.key, h.alg = "Ed25519", "EdDSA"
		case "AKP":
			if !algs[h.alg] {
				continue
			}
			h.key = h.alg
		default:
			continue
		}
		if kid := str(k, "kid"); kid != "" {
			if i := strings.Index(string(data), `"`+kid+`"`); i >= 0 {
				h.line = repo.LineOf(data, i)
			}
		}
		out = append(out, h)
	}
	return out
}

func scanFile(rel string, data []byte) []hit {
	base := strings.ToLower(path.Base(rel))
	switch ext := strings.ToLower(path.Ext(rel)); ext {
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx":
		if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".d.ts") {
			return nil
		}
		return scanNode(data)
	case ".py":
		return scanPython(data)
	case ".go":
		return scanGo(data)
	case ".java", ".kt":
		return scanJava(data)
	case ".json":
		if strings.Contains(string(data), `"keys"`) && strings.Contains(string(data), `"kty"`) {
			if h := scanJWKS(data); len(h) > 0 {
				return h
			}
		}
		return scanConfig(rel, data)
	case ".yaml", ".yml", ".properties":
		return scanConfig(rel, data)
	}
	return nil
}

// Inventory returns every token signing site: the ones in scope, and the
// symmetric ones (HS256 and the like), which the advisory does not affect
// and which are recorded without being flagged.
func Inventory(r *repo.Repo) (inScope, outOfScope []finding.Endpoint) {
	var rels []string
	perFile := map[string][]hit{}
	py, node, gosrc := map[string][]byte{}, map[string][]byte{}, map[string][]byte{}
	javaSrc, props, goConf := map[string][]byte{}, map[string][]byte{}, map[string][]byte{}
	for _, rel := range r.Files() {
		if testPathRE.MatchString(rel) {
			continue
		}
		switch strings.ToLower(path.Ext(rel)) {
		case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".go", ".java", ".kt", ".json", ".yaml", ".yml", ".properties":
		default:
			if !goConfig(rel) {
				continue
			}
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		if goConfig(rel) {
			goConf[rel] = data
		}
		rels = append(rels, rel)
		perFile[rel] = scanFile(rel, data)
		switch strings.ToLower(path.Ext(rel)) {
		case ".java":
			javaSrc[rel] = data
		case ".properties", ".yml", ".yaml":
			if isSpringConfig(rel) {
				props[rel] = data
			}
		case ".go":
			if !strings.HasPrefix(rel, "vendor/") && !strings.Contains(rel, "/vendor/") {
				gosrc[rel] = data
			}
		case ".py":
			py[rel] = data
		case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx":
			if b := strings.ToLower(path.Base(rel)); !strings.HasSuffix(b, ".min.js") && !strings.HasSuffix(b, ".d.ts") {
				node[rel] = data
			}
		}
	}
	for _, c := range []struct {
		lang crossLang
		src  map[string][]byte
	}{{pyCross, py}, {nodeCross, node}} {
		for rel, hs := range crossFile(c.lang, c.src) {
			perFile[rel] = append(perFile[rel], hs...)
		}
	}
	for rel, hs := range goCross(gosrc, goConf) {
		perFile[rel] = append(perFile[rel], hs...)
	}
	for rel, hs := range javaCross(javaSrc, props) {
		perFile[rel] = append(perFile[rel], hs...)
	}
	for _, rel := range rels {
		hits := perFile[rel]
		// On one line, a traced hit (it names its reader) is kept over the
		// same algorithm found without one.
		sort.SliceStable(hits, func(i, j int) bool {
			if hits[i].line != hits[j].line {
				return hits[i].line < hits[j].line
			}
			return hits[i].reader != "" && hits[j].reader == ""
		})
		// A constant and the call that reads it are one decision; so are
		// two mentions of the same algorithm on one line.
		seen := map[string]int{}
		lineSeen := map[string]bool{}
		for _, h := range hits {
			lk := fmt.Sprintf("%d/%s/%s", h.line, h.role, h.alg)
			if lineSeen[lk] {
				continue
			}
			lineSeen[lk] = true
			disc := h.role + "/" + h.alg + "/" + h.note
			seen[disc]++
			ep := finding.Endpoint{
				ID:    finding.MakeID("jwt", rel, fmt.Sprintf("%s#%d", disc, seen[disc])),
				Layer: authreport.Layer, Stack: "jwt", Direction: finding.Inbound, File: rel, Line: h.line,
				Name: h.alg + " (" + h.library + ")",
				Attrs: map[string]string{authreport.AttrKind: authreport.KindToken, authreport.AttrAlg: h.alg, authreport.AttrLibrary: h.library,
					authreport.AttrLanguage: h.language, authreport.AttrRole: h.role},
			}
			if h.note != "" {
				ep.Attrs["detail"] = h.note
			}
			if h.reader != "" {
				ep.Attrs["detail"] = h.note + ", defined here and read by the " + h.library + " code in " + h.reader
			}
			switch {
			case h.key != "":
				ep.Attrs[authreport.AttrKey] = h.key
			default:
				if k, ok := authreport.TokenKey(h.alg); ok {
					ep.Attrs[authreport.AttrKey] = k
				} else if authreport.IsRSAAlg(h.alg) {
					ep.Attrs[authreport.AttrKeyUnknown] = "the algorithm name does not say the RSA key size"
				}
			}
			if authreport.IsSymmetricAlg(h.alg) {
				outOfScope = append(outOfScope, ep)
			} else {
				inScope = append(inScope, ep)
			}
		}
	}
	return inScope, outOfScope
}

// Detect implements stack.Stack. Symmetric algorithms are not endpoints.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	in, _ := Inventory(r)
	return in, nil
}

// Rig implements stack.Rigger. Token signing is read from source; nothing
// is run and no key is read, so there is never a rig. Sites that need a
// change are blocked by the classifier before the engine asks.
func (Stack) Rig(*repo.Repo, finding.Endpoint) ([]*stack.Rig, error) {
	return nil, &stack.ErrNoRig{Reason: "Token signing is inventoried from source code and configuration. Nothing is run and no signing key is read, so this site is recorded, not verified, and no change is made."}
}

// BlockerReport builds the repository's token signing report. claims is an
// optional claim set of the caller's own to measure.
func BlockerReport(r *repo.Repo, repository string, pol *policy.Policy, claims map[string]any) (*authreport.Report, error) {
	in, out := Inventory(r)
	return authreport.Build(repository, in, out, pol, claims)
}
