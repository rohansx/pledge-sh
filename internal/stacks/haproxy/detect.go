package haproxy

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the HAProxy implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "haproxy" }

type file struct {
	rel string
	cfg *Config
	// template is set when the file holds template statements or placeholders
	// and so cannot be loaded by HAProxy as it stands.
	template bool
}

type tree struct {
	r     *repo.Repo
	files map[string]*file
	order []string
}

// nameHints selects files worth parsing: *.cfg and its template spellings,
// and anything named after haproxy with a configuration extension.
var nameHints = regexp.MustCompile(`(?i)(\.cfg([._-][a-z0-9]+)*$|(^|/)[^/]*haproxy[^/]*\.(conf|cfg|j2|tmpl|tpl|template|erb|eta)([._-][a-z0-9]+)*$)`)

// looksLikeHAProxy requires the structure only HAProxy has: a proxy section
// with a bind line, or a global section with a bind default. Other *.cfg
// dialects (INI, Nagios, Ansible) have neither.
func looksLikeHAProxy(cfg *Config) bool {
	for _, l := range cfg.Lines {
		if l.Section == nil || l == l.Section.Head {
			continue
		}
		switch l.Section.Kind {
		case "frontend", "listen":
			if l.Is("bind") && len(l.Tokens) > 1 {
				return true
			}
		case "global":
			if strings.HasPrefix(l.Tokens[0], "ssl-default-bind-") && len(l.Tokens) > 1 {
				return true
			}
		}
	}
	return false
}

func load(r *repo.Repo) *tree {
	t := &tree{r: r, files: map[string]*file{}}
	for _, rel := range r.Files() {
		if !nameHints.MatchString(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		cfg := Parse(data)
		if !looksLikeHAProxy(cfg) {
			continue
		}
		text := string(data)
		t.files[rel] = &file{rel: rel, cfg: cfg,
			template: strings.Contains(text, "{{") || strings.Contains(text, "{%") || strings.Contains(text, "<%")}
		t.order = append(t.order, rel)
	}
	return t
}

// globalOf returns the file whose global section applies to f: f itself, or,
// for a configuration split over several files, the one file in the same
// directory that has a global section.
func (t *tree) globalOf(f *file) *file {
	if f.cfg.Section("global") != nil {
		return f
	}
	var found *file
	for _, rel := range t.order {
		o := t.files[rel]
		if path.Dir(o.rel) != path.Dir(f.rel) || o.cfg.Section("global") == nil {
			continue
		}
		if found != nil {
			return nil // ambiguous: say nothing rather than guess
		}
		found = o
	}
	return found
}

// tlsBinds returns the bind lines that terminate TLS.
func tlsBinds(cfg *Config) []*Line {
	var out []*Line
	for _, l := range cfg.Lines {
		if l.Section == nil || l == l.Section.Head || !l.Is("bind") {
			continue
		}
		if l.Section.Kind != "frontend" && l.Section.Kind != "listen" {
			continue
		}
		if l.Has("ssl", 2) {
			out = append(out, l)
		}
	}
	return out
}

// Kinds of endpoint.
const (
	kindDefault = "default" // ssl-default-bind-curves in the global section
	kindBind    = "bind"    // curves on a bind line
	kindUnset   = "unset"   // TLS bind lines with no group list anywhere
)

// bref is a bind line and the file it is in.
type bref struct {
	f *file
	l *Line
}

// site is an endpoint with handles into the parsed tree, used by the recipe.
type site struct {
	ep    finding.Endpoint
	f     *file
	kind  string
	line  *Line   // the directive or bind line holding the group list; nil when unset
	value int     // index of the group list word on line
	binds []bref  // TLS bind lines this endpoint governs
	gf    *file   // file whose global section applies, if known
	opts  []*Line // ssl-default-bind-options lines in gf
	df    *image.Dockerfile
}

// TLS versions as comparable numbers.
var tlsVersions = map[string]int{"SSLv3": 3, "TLSv1.0": 10, "TLSv1.1": 11, "TLSv1.2": 12, "TLSv1.3": 13}

func versionName(n int) string {
	for name, v := range tlsVersions {
		if v == n {
			return name
		}
	}
	return ""
}

// tlsRange is what the version options on a bind line allow.
type tlsRange struct {
	min, max int
	no13     bool
}

func (r tlsRange) tls13() bool { return r.max >= 13 && !r.no13 }

// apply folds the version options among words (from index from) into r.
// HAProxy has accepted TLS 1.2 as the default minimum since 2.2.
func (r *tlsRange) apply(l *Line, from int) {
	for i := from; i < len(l.Tokens); i++ {
		tok := l.Tokens[i]
		switch {
		case (tok == "ssl-min-ver" || tok == "ssl-max-ver") && i+1 < len(l.Tokens):
			if v, ok := tlsVersions[l.Tokens[i+1]]; ok {
				if tok == "ssl-min-ver" {
					r.min = v
				} else {
					r.max = v
				}
			}
			i++
		case tok == "no-tlsv13":
			r.no13 = true
		case tok == "force-sslv3":
			r.min, r.max = 3, 3
		case strings.HasPrefix(tok, "force-tlsv1"):
			if v, ok := tlsVersions["TLSv1."+strings.TrimPrefix(tok, "force-tlsv1")]; ok {
				r.min, r.max = v, v
			}
		}
	}
}

func (s *site) tlsRangeOf(bind *Line) tlsRange {
	r := tlsRange{min: 12, max: 13}
	for _, o := range s.opts {
		r.apply(o, 1)
	}
	if bind != nil {
		r.apply(bind, 2)
	}
	return r
}

func bindsWithCurves(cfg *Config) []*Line {
	var out []*Line
	for _, b := range tlsBinds(cfg) {
		if b.Arg("curves", 2) >= 0 {
			out = append(out, b)
		}
	}
	return out
}

// plainBinds returns the TLS binds of f that carry no group list of their own.
func plainBinds(f *file) []bref {
	var out []bref
	for _, b := range tlsBinds(f.cfg) {
		if b.Arg("curves", 2) < 0 {
			out = append(out, bref{f, b})
		}
	}
	return out
}

func scan(r *repo.Repo) (*tree, []*site) {
	t := load(r)
	dfs := image.All(r)
	var sites []*site
	for _, rel := range t.order {
		f := t.files[rel]
		gf := t.globalOf(f)
		// The binds this file's defaults govern: its own, and those of files
		// in the same directory that rely on its global section.
		plain := plainBinds(f)
		if gf == f {
			for _, orel := range t.order {
				if o := t.files[orel]; o != f && t.globalOf(o) == f {
					plain = append(plain, plainBinds(o)...)
				}
			}
		}
		// One endpoint per file for the binds that take the default group
		// list, whether or not one is set: its identity survives the fix that
		// sets it. A later ssl-default-bind-curves overrides an earlier one.
		id := finding.MakeID("haproxy", rel, "binds")
		defaults := f.cfg.Find("global", "ssl-default-bind-curves")
		for len(defaults) > 0 && len(defaults[len(defaults)-1].Tokens) < 2 {
			defaults = defaults[:len(defaults)-1]
		}
		switch {
		case len(defaults) > 0:
			d := defaults[len(defaults)-1]
			s := &site{f: f, kind: kindDefault, line: d, value: 1, binds: plain, gf: f}
			s.ep = finding.Endpoint{ID: id, File: rel, Line: d.Num}
			s.setGroups("ssl-default-bind-curves " + d.Tokens[1])
			sites = append(sites, s)
		case len(plain) > 0 && (gf == f || gf == nil):
			s := &site{f: f, kind: kindUnset, binds: plain, gf: gf}
			line := plain[0].l.Num
			if plain[0].f != f {
				line = f.cfg.Section("global").Head.Num
			}
			s.ep = finding.Endpoint{ID: id, File: rel, Line: line,
				GroupsRaw: "library default", Attrs: map[string]string{"binds": fmt.Sprint(len(plain))}}
			sites = append(sites, s)
		}
		for i, b := range bindsWithCurves(f.cfg) {
			s := &site{f: f, kind: kindBind, line: b, value: b.Arg("curves", 2), binds: []bref{{f, b}}, gf: gf}
			s.ep = finding.Endpoint{ID: finding.MakeID("haproxy", rel, fmt.Sprintf("bind-curves#%d", i)), File: rel, Line: b.Num}
			s.setGroups("bind " + b.Tokens[1] + " ... curves " + b.Tokens[s.value])
			sites = append(sites, s)
		}
	}
	for _, s := range sites {
		t.fill(s, dfs)
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].ep.File != sites[j].ep.File {
			return sites[i].ep.File < sites[j].ep.File
		}
		return sites[i].ep.Line < sites[j].ep.Line
	})
	return t, sites
}

// setGroups records the group list at s.line / s.value.
func (s *site) setGroups(text string) {
	raw := s.line.Tokens[s.value]
	s.ep.GroupsRaw, s.ep.GroupsSet = raw, true
	if templated(raw) {
		s.ep.Templated = true
	} else {
		s.ep.Groups, s.ep.Tiers = stack.ParseOpenSSLGroups(raw)
	}
	s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "groups", File: s.f.rel, Line: s.line.Num, Text: text})
}

func (t *tree) fill(s *site, dfs []*image.Dockerfile) {
	ep := &s.ep
	ep.Layer, ep.Stack, ep.Direction = "tls", "haproxy", finding.Inbound
	if s.gf != nil {
		s.opts = s.gf.cfg.Find("global", "ssl-default-bind-options")
		for _, o := range s.opts {
			ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: s.gf.rel, Line: o.Num,
				Text: strings.Join(o.Tokens, " ")})
		}
	}
	// TLS versions: every bind this endpoint governs must be able to negotiate
	// TLS 1.3, or the hybrid is out of reach on that listener.
	ep.TLS13 = true
	lowest := 0
	ranges := []tlsRange{s.tlsRangeOf(nil)}
	if len(s.binds) > 0 {
		ranges = ranges[:0]
		for _, b := range s.binds {
			ranges = append(ranges, s.tlsRangeOf(b.l))
		}
	}
	for _, r := range ranges {
		if !r.tls13() {
			ep.TLS13 = false
		}
		if lowest == 0 || r.min < lowest {
			lowest = r.min
		}
	}
	ep.MinTLS = versionName(lowest)
	if len(s.binds) > 0 && s.binds[0].l.Section != nil && !templated(s.binds[0].l.Section.Name) {
		ep.Name = s.binds[0].l.Section.Name
	}
	// Stack and library versions come from the image that ships this config.
	var mine []*image.Dockerfile
	for _, df := range dfs {
		if isHAProxyDockerfile(df) {
			mine = append(mine, df)
		}
	}
	if df := image.Nearest(mine, s.f.rel); df != nil {
		s.df = df
		st, _ := df.Final()
		facts, _ := image.Lookup(st.Image)
		if facts.Stack == "haproxy" {
			ep.StackVersion = facts.StackVersion
		}
		ep.TLSLibrary, ep.LibraryVersion = facts.Library, facts.LibraryVersion
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		if ep.Attrs == nil {
			ep.Attrs = map[string]string{}
		}
		ep.Attrs["base_image"] = st.Image
		ep.Attrs["dockerfile"] = df.Path
	}
}

func isHAProxyDockerfile(df *image.Dockerfile) bool {
	st, ok := df.Final()
	if !ok {
		return false
	}
	if f, ok := image.Lookup(st.Image); ok && f.Stack == "haproxy" {
		return true
	}
	if strings.Contains(strings.ToLower(st.Image), "haproxy") {
		return true
	}
	for _, p := range df.Installs {
		if p == "haproxy" || strings.HasPrefix(p, "haproxy=") || strings.HasPrefix(p, "haproxy-") {
			return true
		}
	}
	return false
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	_, sites := scan(r)
	out := make([]finding.Endpoint, len(sites))
	for i, s := range sites {
		out[i] = s.ep
	}
	return out, nil
}

func findSite(r *repo.Repo, id string) (*tree, *site, error) {
	t, sites := scan(r)
	for _, s := range sites {
		if s.ep.ID == id {
			return t, s, nil
		}
	}
	return nil, nil, fmt.Errorf("haproxy: endpoint %s no longer exists in the working copy", id)
}
