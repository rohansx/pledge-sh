package nginx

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

// Stack is the nginx implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "nginx" }

type file struct {
	rel  string
	cfg  *Config
	root string // directory nginx treats as its configuration prefix
}

type tree struct {
	r     *repo.Repo
	files map[string]*file
	order []string
	// includers maps a file to the include directives that pull it in.
	includers map[string][]ref
}

type ref struct {
	f *file
	d *Directive
}

var nameHints = regexp.MustCompile(`(?i)(\.conf(\.(template|tmpl|tpl|j2|erb|in|example|sample|default))?$|\.nginx$|\.vhost$|(^|/)nginx\.conf|(^|/)(sites-(available|enabled)|conf\.d|snippets|vhosts?\.d)/[^/]+$)`)

var nginxWords = map[string]bool{"server": true, "listen": true, "location": true, "http": true, "upstream": true,
	"events": true, "include": true, "server_name": true, "proxy_pass": true, "stream": true}

func looksLikeNginx(cfg *Config) bool {
	hit := false
	cfg.Walk(func(d *Directive) {
		if nginxWords[d.Name] || strings.HasPrefix(d.Name, "ssl_") || strings.HasPrefix(d.Name, "proxy_ssl_") {
			hit = true
		}
	})
	return hit
}

func load(r *repo.Repo) *tree {
	t := &tree{r: r, files: map[string]*file{}, includers: map[string][]ref{}}
	for _, rel := range r.Files() {
		if !nameHints.MatchString(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		cfg, err := Parse(data)
		if err != nil || !looksLikeNginx(cfg) {
			continue
		}
		t.files[rel] = &file{rel: rel, cfg: cfg}
		t.order = append(t.order, rel)
	}
	for _, f := range t.files {
		f.root = t.rootOf(f.rel)
	}
	for _, rel := range t.order {
		f := t.files[rel]
		f.cfg.Walk(func(d *Directive) {
			if d.Name != "include" || len(d.Args) == 0 {
				return
			}
			for _, inc := range t.resolve(f, d.Args[0]) {
				t.includers[inc.rel] = append(t.includers[inc.rel], ref{f, d})
			}
		})
	}
	return t
}

// rootOf finds the nearest directory at or above the file that holds an
// nginx.conf; failing that, the file's own directory.
func (t *tree) rootOf(rel string) string {
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		if _, ok := t.files[path.Join(dir, "nginx.conf")]; ok {
			return dir
		}
		if dir == "." || dir == "/" {
			break
		}
	}
	return path.Dir(rel)
}

var absPrefixes = []string{"/etc/nginx/", "/usr/local/nginx/conf/", "/usr/local/openresty/nginx/conf/", "/opt/nginx/conf/", "/etc/openresty/"}

// globMatch is path.Match with nginx's rule that * does not match a leading dot.
func globMatch(pattern, name string) bool {
	ok, _ := path.Match(pattern, name)
	if !ok {
		return false
	}
	pb, nb := path.Base(pattern), path.Base(name)
	return !(strings.HasPrefix(nb, ".") && !strings.HasPrefix(pb, "."))
}

func (t *tree) resolve(f *file, pattern string) []*file {
	var candidates []string
	if strings.HasPrefix(pattern, "/") {
		for _, p := range absPrefixes {
			if strings.HasPrefix(pattern, p) {
				candidates = append(candidates, path.Join(f.root, strings.TrimPrefix(pattern, p)))
			}
		}
	} else {
		candidates = append(candidates, path.Join(f.root, pattern), path.Join(path.Dir(f.rel), pattern))
	}
	var out []*file
	seen := map[string]bool{}
	for _, c := range candidates {
		for _, rel := range t.order {
			if !seen[rel] && globMatch(c, rel) {
				seen[rel] = true
				out = append(out, t.files[rel])
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

// effective finds the directive that applies in a context: first in the
// block itself (directly or through includes), then in enclosing blocks, then
// in whatever context includes this file.
func (t *tree) effective(f *file, block *Directive, name string, seen map[string]bool) (ref, bool) {
	key := fmt.Sprintf("%s#%p", f.rel, block)
	if seen[key] {
		return ref{}, false
	}
	seen[key] = true
	children := f.cfg.Dirs
	if block != nil {
		children = block.Block
	}
	if r, ok := t.inChildren(f, children, name, map[string]bool{}); ok {
		return r, true
	}
	if block != nil {
		return t.effective(f, block.Parent, name, seen)
	}
	for _, inc := range t.includers[f.rel] {
		if r, ok := t.effective(inc.f, inc.d.Parent, name, seen); ok {
			return r, true
		}
	}
	return ref{}, false
}

func (t *tree) inChildren(f *file, children []*Directive, name string, seen map[string]bool) (ref, bool) {
	for _, d := range children {
		if d.Name == name {
			return ref{f, d}, true
		}
	}
	for _, d := range children {
		if d.Name != "include" || len(d.Args) == 0 {
			continue
		}
		for _, inc := range t.resolve(f, d.Args[0]) {
			if seen[inc.rel] {
				continue
			}
			seen[inc.rel] = true
			if r, ok := t.inChildren(inc, inc.cfg.Dirs, name, seen); ok {
				return r, true
			}
		}
	}
	return ref{}, false
}

func isTLSServer(t *tree, f *file, d *Directive) bool {
	if d.Name != "server" || !d.HasBlock {
		return false
	}
	// "server" inside "upstream" is a backend address, not a virtual host.
	if d.Parent != nil && d.Parent.Name == "upstream" {
		return false
	}
	for _, c := range d.Block {
		if c.Name == "listen" {
			for _, a := range c.Args[min(1, len(c.Args)):] {
				if a == "ssl" || a == "quic" {
					return true
				}
			}
		}
		if c.Name == "ssl_certificate" || (c.Name == "ssl" && len(c.Args) > 0 && c.Args[0] == "on") {
			return true
		}
	}
	return false
}

// site is an endpoint with handles into the parsed tree, used by the recipe.
type site struct {
	ep      finding.Endpoint
	f       *file
	curve   *Directive   // nil when the group list is unset
	servers []*Directive // TLS servers in f when the group list is unset
	scope   *Directive   // block whose settings apply (curve's parent, or the first server)
	proto   ref
	hasProt bool
	df      *image.Dockerfile
}

func ordinal(cfg *Config, target *Directive) int {
	n := 0
	found := -1
	cfg.Walk(func(d *Directive) {
		if d.Name == target.Name {
			if d == target {
				found = n
			}
			n++
		}
	})
	return found
}

func scan(r *repo.Repo) (*tree, []*site) {
	t := load(r)
	dfs := image.All(r)
	var sites []*site
	for _, rel := range t.order {
		f := t.files[rel]
		for _, d := range f.cfg.Find("ssl_ecdh_curve") {
			if len(d.Args) == 0 {
				continue
			}
			s := &site{f: f, curve: d, scope: d.Parent}
			s.ep = finding.Endpoint{
				ID: finding.MakeID("nginx", rel, fmt.Sprintf("curve#%d", ordinal(f.cfg, d))), Layer: "tls", Stack: "nginx",
				Direction: finding.Inbound, File: rel, Line: d.Line, GroupsRaw: strings.Join(d.Args, " "),
			}
			raw := d.Args[0]
			switch {
			case d.Templated():
				s.ep.Templated = true
				s.ep.GroupsSet = true
			case raw != "auto":
				s.ep.GroupsSet = true
				s.ep.Groups, s.ep.Tiers = stack.ParseOpenSSLGroups(raw)
			}
			s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "groups", File: rel, Line: d.Line, Text: "ssl_ecdh_curve " + s.ep.GroupsRaw})
			sites = append(sites, s)
		}
		var unset []*Directive
		f.cfg.Walk(func(d *Directive) {
			if !isTLSServer(t, f, d) {
				return
			}
			if _, ok := t.effective(f, d, "ssl_ecdh_curve", map[string]bool{}); !ok {
				unset = append(unset, d)
			}
		})
		if len(unset) > 0 {
			s := &site{f: f, servers: unset, scope: unset[0]}
			s.ep = finding.Endpoint{
				ID: finding.MakeID("nginx", rel, "servers"), Layer: "tls", Stack: "nginx", Direction: finding.Inbound,
				File: rel, Line: unset[0].Line, GroupsRaw: "library default",
				Attrs: map[string]string{"servers": fmt.Sprint(len(unset))},
			}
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

func serverName(d *Directive) string {
	for _, c := range d.Block {
		if c.Name == "server_name" && len(c.Args) > 0 {
			return c.Args[0]
		}
	}
	return ""
}

func (t *tree) fill(s *site, dfs []*image.Dockerfile) {
	ep := &s.ep
	// TLS versions: nginx enables TLS 1.2 and 1.3 unless ssl_protocols says otherwise.
	ep.TLS13, ep.MinTLS = true, "TLSv1.2"
	if p, ok := t.effective(s.f, s.scope, "ssl_protocols", map[string]bool{}); ok {
		s.proto, s.hasProt = p, true
		ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: p.f.rel, Line: p.d.Line, Text: "ssl_protocols " + strings.Join(p.d.Args, " ")})
		if !p.d.Templated() {
			ep.TLS13 = false
			versions := append([]string{}, p.d.Args...)
			sort.Strings(versions)
			if len(versions) > 0 {
				ep.MinTLS = versions[0]
			}
			for _, a := range p.d.Args {
				if a == "TLSv1.3" {
					ep.TLS13 = true
				}
			}
		}
	}
	if s.scope != nil && s.scope.Name == "server" {
		ep.Name = serverName(s.scope)
	}
	if ep.Name == "" {
		// A shared snippet: name it after a server that includes it.
		for _, inc := range t.includers[s.f.rel] {
			for p := inc.d.Parent; p != nil; p = p.Parent {
				if p.Name == "server" {
					ep.Name = serverName(p)
				}
			}
			if ep.Name != "" {
				break
			}
		}
	}
	// Stack and library versions come from the image that ships this config.
	var nginxDFs []*image.Dockerfile
	for _, df := range dfs {
		if isNginxDockerfile(df) {
			nginxDFs = append(nginxDFs, df)
		}
	}
	if df := image.Nearest(nginxDFs, s.f.rel); df != nil {
		s.df = df
		st, _ := df.Final()
		facts, _ := image.Lookup(st.Image)
		ep.StackVersion = facts.StackVersion
		ep.TLSLibrary, ep.LibraryVersion = facts.Library, facts.LibraryVersion
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		if ep.Attrs == nil {
			ep.Attrs = map[string]string{}
		}
		ep.Attrs["base_image"] = st.Image
		ep.Attrs["dockerfile"] = df.Path
	}
}

func isNginxDockerfile(df *image.Dockerfile) bool {
	st, ok := df.Final()
	if !ok {
		return false
	}
	if f, ok := image.Lookup(st.Image); ok && f.Stack == "nginx" {
		return true
	}
	if strings.Contains(strings.ToLower(st.Image), "nginx") || strings.Contains(strings.ToLower(st.Image), "openresty") {
		return true
	}
	for _, p := range df.Installs {
		if p == "nginx" || strings.HasPrefix(p, "nginx-") || strings.HasPrefix(p, "nginx=") {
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
	// An endpoint without a group list is "the TLS servers of this file".
	// Once the recipe has given those servers a list, that endpoint is gone
	// from a fresh scan; the same servers are then found through the
	// directive that now governs the first of them.
	for _, rel := range t.order {
		if finding.MakeID("nginx", rel, "servers") != id {
			continue
		}
		f := t.files[rel]
		var found *site
		f.cfg.Walk(func(d *Directive) {
			if found != nil || !isTLSServer(t, f, d) {
				return
			}
			cur, ok := t.effective(f, d, "ssl_ecdh_curve", map[string]bool{})
			if !ok {
				return
			}
			for _, s := range sites {
				if s.curve == cur.d {
					found = s
				}
			}
		})
		if found != nil {
			s := *found
			s.ep.ID = id
			return t, &s, nil
		}
	}
	return nil, nil, fmt.Errorf("nginx: endpoint %s no longer exists in the working copy", id)
}
