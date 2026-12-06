package apache

import (
	"fmt"
	"github.com/pledge-dev/pledge/internal/probe"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the Apache httpd implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "apache" }

type file struct {
	rel      string
	cfg      *Config
	root     string // directory Apache treats as its ServerRoot / configuration prefix
	template bool   // holds template syntax and cannot be loaded as it stands
}

type ref struct {
	f *file
	d *Directive
}

type tree struct {
	r     *repo.Repo
	files map[string]*file
	order []string
	// includers maps a file to the Include directives that pull it in.
	includers map[string][]ref
}

var nameHints = regexp.MustCompile(`(?i)(\.conf([._-][a-z0-9]+)*$|\.vhost$|(^|/)(sites-(available|enabled)|conf-(available|enabled)|mods-(available|enabled)|conf\.d|vhosts?\.d)/[^/]+$)`)

// Words only Apache configuration uses.
var apacheWords = map[string]bool{"sslengine": true, "sslopensslconfcmd": true, "sslprotocol": true, "sslciphersuite": true,
	"sslcertificatefile": true, "sslcertificatekeyfile": true, "sslhonorcipherorder": true, "sslusestapling": true,
	"sslcompression": true, "sslsessiontickets": true, "loadmodule": true, "documentroot": true, "serverroot": true}

func looksLikeApache(cfg *Config) bool {
	hit := false
	cfg.Walk(func(d *Directive) {
		if apacheWords[strings.ToLower(d.Name)] || (d.Section && (d.Is("VirtualHost") || d.Is("IfModule") || d.Is("Directory"))) {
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
		if err != nil || !looksLikeApache(cfg) {
			continue
		}
		text := string(data)
		t.files[rel] = &file{rel: rel, cfg: cfg,
			template: strings.Contains(text, "{{") || strings.Contains(text, "{%") || strings.Contains(text, "<%")}
		t.order = append(t.order, rel)
	}
	for _, f := range t.files {
		f.root = t.rootOf(f.rel)
	}
	for _, rel := range t.order {
		f := t.files[rel]
		f.cfg.Walk(func(d *Directive) {
			if !isInclude(d) {
				return
			}
			for _, inc := range t.resolve(f, d.Args[0]) {
				t.includers[inc.rel] = append(t.includers[inc.rel], ref{f, d})
			}
		})
	}
	return t
}

func isInclude(d *Directive) bool {
	return !d.Section && (d.Is("Include") || d.Is("IncludeOptional")) && len(d.Args) > 0
}

// rootOf finds the nearest directory at or above the file that holds the
// main configuration file; failing that, the file's own directory.
func (t *tree) rootOf(rel string) string {
	for dir := path.Dir(rel); ; dir = path.Dir(dir) {
		for _, main := range []string{"httpd.conf", "apache2.conf"} {
			if _, ok := t.files[path.Join(dir, main)]; ok {
				return dir
			}
		}
		if dir == "." || dir == "/" {
			break
		}
	}
	return path.Dir(rel)
}

var absPrefixes = []string{"/etc/apache2/", "/etc/httpd/", "/usr/local/apache2/conf/", "/usr/local/apache2/", "/opt/apache2/conf/", "/opt/apache2/"}

// resolve returns the files an Include pattern names. Relative patterns are
// relative to the ServerRoot.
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
			ok, _ := path.Match(c, rel)
			// A directory includes every file below it.
			if !ok && !strings.ContainsAny(c, "*?[") && strings.HasPrefix(rel, strings.TrimSuffix(c, "/")+"/") {
				ok = true
			}
			if ok && !seen[rel] {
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

// transparent sections wrap directives without making a new scope.
func transparent(d *Directive) bool {
	if !d.Section {
		return false
	}
	switch strings.ToLower(d.Name) {
	case "ifmodule", "ifdefine", "ifversion", "iffile", "ifdirective", "ifsection", "if", "elseif", "else":
		return true
	}
	return false
}

// flatten lists, in configuration order, the directives that take effect in
// one scope: the children themselves, the contents of transparent sections,
// and (when includes is set) of included files.
func (t *tree) flatten(f *file, children []*Directive, includes bool, seen map[string]bool) []ref {
	var out []ref
	for _, d := range children {
		switch {
		case transparent(d):
			out = append(out, t.flatten(f, d.Block, includes, seen)...)
		case isInclude(d) && includes:
			out = append(out, ref{f, d})
			for _, inc := range t.resolve(f, d.Args[0]) {
				if seen[inc.rel] {
					continue
				}
				seen[inc.rel] = true
				out = append(out, t.flatten(inc, inc.cfg.Dirs, true, seen)...)
			}
		default:
			out = append(out, ref{f, d})
		}
	}
	return out
}

// groupCmd reports whether d sets the key exchange groups. OpenSSL applies
// SSLOpenSSLConfCmd commands in order, so the last of Curves, Groups and
// ECDHParameters in a scope is the one in force.
func groupCmd(d *Directive) bool {
	if d.Section || !d.Is("SSLOpenSSLConfCmd") || len(d.Args) < 2 {
		return false
	}
	switch strings.ToLower(d.Args[0]) {
	case "curves", "groups":
		return true
	case "ecdhparameters":
		v := strings.ToLower(d.Args[1])
		return v != "auto" && v != "automatic"
	}
	return false
}

func isProtocol(d *Directive) bool { return !d.Section && d.Is("SSLProtocol") && len(d.Args) > 0 }

func last(list []ref, pred func(*Directive) bool) (ref, bool) {
	for i := len(list) - 1; i >= 0; i-- {
		if pred(list[i].d) {
			return list[i], true
		}
	}
	return ref{}, false
}

// vhostOf returns the VirtualHost section enclosing d, or nil.
func vhostOf(d *Directive) *Directive {
	for p := d; p != nil; p = p.Parent {
		if p.Section && p.Is("VirtualHost") {
			return p
		}
	}
	return nil
}

// effective finds the directive in force for a scope: the virtual host
// itself (through its includes), then the server configuration of the file,
// then whatever context includes the file, then a server-wide snippet that
// sits next to it.
func (t *tree) effective(f *file, vhost *Directive, pred func(*Directive) bool, seen map[string]bool) (ref, bool) {
	key := fmt.Sprintf("%s#%p", f.rel, vhost)
	if seen[key] {
		return ref{}, false
	}
	seen[key] = true
	if vhost != nil {
		if r, ok := last(t.flatten(f, vhost.Block, true, map[string]bool{}), pred); ok {
			return r, true
		}
	}
	if r, ok := last(t.flatten(f, f.cfg.Dirs, true, map[string]bool{}), pred); ok {
		return r, true
	}
	for _, inc := range t.includers[f.rel] {
		if r, ok := t.effective(inc.f, vhostOf(inc.d), pred, seen); ok {
			return r, true
		}
	}
	for _, rel := range t.order {
		o := t.files[rel]
		if o == f || !t.serverWide(o, f) {
			continue
		}
		if r, ok := last(t.flatten(o, o.cfg.Dirs, false, nil), pred); ok {
			return r, true
		}
	}
	return ref{}, false
}

var autoloadDir = regexp.MustCompile(`(^|/)(conf-enabled|mods-enabled|conf\.d)$`)

// serverWide reports whether snippet o, which nothing includes, is loaded
// into the server configuration that also loads f: it sits in the same
// directory, or in a directory the distribution loads wholesale.
func (t *tree) serverWide(o, f *file) bool {
	if len(t.includers[o.rel]) > 0 || o.root != f.root {
		return false
	}
	isSnippet := true
	o.cfg.Walk(func(d *Directive) {
		if d.Section && d.Is("VirtualHost") {
			isSnippet = false
		}
	})
	return isSnippet && (path.Dir(o.rel) == path.Dir(f.rel) || autoloadDir.MatchString(path.Dir(o.rel)))
}

// scope is a place TLS is terminated: a virtual host, or the server
// configuration of a file (vhost nil).
type scope struct {
	f     *file
	vhost *Directive
}

func engineOn(list []ref) bool {
	r, ok := last(list, func(d *Directive) bool { return !d.Section && d.Is("SSLEngine") && len(d.Args) > 0 })
	return ok && !strings.EqualFold(r.d.Args[0], "off")
}

// tlsScopes returns the scopes of f that terminate TLS.
func (t *tree) tlsScopes(f *file) []scope {
	var out []scope
	f.cfg.Walk(func(d *Directive) {
		if d.Section && d.Is("VirtualHost") && engineOn(t.flatten(f, d.Block, true, map[string]bool{})) {
			out = append(out, scope{f, d})
		}
	})
	// The file's own server configuration, unless it is a snippet meant to be
	// included somewhere else.
	if len(t.includers[f.rel]) == 0 && engineOn(t.flatten(f, f.cfg.Dirs, false, nil)) {
		out = append(out, scope{f, nil})
	}
	return out
}

// Kinds of endpoint.
const (
	kindServer = "server" // a group list in the server configuration of the file
	kindVHost  = "vhost"  // a group list inside a virtual host
	kindUnset  = "unset"  // TLS scopes with no group list anywhere
)

// site is an endpoint with handles into the parsed tree, used by the recipe.
type site struct {
	ep     finding.Endpoint
	f      *file
	kind   string
	d      *Directive // the SSLOpenSSLConfCmd in force; nil when unset
	scopes []scope    // TLS scopes this endpoint governs
	protos []ref      // SSLProtocol directives in force for those scopes
	df     *image.Dockerfile
	// gated is set when the list sits in one arm of a template conditional
	// and another arm of the same conditional already lists a hybrid: the
	// author left this arm classical for the hosts the condition selects.
	gated string
}

// versionTest matches a template condition that compares a version or a
// release: Ansible's version test, or a comparison involving a name that
// says version or release (grains.osmajorrelease, ansible_distribution_version,
// openssl_version).
var versionTest = regexp.MustCompile(`(?i)\bversion\s*\(|\bis\s+version\b|(version|release|_ver)\w*\b[^%]*?(<=|>=|==|!=|<|>)|(<=|>=|==|!=|<|>)[^%]*?\w*(version|release|_ver)`)

// versionLiteral matches a comparison against a dotted version literal:
// openssl_lib >= '3.0.2', 2.4 < httpd.
var versionLiteral = regexp.MustCompile(`(<=|>=|==|!=|<|>)\s*['"]?\d+\.\d+|\d+\.\d+['"]?\s*(<=|>=|==|!=|<|>)`)

var (
	yamlVarRE = regexp.MustCompile(`^\s*(?:-\s+)?([A-Za-z_]\w*)\s*:\s*(.*\{\{.*)$`)
	condIdent = regexp.MustCompile(`[A-Za-z_]\w*`)
)

// versionVars lists the template variables whose definition in the
// repository's YAML (role defaults and vars, group_vars, set_fact) is
// itself a version test, with where each is defined.
func versionVars(r *repo.Repo) map[string]string {
	out := map[string]string{}
	for _, rel := range r.Files() {
		if ext := strings.ToLower(path.Ext(rel)); ext != ".yml" && ext != ".yaml" {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			m := yamlVarRE.FindStringSubmatch(line)
			if m == nil || (!versionTest.MatchString(m[2]) && !versionLiteral.MatchString(m[2])) {
				continue
			}
			if _, ok := out[m[1]]; !ok {
				out[m[1]] = fmt.Sprintf("%s:%d", rel, i+1)
			}
		}
	}
	return out
}

// testsVersion reports whether a template condition tests a version:
// directly, against a version literal, or through a variable defined as a
// version test. It returns what to name in the blocker.
func testsVersion(cond string, vars map[string]string) (bool, string) {
	if versionTest.MatchString(cond) || versionLiteral.MatchString(cond) {
		return true, ""
	}
	for _, id := range condIdent.FindAllString(cond, -1) {
		if at, ok := vars[id]; ok {
			return true, fmt.Sprintf(" `%s` is defined as a version test at %s.", id, at)
		}
	}
	return false, ""
}

// armOf describes the arm of the conditional that separates a from b.
func armOf(a, b *Directive) (AltArm, AltArm) {
	for _, x := range a.Alt {
		for _, y := range b.Alt {
			if x.ID == y.ID && x.Arm != y.Arm {
				return x, y
			}
		}
	}
	return AltArm{}, AltArm{}
}

func listsHybrid(ep finding.Endpoint) bool {
	for _, g := range ep.Groups {
		if pg, ok := probe.ParseGroup(g); ok && pg.IsPostQuantum() {
			return true
		}
	}
	return false
}

func scan(r *repo.Repo) (*tree, []*site) {
	t := load(r)
	dfs := image.All(r)
	// Which directive governs each TLS scope in the tree.
	governed := map[*Directive][]scope{}
	unset := map[string][]scope{}
	for _, rel := range t.order {
		f := t.files[rel]
		for _, sc := range t.tlsScopes(f) {
			if g, ok := t.effective(f, sc.vhost, groupCmd, map[string]bool{}); ok {
				governed[g.d] = append(governed[g.d], sc)
			} else {
				unset[rel] = append(unset[rel], sc)
			}
		}
	}
	var sites []*site
	var armSets [][]*site
	for _, rel := range t.order {
		f := t.files[rel]
		// One endpoint per file for its server configuration, whether or not a
		// group list is set there: its identity survives the fix that sets it.
		serverID := finding.MakeID("apache", rel, "server")
		flat := t.flatten(f, f.cfg.Dirs, false, nil)
		if g, ok := last(flat, groupCmd); ok {
			s := &site{f: f, kind: kindServer, d: g.d, scopes: governed[g.d]}
			s.ep = finding.Endpoint{ID: serverID, File: rel, Line: g.d.Line}
			sites = append(sites, s)
			// Lists in other arms of a template conditional are not overridden
			// by the last one: each arm is what some rendered file contains.
			arms := []*site{s}
			for i := len(flat) - 1; i >= 0; i-- {
				d := flat[i].d
				if !groupCmd(d) || d == g.d {
					continue
				}
				alt := true
				for _, a := range arms {
					if !Exclusive(d, a.d) {
						alt = false // same arm as a later list, which wins
					}
				}
				if !alt {
					continue
				}
				as := &site{f: f, kind: kindServer, d: d, scopes: governed[g.d]}
				as.ep = finding.Endpoint{ID: finding.MakeID("apache", rel, fmt.Sprintf("server-arm#%d", len(arms)-1)), File: rel, Line: d.Line}
				sites = append(sites, as)
				arms = append(arms, as)
			}
			if len(arms) > 1 {
				armSets = append(armSets, arms)
			}
		} else if len(unset[rel]) > 0 {
			sc := unset[rel][0]
			line := 1
			if sc.vhost != nil {
				line = sc.vhost.Line
			} else if e, ok := last(t.flatten(f, f.cfg.Dirs, false, nil), func(d *Directive) bool { return d.Is("SSLEngine") }); ok {
				line = e.d.Line
			}
			s := &site{f: f, kind: kindUnset, scopes: unset[rel]}
			s.ep = finding.Endpoint{ID: serverID, File: rel, Line: line, GroupsRaw: "library default",
				Attrs: map[string]string{"vhosts": fmt.Sprint(len(unset[rel]))}}
			sites = append(sites, s)
		}
		// Group lists set inside a virtual host.
		n := 0
		f.cfg.Walk(func(v *Directive) {
			if !v.Section || !v.Is("VirtualHost") {
				return
			}
			g, ok := last(t.flatten(f, v.Block, false, nil), groupCmd)
			if !ok {
				return
			}
			s := &site{f: f, kind: kindVHost, d: g.d, scopes: governed[g.d]}
			if len(s.scopes) == 0 {
				s.scopes = []scope{{f, v}}
			}
			s.ep = finding.Endpoint{ID: finding.MakeID("apache", rel, fmt.Sprintf("vhost-groups#%d", n)), File: rel, Line: g.d.Line}
			sites = append(sites, s)
			n++
		})
	}
	for _, s := range sites {
		t.fill(s, dfs)
	}
	for _, arms := range armSets {
		for _, s := range arms {
			if s.ep.Templated || listsHybrid(s.ep) {
				continue
			}
			for _, o := range arms {
				if o == s || !listsHybrid(o.ep) {
					continue
				}
				mine, theirs := armOf(s.d, o.d)
				s.gated = fmt.Sprintf("This list is in one arm of a template conditional (`%s`, line %d), and another arm of the same conditional (`%s`, line %d) already lists the hybrid. "+
					"A rendered file holds one arm or the other, so this arm was left classical on purpose for the hosts its condition selects, typically hosts whose OpenSSL has no ML-KEM, where a hybrid group stops httpd. "+
					"Nothing in the repository says those hosts can take the hybrid, so the list is left as it is.", mine.Cond, s.d.Line, theirs.Cond, o.d.Line)
			}
		}
	}
	// A classical list alone in an arm whose condition tests a version is
	// gated too: the condition picks hosts by release, and nothing in the
	// repository says those hosts have ML-KEM.
	var vars map[string]string
	for _, s := range sites {
		if s.d == nil || s.gated != "" || s.ep.Templated || listsHybrid(s.ep) {
			continue
		}
		for _, a := range s.d.Alt {
			if vars == nil && len(a.Cond) > 0 {
				vars = versionVars(r)
			}
			if ok, via := testsVersion(a.Cond, vars); ok {
				s.gated = fmt.Sprintf("This list is inside a template conditional that tests a version (`%s`, line %d).%s "+
					"The condition selects hosts by release, and on a release whose OpenSSL has no ML-KEM a hybrid group stops httpd. "+
					"Nothing in the repository says the hosts this arm renders for can take the hybrid, so the list is left as it is.", a.Cond, a.Line, via)
				break
			}
		}
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].ep.File != sites[j].ep.File {
			return sites[i].ep.File < sites[j].ep.File
		}
		return sites[i].ep.Line < sites[j].ep.Line
	})
	return t, sites
}

// Protocol names in SSLProtocol, oldest first.
var protocols = []string{"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

func protocolIndex(name string) int {
	for i, p := range protocols {
		if strings.EqualFold(p, name) {
			return i
		}
	}
	return -1
}

// enabledProtocols evaluates SSLProtocol arguments the way mod_ssl does:
// "+" adds, "-" removes, and a bare name replaces everything before it.
// "all" is every version from TLS 1.0 up.
func enabledProtocols(args []string) (on [5]bool, ok bool) {
	for _, a := range args {
		action := byte(0)
		if a != "" && (a[0] == '+' || a[0] == '-') {
			action, a = a[0], a[1:]
		}
		var this [5]bool
		if strings.EqualFold(a, "all") {
			this = [5]bool{false, true, true, true, true}
		} else if i := protocolIndex(a); i >= 0 {
			this[i] = true
		} else if strings.EqualFold(a, "SSLv2") {
			// Long gone; accepted and ignored.
		} else {
			return on, false
		}
		for i := range on {
			switch action {
			case '-':
				on[i] = on[i] && !this[i]
			case '+':
				on[i] = on[i] || this[i]
			default:
				on[i] = this[i]
			}
		}
	}
	return on, true
}

func serverName(v *Directive) string {
	if v == nil {
		return ""
	}
	for _, c := range v.Block {
		if c.Is("ServerName") && len(c.Args) > 0 && !templated(c.Args[0]) {
			return c.Args[0]
		}
	}
	return ""
}

func (t *tree) fill(s *site, dfs []*image.Dockerfile) {
	ep := &s.ep
	ep.Layer, ep.Stack, ep.Direction = "tls", "apache", finding.Inbound
	if s.d != nil {
		raw := strings.Join(s.d.Args[1:], " ")
		ep.GroupsRaw, ep.GroupsSet = raw, true
		if s.d.Templated() {
			ep.Templated = true
		} else {
			ep.Groups, ep.Tiers = stack.ParseOpenSSLGroups(s.d.Args[1])
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: s.f.rel, Line: s.d.Line,
			Text: "SSLOpenSSLConfCmd " + strings.Join(s.d.Args, " ")})
	}
	// TLS versions: with no SSLProtocol, what is negotiated is up to the
	// library; OpenSSL 3 accepts TLS 1.2 and 1.3 at its default security level.
	// Every scope the endpoint governs must be able to negotiate TLS 1.3.
	ep.TLS13, ep.MinTLS = true, "TLSv1.2"
	scopes := s.scopes
	if len(scopes) == 0 {
		// A snippet nothing in the repository uses yet: judge it by itself.
		scopes = []scope{{s.f, vhostOf0(s.d)}}
	}
	seenProto := map[*Directive]bool{}
	lowest := -1
	for _, sc := range scopes {
		// An SSLProtocol in another arm of a template conditional never sits
		// in the same rendered file as this list.
		ownArm := func(d *Directive) bool { return isProtocol(d) && (s.d == nil || !Exclusive(d, s.d)) }
		p, ok := t.effective(sc.f, sc.vhost, ownArm, map[string]bool{})
		if !ok {
			continue
		}
		if !seenProto[p.d] {
			seenProto[p.d] = true
			s.protos = append(s.protos, p)
			ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: p.f.rel, Line: p.d.Line,
				Text: "SSLProtocol " + strings.Join(p.d.Args, " ")})
		}
		if p.d.Templated() {
			continue
		}
		on, ok := enabledProtocols(p.d.Args)
		if !ok {
			continue
		}
		if !on[4] {
			ep.TLS13 = false
		}
		for i, v := range on {
			if v && (lowest < 0 || i < lowest) {
				lowest = i
			}
		}
	}
	if lowest >= 0 {
		ep.MinTLS = protocols[lowest]
	}
	for _, sc := range scopes {
		if ep.Name = serverName(sc.vhost); ep.Name != "" {
			break
		}
	}
	if ep.Name == "" {
		// A shared snippet: name it after a virtual host that includes it.
		for _, inc := range t.includers[s.f.rel] {
			if ep.Name = serverName(vhostOf(inc.d)); ep.Name != "" {
				break
			}
		}
	}
	// Stack and library versions come from the image that ships this config.
	var mine []*image.Dockerfile
	for _, df := range dfs {
		if isApacheDockerfile(df) {
			mine = append(mine, df)
		}
	}
	if df := image.Nearest(mine, s.f.rel); df != nil {
		s.df = df
		st, _ := df.Final()
		facts, _ := image.Lookup(st.Image)
		if facts.Stack == "apache" {
			ep.StackVersion = facts.StackVersion
		}
		if facts.Library == "OpenSSL" {
			ep.TLSLibrary, ep.LibraryVersion = facts.Library, facts.LibraryVersion
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		if ep.Attrs == nil {
			ep.Attrs = map[string]string{}
		}
		ep.Attrs["base_image"] = st.Image
		ep.Attrs["dockerfile"] = df.Path
	}
}

func vhostOf0(d *Directive) *Directive {
	if d == nil {
		return nil
	}
	return vhostOf(d)
}

func isApacheDockerfile(df *image.Dockerfile) bool {
	st, ok := df.Final()
	if !ok {
		return false
	}
	if f, ok := image.Lookup(st.Image); ok && f.Stack == "apache" {
		return true
	}
	if l := strings.ToLower(st.Image); strings.Contains(l, "httpd") || strings.Contains(l, "apache") {
		return true
	}
	for _, p := range df.Installs {
		if p == "apache2" || p == "httpd" || strings.HasPrefix(p, "apache2=") || p == "mod_ssl" {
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
	return nil, nil, fmt.Errorf("apache: endpoint %s no longer exists in the working copy", id)
}
