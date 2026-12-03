package python

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the Python implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "python" }

// Tests, fixtures, documentation and examples are not endpoints.
var skipPathRE = regexp.MustCompile(`(?i)(^|/)(tests?|spec|specs|e2e|testdata|fixtures?|docs?|examples?|samples?|benchmarks?)/|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$`)

// Site kinds.
const (
	kGroups  = "groups"  // a set_ecdh_curve or set_groups call
	kContext = "context" // a context with no group call
	kCommand = "command" // a server command line
)

// site is an endpoint with handles into the parsed source.
type site struct {
	ep    finding.Endpoint
	kind  string
	src   *source
	gc    groupCall
	cr    creation
	recv  []string
	f     *facts
	cmd   cmdFlag
	df    *image.Dockerfile
	pyver string // path of the .python-version file
}

var protoCeiling = map[string]string{"PROTOCOL_TLSv1": "TLSv1", "PROTOCOL_TLSv1_1": "TLSv1.1", "PROTOCOL_TLSv1_2": "TLSv1.2",
	"PROTOCOL_SSLv3": "SSLv3", "PROTOCOL_SSLv2": "SSLv2"}

var tlsMember = map[string]string{"SSLv3": "SSLv3", "TLSv1": "TLSv1", "TLSv1_1": "TLSv1.1", "TLSv1_2": "TLSv1.2", "TLSv1_3": "TLSv1.3"}

func upTree(r *repo.Repo, dir, name string) string {
	for {
		p := path.Join(dir, name)
		if r.Exists(p) {
			return p
		}
		if dir == "." || dir == "/" || dir == "" {
			return ""
		}
		dir = path.Dir(dir)
	}
}

var pyVersionRE = regexp.MustCompile(`^(\d+)\.(\d+)(\.\d+)?`)

// pyVersion parses "3.13" or "3.10.0-buster".
func pyVersion(s string) (version string, major, minor int, ok bool) {
	m := pyVersionRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	minor, _ = strconv.Atoi(m[2])
	return m[0], major, minor, true
}

func isPythonDockerfile(df *image.Dockerfile) bool {
	st, ok := df.Final()
	if !ok {
		return false
	}
	f, ok := image.Lookup(st.Image)
	return ok && f.Stack == "python"
}

// tls fills the TLS version facts of an endpoint from what the scope says.
func (s *site) tls() {
	ep, f, t := &s.ep, s.f, s.src.toks
	ep.TLS13 = true
	src := func(tok int, text string) {
		ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: s.src.rel, Line: s.src.line[tok], Text: text})
	}
	capped := 0
	for _, c := range f.creations {
		if v, ok := protoCeiling[c.proto]; ok {
			capped++
			src(c.protoTok, "ssl."+c.proto)
			if len(f.creations) == 1 {
				ep.MinTLS = v
			}
		}
	}
	switch {
	case capped > 0 && capped == len(f.creations):
		ep.TLS13 = false
	case capped > 0:
		ep.Attrs["tls_versions"] = fmt.Sprintf("conditional: %d of %d branches create the context with a single-version protocol (ssl.PROTOCOL_TLSv1_2 or older)", capped, len(f.creations))
	}
	if f.minTok >= 0 {
		if v, ok := tlsMember[t[f.minTok].text]; ok {
			ep.MinTLS = v
			src(f.minTok, "minimum_version = "+t[f.minTok].text)
		}
	}
	if f.maxTok >= 0 {
		if v, ok := tlsMember[t[f.maxTok].text]; ok {
			src(f.maxTok, "maximum_version = "+t[f.maxTok].text)
			if v != "TLSv1.3" {
				ep.TLS13 = false
			}
		}
	}
	for _, k := range f.noTLS13 {
		ep.TLS13 = false
		src(k, "options |= ssl.OP_NO_TLSv1_3")
	}
}

func (s *site) base(id string, line int) {
	s.ep = finding.Endpoint{ID: finding.MakeID("python", s.src.rel, id), Layer: "tls", Stack: "python", File: s.src.rel, Line: line,
		GroupsRaw: "library default", TLS13: true, TLSLibrary: "OpenSSL", Attrs: map[string]string{}}
}

func (s *site) setDirection() {
	dir, why := s.f.direction()
	s.ep.Direction = dir
	if why != "" {
		s.ep.Attrs["direction"] = why
	} else if dir == finding.Inbound {
		s.ep.Attrs["direction_evidence"] = s.f.in[0]
	} else {
		s.ep.Attrs["direction_evidence"] = s.f.out[0]
	}
}

func sitesIn(src *source) []*site {
	var sites []*site
	t := src.toks
	grouped := map[string]bool{} // scope + receiver that has a group call
	crs, recvs := src.allCreations()
	used := map[string]int{}
	for _, gc := range src.groupCalls() {
		s := &site{kind: kGroups, src: src, gc: gc, recv: gc.recv}
		s.f = src.gather(gc.recv, gc.nameTok)
		grouped[fmt.Sprint(s.f.from, strings.Join(gc.recv, "."))] = true
		// The identity is the context where the file creates it, so that
		// adding or renaming the group call does not change it.
		id := fmt.Sprintf("groups#%d", gc.ordinal)
		if len(s.f.creations) > 0 {
			for i, cr := range crs {
				if cr.tok == s.f.creations[0].tok {
					id = fmt.Sprintf("context#%d", i)
				}
			}
		}
		if used[id]++; used[id] > 1 {
			id += fmt.Sprintf("/%d", used[id])
		}
		s.base(id, src.line[gc.nameTok])
		ep := &s.ep
		ep.Name = strings.Join(gc.recv, ".") + "." + t[gc.nameTok].text
		ep.Attrs["call"] = t[gc.nameTok].text
		closeIdx := src.pair[gc.open]
		raw := strings.TrimSpace(string(src.data[t[gc.open].end:t[closeIdx].start]))
		ep.GroupsRaw, ep.GroupsSet = raw, true
		if closeIdx == gc.open+2 && t[gc.open+1].kind == tString && !t[gc.open+1].fmt {
			ep.GroupsRaw = t[gc.open+1].text
			ep.Groups, ep.Tiers = stack.ParseOpenSSLGroups(ep.GroupsRaw)
		} else {
			ep.Templated = true
			ep.Attrs["groups"] = "computed at run time"
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: src.rel, Line: ep.Line, Text: ep.Name + "(" + raw + ")"})
		s.setDirection()
		s.tls()
		sites = append(sites, s)
	}
	for i, cr := range crs {
		s := &site{kind: kContext, src: src, cr: cr, recv: recvs[i]}
		s.f = src.gather(recvs[i], cr.tok)
		if grouped[fmt.Sprint(s.f.from, strings.Join(recvs[i], "."))] {
			continue
		}
		// Several creations in one scope are one context.
		if len(s.f.creations) > 0 && s.f.creations[0].tok != cr.tok {
			continue
		}
		s.base(fmt.Sprintf("context#%d", i), cr.line)
		s.ep.Name = strings.Join(recvs[i], ".")
		s.setDirection()
		s.tls()
		// Worth listing: a server on library defaults, or any context that
		// cannot negotiate TLS 1.3.
		if s.ep.Direction != finding.Inbound && s.ep.TLS13 {
			continue
		}
		sites = append(sites, s)
	}
	return sites
}

var requiresRE = regexp.MustCompile(`^\s*requires-python\s*=\s*["']([^"']+)["']`)

// versions records which Python runs the endpoint.
func (s *site) versions(r *repo.Repo, pyDFs []*image.Dockerfile) {
	ep := &s.ep
	if df := image.Nearest(pyDFs, ep.File); df != nil {
		s.df = df
		st, _ := df.Final()
		_, tag, _ := strings.Cut(st.Image, ":")
		if v, _, _, ok := pyVersion(tag); ok {
			ep.StackVersion = v
		}
		if f, ok := image.Lookup(st.Image); ok {
			ep.LibraryVersion = f.LibraryVersion
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		ep.Attrs["base_image"], ep.Attrs["dockerfile"] = st.Image, df.Path
	}
	dir := path.Dir(ep.File)
	if p := upTree(r, dir, ".python-version"); p != "" && s.df == nil {
		if data, err := r.Read(p); err == nil {
			if v, _, _, ok := pyVersion(string(data)); ok {
				s.pyver = p
				ep.StackVersion = v
				ep.Sources = append(ep.Sources, finding.Source{Role: "library", File: p, Line: 1, Text: strings.TrimSpace(string(data)), Via: ".python-version"})
			}
		}
	}
	if p := upTree(r, dir, "pyproject.toml"); p != "" {
		if data, err := r.Read(p); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if m := requiresRE.FindStringSubmatch(line); m != nil {
					// A range, not a version: recorded, never used to pick an image.
					ep.Attrs["requires_python"] = m[1]
				}
			}
		}
	}
}

func scan(r *repo.Repo) []*site {
	var pyDFs []*image.Dockerfile
	for _, df := range image.All(r) {
		if isPythonDockerfile(df) {
			pyDFs = append(pyDFs, df)
		}
	}
	var sites []*site
	for _, rel := range r.Files() {
		if skipPathRE.MatchString(rel) {
			continue
		}
		switch {
		case strings.HasSuffix(rel, ".py"):
			if src := load(r, rel); src != nil {
				sites = append(sites, sitesIn(src)...)
			}
		case isCommandFile(rel):
			sites = append(sites, commandSites(r, rel)...)
		}
	}
	for _, s := range sites {
		s.versions(r, pyDFs)
	}
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].ep.File != sites[j].ep.File {
			return sites[i].ep.File < sites[j].ep.File
		}
		return sites[i].ep.Line < sites[j].ep.Line
	})
	return sites
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	sites := scan(r)
	out := make([]finding.Endpoint, len(sites))
	for i, s := range sites {
		out[i] = s.ep
	}
	return out, nil
}

func findSite(r *repo.Repo, id string) (*site, error) {
	for _, s := range scan(r) {
		if s.ep.ID == id {
			return s, nil
		}
	}
	return nil, fmt.Errorf("python: endpoint %s no longer exists in the working copy", id)
}
