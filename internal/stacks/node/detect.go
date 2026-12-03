package node

import (
	"encoding/json"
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

// Stack is the Node.js implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "node" }

func itoa(n int) string { return strconv.Itoa(n) }

// Tests, fixtures, documentation and examples are not endpoints.
var skipPathRE = regexp.MustCompile(`(?i)(^|/)(tests?|spec|specs|__tests__|__mocks__|e2e|testdata|fixtures?|docs?|examples?|samples?|benchmarks?)/|[._-](test|spec)\.[a-z]+$`)

// flagRef is a Node.js command-line flag found in a script or Dockerfile.
type flagRef struct {
	file       string
	start, end int
	text       string
	line       int
}

// site is an endpoint with handles into the parsed source, for the recipe
// and the rig.
type site struct {
	ep    finding.Endpoint
	src   *source
	sk    sink
	df    *image.Dockerfile
	nvmrc string // path of the .nvmrc that names the Node.js version
	flags []flagRef
}

// upTree returns the nearest file with the given name at or above dir.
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

var versionRE = regexp.MustCompile(`^v?(\d+)(\.\d+){0,2}`)

// nodeVersion extracts a version such as "20.11.0" from a tag or .nvmrc line.
func nodeVersion(s string) (version string, major int, ok bool) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", 0, false
	}
	major, _ = strconv.Atoi(m[1])
	return strings.TrimPrefix(m[0], "v"), major, true
}

// bundledOpenSSL is the OpenSSL line a Node.js major ships, where every
// release of that major ships the same line. Node.js 22 began on OpenSSL 3.0
// and moved to 3.5 in later releases (22.23.5 reports 3.5.9), so it is left
// to the running container.
func bundledOpenSSL(major int) string {
	switch {
	case major >= 24:
		return "3.5"
	case major >= 22:
		return ""
	case major >= 17:
		return "3.0"
	case major >= 10:
		return "1.1.1"
	}
	return ""
}

func isNodeDockerfile(df *image.Dockerfile) bool {
	st, ok := df.Final()
	if !ok {
		return false
	}
	f, ok := image.Lookup(st.Image)
	return ok && f.Stack == "node"
}

var tlsFlagRE = regexp.MustCompile(`--tls-(min|max)-v1\.[0-3]\b`)

// flagsIn finds --tls-min/max flags in the code parts of a file: string
// values of a package.json, or the non-comment lines of a Dockerfile.
func flagsIn(r *repo.Repo, rel string) []flagRef {
	data, err := r.Read(rel)
	if err != nil {
		return nil
	}
	var out []flagRef
	add := func(base int, text string) {
		for _, m := range tlsFlagRE.FindAllStringIndex(text, -1) {
			out = append(out, flagRef{file: rel, start: base + m[0], end: base + m[1], text: text[m[0]:m[1]], line: repo.LineOf(data, base+m[0])})
		}
	}
	if path.Base(rel) == "package.json" {
		for _, t := range lex(data) {
			if t.kind == tString {
				add(t.start+1, t.text)
			}
		}
		return out
	}
	off := 0
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			add(off, line)
		}
		off += len(line)
	}
	return out
}

var tlsRank = map[string]int{"TLSv1": 0, "TLSv1.1": 1, "TLSv1.2": 2, "TLSv1.3": 3}

var secureProtocols = map[string]string{"TLSv1_method": "TLSv1", "TLSv1_1_method": "TLSv1.1", "TLSv1_2_method": "TLSv1.2",
	"TLSv1_server_method": "TLSv1", "TLSv1_1_server_method": "TLSv1.1", "TLSv1_2_server_method": "TLSv1.2",
	"TLSv1_client_method": "TLSv1", "TLSv1_1_client_method": "TLSv1.1", "TLSv1_2_client_method": "TLSv1.2"}

func scan(r *repo.Repo) []*site {
	var nodeDFs []*image.Dockerfile
	for _, df := range image.All(r) {
		if isNodeDockerfile(df) {
			nodeDFs = append(nodeDFs, df)
		}
	}
	flagCache := map[string][]flagRef{}
	flags := func(rel string) []flagRef {
		if rel == "" {
			return nil
		}
		if f, ok := flagCache[rel]; ok {
			return f
		}
		flagCache[rel] = flagsIn(r, rel)
		return flagCache[rel]
	}
	var sites []*site
	for _, rel := range r.Files() {
		if !isSourceFile(rel) || skipPathRE.MatchString(rel) {
			continue
		}
		src := load(r, rel)
		if src == nil {
			continue
		}
		for _, sk := range src.sinks {
			s := &site{src: src, sk: sk}
			if !s.build(r) {
				continue
			}
			s.versions(r, nodeDFs, flags)
			sites = append(sites, s)
		}
	}
	sort.SliceStable(sites, func(i, j int) bool {
		a, b := sites[i], sites[j]
		if a.ep.File != b.ep.File {
			return a.ep.File < b.ep.File
		}
		if a.ep.Line != b.ep.Line {
			return a.ep.Line < b.ep.Line
		}
		return a.sk.pos < b.sk.pos
	})
	return sites
}

// build fills the endpoint from the options object. It reports false when
// the call is not worth listing: a client that pins nothing.
func (s *site) build(r *repo.Repo) bool {
	sk, src := s.sk, s.src
	ep := &s.ep
	*ep = finding.Endpoint{
		ID:    finding.MakeID("node", src.rel, fmt.Sprintf("%s#%d", sk.callee, sk.ordinal)),
		Layer: "tls", Stack: "node", Direction: sk.dir, File: src.rel, Line: src.line(sk.pos),
		Name: sk.callee, GroupsRaw: "library default", TLS13: true, MinTLS: "TLSv1.2",
		Attrs: map[string]string{"sink": sk.callee},
	}
	if sk.dir == "" {
		ep.Attrs["direction"] = "undetermined: " + sk.callee + " builds a context that servers and clients both use"
	}
	pinned := false
	if curve, ok := sk.obj.get("ecdhCurve"); ok {
		pinned = true
		ep.Line = src.line(curve.keyStart)
		ep.GroupsRaw = curve.text
		text := "ecdhCurve: " + strings.TrimSpace(string(src.data[curve.valStart:curve.valEnd]))
		ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: src.rel, Line: ep.Line, Text: text})
		switch {
		case curve.kind != vString:
			ep.Templated, ep.GroupsSet = true, true
			ep.Attrs["ecdhCurve"] = "computed at run time"
		case curve.text != "auto":
			ep.GroupsSet = true
			ep.Groups, ep.Tiers = stack.ParseOpenSSLGroups(curve.text)
			if curve.via != "" {
				ep.Sources = append(ep.Sources, finding.Source{Role: "value", File: src.rel, Line: src.line(curve.strStart),
					Text: curve.text, Via: "const " + curve.via})
			}
		}
	}
	maxV := "TLSv1.3"
	note := func(p prop) {
		ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: src.rel, Line: src.line(p.keyStart),
			Text: p.name + ": " + strings.TrimSpace(string(src.data[p.valStart:p.valEnd]))})
	}
	if p, ok := sk.obj.get("secureProtocol"); ok && p.kind == vString {
		if v, ok := secureProtocols[p.text]; ok {
			ep.MinTLS, maxV = v, v
			pinned = true
			note(p)
		}
	}
	if p, ok := sk.obj.get("minVersion"); ok && p.kind == vString {
		if _, ok := tlsRank[p.text]; ok {
			ep.MinTLS = p.text
			ep.Attrs["minVersion"] = p.text
			note(p)
		}
	}
	if p, ok := sk.obj.get("maxVersion"); ok && p.kind == vString {
		if _, ok := tlsRank[p.text]; ok {
			maxV = p.text
			ep.Attrs["maxVersion"] = p.text
			note(p)
			pinned = pinned || tlsRank[p.text] < 3
		}
	}
	ep.TLS13 = tlsRank[maxV] >= 3
	if sk.dir == finding.Inbound {
		if sk.obj == nil && sk.unresolved == "" {
			return false // no options at all: not a TLS server
		}
		if sk.obj == nil {
			ep.Attrs["options"] = "unresolved: " + sk.unresolved
		}
		return true
	}
	return pinned
}

// versions records which Node.js runs the endpoint and the flags it is
// started with.
func (s *site) versions(r *repo.Repo, nodeDFs []*image.Dockerfile, flags func(string) []flagRef) {
	ep := &s.ep
	dir := path.Dir(s.src.rel)
	major := 0
	if df := image.Nearest(nodeDFs, s.src.rel); df != nil {
		s.df = df
		st, _ := df.Final()
		_, tag, _ := strings.Cut(st.Image, ":")
		if v, m, ok := nodeVersion(tag); ok {
			ep.StackVersion, major = v, m
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		ep.Attrs["base_image"], ep.Attrs["dockerfile"] = st.Image, df.Path
		s.flags = append(s.flags, flags(df.Path)...)
	}
	if p := upTree(r, dir, ".nvmrc"); p != "" && major == 0 {
		if data, err := r.Read(p); err == nil {
			if v, m, ok := nodeVersion(string(data)); ok {
				s.nvmrc = p
				ep.StackVersion, major = v, m
				ep.Sources = append(ep.Sources, finding.Source{Role: "library", File: p, Line: 1, Text: strings.TrimSpace(string(data)), Via: ".nvmrc"})
			}
		}
	}
	if p := upTree(r, dir, "package.json"); p != "" {
		if data, err := r.Read(p); err == nil {
			var pkg struct {
				Engines map[string]string `json:"engines"`
			}
			if json.Unmarshal(data, &pkg) == nil && pkg.Engines["node"] != "" {
				// A range, not a version: recorded, never used to pick an image.
				ep.Attrs["engines_node"] = pkg.Engines["node"]
			}
		}
		s.flags = append(s.flags, flags(p)...)
	}
	ep.TLSLibrary = "OpenSSL"
	if major > 0 {
		ep.LibraryVersion = bundledOpenSSL(major)
	}
	for _, f := range s.flags {
		ep.Sources = append(ep.Sources, finding.Source{Role: "flag", File: f.file, Line: f.line, Text: f.text})
		switch {
		case f.text == "--tls-max-v1.2" || f.text == "--tls-max-v1.1" || f.text == "--tls-max-v1.0":
			if ep.Attrs["maxVersion"] == "" {
				ep.TLS13 = false
			}
		case strings.HasPrefix(f.text, "--tls-min-v1.") && ep.Attrs["minVersion"] == "":
			ep.MinTLS = "TLSv" + strings.TrimPrefix(f.text, "--tls-min-v")
		}
	}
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
	return nil, fmt.Errorf("node: endpoint %s no longer exists in the working copy", id)
}
