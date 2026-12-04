package java

import (
	"encoding/xml"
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

// Stack is the Java (JSSE) implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "java" }

// Tests, fixtures, documentation and examples are not endpoints.
var skipPathRE = regexp.MustCompile(`(?i)(^|/)(tests?|spec|specs|e2e|testdata|fixtures?|docs?|examples?|samples?|benchmarks?|\.github)/|Test\.(java|kt)$`)

const (
	propGroups   = "jdk.tls.namedGroups"
	propServer   = "jdk.tls.server.protocols"
	propClient   = "jdk.tls.client.protocols"
	propHTTPS    = "https.protocols"
	propDisabled = "jdk.tls.disabledAlgorithms"
)

// Site kinds.
const (
	kFlag     = "flag"     // -Djdk.tls.namedGroups=... in a text file
	kProtocol = "protocol" // -Djdk.tls.server.protocols=... with no group flag beside it
	kSecurity = "security" // a java.security property file
	kSetProp  = "setprop"  // System.setProperty("jdk.tls.namedGroups", ...)
	kParams   = "params"   // SSLParameters.setNamedGroups(...)
)

// site is an endpoint with the byte ranges the recipe edits.
type site struct {
	ep   finding.Endpoint
	kind string
	data []byte
	// val is the byte range of the group list (or protocol list).
	valStart, valEnd int
	// proto is the jdk.tls.server.protocols setting that applies, if any.
	proto *flag
	// cproto is the jdk.tls.client.protocols setting beside it, if any.
	cproto   *flag
	disabled string // jdk.tls.disabledAlgorithms value, for security files
	df       *image.Dockerfile
	major    int
}

const jvmWide = "jvm-wide: the property sets the default for every TLS connection of this JVM, inbound and outbound"

// jsseNames maps canonical group names to the names JSSE uses.
var jsseNames = map[string]string{"X25519": "x25519", "X448": "x448", "P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}

func parseGroups(raw string) (groups []string, tiers [][]string) {
	for _, g := range strings.Split(raw, ",") {
		if g = strings.TrimSpace(g); g != "" {
			groups = append(groups, stack.CanonicalGroup(g))
		}
	}
	// JSSE has no preference tiers: a classical key share the client sent is
	// accepted even when a hybrid is listed first. The list is one tier.
	if len(groups) > 0 {
		tiers = [][]string{groups}
	}
	return groups, tiers
}

func (s *site) base(file, id string, off int) {
	s.ep = finding.Endpoint{ID: finding.MakeID("java", file, id), Layer: "tls", Stack: "java", TLSLibrary: "jdk", Direction: finding.Inbound,
		File: file, Line: repo.LineOf(s.data, off), GroupsRaw: "library default", TLS13: true, Attrs: map[string]string{"scope": jvmWide}}
}

func (s *site) setGroups(name, raw string, templated bool) {
	ep := &s.ep
	ep.GroupsSet, ep.GroupsRaw, ep.Name = true, raw, name
	ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: ep.File, Line: ep.Line, Text: name + "=" + raw})
	if templated {
		ep.Templated = true
		return
	}
	ep.Groups, ep.Tiers = parseGroups(raw)
}

// setProtocols applies a jdk.tls.server.protocols value.
func (s *site) setProtocols(f *flag) {
	s.proto = f
	ep := &s.ep
	ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: ep.File, Line: repo.LineOf(s.data, f.start), Text: propServer + "=" + f.value})
	if f.templated {
		return
	}
	ep.TLS13 = false
	var versions []string
	for _, v := range strings.Split(f.value, ",") {
		if v = strings.TrimSpace(v); v != "" {
			versions = append(versions, v)
			if v == "TLSv1.3" {
				ep.TLS13 = true
			}
		}
	}
	sort.Strings(versions)
	if len(versions) > 0 {
		ep.MinTLS = versions[0]
	}
}

// outboundTwin returns the outbound side of a JVM-wide site: the same
// setting, judged on what the JVM offers when it connects.
// jdk.tls.client.protocols, not the server protocols, bounds the versions.
func (s *site) outboundTwin(why string) *site {
	t := *s
	t.ep.Attrs = map[string]string{}
	for k, v := range s.ep.Attrs {
		t.ep.Attrs[k] = v
	}
	t.ep.Sources = append([]finding.Source{}, s.ep.Sources...)
	t.ep.ID = finding.MakeID("java", s.ep.File, s.ep.ID+"#outbound")
	t.ep.TLS13, t.ep.MinTLS = true, ""
	t.proto = nil // jdk.tls.server.protocols does not bound the JVM's own connections
	if s.proto != nil {
		var kept []finding.Source
		for _, src := range t.ep.Sources {
			if src.Role != "tls_versions" {
				kept = append(kept, src)
			}
		}
		t.ep.Sources = kept
	}
	t.outbound(why)
	return &t
}

func (s *site) outbound(why string) {
	ep := &s.ep
	ep.Direction = finding.Outbound
	ep.Attrs["direction"] = why
	f := s.cproto
	if f == nil || f.templated {
		return
	}
	ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: ep.File, Line: repo.LineOf(s.data, f.start), Text: propClient + "=" + f.value})
	ep.TLS13 = false
	var versions []string
	for _, v := range strings.Split(f.value, ",") {
		if v = strings.TrimSpace(v); v != "" {
			versions = append(versions, v)
			ep.TLS13 = ep.TLS13 || v == "TLSv1.3"
		}
	}
	sort.Strings(versions)
	if len(versions) > 0 {
		ep.MinTLS = versions[0]
	}
}

func flagSites(rel string, data []byte, style byte) []*site {
	masked := mask(data, style)
	groups := findFlags(masked, propGroups)
	protos := findFlags(masked, propServer)
	sort.Slice(groups, func(i, j int) bool { return groups[i].start < groups[j].start })
	var sites []*site
	for i, g := range groups {
		s := &site{kind: kFlag, data: data, valStart: g.start, valEnd: g.end}
		s.base(rel, fmt.Sprintf("namedGroups#%d", i), g.start)
		s.setGroups("-D"+propGroups, g.value, g.templated)
		if len(protos) > 0 {
			s.setProtocols(&protos[0])
		}
		for _, c := range findFlags(masked, propClient, propHTTPS) {
			s.ep.Attrs["client_protocols"] = c.value
			if c.name == propClient {
				c := c
				s.cproto = &c
			}
		}
		sites = append(sites, s)
	}
	if len(groups) == 0 {
		for i := range protos {
			s := &site{kind: kProtocol, data: data, valStart: protos[i].start, valEnd: protos[i].end}
			s.base(rel, fmt.Sprintf("protocols#%d", i), protos[i].start)
			s.ep.Name = "-D" + propServer
			s.setProtocols(&protos[i])
			if !s.ep.TLS13 {
				sites = append(sites, s)
			}
		}
	}
	return sites
}

// property is one key=value entry of a Java properties file.
type property struct {
	key, value string
	start      int // offset of the key
	valStart   int
	valEnd     int
}

// properties reads a Java properties file: comment lines start with # or !,
// and a trailing backslash continues the value on the next line.
func properties(data []byte) []property {
	var out []property
	text := string(data)
	for off := 0; off < len(text); {
		end := off
		for {
			nl := strings.IndexByte(text[end:], '\n')
			if nl < 0 {
				end = len(text)
				break
			}
			end += nl + 1
			if !strings.HasSuffix(strings.TrimRight(text[off:end], "\r\n"), `\`) {
				break
			}
		}
		line := text[off:end]
		trim := strings.TrimLeft(line, " \t")
		if eq := strings.IndexAny(trim, "=:"); eq > 0 && !strings.HasPrefix(trim, "#") && !strings.HasPrefix(trim, "!") {
			keyStart := off + len(line) - len(trim)
			vs := keyStart + eq + 1
			for vs < end && (text[vs] == ' ' || text[vs] == '\t') {
				vs++
			}
			ve := off + len(strings.TrimRight(line, " \t\r\n"))
			value := strings.Join(strings.Fields(strings.ReplaceAll(text[vs:max(vs, ve)], "\\\n", " ")), " ")
			value = strings.ReplaceAll(strings.ReplaceAll(value, "\\ ", ""), "\\", "")
			out = append(out, property{key: strings.TrimSpace(trim[:eq]), value: value, start: keyStart, valStart: vs, valEnd: max(vs, ve)})
		}
		off = end
	}
	return out
}

func securitySites(rel string, data []byte) []*site {
	var sites []*site
	for i, p := range properties(data) {
		switch p.key {
		case propGroups:
			s := &site{kind: kSecurity, data: data, valStart: p.valStart, valEnd: p.valEnd}
			s.base(rel, fmt.Sprintf("security#%s#%d", p.key, i), p.start)
			s.setGroups(propGroups, p.value, false)
			s.ep.Attrs["note"] = "jdk.tls.namedGroups is a system property; in a security properties file the JDK may not read it"
			sites = append(sites, s)
		case propDisabled:
			s := &site{kind: kSecurity, data: data, valStart: p.valStart, valEnd: p.valEnd, disabled: p.value}
			s.base(rel, fmt.Sprintf("security#%s#%d", p.key, i), p.start)
			s.ep.Name = propDisabled
			hit := false
			for _, item := range strings.Split(p.value, ",") {
				item = strings.TrimSpace(item)
				switch {
				case item == "TLSv1.3":
					s.ep.TLS13, hit = false, true
					s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: s.ep.Line, Text: propDisabled + " lists TLSv1.3"})
				case strings.Contains(strings.ToUpper(item), "MLKEM") || strings.Contains(strings.ToUpper(item), "ML-KEM"):
					s.ep.PQDisabled, hit = propDisabled+" ("+item+") in "+rel, true
				}
			}
			// Listed even when clean, so the endpoint outlives its own fix.
			if !hit {
				s.ep.Attrs["note"] = "jdk.tls.disabledAlgorithms disables neither TLS 1.3 nor a post-quantum group"
			}
			sites = append(sites, s)
		}
	}
	return sites
}

func sourceSites(rel string, data []byte) []*site {
	t := lex(data)
	var sites []*site
	nSet, nParams := 0, 0
	var proto, cproto *flag
	for i := 0; i+3 < len(t); i++ {
		if t[i].is(tIdent, "setProperty") && t[i+1].is(tPunct, "(") && t[i+2].kind == tString && t[i+2].text == propServer && t[i+3].is(tPunct, ",") && i+4 < len(t) && t[i+4].kind == tString {
			proto = &flag{name: propServer, value: t[i+4].text, start: t[i+4].start + 1, end: t[i+4].end - 1}
		}
		if t[i].is(tIdent, "setProperty") && t[i+1].is(tPunct, "(") && t[i+2].kind == tString && t[i+2].text == propClient && t[i+3].is(tPunct, ",") && i+4 < len(t) && t[i+4].kind == tString {
			cproto = &flag{name: propClient, value: t[i+4].text, start: t[i+4].start + 1, end: t[i+4].end - 1}
		}
	}
	paramsOut, paramsWhy := fileDirection(t)
	for i := 0; i+3 < len(t); i++ {
		switch {
		case t[i].is(tIdent, "setProperty") && t[i+1].is(tPunct, "(") && t[i+2].kind == tString && t[i+2].text == propGroups && t[i+3].is(tPunct, ","):
			closeIdx := closing(t, i+1)
			s := &site{kind: kSetProp, data: data}
			s.base(rel, fmt.Sprintf("setProperty#%d", nSet), t[i].start)
			nSet++
			if closeIdx == i+5 && t[i+4].kind == tString {
				s.valStart, s.valEnd = t[i+4].start+1, t[i+4].end-1
				s.setGroups(`System.setProperty("`+propGroups+`")`, t[i+4].text, false)
			} else {
				s.setGroups(`System.setProperty("`+propGroups+`")`, strings.TrimSpace(string(data[t[i+4].start:t[closeIdx].start])), true)
			}
			if proto != nil {
				s.setProtocols(proto)
			}
			if cproto != nil {
				s.cproto = cproto
				s.ep.Attrs["client_protocols"] = cproto.value
			}
			sites = append(sites, s)
		case i > 0 && t[i-1].is(tPunct, ".") && t[i].is(tIdent, "setNamedGroups") && t[i+1].is(tPunct, "("):
			closeIdx := closing(t, i+1)
			s := &site{kind: kParams, data: data}
			s.base(rel, fmt.Sprintf("setNamedGroups#%d", nParams), t[i].start)
			nParams++
			// SSLParameters belong to one socket or engine; nothing at the call
			// says which side of the connection it is on.
			s.ep.Direction = ""
			delete(s.ep.Attrs, "scope")
			s.ep.Attrs["direction"] = "undetermined: setNamedGroups configures one SSLParameters object; the call does not show whether it is used by a server or a client"
			if paramsOut {
				s.ep.Direction = finding.Outbound
			}
			if paramsWhy != "" {
				s.ep.Attrs["direction"] = paramsWhy
			}
			var names []string
			first, last := -1, -1
			for k := i + 2; k < closeIdx; k++ {
				if t[k].kind == tString {
					names = append(names, t[k].text)
					if first < 0 {
						first = k
					}
					last = k
				}
			}
			if first >= 0 {
				s.valStart, s.valEnd = t[first].start, t[last].end
				s.setGroups("SSLParameters.setNamedGroups", strings.Join(names, ","), false)
			} else {
				s.setGroups("SSLParameters.setNamedGroups", strings.TrimSpace(string(data[t[i+1].end:t[closeIdx].start])), true)
			}
			sites = append(sites, s)
		}
	}
	return sites
}

// copiesModule returns the one Java Dockerfile that copies the endpoint's
// top-level module (for example a build output under life-api/), for an
// image built from the repository root by a Dockerfile kept elsewhere.
func copiesModule(dfs []*image.Dockerfile, file string) *image.Dockerfile {
	seg, _, ok := strings.Cut(file, "/")
	if !ok {
		return nil
	}
	var found *image.Dockerfile
	for _, df := range dfs {
		for _, c := range df.Copies {
			if strings.HasPrefix(c, seg+"/") || strings.Contains(c, "/"+seg+"/") {
				if found != nil && found != df {
					return nil
				}
				found = df
			}
		}
	}
	return found
}

func upTree(r *repo.Repo, dir string, names ...string) string {
	for {
		for _, name := range names {
			if p := path.Join(dir, name); r.Exists(p) {
				return p
			}
		}
		if dir == "." || dir == "/" || dir == "" {
			return ""
		}
		dir = path.Dir(dir)
	}
}

var jdkTagRE = regexp.MustCompile(`(?:^|[^0-9.])(\d+)(?:[._][0-9._+]*)?`)

func isJavaDockerfile(df *image.Dockerfile) bool {
	st, ok := df.Final()
	if !ok {
		return false
	}
	if f, ok := image.Lookup(st.Image); ok {
		return f.Stack == "java"
	}
	name := strings.ToLower(st.Image)
	for _, hint := range []string{"jdk", "jre", "java", "temurin", "corretto", "liberica", "zulu", "graalvm"} {
		if strings.Contains(name, hint) {
			return true
		}
	}
	return false
}

var jdkNameRE = regexp.MustCompile(`^java(\d+)(?:[-:@]|$)`)

// jdkMajor reads the JDK major version from an image reference.
func jdkMajor(ref string) int {
	last := ref[strings.LastIndex(ref, "/")+1:]
	// Distroless images carry the version in the name, not the tag, and are
	// usually pinned by digest: gcr.io/distroless/java17-debian11@sha256:...
	if m := jdkNameRE.FindStringSubmatch(last); m != nil && strings.Contains(ref, "distroless/") {
		if n, _ := strconv.Atoi(m[1]); n >= 7 && n < 100 {
			return n
		}
	}
	_, tag, ok := strings.Cut(last, ":")
	if !ok {
		return 0
	}
	if m := jdkTagRE.FindStringSubmatch(tag); m != nil {
		n, _ := strconv.Atoi(m[1])
		if n >= 7 && n < 100 {
			return n
		}
	}
	return 0
}

// versions records which JDK runs the endpoint. JDK 27 ships hybrid key
// exchange (JEP 527); 24 and older do not. For 25 and 26 it depends on the
// vendor and update (Temurin 25.0.5.1 negotiates X25519MLKEM768), so the
// library version is left for the running container to settle.
func (s *site) versions(r *repo.Repo, javaDFs []*image.Dockerfile) {
	ep := &s.ep
	var df *image.Dockerfile
	if image.IsDockerfile(ep.File) {
		for _, d := range javaDFs {
			if d.Path == ep.File {
				df = d
			}
		}
	} else {
		df = image.Nearest(javaDFs, ep.File)
		if df == nil {
			df = copiesModule(javaDFs, ep.File)
		}
	}
	if df != nil {
		s.df = df
		st, _ := df.Final()
		ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image})
		ep.Attrs["base_image"], ep.Attrs["dockerfile"] = st.Image, df.Path
		if s.major = jdkMajor(st.Image); s.major > 0 {
			ep.StackVersion = strconv.Itoa(s.major)
			if s.major >= 27 || s.major <= 24 {
				ep.LibraryVersion = ep.StackVersion
			}
		}
	}
	dir := path.Dir(ep.File)
	if p := upTree(r, dir, "pom.xml"); p != "" {
		if data, err := r.Read(p); err == nil {
			if v := pomJavaVersion(data); v != "" {
				// What the build targets, not what runs it: recorded only.
				ep.Attrs["maven_release"] = v
			}
		}
	}
	if p := upTree(r, dir, "build.gradle", "build.gradle.kts"); p != "" {
		if data, err := r.Read(p); err == nil {
			t := lex(data)
			for i := 0; i+5 < len(t); i++ {
				if t[i].is(tIdent, "JavaLanguageVersion") && t[i+1].is(tPunct, ".") && t[i+2].is(tIdent, "of") && t[i+3].is(tPunct, "(") && t[i+4].kind == tNumber {
					ep.Attrs["gradle_toolchain"] = t[i+4].text
				}
			}
		}
	}
}

// pomJavaVersion reads the Java release a Maven build targets.
func pomJavaVersion(data []byte) string {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	var stack []string
	found := map[string]string{}
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch e := tok.(type) {
		case xml.StartElement:
			stack = append(stack, e.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) == 3 && stack[0] == "project" && stack[1] == "properties" {
				if v := strings.TrimSpace(string(e)); v != "" {
					found[stack[2]] = v
				}
			}
		}
	}
	for _, k := range []string{"maven.compiler.release", "java.version", "maven.compiler.target"} {
		if found[k] != "" {
			return found[k]
		}
	}
	return ""
}

func scan(r *repo.Repo) []*site {
	var javaDFs []*image.Dockerfile
	for _, df := range image.All(r) {
		if isJavaDockerfile(df) {
			javaDFs = append(javaDFs, df)
		}
	}
	var sites []*site
	for _, rel := range r.Files() {
		if skipPathRE.MatchString(rel) {
			continue
		}
		base := strings.ToLower(path.Base(rel))
		style := commentStyle(rel)
		isSource := strings.HasSuffix(base, ".java") || strings.HasSuffix(base, ".kt")
		if style == 0 && !isSource {
			continue
		}
		data, err := r.Read(rel)
		if err != nil || !strings.Contains(string(data), "jdk.tls.") && !strings.Contains(string(data), "setNamedGroups") {
			continue
		}
		switch {
		case isSource:
			sites = append(sites, sourceSites(rel, data)...)
		case base == "java.security" || strings.HasSuffix(base, ".security"):
			sites = append(sites, securitySites(rel, data)...)
		default:
			sites = append(sites, flagSites(rel, data, style)...)
		}
	}
	ev := jvmEvidence{}
	if len(sites) > 0 {
		ev = readEvidence(r)
	}
	for _, s := range sites {
		s.versions(r, javaDFs)
		if ev.provider != "" {
			s.ep.Attrs["jsse_provider"] = ev.provider
		}
	}
	// A JVM-wide group list also governs the connections the JVM opens.
	// When the repository opens TLS connections, the setting is listed a
	// second time as an outbound endpoint, judged by the client suite.
	if why := ev.jvmOutbound(); why != "" {
		var twins []*site
		for _, s := range sites {
			if s.kind != kFlag && s.kind != kSetProp {
				continue
			}
			twins = append(twins, s.outboundTwin(why))
		}
		sites = append(sites, twins...)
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
	return nil, fmt.Errorf("java: endpoint %s no longer exists in the working copy", id)
}
