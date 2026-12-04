// Package envoy finds TLS key exchange settings in Envoy static
// configuration (tls_params inside DownstreamTlsContext and
// UpstreamTlsContext), rewrites them, and says how to run the result.
package envoy

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the Envoy implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "envoy" }

const (
	downstreamType = "envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext"
	upstreamType   = "envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext"
)

// site is an endpoint with handles into the parsed file, used by the recipe
// and the rig.
type site struct {
	ep   finding.Endpoint
	rel  string
	doc  *ydoc
	root *yaml.Node // top-level node of the document holding the context
	ctx  *yaml.Node // the Downstream/UpstreamTlsContext mapping

	common *yaml.Node // common_tls_context, or nil
	params *yaml.Node // tls_params with aliases followed, or nil
	anchor string     // anchor name when tls_params is read through an alias
	curves *yaml.Node // ecdh_curves value, or nil
	minV   *yaml.Node
	maxV   *yaml.Node

	listener *yaml.Node // enclosing listener, for inbound contexts
	cluster  *yaml.Node // enclosing cluster, for outbound contexts
	chain    *yaml.Node // enclosing filter chain
	image    string     // image this file is known to run on, if any
}

func isYAML(rel string) bool {
	return strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml")
}

// versionName maps Envoy's TlsProtocol enum to the names used in findings.
func versionName(v string) string {
	switch v {
	case "TLSv1_0":
		return "TLSv1"
	case "TLSv1_1":
		return "TLSv1.1"
	case "TLSv1_2":
		return "TLSv1.2"
	case "TLSv1_3":
		return "TLSv1.3"
	}
	return ""
}

// curveList reads ecdh_curves. Envoy accepts a single string where a list
// is expected, and real configurations use that.
func curveList(n *yaml.Node) []string {
	n = deref(n)
	if n == nil {
		return nil
	}
	if n.Kind == yaml.ScalarNode {
		if n.Value == "" || n.Tag == "!!null" {
			return nil
		}
		return []string{n.Value}
	}
	var out []string
	for _, c := range n.Content {
		if v := scalarText(c); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// Tiers expresses BoringSSL's strict preference order in the tier model:
// every group is its own tier, except that classical groups listed ahead of
// a hybrid share its tier, because they win over it.
func Tiers(groups []string) [][]string {
	lastTrap := -1
	seenClassical := false
	for i, g := range groups {
		pg, ok := probe.ParseGroup(g)
		if ok && pg.IsPostQuantum() {
			if seenClassical {
				lastTrap = i
			}
		} else {
			seenClassical = true
		}
	}
	var out [][]string
	if lastTrap >= 0 {
		out = append(out, append([]string{}, groups[:lastTrap+1]...))
	}
	for _, g := range groups[lastTrap+1:] {
		out = append(out, []string{g})
	}
	return out
}

func nameOf(n *yaml.Node) string { return scalarText(mapPath(n, "name")) }

func hasKey(n *yaml.Node, key string) bool {
	k, _ := mapGet(n, key)
	return k != nil
}

func scanFile(rel string, data []byte) []*site {
	if !strings.Contains(string(data), "TlsContext") {
		return nil
	}
	doc, err := parseYAML(data)
	if err != nil {
		return nil
	}
	var sites []*site
	ordinal := map[finding.Direction]int{}
	discs := map[string]int{}
	for _, root := range doc.roots() {
		walk(root, func(n *yaml.Node, anc []*yaml.Node) {
			if n.Kind != yaml.MappingNode {
				return
			}
			typ := scalarText(mapPath(n, "@type"))
			var dir finding.Direction
			switch {
			case strings.HasSuffix(typ, downstreamType):
				dir = finding.Inbound
			case strings.HasSuffix(typ, upstreamType):
				dir = finding.Outbound
			default:
				return
			}
			s := &site{rel: rel, doc: doc, root: root, ctx: n}
			disc := fmt.Sprintf("%s#%d", dir, ordinal[dir])
			ordinal[dir]++
			name := ""
			// Name the endpoint after its listener or cluster.
			for i := len(anc) - 1; i >= 0; i-- {
				a := anc[i]
				if a.Kind != yaml.MappingNode {
					continue
				}
				if dir == finding.Inbound && (hasKey(a, "filter_chains") || hasKey(a, "default_filter_chain")) {
					s.listener = a
					name = nameOf(a)
					idx := "default"
					if fc := mapPath(a, "filter_chains"); fc != nil && i+2 < len(anc) && anc[i+1] == fc {
						s.chain = anc[i+2]
						for j, c := range fc.Content {
							if c == s.chain {
								idx = fmt.Sprint(j)
							}
						}
					} else {
						s.chain = mapPath(a, "default_filter_chain")
					}
					if name != "" {
						disc = "listener/" + name + "/" + idx
					}
					break
				}
				if dir == finding.Outbound && i < len(anc)-1 && nameOf(a) != "" && !hasKey(a, "match") && !hasKey(a, "typed_config") {
					s.cluster = a
					name = nameOf(a)
					disc = "cluster/" + name
					break
				}
			}
			discs[disc]++
			if discs[disc] > 1 {
				disc = fmt.Sprintf("%s~%d", disc, discs[disc])
			}

			_, common := mapGet(n, "common_tls_context")
			s.common = deref(common)
			line := n.Line
			if k, _ := mapGet(n, "common_tls_context"); k != nil {
				line = k.Line
			}
			if pk, pv := mapGet(s.common, "tls_params"); pk != nil {
				line = pk.Line
				if pv.Kind == yaml.AliasNode {
					s.anchor = pv.Value
				}
				s.params = deref(pv)
				if s.anchor != "" {
					line = s.params.Line
				}
			}
			ep := finding.Endpoint{
				ID: finding.MakeID("envoy", rel, disc), Layer: "tls", Stack: "envoy", Direction: dir,
				File: rel, Name: name, GroupsRaw: "library default", TLS13: true, Attrs: map[string]string{},
			}
			if s.anchor != "" {
				ep.Attrs["anchor"] = s.anchor
			}
			if ck, cv := mapGet(s.params, "ecdh_curves"); ck != nil {
				if raw := curveList(cv); len(raw) > 0 {
					s.curves = deref(cv)
					line = ck.Line
					ep.GroupsSet = true
					ep.GroupsRaw = strings.Join(raw, ", ")
					for _, g := range raw {
						// Envoy joins the entries with ":" for BoringSSL, so
						// one entry may itself name several groups.
						for _, one := range strings.Split(g, ":") {
							if one = strings.TrimSpace(one); one != "" {
								ep.Groups = append(ep.Groups, stack.CanonicalGroup(one))
							}
						}
					}
					ep.Tiers = Tiers(ep.Groups)
					ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: rel, Line: ck.Line, Text: "ecdh_curves: " + ep.GroupsRaw})
				}
			}
			if !ep.GroupsSet {
				ep.Attrs["default_groups"] = "ecdh_curves is not set, so the Envoy build decides; 1.37.11 was measured to offer X25519 and P-256 only"
			}
			if k, v := mapGet(s.params, "tls_minimum_protocol_version"); k != nil {
				s.minV = deref(v)
				ep.MinTLS = versionName(scalarText(v))
				ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: k.Line, Text: "tls_minimum_protocol_version: " + scalarText(v)})
			}
			if k, v := mapGet(s.params, "tls_maximum_protocol_version"); k != nil {
				s.maxV = deref(v)
				if mv := scalarText(v); mv != "TLSv1_3" && mv != "TLS_AUTO" && mv != "" {
					ep.TLS13 = false
				}
				ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: k.Line, Text: "tls_maximum_protocol_version: " + scalarText(v)})
			}
			if dir == finding.Outbound && s.maxV == nil {
				// Measured on 1.37.11: an upstream context with no maximum
				// sends a TLS 1.2 ClientHello (no key shares, no hybrid).
				ep.TLS13 = false
				ep.Attrs["tls_max"] = "tls_maximum_protocol_version is not set, and Envoy's default for upstream (client) connections is TLS 1.2"
			}
			ep.Line = line
			s.ep = ep
			sites = append(sites, s)
		})
	}
	return sites
}

var envoyVerRE = regexp.MustCompile(`v?(\d+\.\d+(?:\.\d+)?)`)

func isEnvoyImage(ref string) bool {
	f, ok := image.Lookup(ref)
	return ok && f.Stack == "envoy"
}

var composeRE = regexp.MustCompile(`(^|/)(docker-)?compose[^/]*\.ya?ml$`)

// composeImages maps a repository file to the Envoy image a compose service
// mounts it into.
func composeImages(r *repo.Repo) map[string]finding.Source {
	out := map[string]finding.Source{}
	for _, rel := range r.Files() {
		if !composeRE.MatchString(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		doc, err := parseYAML(data)
		if err != nil || len(doc.docs) == 0 {
			continue
		}
		services := mapPath(doc.roots()[0], "services")
		if services == nil || services.Kind != yaml.MappingNode {
			continue
		}
		for i := 1; i < len(services.Content); i += 2 {
			svc := deref(services.Content[i])
			_, img := mapGet(svc, "image")
			if img == nil || !isEnvoyImage(scalarText(img)) {
				continue
			}
			vols := mapPath(svc, "volumes")
			if vols == nil {
				continue
			}
			for _, v := range vols.Content {
				src := scalarText(v)
				if v.Kind == yaml.MappingNode {
					src = scalarText(mapPath(v, "source"))
				}
				src = strings.SplitN(src, ":", 2)[0]
				if src == "" || strings.HasPrefix(src, "/") || strings.Contains(src, "$") {
					continue
				}
				out[path.Join(path.Dir(rel), src)] = finding.Source{Role: "base_image", File: rel, Line: img.Line, Text: "image: " + scalarText(img)}
			}
		}
	}
	return out
}

func scan(r *repo.Repo) []*site {
	var sites []*site
	for _, rel := range r.Files() {
		if !isYAML(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		sites = append(sites, scanFile(rel, data)...)
	}
	if len(sites) == 0 {
		return nil
	}
	var dfs []*image.Dockerfile
	for _, df := range image.All(r) {
		if st, ok := df.Final(); ok && isEnvoyImage(st.Image) {
			dfs = append(dfs, df)
		}
	}
	compose := composeImages(r)
	for _, s := range sites {
		var src finding.Source
		if df := image.Nearest(dfs, s.rel); df != nil {
			st, _ := df.Final()
			s.image = st.Image
			src = finding.Source{Role: "base_image", File: df.Path, Line: st.Line, Text: "FROM " + st.Image}
			s.ep.Attrs["dockerfile"] = df.Path
		} else {
			for p, c := range compose {
				if p == s.rel || strings.HasPrefix(s.rel, p+"/") {
					s.image, src = strings.TrimPrefix(c.Text, "image: "), c
				}
			}
		}
		if s.image != "" {
			s.ep.Attrs["image"] = s.image
			s.ep.TLSLibrary = "BoringSSL"
			ref := s.image
			if i := strings.LastIndex(ref, ":"); i >= 0 {
				ref = ref[i+1:]
			}
			if m := envoyVerRE.FindStringSubmatch(ref); m != nil {
				s.ep.StackVersion = m[1]
			}
			s.ep.Sources = append(s.ep.Sources, src)
		}
	}
	sort.SliceStable(sites, func(i, j int) bool { return sites[i].rel < sites[j].rel })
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
	return nil, fmt.Errorf("envoy: endpoint %s no longer exists in the working copy", id)
}
