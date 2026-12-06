// Package azure finds the TLS policy of Azure load balancers: Application
// Gateway ssl_policy blocks in Terraform and sslPolicy objects in ARM
// templates, and Front Door Standard/Premium custom domains in Terraform.
//
// It finds and explains; it never edits. Microsoft documents no
// post-quantum policy or setting for Application Gateway, and no way to
// express Front Door's key exchange policy in these files (see facts.go), so
// there is no name this stack could write without inventing one. A load
// balancer cannot run in a container either: the only measurement is against
// a staging endpoint the customer nominates.
package azure

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/tfhcl"
)

// StackName is the registered name.
const StackName = "azure-lb"

// Stack is the Azure load balancer implementation.
type Stack struct{}

func init() {
	stack.Register(Stack{})
	finding.RegisterStackClassifier(StackName, Classify)
}

// Name implements stack.Stack.
func (Stack) Name() string { return StackName }

type site struct {
	ep         finding.Endpoint
	rel        string
	unresolved string
	expr       string
}

// policyFacts is an ssl_policy as written.
type policyFacts struct {
	typ, name, minVersion string
	file                  string // where the deciding value is written
	line                  int
}

func newEndpoint(rel, discriminator, name, format, product string, line int) finding.Endpoint {
	return finding.Endpoint{
		ID: finding.MakeID(StackName, rel, discriminator), Layer: "tls", Stack: StackName, Direction: finding.Inbound,
		Name: name, File: rel, Line: line, Attrs: map[string]string{"format": format, "product": product},
	}
}

// apply records a policy on an endpoint: its name, and whether TLS 1.3 can
// be negotiated according to Microsoft's table (facts.go).
func (s *site) apply(p policyFacts) {
	ep := &s.ep
	ep.File, ep.Line = p.file, p.line
	tls13 := "unknown"
	switch {
	case p.typ == typeCustomV2:
		tls13 = "yes"
	case p.typ == typeCustom:
		tls13 = "no"
	case p.name != "":
		if has, known := predefinedTLS13[p.name]; known {
			tls13 = map[bool]string{true: "yes", false: "no"}[has]
		}
	}
	switch {
	case p.name != "":
		ep.Managed = p.name
	case p.typ != "" && p.minVersion != "":
		ep.Managed = p.typ + ", minimum " + p.minVersion
	case p.typ != "":
		ep.Managed = p.typ
	default:
		ep.Managed = "protocol list"
	}
	ep.Attrs["policy_type"], ep.Attrs["tls13"] = p.typ, tls13
	if p.name != "" {
		ep.Attrs["policy_name"] = p.name
	}
	ep.MinTLS = strings.ReplaceAll(strings.TrimPrefix(p.minVersion, "TLSv"), "_", ".")
}

// readPolicy traces the attributes of a written-out ssl_policy block.
func readPolicy(m *tfhcl.Module, f *tfhcl.File, b *tfhcl.Block) (p policyFacts, unresolved, expr string) {
	p.file, p.line = f.Rel, b.Line
	for _, name := range []string{"policy_type", "policy_name", "min_protocol_version"} {
		a := b.Attr(name)
		if a == nil {
			continue
		}
		l, why := m.Resolve(f, a)
		if why != "" {
			return p, why, f.Expr(a)
		}
		switch name {
		case "policy_type":
			p.typ = l.Value
		case "policy_name":
			p.name = l.Value
			if l.Value != "" {
				p.file, p.line = l.File, l.Line
			}
		case "min_protocol_version":
			p.minVersion = l.Value
		}
	}
	return p, "", ""
}

// hasTLS reports whether a gateway shows any sign of terminating TLS: a
// certificate, or a listener whose protocol is or can be Https.
func hasTLS(f *tfhcl.File, b *tfhcl.Block) bool {
	for _, typ := range []string{"ssl_certificate", "ssl_profile"} {
		if st, dyn := b.Children(typ); len(st)+len(dyn) > 0 {
			return true
		}
	}
	st, dyn := b.Children("http_listener")
	for _, l := range append(st, dyn...) {
		if a := l.Attr("protocol"); a != nil && strings.Contains(strings.ToLower(f.Expr(a)), `"https"`) {
			return true
		}
		if l.Attr("ssl_certificate_name") != nil || l.Attr("ssl_certificate_id") != nil {
			return true
		}
	}
	return false
}

func scanTerraform(r *repo.Repo) []*site {
	var sites []*site
	for _, m := range tfhcl.Load(r) {
		for _, f := range m.Files {
			for _, b := range f.Blocks {
				if b.Type != "resource" || len(b.Labels) != 2 {
					continue
				}
				name := b.Labels[0] + "." + b.Labels[1]
				switch b.Labels[0] {
				case "azurerm_cdn_frontdoor_custom_domain":
					s := &site{rel: f.Rel, ep: newEndpoint(f.Rel, "tf/"+name, name, "terraform", "front-door", b.Line)}
					// Hybrid groups need TLS 1.3, which Front Door offers on every domain. [afd]
					s.ep.Attrs["policy"], s.ep.Attrs["tls13"] = "default", "yes"
					sites = append(sites, s)
				case "azurerm_application_gateway":
					sites = append(sites, scanGateway(m, f, b, name)...)
				}
			}
		}
	}
	return sites
}

func scanGateway(m *tfhcl.Module, f *tfhcl.File, b *tfhcl.Block, name string) []*site {
	var sites []*site
	static, dynamic := b.Children("ssl_policy")
	gw := &site{rel: f.Rel, ep: newEndpoint(f.Rel, "tf/"+name, name, "terraform", "application-gateway", b.Line)}
	switch {
	case len(static) > 0:
		p, why, expr := readPolicy(m, f, static[0])
		if why != "" {
			gw.ep.Line, gw.unresolved, gw.expr = static[0].Line, why, expr
		} else {
			gw.apply(p)
		}
		sites = append(sites, gw)
	case len(dynamic) > 0:
		// Terraform generates the block; its values are expressions over
		// whatever the dynamic block iterates.
		var dyn *tfhcl.Block
		for _, c := range b.Blocks {
			if c.Type == "dynamic" && len(c.Labels) == 1 && c.Labels[0] == "ssl_policy" {
				dyn = c
			}
		}
		gw.ep.Line = dyn.Line
		gw.expr = `dynamic "ssl_policy"`
		if a := dyn.Attr("for_each"); a != nil {
			gw.expr = f.Expr(a)
		}
		gw.unresolved = fmt.Sprintf("the ssl_policy of %s is generated by a dynamic block (%s line %d) from `%s`, which Pledge does not evaluate", name, f.Rel, dyn.Line, gw.expr)
		sites = append(sites, gw)
	case hasTLS(f, b):
		gw.ep.Attrs["policy"] = "default"
		sites = append(sites, gw)
	}
	// A listener-specific policy overrides the gateway's.
	profiles, _ := b.Children("ssl_profile")
	for i, prof := range profiles {
		pols, _ := prof.Children("ssl_policy")
		if len(pols) == 0 {
			continue
		}
		label := fmt.Sprint(i)
		if a := prof.Attr("name"); a != nil {
			if v, ok := tfhcl.Literal(f.Expr(a)); ok {
				label = v
			}
		}
		s := &site{rel: f.Rel, ep: newEndpoint(f.Rel, "tf/"+name+"/ssl_profile/"+label, name+" ssl_profile "+label, "terraform", "application-gateway", pols[0].Line)}
		if p, why, expr := readPolicy(m, f, pols[0]); why != "" {
			s.unresolved, s.expr = why, expr
		} else {
			s.apply(p)
		}
		sites = append(sites, s)
	}
	return sites
}

// ---- ARM templates ----

const armGateway = "Microsoft.Network/applicationGateways"

var armParamRE = regexp.MustCompile(`^\[\s*parameters\('([^']+)'\)\s*\]$`)

func mapGet(m *yaml.Node, key string) (k, v *yaml.Node) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}

func mapPath(n *yaml.Node, keys ...string) *yaml.Node {
	for _, k := range keys {
		if _, n = mapGet(n, k); n == nil {
			return nil
		}
	}
	return n
}

func text(n *yaml.Node) string {
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	return n.Value
}

// armValue returns a property's literal value and the line it is written
// on, following [parameters('x')] to the parameter's defaultValue.
func armValue(root, n *yaml.Node) (value string, line int, unresolved string) {
	v := text(n)
	if n == nil || !strings.HasPrefix(v, "[") {
		if n != nil {
			line = n.Line
		}
		return v, line, ""
	}
	if m := armParamRE.FindStringSubmatch(v); m != nil {
		def := mapPath(root, "parameters", m[1], "defaultValue")
		if def == nil {
			return "", n.Line, fmt.Sprintf("parameter `%s` has no defaultValue, so the value is supplied when the template is deployed", m[1])
		}
		if d := text(def); d != "" && !strings.HasPrefix(d, "[") {
			return d, def.Line, ""
		}
	}
	return "", n.Line, fmt.Sprintf("`%s` on line %d is a template expression Pledge does not evaluate", v, n.Line)
}

func scanARM(rel string, data []byte) []*site {
	if !strings.Contains(string(data), armGateway) {
		return nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	var sites []*site
	seen := map[string]int{}
	var walk func(resources *yaml.Node)
	walk = func(resources *yaml.Node) {
		if resources == nil || resources.Kind != yaml.SequenceNode {
			return
		}
		for _, res := range resources.Content {
			walk(mapPath(res, "resources"))
			typeKey, typ := mapGet(res, "type")
			if text(typ) != armGateway {
				continue
			}
			props := mapPath(res, "properties")
			pol := mapPath(props, "sslPolicy")
			tls := pol != nil
			if certs := mapPath(props, "sslCertificates"); certs != nil && len(certs.Content) > 0 {
				tls = true
			}
			if ls := mapPath(props, "httpListeners"); ls != nil {
				for _, l := range ls.Content {
					tls = tls || strings.Contains(strings.ToLower(text(mapPath(l, "properties", "protocol"))), "https")
				}
			}
			if !tls {
				continue
			}
			name := text(mapPath(res, "name"))
			key := "arm/" + name
			if seen[key]++; seen[key] > 1 {
				key += fmt.Sprintf("#%d", seen[key])
			}
			s := &site{rel: rel, ep: newEndpoint(rel, key, armGateway+" "+name, "arm", "application-gateway", typeKey.Line)}
			s.ep.Attrs["api_version"] = text(mapPath(res, "apiVersion"))
			if pol == nil {
				s.ep.Attrs["policy"] = "default"
				sites = append(sites, s)
				continue
			}
			p := policyFacts{file: rel, line: pol.Line}
			for _, field := range []string{"policyType", "policyName", "minProtocolVersion"} {
				_, n := mapGet(pol, field)
				if n == nil {
					continue
				}
				v, line, why := armValue(root, n)
				if why != "" {
					s.ep.Line, s.unresolved, s.expr = n.Line, why, text(n)
					break
				}
				switch field {
				case "policyType":
					p.typ = v
				case "policyName":
					p.name, p.line = v, line
				case "minProtocolVersion":
					p.minVersion = v
				}
			}
			if s.unresolved == "" {
				s.apply(p)
			}
			sites = append(sites, s)
		}
	}
	walk(mapPath(root, "resources"))
	return sites
}

// defaultTLS13 says whether the default policy has TLS 1.3. [appgw]: "For API
// versions 2023-02-01 or higher" the default is AppGwSslPolicy20220101; older
// versions use AppGwSslPolicy20150501. API versions are dates, so they
// compare as text.
func defaultTLS13(apiVersion string) string {
	switch {
	case len(apiVersion) < 10:
		return "unknown"
	case apiVersion[:10] >= "2023-02-01":
		return "yes"
	}
	return "no"
}

func (s *site) finish() {
	ep := &s.ep
	switch {
	case s.unresolved != "":
		ep.Templated, ep.GroupsRaw, ep.TLS13 = true, s.expr, true
		ep.Attrs["unresolved"], ep.Attrs["tls13"] = s.unresolved, "unknown"
		return
	case ep.Attrs["policy"] == "default" && ep.Attrs["product"] == "application-gateway":
		ep.Attrs["tls13"] = defaultTLS13(ep.Attrs["api_version"])
		ep.GroupsRaw = "default TLS policy"
	case ep.Attrs["policy"] == "default":
		ep.GroupsRaw = "default key exchange policy"
	default:
		ep.GroupsRaw = "managed policy " + ep.Managed
	}
	// Unknown is not "disabled": only a documented "no" clears the flag.
	ep.TLS13 = ep.Attrs["tls13"] != "no"
}

func scan(r *repo.Repo) []*site {
	sites := scanTerraform(r)
	for _, rel := range r.Files() {
		switch {
		case strings.HasSuffix(rel, ".json"):
			if data, err := r.Read(rel); err == nil {
				sites = append(sites, scanARM(rel, data)...)
			}
		case strings.HasSuffix(rel, ".bicep"):
			if data, err := r.Read(rel); err == nil {
				sites = append(sites, scanBicep(rel, data)...)
			}
		}
	}
	for _, s := range sites {
		s.finish()
	}
	sort.SliceStable(sites, func(i, j int) bool {
		a, b := sites[i].ep, sites[j].ep
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Name < b.Name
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
	return nil, fmt.Errorf("azure-lb: endpoint %s no longer exists in the working copy", id)
}
