// Package gcp finds the TLS policy of Google Cloud load balancers: SSL
// policies and the target proxies that use them in Terraform, SSL policies
// created with gcloud in scripts, and Config Connector manifests.
//
// Google Cloud has no named post-quantum policy. One setting on the SSL
// policy decides whether X25519MLKEM768 is negotiated (see facts.go), and
// its default changed in October 2026. Detection records what the files
// say; nothing here has been tested against Google Cloud, and a load
// balancer cannot run in a container, so verification happens against a
// staging endpoint the customer nominates.
package gcp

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
const StackName = "gcp-lb"

// Stack is the Google Cloud load balancer implementation.
type Stack struct{}

func init() {
	stack.Register(Stack{})
	finding.RegisterStackClassifier(StackName, Classify)
}

// Name implements stack.Stack.
func (Stack) Name() string { return StackName }

// site is one endpoint with what the recipe needs to edit it.
type site struct {
	ep  finding.Endpoint
	rel string // file that declares the policy or proxy

	// Where the post-quantum setting is written, when it is.
	lit *tfhcl.Lit
	// Terraform policy resource, for adding the setting.
	tf     *tfhcl.Block
	tfData []byte
	// gcloud command, for adding the flag.
	sh *shCommand

	unresolved string // why the setting or the policy could not be traced
	expr       string
}

var (
	policyTypes = map[string]bool{"google_compute_ssl_policy": true, "google_compute_region_ssl_policy": true}
	proxyTypes  = map[string]bool{
		"google_compute_target_https_proxy":        true,
		"google_compute_region_target_https_proxy": true,
		"google_compute_target_ssl_proxy":          true,
	}
	// A reference from a proxy to a policy in the same module.
	policyRefRE = regexp.MustCompile(`^(google_compute_(?:region_)?ssl_policy)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[[^\]]*\])?\.(?:id|self_link|name)$`)
)

// minTLS turns TLS_1_2 (Terraform, Config Connector) or 1.2 (gcloud) into "1.2".
func minTLS(v string) string {
	v = strings.ReplaceAll(strings.TrimPrefix(v, "TLS_"), "_", ".")
	switch v {
	case "1.0", "1.1", "1.2", "1.3":
		return v
	}
	return ""
}

func newEndpoint(rel, discriminator, name, format string, line int) finding.Endpoint {
	return finding.Endpoint{
		ID: finding.MakeID(StackName, rel, discriminator), Layer: "tls", Stack: StackName, Direction: finding.Inbound,
		// Every Google front end offers TLS 1.3; min_tls_version only sets the floor.
		TLS13: true, Name: name, File: rel, Line: line, Attrs: map[string]string{"format": format},
	}
}

func scanTerraform(r *repo.Repo) []*site {
	var sites []*site
	for _, m := range tfhcl.Load(r) {
		policies := map[string]*site{}
		for _, f := range m.Files {
			for _, b := range f.Blocks {
				if b.Type != "resource" || len(b.Labels) != 2 || !policyTypes[b.Labels[0]] {
					continue
				}
				name := b.Labels[0] + "." + b.Labels[1]
				s := &site{rel: f.Rel, tf: b, tfData: f.Data, ep: newEndpoint(f.Rel, "tf/"+name, name, "terraform", b.Line)}
				for attr, key := range map[string]string{"profile": "profile", "min_tls_version": "min_tls"} {
					if a := b.Attr(attr); a != nil {
						if l, why := m.Resolve(f, a); why == "" && !l.Bare {
							s.ep.Attrs[key] = l.Value
						}
					}
				}
				s.ep.MinTLS = minTLS(s.ep.Attrs["min_tls"])
				delete(s.ep.Attrs, "min_tls")
				if a := b.Attr(PQField); a != nil {
					s.ep.Line = a.Line
					l, why := m.Resolve(f, a)
					switch {
					case why != "":
						s.unresolved, s.expr = why, f.Expr(a)
					case l.Bare:
						// null: the provider leaves the setting out.
					default:
						s.lit = &l
						s.ep.Attrs["pq"] = l.Value
						s.ep.File, s.ep.Line = l.File, l.Line
						if l.Via != "" {
							s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "policy", File: f.Rel, Line: a.Line,
								Text: PQField + " = " + f.Expr(a)})
						}
						s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "policy", File: l.File, Line: l.Line, Text: l.Value, Via: l.Via})
					}
				}
				policies[name] = s
				sites = append(sites, s)
			}
		}
		for _, f := range m.Files {
			for _, b := range f.Blocks {
				if b.Type != "resource" || len(b.Labels) != 2 || !proxyTypes[b.Labels[0]] {
					continue
				}
				name := b.Labels[0] + "." + b.Labels[1]
				a := b.Attr("ssl_policy")
				if a != nil && f.Expr(a) != "null" {
					expr := f.Expr(a)
					if ref := policyRefRE.FindStringSubmatch(expr); ref != nil {
						if p := policies[ref[1]+"."+ref[2]]; p != nil {
							// The proxy is governed by a policy that is already an endpoint.
							p.ep.Attrs["used_by"] = strings.TrimPrefix(p.ep.Attrs["used_by"]+","+name, ",")
							p.ep.Sources = append(p.ep.Sources, finding.Source{Role: "policy", File: f.Rel, Line: a.Line, Text: "ssl_policy = " + expr})
							continue
						}
					}
					s := &site{rel: f.Rel, ep: newEndpoint(f.Rel, "tf/"+name, name, "terraform", a.Line), expr: expr}
					s.unresolved = fmt.Sprintf("the SSL policy of %s is `%s` (%s line %d), which is not an SSL policy declared in the module at %s", name, expr, f.Rel, a.Line, m.Dir)
					sites = append(sites, s)
					continue
				}
				s := &site{rel: f.Rel, ep: newEndpoint(f.Rel, "tf/"+name, name, "terraform", b.Line)}
				s.ep.Attrs["policy"] = "none"
				sites = append(sites, s)
			}
		}
	}
	return sites
}

// Config Connector: a ComputeSSLPolicy manifest. Its schema has no
// post-quantum field (facts.go, [kcc]), so the documented default applies.
func scanConfigConnector(rel string, data []byte) []*site {
	if !strings.Contains(string(data), "ComputeSSLPolicy") {
		return nil
	}
	var sites []*site
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break // end of the stream, or a template that is not YAML
		}
		if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
			continue
		}
		get := func(m *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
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
		text := func(n *yaml.Node) string {
			if n == nil || n.Kind != yaml.ScalarNode {
				return ""
			}
			return n.Value
		}
		root := doc.Content[0]
		_, api := get(root, "apiVersion")
		kindKey, kind := get(root, "kind")
		if text(kind) != "ComputeSSLPolicy" || !strings.HasPrefix(text(api), "compute.cnrm.cloud.google.com/") {
			continue
		}
		_, meta := get(root, "metadata")
		_, nameNode := get(meta, "name")
		name := text(nameNode)
		if name == "" {
			continue
		}
		_, spec := get(root, "spec")
		_, profile := get(spec, "profile")
		_, min := get(spec, "minTlsVersion")
		s := &site{rel: rel, ep: newEndpoint(rel, "kcc/"+name, "ComputeSSLPolicy "+name, "config-connector", kindKey.Line)}
		if p := text(profile); p != "" {
			s.ep.Attrs["profile"] = p
		}
		s.ep.MinTLS = minTLS(text(min))
		sites = append(sites, s)
	}
	return sites
}

// finish fills the fields derived from what was traced.
func (s *site) finish() {
	ep := &s.ep
	switch {
	case s.unresolved != "":
		// Traced no further: the engine reports this as a blocker.
		ep.Templated, ep.GroupsRaw = true, s.expr
		ep.Attrs["unresolved"] = s.unresolved
	case ep.Attrs["pq"] == Deferred:
		ep.PQDisabled = PQField + " = " + Deferred
		if ep.Attrs["format"] == "gcloud" {
			ep.PQDisabled = PQFlag + "=" + Deferred
		}
		ep.GroupsRaw = "SSL policy with post-quantum key exchange " + Deferred
	case ep.Attrs["policy"] == "none":
		ep.GroupsRaw = "no SSL policy"
	case ep.Attrs["pq"] == "":
		ep.GroupsRaw = "SSL policy with no post-quantum setting"
	default:
		ep.GroupsRaw = "SSL policy with post-quantum key exchange " + ep.Attrs["pq"]
	}
}

func scan(r *repo.Repo) []*site {
	sites := scanTerraform(r)
	for _, rel := range r.Files() {
		var found []*site
		switch {
		case strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".bash"):
			if data, err := r.Read(rel); err == nil {
				found = scanScript(rel, data)
			}
		case strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml"):
			if data, err := r.Read(rel); err == nil {
				found = scanConfigConnector(rel, data)
			}
		}
		sites = append(sites, found...)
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
	return nil, fmt.Errorf("gcp-lb: endpoint %s no longer exists in the working copy", id)
}
