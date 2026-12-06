package k8s

// Gateway API BackendTLSPolicy under Envoy Gateway.
//
// A BackendTLSPolicy turns on TLS from the gateway to a Service and names
// how the certificate is validated; it has no field for key exchange groups
// or TLS versions. Envoy Gateway builds the upstream TLS context from the
// policy plus EnvoyProxy spec.backendTLS (TLSSettings: minVersion,
// maxVersion, ciphers, ecdhCurves...), with TLS 1.2 to 1.3 when no version
// is written (envoyproxy/gateway v1.10.0, commit
// 02e9f89d1c1dc16b723de48fa3289dfa413a6e01, internal/gatewayapi/
// backendtlspolicy.go). An EnvoyProxy applies to the Gateways whose
// GatewayClass or Gateway references it with parametersRef.
//
// So the endpoint is the policy, its settings are the EnvoyProxy's, and the
// fix edits the EnvoyProxy. Other Gateway API implementations read the same
// policy; without a sign of Envoy Gateway in the repository nothing is
// claimed about the connection.

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/stack"
)

// KindPolicyBackend is a Gateway API BackendTLSPolicy.
const KindPolicyBackend = "gateway-backend-tls-policy"

// egControllerPrefix is the controllerName prefix of Envoy Gateway's
// GatewayClass.
const egControllerPrefix = "gateway.envoyproxy.io/"

type policyRef struct {
	rel      string
	doc      *ydoc
	name, ns string
	line     int
	services []string // the Services spec.targetRefs names
}

// gwGraph is what routes a Service to an EnvoyProxy: Gateways that name an
// EnvoyProxy in spec.infrastructure.parametersRef, and the routes whose
// backendRefs and parentRefs connect Services to Gateways. Names are
// matched without namespaces.
type gwGraph struct {
	gateways map[string]string // Gateway name -> EnvoyProxy name
	routes   []routeRef
}

type routeRef struct {
	kind, ns, name    string
	parents, backends []string
}

var routeKinds = map[string]bool{"HTTPRoute": true, "GRPCRoute": true, "TLSRoute": true, "TCPRoute": true, "UDPRoute": true}

// scanGatewayGraph adds one file's Gateways and routes to g.
func scanGatewayGraph(g *gwGraph, data []byte) {
	if !strings.Contains(string(data), "gateway.networking.k8s.io") {
		return
	}
	doc, err := parseYAML(data)
	if err != nil {
		return
	}
	for _, root := range doc.roots() {
		if root.Kind != yaml.MappingNode || !strings.HasPrefix(scalarText(mapPath(root, "apiVersion")), "gateway.networking.k8s.io/") {
			continue
		}
		kind, name, ns := scalarText(mapPath(root, "kind")), scalarText(mapPath(root, "metadata", "name")), scalarText(mapPath(root, "metadata", "namespace"))
		switch {
		case kind == "Gateway":
			if pr := mapPath(root, "spec", "infrastructure", "parametersRef"); scalarText(mapPath(pr, "kind")) == "EnvoyProxy" {
				if g.gateways == nil {
					g.gateways = map[string]string{}
				}
				g.gateways[name] = scalarText(mapPath(pr, "name"))
			}
		case routeKinds[kind]:
			r := routeRef{kind: kind, ns: ns, name: name}
			if prs := mapPath(root, "spec", "parentRefs"); prs != nil {
				for _, pr := range prs.Content {
					if k := scalarText(mapPath(deref(pr), "kind")); k == "" || k == "Gateway" {
						r.parents = append(r.parents, scalarText(mapPath(deref(pr), "name")))
					}
				}
			}
			if rules := mapPath(root, "spec", "rules"); rules != nil {
				for _, rule := range rules.Content {
					if brs := mapPath(deref(rule), "backendRefs"); brs != nil {
						for _, br := range brs.Content {
							if k := scalarText(mapPath(deref(br), "kind")); k == "" || k == "Service" {
								r.backends = append(r.backends, scalarText(mapPath(deref(br), "name")))
							}
						}
					}
				}
			}
			g.routes = append(g.routes, r)
		}
	}
}

// routedProxies follows a policy's Services through the routes to their
// Gateways and the EnvoyProxies those name. It returns the EnvoyProxy names
// and a description of the path, or nothing when a route's Gateway names no
// EnvoyProxy or no route reaches the Services.
func (g *gwGraph) routedProxies(p policyRef) (names map[string]bool, why string) {
	if g == nil || len(p.services) == 0 {
		return nil, ""
	}
	svc := map[string]bool{}
	for _, s := range p.services {
		svc[s] = true
	}
	names = map[string]bool{}
	var parts []string
	for _, r := range g.routes {
		hit := false
		for _, b := range r.backends {
			hit = hit || svc[b]
		}
		if !hit {
			continue
		}
		for _, parent := range r.parents {
			px, ok := g.gateways[parent]
			if !ok {
				return nil, "" // a Gateway whose EnvoyProxy is not known: not followed
			}
			names[px] = true
			parts = append(parts, fmt.Sprintf("%s %s/%s through Gateway %s (EnvoyProxy %s)", r.kind, r.ns, r.name, parent, px))
		}
	}
	if len(names) == 0 {
		return nil, ""
	}
	return names, "routed by " + strings.Join(parts, "; ")
}

type proxyRef struct {
	rel      string
	doc      *ydoc
	name, ns string
	line     int
	spec     *yaml.Node // spec mapping, or nil
	tls      *yaml.Node // spec.backendTLS mapping, or nil
	tlsLine  int
	image    *egRef // the Envoy image spec.provider sets, or nil
}

// Policy states: where the connection's settings come from.
const (
	policyUnknown  = "unknown"  // nothing names Envoy Gateway
	policyDefaults = "defaults" // Envoy Gateway, no EnvoyProxy
	policySeveral  = "several"  // more than one EnvoyProxy
	policyAdd      = "add"      // one EnvoyProxy without backendTLS
	policySet      = "set"      // one EnvoyProxy with backendTLS
)

// scanPolicies finds BackendTLSPolicies and EnvoyProxies in one file, and
// whether the file shows Envoy Gateway is in use.
func scanPolicies(rel string, data []byte) (pols []policyRef, proxies []proxyRef, refs []string, eg bool) {
	text := string(data)
	if !strings.Contains(text, "BackendTLSPolicy") && !strings.Contains(text, "gateway.envoyproxy.io") {
		return nil, nil, nil, false
	}
	doc, err := parseYAML(data)
	if err != nil {
		return nil, nil, nil, false
	}
	var object func(obj *yaml.Node)
	object = func(obj *yaml.Node) {
		kind, api := scalarText(mapPath(obj, "kind")), scalarText(mapPath(obj, "apiVersion"))
		name, ns := scalarText(mapPath(obj, "metadata", "name")), scalarText(mapPath(obj, "metadata", "namespace"))
		kk, _ := mapGet(obj, "kind")
		switch {
		case kind == "List":
			if items := mapPath(obj, "items"); items != nil {
				for _, it := range items.Content {
					object(deref(it))
				}
			}
		case kind == "BackendTLSPolicy" && strings.HasPrefix(api, "gateway.networking.k8s.io/"):
			pr := policyRef{rel: rel, doc: doc, name: name, ns: ns, line: kk.Line}
			targets := []*yaml.Node{mapPath(obj, "spec", "targetRef")}
			if l := mapPath(obj, "spec", "targetRefs"); l != nil {
				targets = append(targets, l.Content...)
			}
			for _, t := range targets {
				if t = deref(t); t != nil && scalarText(mapPath(t, "kind")) == "Service" {
					pr.services = append(pr.services, scalarText(mapPath(t, "name")))
				}
			}
			pols = append(pols, pr)
		case kind == "GatewayClass" && strings.HasPrefix(api, "gateway.networking.k8s.io/"):
			if strings.HasPrefix(scalarText(mapPath(obj, "spec", "controllerName")), egControllerPrefix) {
				eg = true
				if pr := mapPath(obj, "spec", "parametersRef"); scalarText(mapPath(pr, "kind")) == "EnvoyProxy" {
					refs = append(refs, scalarText(mapPath(pr, "name")))
				}
			}
		case strings.HasPrefix(api, "gateway.envoyproxy.io/"):
			eg = true
			if kind == "EnvoyProxy" {
				p := proxyRef{rel: rel, doc: doc, name: name, ns: ns, line: kk.Line}
				if sp := mapPath(obj, "spec"); sp != nil && sp.Kind == yaml.MappingNode {
					p.spec = sp
					p.image = proxyImage(rel, sp, ns, name)
					if k, v := mapGet(sp, "backendTLS"); k != nil {
						if v = deref(v); v != nil && v.Kind == yaml.MappingNode {
							p.tls, p.tlsLine = v, k.Line
						}
					}
				}
				proxies = append(proxies, p)
			}
		}
	}
	for _, root := range doc.roots() {
		if root.Kind == yaml.MappingNode && hasKey(root, "kind") && hasKey(root, "apiVersion") {
			object(root)
		}
	}
	return pols, proxies, refs, eg
}

// proxiesFor narrows the EnvoyProxies to the ones that can apply to a
// policy: those an Envoy Gateway GatewayClass names in parametersRef, when
// any does, and then, among several, those sharing the most leading
// directories with the policy's file (one tree per cluster is common).
func proxiesFor(p policyRef, proxies []proxyRef, refs []string, g *gwGraph) ([]proxyRef, string) {
	named := map[string]bool{}
	for _, r := range refs {
		named[r] = true
	}
	routed, why := g.routedProxies(p)
	if routed != nil {
		named = routed
	}
	var cand []proxyRef
	for _, x := range proxies {
		if named[x.name] {
			cand = append(cand, x)
		}
	}
	if len(cand) == 0 {
		cand, why = proxies, ""
	}
	if len(cand) < 2 {
		return cand, why
	}
	if why != "" {
		// Each routed EnvoyProxy name once: among same-named ones (one per
		// cluster tree), the closest to the policy.
		var out []proxyRef
		for name := range routed {
			var same []proxyRef
			for _, x := range cand {
				if x.name == name {
					same = append(same, x)
				}
			}
			out = append(out, closest(p, same)...)
		}
		sort.Slice(out, func(i, j int) bool {
			return out[i].line < out[j].line || (out[i].line == out[j].line && out[i].rel < out[j].rel)
		})
		return out, why
	}
	return closest(p, cand), ""
}

// closest keeps the EnvoyProxies sharing the most leading directories with
// the policy's file.
func closest(p policyRef, cand []proxyRef) []proxyRef {
	if len(cand) < 2 {
		return cand
	}
	shared := func(a, b string) int {
		as, bs := strings.Split(a, "/"), strings.Split(b, "/")
		n := 0
		for n < len(as)-1 && n < len(bs)-1 && as[n] == bs[n] {
			n++
		}
		return n
	}
	best, out := -1, []proxyRef(nil)
	for _, x := range cand {
		switch d := shared(p.rel, x.rel); {
		case d > best:
			best, out = d, []proxyRef{x}
		case d == best:
			out = append(out, x)
		}
	}
	return out
}

// policySites makes one endpoint per BackendTLSPolicy.
func policySites(pols []policyRef, all []proxyRef, refs []string, eg bool, g *gwGraph) []*site {
	var out []*site
	for _, p := range pols {
		proxies, why := proxiesFor(p, all, refs, g)
		id := p.ns + "/" + p.name
		base := finding.Endpoint{ID: finding.MakeID("k8s-ingress", p.rel, "backendtlspolicy/"+id), Layer: "tls", Stack: "k8s-ingress",
			Direction: finding.Outbound, File: p.rel, Line: p.line, Name: p.name, GroupsRaw: "library default", TLS13: true, MinTLS: "TLSv1.2",
			TLSLibrary: "BoringSSL", Attrs: map[string]string{"kind": KindPolicyBackend, "policy": id},
			Sources: []finding.Source{{Role: "upstream", File: p.rel, Line: p.line, Text: "BackendTLSPolicy " + id}}}
		if why != "" {
			base.Attrs["route"] = why
		}
		s := &site{rel: p.rel, doc: p.doc, kind: KindPolicyBackend, policy: &p}
		switch {
		case !eg:
			s.policyState = policyUnknown
			base.Attrs["settings"] = "which Gateway controller implements this policy is not known from this repository: nothing names Envoy Gateway"
		case len(proxies) == 0:
			s.policyState = policyDefaults
			base.Attrs["settings"] = "Envoy Gateway's defaults: no EnvoyProxy in this repository sets backendTLS"
		case len(proxies) > 1:
			s.policyState = policySeveral
			var names []string
			for _, x := range proxies {
				names = append(names, x.ns+"/"+x.name+" ("+x.rel+")")
			}
			if why != "" {
				base.Attrs["settings"] = "several EnvoyProxies (" + strings.Join(names, ", ") + "): the Service is " + why
			} else {
				base.Attrs["settings"] = "several EnvoyProxies (" + strings.Join(names, ", ") + "); which one the Gateway references was not worked out"
			}
		case proxies[0].tls != nil:
			x := proxies[0]
			g := gatewaySite(x.doc, x.rel, KindPolicyBackend, "", p.name, finding.Outbound, x.tls, x.tlsLine)
			g.ep.ID, g.ep.File, g.ep.Line, g.ep.Attrs = base.ID, base.File, base.Line, base.Attrs
			g.ep.Sources = append(base.Sources, g.ep.Sources...)
			g.ep.Sources = append(g.ep.Sources, finding.Source{Role: "config", File: x.rel, Line: x.tlsLine, Text: "EnvoyProxy " + x.ns + "/" + x.name + " spec.backendTLS"})
			base.Attrs["settings"] = "EnvoyProxy " + x.ns + "/" + x.name + " spec.backendTLS (" + x.rel + ")"
			if g.ep.MinTLS == "" {
				g.ep.MinTLS = "TLSv1.2"
			}
			g.policy, g.policyState, g.proxy = &p, policySet, &x
			out = append(out, g)
			continue
		default:
			x := proxies[0]
			s.policyState, s.proxy = policyAdd, &x
			s.rel, s.doc = x.rel, x.doc
			base.Attrs["settings"] = "Envoy Gateway's defaults: EnvoyProxy " + x.ns + "/" + x.name + " (" + x.rel + ") has no backendTLS"
		}
		s.ep = base
		out = append(out, s)
	}
	return out
}

// policyRig runs the policy's connection as gatewayBackendRig does.
func (s *site) policyRig(ep finding.Endpoint) ([]*stack.Rig, error) {
	switch s.policyState {
	case policyUnknown:
		return nil, &stack.ErrNoRig{Reason: "BackendTLSPolicy is implemented by several Gateway API controllers, and nothing in this repository names Envoy Gateway (no gateway.envoyproxy.io resource, no GatewayClass with its controllerName), so which TLS stack dials the backend is not known. No handshake was run."}
	case policySeveral:
		return nil, &stack.ErrNoRig{Reason: "several EnvoyProxy resources are in this repository and which one the Gateway references was not worked out, so the settings to test are not known. No handshake was run."}
	}
	rigs, err := s.gatewayBackendRig(ep)
	if err != nil {
		return nil, err
	}
	id := s.policy.ns + "/" + s.policy.name
	switch s.policyState {
	case policySet:
		rigs[0].Notes[0] += fmt.Sprintf(" BackendTLSPolicy %s carries no TLS parameters; they come from EnvoyProxy %s/%s spec.backendTLS.", id, s.proxy.ns, s.proxy.name)
	default:
		rigs[0].Notes[0] += fmt.Sprintf(" BackendTLSPolicy %s carries no TLS parameters, and no EnvoyProxy in this repository sets backendTLS, so Envoy Gateway's defaults and Envoy's own group list were tested.", id)
	}
	return rigs, nil
}

// policyBlocked explains why a policy's connection cannot be changed here.
func policyBlocked(s *site, want []string) error {
	id := s.policy.ns + "/" + s.policy.name
	route := fmt.Sprintf("Under Envoy Gateway the groups are set in an EnvoyProxy, `spec.backendTLS.ecdhCurves: [%s]`, referenced from the GatewayClass or Gateway with parametersRef.", strings.Join(want, ", "))
	switch s.policyState {
	case policyUnknown:
		return &stack.Blocked{Reason: "BackendTLSPolicy " + id + " has no field for key exchange groups, and nothing in this repository says which Gateway controller implements it. " + route}
	case policySeveral:
		return &stack.Blocked{Reason: "BackendTLSPolicy " + id + " has no field for key exchange groups. " + route + " This repository has several EnvoyProxies (" + s.ep.Attrs["settings"] + "), and Pledge does not guess which one applies."}
	}
	return &stack.Blocked{Reason: "BackendTLSPolicy " + id + " has no field for key exchange groups. " + route + " This repository has no EnvoyProxy, and Pledge does not create a controller-wide resource and its reference on its own.",
		Tried: []string{"looked for an EnvoyProxy to add spec.backendTLS to"}}
}

// fixPolicyAdd adds spec.backendTLS to the one EnvoyProxy.
func fixPolicyAdd(s *site, ep finding.Endpoint, want []string, disableTLS12 bool, edit func(fn func(s *site) ([]byte, error)) (bool, error)) (*stack.Change, error) {
	v := ym("ecdhCurves", yl(want...))
	if disableTLS12 {
		v = v.with("minVersion", yq("1.3", '"'))
	}
	did, err := edit(func(s *site) ([]byte, error) {
		if s.policyState != policyAdd || s.proxy == nil || s.proxy.spec == nil {
			return nil, fmt.Errorf("the EnvoyProxy is no longer without backendTLS")
		}
		return s.doc.addKey(s.proxy.spec, "backendTLS", v)
	})
	if err != nil {
		return nil, err
	}
	if !did {
		return nil, &stack.NoChange{Reason: "the working copy already matches the recipe's output"}
	}
	ch := &stack.Change{Files: []string{s.rel}}
	ch.Steps = append(ch.Steps, fmt.Sprintf("Added `backendTLS` with `ecdhCurves: [%s]` to EnvoyProxy %s/%s in `%s`, for BackendTLSPolicy %s/%s.", strings.Join(want, ", "), s.proxy.ns, s.proxy.name, s.rel, s.policy.ns, s.policy.name))
	if disableTLS12 {
		ch.Steps = append(ch.Steps, "Set `minVersion: \"1.3\"` in the same `backendTLS`, because the policy disables TLS 1.2.")
	}
	return ch, nil
}

// policyNotes are said on every change made for a BackendTLSPolicy.
func policyNotes(s *site) []string {
	check := "whether the Gateway references it was not checked."
	if r := s.ep.Attrs["route"]; r != "" {
		check = "the policy's Service is " + r + "."
	}
	return []string{
		fmt.Sprintf("BackendTLSPolicy %s/%s has no field for key exchange groups, so the change is in EnvoyProxy %s/%s. It applies to the backend connections of every Gateway that references this EnvoyProxy with parametersRef (on its GatewayClass or on the Gateway), not only this policy's Service; %s", s.policy.ns, s.policy.name, s.proxy.ns, s.proxy.name, check),
		"Envoy Gateway was not started. The settings were tested as the upstream TLS context of a cluster in stock Envoy, with Envoy Gateway's defaults (TLS 1.2 to 1.3) where a version is not written.",
		stack.OutboundNote,
	}
}
