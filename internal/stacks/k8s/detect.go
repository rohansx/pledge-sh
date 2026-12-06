// Package k8s finds TLS key exchange settings in Kubernetes manifests and
// Helm values: the ingress-nginx controller ConfigMap (ssl-ecdh-curve,
// ssl-protocols), the same keys under a chart's controller.config, Envoy
// Gateway policies that carry TLS settings, the age of the ingress-nginx
// controller image, and Ingresses whose backend ingress-nginx dials over
// TLS (backend.go).
package k8s

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/envoy"
)

// Stack is the Kubernetes ingress implementation.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "k8s-ingress" }

// Endpoint kinds, stored in Attrs["kind"].
const (
	KindConfigMap  = "ingress-nginx-configmap"
	KindHelmValues = "helm-values"
	KindImage      = "ingress-nginx-controller-image"
	KindClientTLS  = "envoy-gateway-client-traffic-policy"
	KindBackendTLS = "envoy-gateway-backend-tls"
)

// Retired is the note every ingress-nginx finding carries.
const Retired = "Community ingress-nginx (kubernetes/ingress-nginx) is retired upstream: it gets no new releases, so its nginx and OpenSSL will not gain features or fixes. Plan a move to a maintained controller."

// controllerConfigMaps are the names the ingress-nginx manifests and chart
// give the controller's ConfigMap. A ConfigMap with one of these names is an
// endpoint even when it sets neither TLS key.
var controllerConfigMaps = map[string]bool{
	"ingress-nginx-controller": true, "nginx-ingress-controller": true, "nginx-configuration": true, "nginx-load-balancer-conf": true,
}

var controllerImageRE = regexp.MustCompile(`(?:ingress-nginx/controller(?:-chroot)?|nginx-ingress-controller):v?(\d+\.\d+\.\d+)`)

// controllerLibrary returns the OpenSSL version a controller release ships,
// when Pledge knows it.
//
// 0.x: every registry.k8s.io image from v0.34.1 to v0.49.3 sampled
// (v0.34.1, 0.35.0, 0.40.2, 0.41.2, 0.43.0, 0.44.0, 0.45.0, 0.46.0, 0.47.0,
// 0.48.1, 0.49.3) runs OpenSSL 1.1.1g to 1.1.1l on Alpine 3.11 to 3.14,
// measured 6 December 2026. Older 0.x images are published only on quay.io,
// which this environment cannot reach; they predate OpenSSL 3 by years, so
// they are recorded as 1.1.1 too, with a note (oldControllerNote) that they
// were not measured. 1.x releases come from controllerBuilds, measured on the
// published images; a release not in that table is left empty.
func controllerLibrary(version, image string) string {
	if strings.HasPrefix(version, "0.") {
		return "1.1.1"
	}
	if b, ok := controllerBuilds[version]; ok && upstreamImage(image) {
		return b.openssl
	}
	return ""
}

// oldControllerNote says how a 0.x release's OpenSSL is known.
func oldControllerNote(version string) string {
	if !versionLess(version, "0.34.1") {
		return "OpenSSL 1.1.1 (v0.34.1 to v0.49.3 measured: 1.1.1g to 1.1.1l)"
	}
	return "OpenSSL 1.1.1 or older (releases before v0.34.1 were not measured; they are only on quay.io)"
}

// upstreamImage reports whether an image reference names the controller
// image the project publishes, the one controllerBuilds was measured on.
// Rebuilds under another registry (mcr.microsoft.com's, for one) carry the
// same tag but their own base image and OpenSSL.
func upstreamImage(image string) bool {
	for _, p := range []string{"registry.k8s.io/ingress-nginx/controller", "k8s.gcr.io/ingress-nginx/controller"} {
		if strings.HasPrefix(image, p+":") || strings.HasPrefix(image, p+"-chroot:") || strings.HasPrefix(image, p+"@") {
			return true
		}
	}
	return false
}

type imageRef struct {
	file    string
	line    int
	image   string
	version string
}

// site is an endpoint with handles into the parsed file.
type site struct {
	ep   finding.Endpoint
	rel  string
	doc  *ydoc
	kind string

	cfg *yaml.Node // the mapping that holds the settings
	// ingress-nginx
	curve, proto *yaml.Node
	// Envoy Gateway
	curves, minV, maxV *yaml.Node

	image *imageRef

	// ingress-nginx backend TLS (backend.go)
	nb *nginxBackend

	// Gateway API BackendTLSPolicy (policy.go)
	policy      *policyRef
	proxy       *proxyRef
	policyState string

	// Envoy Gateway release named in the repository (gateway_version.go)
	eg *egRef
}

func isYAML(rel string) bool {
	return strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml")
}

func hasKey(m *yaml.Node, key string) bool {
	k, _ := mapGet(m, key)
	return k != nil
}

// rawValue returns the text after "key:" on the key's line, for values that
// are template expressions rather than YAML scalars.
func rawValue(d *ydoc, key *yaml.Node) string {
	o := d.off(key)
	end := strings.IndexByte(string(d.data[o:]), '\n')
	line := string(d.data[o:])
	if end >= 0 {
		line = line[:end]
	}
	if i := strings.Index(line, ":"); i >= 0 {
		return strings.TrimSpace(line[i+1:])
	}
	return ""
}

func tlsVersion(v string) string {
	switch strings.TrimSpace(v) {
	case "1.0":
		return "TLSv1"
	case "1.1", "1.2", "1.3":
		return "TLSv" + strings.TrimSpace(v)
	}
	return ""
}

// nginxSite reads ssl-ecdh-curve and ssl-protocols from a mapping.
func nginxSite(doc *ydoc, rel, kind, disc, name string, cfg *yaml.Node, line int) *site {
	s := &site{rel: rel, doc: doc, kind: kind, cfg: cfg}
	ep := finding.Endpoint{ID: finding.MakeID("k8s-ingress", rel, disc), Layer: "tls", Stack: "k8s-ingress", Direction: finding.Inbound,
		File: rel, Line: line, Name: name, GroupsRaw: "library default", TLS13: true, MinTLS: "TLSv1.2", TLSLibrary: "OpenSSL",
		Attrs: map[string]string{"kind": kind, "upstream_status": Retired}}
	if k, v := mapGet(cfg, "ssl-protocols"); k != nil {
		ep.Line = k.Line
		ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: k.Line, Text: "ssl-protocols: " + rawValue(doc, k)})
		if v = deref(v); v.Kind == yaml.ScalarNode && !strings.Contains(v.Value, "{{") {
			s.proto = v
			versions := strings.Fields(v.Value)
			ep.TLS13 = false
			for _, p := range versions {
				ep.TLS13 = ep.TLS13 || p == "TLSv1.3"
			}
			sort.Strings(versions)
			if len(versions) > 0 {
				ep.MinTLS = versions[0]
			}
		}
	}
	if k, v := mapGet(cfg, "ssl-ecdh-curve"); k != nil {
		ep.Line = k.Line
		raw := rawValue(doc, k)
		ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: rel, Line: k.Line, Text: "ssl-ecdh-curve: " + raw})
		switch v = deref(v); {
		case v.Kind != yaml.ScalarNode || strings.Contains(v.Value, "{{"):
			ep.Templated, ep.GroupsSet, ep.GroupsRaw = true, true, raw
		case v.Value != "auto" && v.Value != "":
			s.curve = v
			ep.GroupsSet, ep.GroupsRaw = true, v.Value
			ep.Groups, ep.Tiers = stack.ParseOpenSSLGroups(v.Value)
		default:
			s.curve = v
		}
	}
	s.ep = ep
	return s
}

// gatewaySite reads an Envoy Gateway TLSSettings mapping.
func gatewaySite(doc *ydoc, rel, kind, disc, name string, dir finding.Direction, tls *yaml.Node, line int) *site {
	s := &site{rel: rel, doc: doc, kind: kind, cfg: tls}
	ep := finding.Endpoint{ID: finding.MakeID("k8s-ingress", rel, disc), Layer: "tls", Stack: "k8s-ingress", Direction: dir,
		File: rel, Line: line, Name: name, GroupsRaw: "library default", TLS13: true, TLSLibrary: "BoringSSL",
		Attrs: map[string]string{"kind": kind}}
	if k, v := mapGet(tls, "minVersion"); k != nil {
		s.minV = deref(v)
		ep.MinTLS = tlsVersion(scalarText(v))
		ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: k.Line, Text: "minVersion: " + scalarText(v)})
	}
	if k, v := mapGet(tls, "maxVersion"); k != nil {
		s.maxV = deref(v)
		if mv := strings.TrimSpace(scalarText(v)); mv != "1.3" && mv != "" && mv != "Auto" {
			ep.TLS13 = false
		}
		ep.Sources = append(ep.Sources, finding.Source{Role: "tls_versions", File: rel, Line: k.Line, Text: "maxVersion: " + scalarText(v)})
	}
	if k, v := mapGet(tls, "ecdhCurves"); k != nil {
		v = deref(v)
		var raw []string
		for _, c := range v.Content {
			if x := scalarText(c); x != "" {
				raw = append(raw, x)
			}
		}
		if v.Kind == yaml.SequenceNode && len(raw) > 0 {
			s.curves = v
			ep.Line = k.Line
			ep.GroupsSet, ep.GroupsRaw = true, strings.Join(raw, ", ")
			for _, g := range raw {
				ep.Groups = append(ep.Groups, stack.CanonicalGroup(g))
			}
			ep.Tiers = envoy.Tiers(ep.Groups)
			ep.Sources = append(ep.Sources, finding.Source{Role: "groups", File: rel, Line: k.Line, Text: "ecdhCurves: " + ep.GroupsRaw})
		}
	}
	s.ep = ep
	return s
}

func scanFile(rel string, data []byte) (sites []*site, images []imageRef) {
	text := string(data)
	if !strings.Contains(text, "ssl-") && !strings.Contains(text, "gateway.envoyproxy.io") && !strings.Contains(text, "ingress") {
		return nil, nil
	}
	doc, err := parseYAML(data)
	if err != nil {
		return nil, nil
	}
	claimed := map[*yaml.Node]bool{} // mappings already reported as an endpoint
	values := 0
	var object func(obj *yaml.Node)
	object = func(obj *yaml.Node) {
		kind, api := scalarText(mapPath(obj, "kind")), scalarText(mapPath(obj, "apiVersion"))
		name, ns := scalarText(mapPath(obj, "metadata", "name")), scalarText(mapPath(obj, "metadata", "namespace"))
		id := ns + "/" + name
		switch {
		case kind == "List":
			if items := mapPath(obj, "items"); items != nil {
				for _, it := range items.Content {
					object(deref(it))
				}
			}
		case kind == "ConfigMap" && api == "v1":
			dk, cfg := mapGet(obj, "data")
			cfg = deref(cfg)
			if cfg == nil || cfg.Kind != yaml.MappingNode {
				return
			}
			if hasKey(cfg, "ssl-ecdh-curve") || hasKey(cfg, "ssl-protocols") || controllerConfigMaps[name] {
				claimed[cfg] = true
				sites = append(sites, nginxSite(doc, rel, KindConfigMap, "configmap/"+id, name, cfg, dk.Line))
			}
		case strings.HasPrefix(api, "gateway.envoyproxy.io/"):
			for _, c := range []struct {
				kind, key, epKind string
				dir               finding.Direction
			}{
				{"ClientTrafficPolicy", "tls", KindClientTLS, finding.Inbound},
				{"EnvoyProxy", "backendTLS", KindBackendTLS, finding.Outbound},
				{"Backend", "tls", KindBackendTLS, finding.Outbound},
			} {
				if kind != c.kind {
					continue
				}
				k, tls := mapGet(mapPath(obj, "spec"), c.key)
				if tls = deref(tls); tls != nil && tls.Kind == yaml.MappingNode {
					sites = append(sites, gatewaySite(doc, rel, c.epKind, strings.ToLower(kind)+"/"+id, name, c.dir, tls, k.Line))
				}
			}
		}
	}
	for _, root := range doc.roots() {
		if root.Kind != yaml.MappingNode {
			continue
		}
		isObject := hasKey(root, "kind") && hasKey(root, "apiVersion")
		if isObject {
			object(root)
		}
		walk(root, func(n *yaml.Node, _ []*yaml.Node) {
			if n.Kind != yaml.MappingNode {
				return
			}
			// Container images of the ingress-nginx controller.
			if _, img := mapGet(n, "image"); img != nil && img.Kind == yaml.ScalarNode {
				if m := controllerImageRE.FindStringSubmatch(img.Value); m != nil {
					images = append(images, imageRef{rel, img.Line, img.Value, m[1]})
				}
			}
			// Helm values: controller.config, at any depth (umbrella charts,
			// HelmRelease.spec.values).
			ck, cfg := mapGet(mapPath(n, "controller"), "config")
			if cfg = deref(cfg); cfg != nil && cfg.Kind == yaml.MappingNode && (hasKey(cfg, "ssl-ecdh-curve") || hasKey(cfg, "ssl-protocols")) {
				s := nginxSite(doc, rel, KindHelmValues, fmt.Sprintf("values/%d", values), "controller.config", cfg, ck.Line)
				values++
				if tag := scalarText(mapPath(n, "controller", "image", "tag")); tag != "" {
					if m := regexp.MustCompile(`^v?(\d+\.\d+\.\d+)`).FindStringSubmatch(tag); m != nil {
						_, tv := mapGet(mapPath(n, "controller", "image"), "tag")
						s.image = &imageRef{rel, tv.Line, "controller.image.tag " + tag, m[1]}
					}
				}
				claimed[cfg] = true
				sites = append(sites, s)
			}
			// The same keys anywhere else in a values file: charts pass them
			// to the controller's ConfigMap from other places, such as
			// controller.config.entries (the F5 NGINX Ingress Controller
			// chart) or directly under a key of the chart's own. The key
			// ssl-ecdh-curve exists only in these controllers' ConfigMaps.
			if !claimed[n] && hasKey(n, "ssl-ecdh-curve") {
				claimed[n] = true
				k, _ := mapGet(n, "ssl-ecdh-curve")
				sites = append(sites, nginxSite(doc, rel, KindHelmValues, fmt.Sprintf("values/%d", values), "ingress controller settings", n, k.Line))
				values++
			}
		})
	}
	return sites, images
}

func scan(r *repo.Repo) []*site {
	var sites []*site
	var images []imageRef
	var backends []*site
	var snippets []*snippetRef
	var versions []versionRef
	var pols []policyRef
	var proxies []proxyRef
	var refs []string
	var egRefs []egRef
	var graph gwGraph
	eg := false
	for _, rel := range r.Files() {
		if strings.HasSuffix(rel, ".sh") {
			if data, err := r.Read(rel); err == nil {
				versions = append(versions, scanScriptVersions(rel, data)...)
			}
			continue
		}
		if !isYAML(rel) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		s, im := scanFile(rel, data)
		sites = append(sites, s...)
		images = append(images, im...)
		b, sn, v := scanBackends(rel, data)
		backends = append(backends, b...)
		snippets = append(snippets, sn...)
		versions = append(versions, v...)
		egRefs = append(egRefs, scanGatewayVersions(rel, data)...)
		scanGatewayGraph(&graph, data)
		p, px, rf, e := scanPolicies(rel, data)
		pols, proxies, refs, eg = append(pols, p...), append(proxies, px...), append(refs, rf...), eg || e
	}
	backends = chartBackends(r, backends)
	attachBackends(backends, snippets, versions)
	nginx := 0
	for _, s := range sites {
		if s.kind != KindConfigMap && s.kind != KindHelmValues {
			continue
		}
		nginx++
		if s.image == nil {
			// The controller image in the same file, else the only one in the repository.
			var same []imageRef
			for _, im := range images {
				if im.file == s.rel {
					same = append(same, im)
				}
			}
			switch {
			case len(same) > 0:
				s.image = &same[0]
			case len(images) == 1:
				s.image = &images[0]
			}
		}
		if s.image != nil {
			s.ep.StackVersion = s.image.version
			s.ep.LibraryVersion = controllerLibrary(s.image.version, s.image.image)
			s.ep.Attrs["controller_image"] = s.image.image
			s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "base_image", File: s.image.file, Line: s.image.line, Text: s.image.image})
		}
		if s.ep.LibraryVersion == "" {
			s.ep.Attrs["library_note"] = "the controller's OpenSSL version is not known from these files; ML-KEM needs OpenSSL 3.5 or newer in the controller image"
		}
	}
	if nginx == 0 {
		// No configuration to attach the image to: the image is the finding.
		for i := range images {
			im := &images[i]
			s := &site{rel: im.file, kind: KindImage, image: im}
			s.ep = finding.Endpoint{ID: finding.MakeID("k8s-ingress", im.file, fmt.Sprintf("image/%d", i)), Layer: "tls", Stack: "k8s-ingress",
				Direction: finding.Inbound, File: im.file, Line: im.line, Name: "ingress-nginx controller " + im.version,
				StackVersion: im.version, TLSLibrary: "OpenSSL", LibraryVersion: controllerLibrary(im.version, im.image),
				GroupsRaw: "library default", TLS13: true,
				Attrs:   map[string]string{"kind": KindImage, "controller_image": im.image, "upstream_status": Retired},
				Sources: []finding.Source{{Role: "base_image", File: im.file, Line: im.line, Text: im.image}}}
			sites = append(sites, s)
		}
	}
	sites = append(sites, backends...)
	sites = append(sites, policySites(pols, proxies, refs, eg, &graph)...)
	attachGateway(sites, egRefs)
	attachEnvoyImages(sites, proxies)
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].rel != sites[j].rel {
			return sites[i].rel < sites[j].rel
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
	return nil, fmt.Errorf("k8s-ingress: endpoint %s no longer exists in the working copy", id)
}
