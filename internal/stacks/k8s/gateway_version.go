package k8s

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/stack"
)

// egEnvoy is the Envoy release each Envoy Gateway release deploys: the
// DefaultEnvoyProxyImage in api/v1alpha1/shared_types.go at every v1.x tag
// of envoyproxy/gateway, read 5 December 2026.
var egEnvoy = map[string]string{
	"1.0.0":  "1.29.2",
	"1.0.1":  "1.29.3",
	"1.0.2":  "1.29.5",
	"1.1.0":  "1.31.0",
	"1.1.1":  "1.31.0",
	"1.1.2":  "1.31.2",
	"1.1.3":  "1.31.3",
	"1.1.4":  "1.31.3",
	"1.2.0":  "1.32.1",
	"1.2.1":  "1.32.1",
	"1.2.2":  "1.32.1",
	"1.2.3":  "1.32.1",
	"1.2.4":  "1.32.2",
	"1.2.5":  "1.32.3",
	"1.2.6":  "1.32.3",
	"1.2.7":  "1.32.3",
	"1.2.8":  "1.32.4",
	"1.3.0":  "1.33.0",
	"1.3.1":  "1.33.0",
	"1.3.2":  "1.33.1",
	"1.3.3":  "1.33.3",
	"1.4.0":  "1.34.1",
	"1.4.1":  "1.34.1",
	"1.4.2":  "1.34.1",
	"1.4.3":  "1.34.4",
	"1.4.4":  "1.34.7",
	"1.4.5":  "1.34.10",
	"1.4.6":  "1.34.10",
	"1.5.0":  "1.35.0",
	"1.5.1":  "1.35.3",
	"1.5.2":  "1.35.3",
	"1.5.3":  "1.35.3",
	"1.5.4":  "1.35.6",
	"1.5.5":  "1.35.6",
	"1.5.6":  "1.35.7",
	"1.5.7":  "1.35.8",
	"1.5.8":  "1.35.8",
	"1.5.9":  "1.35.8",
	"1.6.0":  "1.36.2",
	"1.6.1":  "1.36.3",
	"1.6.2":  "1.36.3",
	"1.6.3":  "1.36.4",
	"1.6.4":  "1.36.4",
	"1.6.5":  "1.36.5",
	"1.6.6":  "1.36.6",
	"1.6.7":  "1.36.6",
	"1.7.0":  "1.37.0",
	"1.7.1":  "1.37.1",
	"1.7.2":  "1.37.2",
	"1.7.3":  "1.37.2",
	"1.7.4":  "1.37.3",
	"1.7.5":  "1.37.5",
	"1.8.0":  "1.38.0",
	"1.8.1":  "1.38.1",
	"1.8.2":  "1.38.3",
	"1.8.3":  "1.38.3",
	"1.8.4":  "1.38.4",
	"1.8.5":  "1.38.4",
	"1.8.6":  "1.38.8",
	"1.9.0":  "1.39.0",
	"1.9.1":  "1.39.1",
	"1.9.2":  "1.39.1",
	"1.9.3":  "1.39.5",
	"1.9.4":  "1.39.6",
	"1.10.0": "1.40.2",
}

// envoyHybridSince is the first Envoy release that accepts X25519MLKEM768 in
// ecdh_curves. Measured 5 December 2026 on all 42 Envoy releases the table
// names (envoyproxy/envoy:vX.Y.Z, envoy --mode validate): 1.29.2 to 1.32.4
// fail with "Failed to initialize ECDH curves X25519MLKEM768"; 1.33.0 to
// 1.40.2 accept it.
const envoyHybridSince = "1.33.0"

// firstHybridGateway says which Envoy Gateway releases can offer the hybrid.
const firstHybridGateway = "Envoy Gateway v1.3.0 onwards deploys Envoy 1.33 or newer, which accepts X25519MLKEM768; v1.0 to v1.2 deploy Envoy 1.29 to 1.32, which does not."

func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// egRef is an Envoy Gateway release named in a repository, or an Envoy
// image an EnvoyProxy sets.
type egRef struct {
	file, text string
	line       int
	version    string // Envoy Gateway release, without the v; "" for an image
	envoy      string // the Envoy release that runs
	proxy      string // ns/name of the EnvoyProxy that sets the image
	ranged     bool   // version is the highest release in a semver range
}

// gatewayRange resolves a semver range (1.9.x, 1.2.*, ~1.8.0, ^1.2.0,
// >=1.0.0 <1.3.0, *) to the highest Envoy Gateway release in egEnvoy that
// satisfies it, which is what Flux deploys if no later release has come
// out. An exact version, or a range nothing in the table satisfies, gives "".
var rangeOpRE = regexp.MustCompile(`(>=|<=|~>|[<>=~^])\s+`)

func gatewayRange(r string) string {
	r = strings.TrimSpace(r)
	if r == "" || !strings.ContainsAny(r, "xX*~^<>=") {
		return ""
	}
	parse := func(v string) (out [3]int, n int, ok bool) {
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		for i, p := range strings.Split(v, ".") {
			if i > 2 {
				return out, 0, false
			}
			if p == "x" || p == "X" || p == "*" {
				return out, i, true
			}
			x, err := strconv.Atoi(p)
			if err != nil {
				return out, 0, false
			}
			out[i], n = x, i+1
		}
		return out, n, true
	}
	cmp := func(a, b [3]int) int {
		for i := range a {
			if a[i] != b[i] {
				return a[i] - b[i]
			}
		}
		return 0
	}
	r = rangeOpRE.ReplaceAllString(r, "$1")
	var checks []func([3]int) bool
	for _, c := range strings.FieldsFunc(r, func(c rune) bool { return c == ',' || c == ' ' }) {
		op := strings.TrimRight(c, "0123456789.xX*v")
		if c == "*" || c == "x" || c == "X" {
			checks = append(checks, func([3]int) bool { return true })
			continue
		}
		v, n, ok := parse(strings.TrimPrefix(c, op))
		if !ok {
			return ""
		}
		switch op {
		case "", "=":
			if n == 3 {
				checks = append(checks, func(x [3]int) bool { return cmp(x, v) == 0 })
				continue
			}
			lo, hi := v, v
			if n == 0 {
				checks = append(checks, func([3]int) bool { return true })
				continue
			}
			hi[n-1]++
			checks = append(checks, func(x [3]int) bool { return cmp(x, lo) >= 0 && cmp(x, hi) < 0 })
		case "~", "~>":
			lo, hi := v, v
			if n >= 2 {
				hi = [3]int{v[0], v[1] + 1, 0}
			} else {
				hi = [3]int{v[0] + 1, 0, 0}
			}
			checks = append(checks, func(x [3]int) bool { return cmp(x, lo) >= 0 && cmp(x, hi) < 0 })
		case "^":
			lo, hi := v, [3]int{v[0] + 1, 0, 0}
			if v[0] == 0 {
				hi = [3]int{0, v[1] + 1, 0}
			}
			checks = append(checks, func(x [3]int) bool { return cmp(x, lo) >= 0 && cmp(x, hi) < 0 })
		case ">=":
			checks = append(checks, func(x [3]int) bool { return cmp(x, v) >= 0 })
		case ">":
			checks = append(checks, func(x [3]int) bool { return cmp(x, v) > 0 })
		case "<=":
			checks = append(checks, func(x [3]int) bool { return cmp(x, v) <= 0 })
		case "<":
			checks = append(checks, func(x [3]int) bool { return cmp(x, v) < 0 })
		default:
			return ""
		}
	}
	best, bestV := "", [3]int{-1, 0, 0}
	for rel := range egEnvoy {
		v, _, _ := parse(rel)
		ok := len(checks) > 0
		for _, c := range checks {
			ok = ok && c(v)
		}
		if ok && cmp(v, bestV) > 0 {
			best, bestV = rel, v
		}
	}
	return best
}

// envoyImageRE is an Envoy release image: envoyproxy/envoy or
// envoyproxy/envoy-distroless from any registry, a vX.Y.Z or
// distroless-vX.Y.Z tag, an optional digest. Dev builds and other tags name
// no release and are not read.
var envoyImageRE = regexp.MustCompile(`^(?:[^\s]*/)?envoyproxy/envoy(?:-distroless)?:(?:distroless-)?v(\d+\.\d+\.\d+)(?:@sha256:[0-9a-f]{64})?$`)

// proxyImage reads the Envoy image an EnvoyProxy sets in
// spec.provider.kubernetes.envoyDeployment (or envoyDaemonSet)
// .container.image.
func proxyImage(rel string, spec *yaml.Node, ns, name string) *egRef {
	for _, w := range []string{"envoyDeployment", "envoyDaemonSet"} {
		img := mapPath(spec, "provider", "kubernetes", w, "container", "image")
		if img == nil || img.Kind != yaml.ScalarNode {
			continue
		}
		if m := envoyImageRE.FindStringSubmatch(strings.TrimSpace(img.Value)); m != nil {
			id := name
			if ns != "" {
				id = ns + "/" + name
			}
			return &egRef{file: rel, line: img.Line, text: img.Value, envoy: m[1], proxy: id}
		}
	}
	return nil
}

// attachEnvoyImages puts the Envoy image an EnvoyProxy sets on the sites it
// runs: an EnvoyProxy's own backendTLS, a policy whose settings come from it,
// and otherwise any Envoy Gateway site when every EnvoyProxy in the
// repository sets the same release. It wins over the chart's default.
func attachEnvoyImages(sites []*site, proxies []proxyRef) {
	repoWide := (*egRef)(nil)
	same := len(proxies) > 0
	for _, p := range proxies {
		switch {
		case p.image == nil:
			same = false
		case repoWide == nil:
			repoWide = p.image
		case repoWide.envoy != p.image.envoy:
			same = false
		}
	}
	for _, s := range sites {
		if s.kind != KindClientTLS && s.kind != KindBackendTLS && s.kind != KindPolicyBackend {
			continue
		}
		var ref *egRef
		switch {
		case s.proxy != nil:
			ref = s.proxy.image
		case s.kind == KindBackendTLS && ownProxy(s, proxies) != nil:
			// The EnvoyProxy that holds this backendTLS.
			ref = ownProxy(s, proxies).image
		case same:
			ref = repoWide
		}
		if ref == nil {
			continue
		}
		if s.eg != nil {
			ref = &egRef{file: ref.file, line: ref.line, text: ref.text, envoy: ref.envoy, proxy: ref.proxy, version: s.eg.version}
		}
		s.eg = ref
		s.ep.Attrs["envoy_version"] = ref.envoy
		s.ep.Attrs["envoy_image"] = ref.text
		s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "base_image", File: ref.file, Line: ref.line, Text: ref.text})
	}
}

// ownProxy is the EnvoyProxy whose spec.backendTLS the site is, or nil.
func ownProxy(s *site, proxies []proxyRef) *proxyRef {
	for i := range proxies {
		if p := &proxies[i]; p.rel == s.rel && p.tls != nil && p.tlsLine == s.ep.Line {
			return p
		}
	}
	return nil
}

// what says where the Envoy release comes from.
func (r *egRef) what() string {
	if r.proxy != "" {
		return fmt.Sprintf("EnvoyProxy %s sets image %s (%s:%d)", r.proxy, r.text, r.file, r.line)
	}
	if r.ranged {
		return fmt.Sprintf("Envoy Gateway v%s (%s, %s:%d: the highest release in that range as of 5 December 2026; a later one would be deployed in its place) deploys Envoy %s", r.version, r.text, r.file, r.line, r.envoy)
	}
	return fmt.Sprintf("Envoy Gateway v%s (%s, %s:%d) deploys Envoy %s", r.version, r.text, r.file, r.line, r.envoy)
}

func isGatewayChart(s string) bool {
	return s == "gateway-helm" || strings.HasSuffix(s, "/gateway-helm")
}

// scanGatewayVersions finds the Envoy Gateway chart release a file pins: a
// Flux HelmRelease or Argo CD chart reference (chart gateway-helm, version or
// targetRevision), a Flux OCIRepository of envoyproxy/gateway-helm (ref.tag;
// a semver range pins nothing), or a kustomize helmCharts entry.
func scanGatewayVersions(rel string, data []byte) []egRef {
	if !strings.Contains(string(data), "gateway-helm") {
		return nil
	}
	doc, err := parseYAML(data)
	if err != nil {
		return nil
	}
	var out []egRef
	add := func(k, v *yaml.Node, what string) {
		if k == nil {
			return
		}
		ver := strings.TrimPrefix(strings.TrimSpace(scalarText(v)), "v")
		if _, ok := egEnvoy[ver]; ok {
			out = append(out, egRef{file: rel, line: k.Line, text: what + " " + scalarText(v), version: ver, envoy: egEnvoy[ver]})
		} else if r := gatewayRange(scalarText(v)); r != "" {
			out = append(out, egRef{file: rel, line: k.Line, text: what + " " + scalarText(v), version: r, envoy: egEnvoy[r], ranged: true})
		}
	}
	for _, root := range doc.roots() {
		walk(root, func(n *yaml.Node, _ []*yaml.Node) {
			if n.Kind != yaml.MappingNode {
				return
			}
			if isGatewayChart(scalarText(mapPath(n, "chart"))) || isGatewayChart(scalarText(mapPath(n, "name"))) {
				for _, key := range []string{"version", "targetRevision"} {
					if k, v := mapGet(n, key); k != nil {
						add(k, v, "chart gateway-helm")
					}
				}
			}
			if strings.Contains(scalarText(mapPath(n, "url")), "envoyproxy/gateway-helm") {
				for _, key := range []string{"tag", "semver"} {
					if k, v := mapGet(mapPath(n, "ref"), key); k != nil {
						add(k, v, "OCI chart envoyproxy/gateway-helm "+key)
					}
				}
			}
		})
	}
	return out
}

// attachGateway records the Envoy Gateway release on its sites when the
// repository names exactly one.
func attachGateway(sites []*site, refs []egRef) {
	distinct := map[string]bool{}
	for _, r := range refs {
		distinct[r.version] = true
	}
	if len(distinct) != 1 {
		return
	}
	ref := refs[0]
	for _, s := range sites {
		if s.kind != KindClientTLS && s.kind != KindBackendTLS && s.kind != KindPolicyBackend {
			continue
		}
		s.eg = &ref
		s.ep.Attrs["gateway_version"] = ref.version
		s.ep.Attrs["envoy_version"] = egEnvoy[ref.version]
		s.ep.Sources = append(s.ep.Sources, finding.Source{Role: "base_image", File: ref.file, Line: ref.line, Text: ref.text})
	}
}

// gatewayRigs runs build on the Envoy release the named Envoy Gateway
// deploys, then on stock Envoy as the fallback. The release runs from its
// regular tag, not the distroless one Envoy Gateway deploys: the client rig
// needs a shell, and Envoy links BoringSSL in, so TLS is the same.
func (s *site) gatewayRigs(ep finding.Endpoint, stock string, build func(img string, note func(string) string) (*stack.Rig, error)) ([]*stack.Rig, error) {
	var rigs []*stack.Rig
	if s.eg != nil && ep.Attrs["test_image"] == "" && os.Getenv("PLEDGE_K8S_STOCK_ONLY") != "1" {
		ev := s.eg.envoy
		img := "envoyproxy/envoy:v" + ev
		r, err := build(img, func(n string) string {
			n = strings.Replace(n, "on stock "+img, "on "+img, 1)
			n = strings.Replace(n, "and the Envoy build it deploys may differ", "but the Envoy release it runs was the one tested", 1)
			return "gateway: " + s.eg.what() + "; " + strings.TrimPrefix(n, "extract: ")
		})
		if err != nil {
			return nil, err
		}
		rigs = append(rigs, r)
	}
	r, err := build(stock, func(n string) string { return n })
	if err != nil {
		return nil, err
	}
	return append(rigs, r), nil
}

// gatewayBlocked is the blocker for an Envoy Gateway release whose Envoy
// has no ML-KEM.
func (s *site) gatewayBlocked() *stack.Blocked {
	if s.eg == nil {
		return nil
	}
	ev := s.eg.envoy
	if !versionLess(ev, envoyHybridSince) {
		return nil
	}
	if s.eg.proxy != "" {
		return &stack.Blocked{
			Reason: fmt.Sprintf("%s, which is Envoy %s. That Envoy rejects X25519MLKEM768 in ecdh_curves (\"Failed to initialize ECDH curves\", measured), so no setting can make it offer the hybrid. Envoy %s or newer accepts it. Changing the Envoy image is a cluster change Pledge does not make.",
				s.eg.what(), ev, envoyHybridSince),
			Tried: []string{"read the Envoy image the EnvoyProxy sets", "ran envoy --mode validate with ecdh_curves X25519MLKEM768 on that release"},
		}
	}
	return &stack.Blocked{
		Reason: fmt.Sprintf("This repository runs %s. That Envoy rejects X25519MLKEM768 in ecdh_curves (\"Failed to initialize ECDH curves\", measured), so no setting can make it offer the hybrid. %s Upgrading Envoy Gateway is a cluster change Pledge does not make.",
			s.eg.what(), firstHybridGateway),
		Tried: []string{"looked up the Envoy release Envoy Gateway deploys (DefaultEnvoyProxyImage at its tag)", "ran envoy --mode validate with ecdh_curves X25519MLKEM768 on that release"},
	}
}
