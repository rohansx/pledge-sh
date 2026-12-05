package k8s

import (
	"fmt"
	"os"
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

// egRef is an Envoy Gateway release named in a repository.
type egRef struct {
	file, text string
	line       int
	version    string // without the v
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
		ver := strings.TrimPrefix(strings.TrimSpace(scalarText(v)), "v")
		if _, ok := egEnvoy[ver]; ok && k != nil {
			out = append(out, egRef{file: rel, line: k.Line, text: what + " " + scalarText(v), version: ver})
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
				if k, v := mapGet(mapPath(n, "ref"), "tag"); k != nil {
					add(k, v, "OCI chart envoyproxy/gateway-helm")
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
		ev := egEnvoy[s.eg.version]
		img := "envoyproxy/envoy:v" + ev
		r, err := build(img, func(n string) string {
			n = strings.Replace(n, "on stock "+img, "on "+img, 1)
			n = strings.Replace(n, "and the Envoy build it deploys may differ", "but the Envoy release it deploys was the one tested", 1)
			return "gateway: Envoy Gateway v" + s.eg.version + " (" + s.eg.text + ", " + s.eg.file + ") deploys Envoy " + ev + "; " + strings.TrimPrefix(n, "extract: ")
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
	ev := egEnvoy[s.eg.version]
	if !versionLess(ev, envoyHybridSince) {
		return nil
	}
	return &stack.Blocked{
		Reason: fmt.Sprintf("This repository runs Envoy Gateway v%s (%s, %s:%d), which deploys Envoy %s. That Envoy rejects X25519MLKEM768 in ecdh_curves (\"Failed to initialize ECDH curves\", measured), so no setting can make it offer the hybrid. %s Upgrading Envoy Gateway is a cluster change Pledge does not make.",
			s.eg.version, s.eg.text, s.eg.file, s.eg.line, ev, firstHybridGateway),
		Tried: []string{"looked up the Envoy release Envoy Gateway deploys (DefaultEnvoyProxyImage at its tag)", "ran envoy --mode validate with ecdh_curves X25519MLKEM768 on that release"},
	}
}
