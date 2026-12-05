package k8s

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func gatewayEndpoints(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	var out []finding.Endpoint
	for _, e := range detect(t, dir) {
		switch e.Attrs["kind"] {
		case KindClientTLS, KindBackendTLS, KindPolicyBackend:
			out = append(out, e)
		}
	}
	return out
}

// The chart release each real repository pins, and the Envoy it deploys.
func TestGatewayReleaseFromRepositories(t *testing.T) {
	for _, c := range []struct {
		pin          realrepo.Pin
		eg, envoyVer string
	}{
		{realrepo.EwatkinsTalos, "1.10.0", "1.40.2"},   // OCIRepository ref.tag
		{realrepo.M00nwtchrHomelab, "1.9.2", "1.40.0"}, // OCIRepository ref.tag v1.9.2 (Envoy 1.39.1); every EnvoyProxy sets image envoy:v1.40.0
		{realrepo.RedDragonFlux, "1.9.3", "1.39.5"},    // HelmRelease chart version
		{realrepo.AngelnuGitops, "1.9.4", "1.39.6"},    // ref.semver "1.9.x": the highest release in the range
	} {
		dir := realrepo.Checkout(t, c.pin)
		eps := gatewayEndpoints(t, dir)
		if len(eps) == 0 {
			t.Fatalf("%s: no Envoy Gateway endpoints", c.pin.Repo)
		}
		for _, e := range eps {
			if e.Attrs["gateway_version"] != c.eg || e.Attrs["envoy_version"] != c.envoyVer {
				t.Errorf("%s %s: gateway %q envoy %q", c.pin.Repo, e.Name, e.Attrs["gateway_version"], e.Attrs["envoy_version"])
			}
		}
	}
}

const egBackend = "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: Backend\nmetadata:\n  name: legacy\n  namespace: gw\nspec:\n  endpoints:\n  - fqdn: {hostname: legacy.internal, port: 443}\n  tls:\n    ecdhCurves:\n    - X25519\n"

func TestGatewayReleaseRigAndBlock(t *testing.T) {
	// v1.10.0: the rig runs Envoy 1.40.2 first, stock Envoy after.
	dir := writeTree(t, map[string]string{"gw/backend.yaml": egBackend,
		"flux/eg.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: eg}\nspec:\n  url: oci://docker.io/envoyproxy/gateway-helm\n  ref:\n    tag: v1.10.0\n"})
	ep := gatewayEndpoints(t, dir)[0]
	rigs, err := (Stack{}).Rig(repo.Open(dir), ep)
	if err != nil || len(rigs) != 2 || rigs[0].Image != "envoyproxy/envoy:v1.40.2" || !strings.HasPrefix(rigs[0].Notes[0], "gateway: Envoy Gateway v1.10.0") ||
		!strings.HasPrefix(rigs[1].Notes[0], "extract:") {
		t.Fatalf("%v %d %+v", err, len(rigs), rigs)
	}
	// v1.2.8 deploys Envoy 1.32.4, which rejects the hybrid: blocked.
	dir = writeTree(t, map[string]string{"gw/backend.yaml": egBackend,
		"flux/eg.yaml": "spec:\n  chart:\n    spec:\n      chart: gateway-helm\n      version: 1.2.8\n"})
	ep = gatewayEndpoints(t, dir)[0]
	_, err = (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "v1.2.8") || !strings.Contains(bl.Reason, "Envoy 1.32.4") || !strings.Contains(bl.Reason, "v1.3.0 onwards") {
		t.Fatalf("%v", err)
	}
}

// An EnvoyProxy that sets its Envoy image runs that release, whatever the
// chart deploys by default.
func TestGatewayEnvoyImageFromRepositories(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.SzinnHomelab)
	n := 0
	for _, e := range gatewayEndpoints(t, dir) {
		if !strings.HasPrefix(e.File, "kubernetes/main/") {
			continue
		}
		n++
		if e.Attrs["envoy_version"] != "1.40.2" || !strings.Contains(e.Attrs["envoy_image"], "envoyproxy/envoy:v1.40.2") {
			t.Errorf("%s %s: envoy %q image %q", e.File, e.Name, e.Attrs["envoy_version"], e.Attrs["envoy_image"])
		}
	}
	if n == 0 {
		t.Fatal("no main-cluster endpoints")
	}
}

const egProxyImage = "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: EnvoyProxy\nmetadata:\n  name: proxy\n  namespace: gw\nspec:\n  provider:\n    type: Kubernetes\n    kubernetes:\n      envoyDeployment:\n        container:\n          image: %s\n  backendTLS:\n    ecdhCurves: [X25519]\n"

func TestGatewayEnvoyImageRigAndBlock(t *testing.T) {
	chart := "spec:\n  chart:\n    spec:\n      chart: gateway-helm\n      version: 1.2.8\n"
	// The chart deploys Envoy 1.32.4, but the EnvoyProxy runs 1.40.2: the rig runs it, nothing blocks.
	dir := writeTree(t, map[string]string{"gw/proxy.yaml": fmt.Sprintf(egProxyImage, "mirror.gcr.io/envoyproxy/envoy:distroless-v1.40.2@sha256:8de97e654644827d62afdbf7e1d3dc9fee01a8690d410dd1c63a30dc6b6cecbb"), "flux/eg.yaml": chart})
	ep := gatewayEndpoints(t, dir)[0]
	if ep.Attrs["envoy_version"] != "1.40.2" || ep.Attrs["gateway_version"] != "1.2.8" {
		t.Fatalf("%v", ep.Attrs)
	}
	rigs, err := (Stack{}).Rig(repo.Open(dir), ep)
	if err != nil || len(rigs) != 2 || rigs[0].Image != "envoyproxy/envoy:v1.40.2" || !strings.HasPrefix(rigs[0].Notes[0], "gateway: EnvoyProxy gw/proxy sets image") {
		t.Fatalf("%v %+v", err, rigs)
	}
	// No chart, an EnvoyProxy image of Envoy 1.32.1: blocked, naming the image.
	dir = writeTree(t, map[string]string{"gw/proxy.yaml": fmt.Sprintf(egProxyImage, "envoyproxy/envoy:v1.32.1")})
	ep = gatewayEndpoints(t, dir)[0]
	_, err = (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "envoyproxy/envoy:v1.32.1") || !strings.Contains(bl.Reason, "Envoy 1.32.1") {
		t.Fatalf("%v", err)
	}
	// A tag that is not a release (dev builds) is not read.
	dir = writeTree(t, map[string]string{"gw/proxy.yaml": fmt.Sprintf(egProxyImage, "envoyproxy/envoy-dev:latest")})
	if ep = gatewayEndpoints(t, dir)[0]; ep.Attrs["envoy_version"] != "" {
		t.Fatalf("%v", ep.Attrs)
	}
}

// A semver range resolves to the highest Envoy Gateway release in the table
// that satisfies it, as Flux would pick on 5 December 2026.
func TestGatewayRange(t *testing.T) {
	for in, want := range map[string]string{
		"1.9.x": "1.9.4", "1.2.*": "1.2.8", "~1.8.0": "1.8.6", "~1.8": "1.8.6", "^1.2.0": "1.10.0",
		">=1.0.0 <1.3.0": "1.2.8", ">= 1.4.0, < 1.5.0": "1.4.6", "1.10.0": "", "2.x": "", "*": "1.10.0", "latest": "",
	} {
		if got := gatewayRange(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// A range whose highest release deploys an Envoy without ML-KEM blocks,
// and says the release was picked from the range.
func TestGatewayRangeBlocks(t *testing.T) {
	dir := writeTree(t, map[string]string{"gw/backend.yaml": egBackend,
		"flux/eg.yaml": "apiVersion: source.toolkit.fluxcd.io/v1\nkind: OCIRepository\nmetadata: {name: eg}\nspec:\n  url: oci://docker.io/envoyproxy/gateway-helm\n  ref:\n    semver: \"~1.2.0\"\n"})
	ep := gatewayEndpoints(t, dir)[0]
	_, err := (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "v1.2.8") || !strings.Contains(bl.Reason, "highest release in that range") || !strings.Contains(bl.Reason, "Envoy 1.32.4") {
		t.Fatalf("%v", err)
	}
}
