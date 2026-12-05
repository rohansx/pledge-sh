package k8s

import (
	"errors"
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
		{realrepo.M00nwtchrHomelab, "1.9.2", "1.39.1"}, // OCIRepository ref.tag
		{realrepo.RedDragonFlux, "1.9.3", "1.39.5"},    // HelmRelease chart version
		{realrepo.AngelnuGitops, "", ""},               // ref.semver "1.9.x" pins nothing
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
