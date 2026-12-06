package k8s

import (
	"errors"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// A Gateway API BackendTLSPolicy turns on TLS to a Service but carries no
// group setting. Under Envoy Gateway the connection takes EnvoyProxy
// spec.backendTLS, or Envoy Gateway's defaults (TLS 1.2 to 1.3, Envoy's
// own groups) when no EnvoyProxy sets it.
const egClass = `apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: eg
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
`

const backendPolicy = `apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata:
  name: api-tls
  namespace: apps
spec:
  targetRefs:
  - group: ""
    kind: Service
    name: api
  validation:
    hostname: api.internal
    wellKnownCACertificates: System
`

const proxyNoTLS = `apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: custom
  namespace: envoy-gateway-system
spec:
  logging:
    level:
      default: warn
`

const proxyTLS = `apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata:
  name: custom
  namespace: envoy-gateway-system
spec:
  backendTLS:
    ecdhCurves:
    - X25519
`

func policyEndpoint(t *testing.T, files map[string]string) (string, finding.Endpoint) {
	t.Helper()
	dir := writeTree(t, files)
	var found []finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] == KindPolicyBackend {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want one BackendTLSPolicy endpoint, got %d: %+v", len(found), found)
	}
	return dir, found[0]
}

func TestDetectBackendTLSPolicy(t *testing.T) {
	// Envoy Gateway, no EnvoyProxy: its defaults.
	_, e := policyEndpoint(t, map[string]string{"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy})
	if e.Direction != finding.Outbound || e.File != "apps/policy.yaml" || e.Line != 2 || e.Name != "api-tls" || e.GroupsSet || !e.TLS13 {
		t.Errorf("defaults: %+v", e)
	}
	if !strings.Contains(e.Attrs["settings"], "no EnvoyProxy") {
		t.Errorf("settings attr: %v", e.Attrs)
	}
	// An EnvoyProxy with backendTLS: its settings are the connection's.
	_, e = policyEndpoint(t, map[string]string{"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy, "gw/proxy.yaml": proxyTLS})
	if !e.GroupsSet || e.GroupsRaw != "X25519" || e.File != "apps/policy.yaml" || finding.Classify(e, aligned).Code != finding.ClientPinned {
		t.Errorf("with backendTLS: %+v", e)
	}
	var sawProxy bool
	for _, src := range e.Sources {
		sawProxy = sawProxy || (src.File == "gw/proxy.yaml" && src.Role == "groups")
	}
	if !sawProxy {
		t.Errorf("sources lack the EnvoyProxy: %+v", e.Sources)
	}
	// Nothing names Envoy Gateway: the implementation is not known.
	_, e = policyEndpoint(t, map[string]string{"apps/policy.yaml": backendPolicy})
	if !strings.Contains(e.Attrs["settings"], "not known") {
		t.Errorf("unknown implementation: %v", e.Attrs)
	}
}

func TestFixBackendTLSPolicy(t *testing.T) {
	// An EnvoyProxy without backendTLS: backendTLS.ecdhCurves is added to it.
	files := map[string]string{"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy, "gw/proxy.yaml": proxyNoTLS}
	dir, ep := policyEndpoint(t, files)
	ch, err := (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(proxyNoTLS, read(t, dir, "gw/proxy.yaml")), "+  backendTLS:\n+    ecdhCurves: [X25519MLKEM768, P-384]\n"; got != want {
		t.Errorf("diff:\n%s", got)
	}
	if read(t, dir, "apps/policy.yaml") != backendPolicy || len(ch.Files) != 1 || ch.Files[0] != "gw/proxy.yaml" {
		t.Errorf("files %v", ch.Files)
	}
	if n := strings.Join(ch.Notes, " "); !strings.Contains(n, "parametersRef") || !strings.Contains(n, stack.OutboundNote) {
		t.Errorf("notes: %v", ch.Notes)
	}
	// After the change the same endpoint reads the new settings.
	_, after := policyEndpoint(t, map[string]string{"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy, "gw/proxy.yaml": read(t, dir, "gw/proxy.yaml")})
	if after.ID != ep.ID || after.GroupsRaw != "X25519MLKEM768, P-384" {
		t.Errorf("after: %+v", after)
	}

	// An EnvoyProxy with backendTLS: the list changes in place.
	files["gw/proxy.yaml"] = proxyTLS
	dir, ep = policyEndpoint(t, files)
	if _, err = (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}}); err != nil {
		t.Fatal(err)
	}
	if got := changed(proxyTLS, read(t, dir, "gw/proxy.yaml")); !strings.Contains(got, "-    - X25519\n") || !strings.Contains(got, "+    - X25519MLKEM768\n") {
		t.Errorf("in place diff:\n%s", got)
	}

	// TLS 1.2 disabled: minVersion goes in with the curves.
	noTLS12, _ := policy.ProfileKX(policy.Strict)
	noTLS12.TLS12 = "disable"
	files["gw/proxy.yaml"] = proxyNoTLS
	dir, ep = policyEndpoint(t, files)
	if _, err = (Stack{}).Fix(repo.Open(dir), ep, noTLS12, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}}); err != nil {
		t.Fatal(err)
	}
	if got := changed(proxyNoTLS, read(t, dir, "gw/proxy.yaml")); !strings.Contains(got, `+    minVersion: "1.3"`) {
		t.Errorf("TLS 1.2 disabled diff:\n%s", got)
	}

	// No EnvoyProxy, several EnvoyProxies, or no sign of Envoy Gateway: blocked.
	for name, f := range map[string]map[string]string{
		"none":    {"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy},
		"several": {"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy, "gw/a.yaml": proxyNoTLS, "gw/b.yaml": strings.Replace(proxyTLS, "name: custom", "name: other", 1)},
		"unknown": {"apps/policy.yaml": backendPolicy},
	} {
		dir, ep := policyEndpoint(t, f)
		_, err := (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
		var bl *stack.Blocked
		if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "BackendTLSPolicy") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestBackendTLSPolicyRig(t *testing.T) {
	dir, ep := policyEndpoint(t, map[string]string{"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy})
	rigs, err := (Stack{}).Rig(repo.Open(dir), ep)
	if err != nil {
		t.Fatal(err)
	}
	if rigs[0].Client == nil || !strings.Contains(rigs[0].Notes[0], "BackendTLSPolicy apps/api-tls") {
		t.Errorf("rig: %+v", rigs[0])
	}
	dir, ep = policyEndpoint(t, map[string]string{"apps/policy.yaml": backendPolicy})
	var noRig *stack.ErrNoRig
	if _, err := (Stack{}).Rig(repo.Open(dir), ep); !errors.As(err, &noRig) || !strings.Contains(noRig.Reason, "Envoy Gateway") {
		t.Errorf("unknown implementation: %v", err)
	}
}

// Envoy Gateway's defaults on stock Envoy, then the EnvoyProxy edit.
func TestEngineFixesBackendTLSPolicy(t *testing.T) {
	needDocker(t)
	dir, ep := policyEndpoint(t, map[string]string{"gw/class.yaml": egClass, "apps/policy.yaml": backendPolicy, "gw/proxy.yaml": proxyNoTLS})
	out := engine(t, dir, ep)
	if out.Status != fix.Fixed || !harness.IsClientReport(out.After) || !out.After.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	// Envoy Gateway's defaults on stock Envoy 1.37 offer no hybrid.
	if c5, _ := out.Before.Test("C5"); c5.Pass || c5.Observed != "X25519, P-256" {
		t.Errorf("baseline C5: %+v", c5)
	}
	if !strings.Contains(out.Diff, "+  backendTLS:") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

// A real repository with two clusters, each with an EnvoyProxy named envoy:
// the policy under kubernetes/main changes the main cluster's EnvoyProxy.
func TestEngineFixesSzinnBackendTLSPolicy(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.SzinnHomelab)
	var ep finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] == KindPolicyBackend && e.Name == "kanidm-upstream" {
			ep = e
		}
	}
	if !strings.Contains(ep.Attrs["settings"], "kubernetes/main/apps/network/envoy-gateway/config/envoy.yaml") {
		t.Fatalf("settings: %+v", ep)
	}
	out := engine(t, dir, ep)
	if out.Status != fix.Fixed || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "kubernetes/main/apps/network/envoy-gateway/config/envoy.yaml" {
		t.Fatalf("status %s, files %v: %s", out.Status, out.ChangedFiles, out.Blocker)
	}
	// The main cluster's EnvoyProxy sets image envoy:v1.40.2 (the release
	// Envoy Gateway 1.10.0 deploys anyway): its default upstream list already starts with the hybrid (Envoy 1.39
	// and older offer X25519, P-256), but it is not the profile's list.
	if c5, _ := out.Before.Test("C5"); c5.Observed != "X25519MLKEM768, X25519, P-256" {
		t.Errorf("baseline C5: %+v", c5)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "gateway: EnvoyProxy envoy sets image mirror.gcr.io/envoyproxy/envoy:v1.40.2") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
}

// Three EnvoyProxies, each named by its own Gateway's
// spec.infrastructure.parametersRef. The policy's Service is routed by an
// HTTPRoute whose parent is one Gateway, so that Gateway's EnvoyProxy is the
// one that dials it.
func TestPolicyFollowsRouteToGateway(t *testing.T) {
	proxy := func(name, curve string) string {
		return "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: EnvoyProxy\nmetadata:\n  name: " + name + "\n  namespace: network\nspec:\n  backendTLS:\n    ecdhCurves: [" + curve + "]\n"
	}
	gw := func(name string) string {
		return "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: " + name + "\n  namespace: network\nspec:\n  gatewayClassName: envoy\n  infrastructure:\n    parametersRef:\n      group: gateway.envoyproxy.io\n      kind: EnvoyProxy\n      name: " + name + "\n  listeners: []\n"
	}
	route := func(parents ...string) string {
		s := "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: api\n  namespace: apps\nspec:\n  parentRefs:\n"
		for _, p := range parents {
			s += "  - name: " + p + "\n    namespace: network\n"
		}
		return s + "  rules:\n  - backendRefs:\n    - name: api\n      port: 443\n"
	}
	files := map[string]string{
		"gw/class.yaml":    "apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata:\n  name: envoy\nspec:\n  controllerName: gateway.envoyproxy.io/gatewayclass-controller\n",
		"gw/proxies.yaml":  proxy("internal", "X25519") + "---\n" + proxy("external", "P-256") + "---\n" + proxy("tunnel", "P-384"),
		"gw/gateways.yaml": gw("internal") + "---\n" + gw("external") + "---\n" + gw("tunnel"),
		"apps/route.yaml":  route("external"),
		"apps/policy.yaml": backendPolicy,
	}
	_, e := policyEndpoint(t, files)
	if e.GroupsRaw != "P-256" || !strings.Contains(e.Attrs["settings"], "EnvoyProxy network/external") || !strings.Contains(e.Attrs["route"], "HTTPRoute apps/api") {
		t.Fatalf("one gateway: %+v", e)
	}
	// Routed through two Gateways: several, and the blocker names both.
	files["apps/route.yaml"] = route("internal", "external")
	_, e = policyEndpoint(t, files)
	if !strings.Contains(e.Attrs["settings"], "network/internal") || !strings.Contains(e.Attrs["settings"], "network/external") || strings.Contains(e.Attrs["settings"], "tunnel") ||
		!strings.Contains(e.Attrs["settings"], "HTTPRoute apps/api") {
		t.Fatalf("two gateways: %v", e.Attrs["settings"])
	}
}

// m00nwtchr/homelab-cluster: the kube-apiserver policy's Service is routed
// through the internal and external Gateways, so two of the three
// EnvoyProxies apply.
func TestPolicyRoutesM00nwtchr(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.M00nwtchrHomelab)
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] != KindPolicyBackend || e.Name != "kube-api-upstream-tls" {
			continue
		}
		st := e.Attrs["settings"]
		if !strings.Contains(st, "/internal") || !strings.Contains(st, "/external") || strings.Contains(st, "tunnel") || !strings.Contains(st, "kube-apiserver-route") {
			t.Fatalf("%s", st)
		}
		return
	}
	t.Fatal("no kube-api-upstream-tls endpoint")
}
