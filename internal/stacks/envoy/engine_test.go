package envoy

import (
	"context"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/sandbox"
)

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func run(t *testing.T, dir string, ep finding.Endpoint, pol *policy.Policy) *fix.Outcome {
	t.Helper()
	// Every test runs on the one Envoy image that is already present, so no
	// test depends on pulling another tag.
	attrs := map[string]string{"test_image": DefaultImage}
	for k, v := range ep.Attrs {
		attrs[k] = v
	}
	ep.Attrs = attrs
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// The whole loop on a real repository. KongGatewayDemo's bootstrap starts as
// written (the full rig); the baseline handshake confirms it negotiates only
// P-256, and the harness proves the hybrid after the edit.
func TestEngineFixesKongGatewayDemo(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.KongGatewayDemoEnvoy)
	const f = "Envoy/envoy.yaml"
	out := run(t, dir, named(t, dir, f, "listener_0"), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Before.Pass || !out.After.Pass {
		t.Fatalf("before.pass=%v after.pass=%v failed=%v", out.Before.Pass, out.After.Pass, out.After.Failed())
	}
	t1, _ := out.After.Test("T1")
	if t1.Before != "retry:P-256" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", t1.Before, t1.Observed)
	}
	if t2, _ := out.After.Test("T2"); t2.Observed != "retry:X25519MLKEM768" {
		t.Errorf("T2 after=%q", t2.Observed)
	}
	if !out.Finding.Confirmed || out.Finding.Code != finding.PinnedClassical {
		t.Errorf("finding %s confirmed=%v", out.Finding.Code, out.Finding.Confirmed)
	}
	for _, want := range []string{"-              ecdh_curves: \"P-256\"", "+              ecdh_curves: [\"X25519MLKEM768\", \"P-384\"]"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != f {
		t.Errorf("changed files: %v", out.ChangedFiles)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "full:") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
	if out.Live.StackVersion == "" || out.Recipe != RecipeVersion || out.ImageID == "" {
		t.Errorf("record facts: live=%+v recipe=%q image=%q", out.Live, out.Recipe, out.ImageID)
	}
	if !strings.Contains(read(t, dir, f), `ecdh_curves: "P-256"`) {
		t.Error("original working copy was modified")
	}
}

// enchanted-proxy's listener takes its certificate from SDS, so the bootstrap
// cannot start as written; the extract rig runs its tls_params instead. With
// ecdh_curves unset, Envoy 1.37 negotiates X25519.
func TestEngineFixesEnchantedProxyListener(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.EnchantedProxyEnvoy)
	out := run(t, dir, named(t, dir, "deploy/envoy/envoy.yaml", "ingress_proxy_api"), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	t1, _ := out.After.Test("T1")
	if t1.Before != "X25519" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", t1.Before, t1.Observed)
	}
	if out.Finding.Code != finding.PinnedClassical || !strings.HasPrefix(out.RigNotes[0], "extract:") {
		t.Errorf("finding %s, rig %v", out.Finding.Code, out.RigNotes)
	}
	if !strings.Contains(out.Diff, "+              ecdh_curves: [X25519MLKEM768, P-384]") || strings.Count(out.Diff, "\n+ ") != 1 {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

// An upstream context is reported, not changed: nothing can verify it.
func TestEngineLeavesUpstreamUnverified(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.EnchantedProxyEnvoy)
	out := run(t, dir, named(t, dir, "deploy/envoy/envoy.yaml", "internal_dolphin"), policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || out.Finding.Code != finding.ClientPinned || !strings.Contains(out.Blocker, "client") {
		t.Fatalf("%s %s %q", out.Status, out.Finding.Code, out.Blocker)
	}
}

// sdsListener is a listener whose certificate comes from SDS, so only the
// extract rig can run it.
func sdsListener(curves string) string {
	return `static_resources:
  listeners:
  - name: edge
    address: {socket_address: {address: 0.0.0.0, port_value: 443}}
    filter_chains:
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params:
              ecdh_curves: ` + curves + `
            tls_certificate_sds_secret_configs:
            - name: server_cert
`
}

func TestEngineReadyAndTrap(t *testing.T) {
	needDocker(t)
	// Already the aligned list.
	dir := writeTree(t, map[string]string{"envoy.yaml": sdsListener("[X25519MLKEM768, P-384]")})
	out := run(t, dir, named(t, dir, "envoy.yaml", "edge"), policy.Default())
	if out.Status != fix.Ready || out.Diff != "" || !out.Finding.Confirmed {
		t.Fatalf("ready: %s %s", out.Status, out.Blocker)
	}
	// X25519 is listed ahead of the hybrid, so it wins.
	dir = writeTree(t, map[string]string{"envoy.yaml": sdsListener("[X25519, X25519MLKEM768]")})
	out = run(t, dir, named(t, dir, "envoy.yaml", "edge"), policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.FallbackTrap {
		t.Fatalf("trap: %s %s %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if t1, _ := out.After.Test("T1"); t1.Before != "X25519" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", t1.Before, t1.Observed)
	}
}

// The cnsa2 profile needs SecP384r1MLKEM1024, which Envoy 1.37 does not
// know: Envoy refuses to start, and the job ends blocked with no change.
func TestEngineBlocksCNSA2OnEnvoy137(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"envoy.yaml": sdsListener("[X25519MLKEM768, P-384]")})
	pol, err := policy.Parse([]byte("version: 1\nkey_exchange:\n  profile: cnsa2\n"))
	if err != nil {
		t.Fatal(err)
	}
	out := run(t, dir, named(t, dir, "envoy.yaml", "edge"), pol)
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "SecP384r1MLKEM1024") {
		t.Fatalf("%s %q\n%s", out.Status, out.Blocker, out.Diff)
	}
	if out.Before == nil || out.Before.Pass {
		t.Error("a blocked outcome still carries the baseline")
	}
}
