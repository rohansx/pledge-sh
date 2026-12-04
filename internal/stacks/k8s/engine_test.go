package k8s

import (
	"context"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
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

func engine(t *testing.T, dir string, ep finding.Endpoint) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Helm values from a real GitOps repository, through the whole loop on the
// extract rig. The outcome is "fixed" for the values as nginx directives;
// the rig note and the change notes say the controller was not started.
func TestEngineFixesGitopsHelmValues(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.GitopsExamplesIngress)
	out := engine(t, dir, named(t, dir, "controller.config"))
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
	if out.Finding.Code != finding.PinnedClassical || !out.Finding.Confirmed {
		t.Errorf("finding %s", out.Finding.Code)
	}
	if !strings.Contains(out.Diff, "-    ssl-ecdh-curve: \"prime256v1:secp384r1\"") || !strings.Contains(out.Diff, "+    ssl-ecdh-curve: \"X25519MLKEM768/secp384r1\"") ||
		len(out.ChangedFiles) != 1 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "extract:") || !strings.Contains(out.RigNotes[0], "controller itself was not started") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
	if notes := strings.Join(out.Notes, " "); !strings.Contains(notes, "was not started") || !strings.Contains(notes, "retired") {
		t.Errorf("notes: %v", out.Notes)
	}
	// The stand-in's library is not recorded as the controller's.
	if out.Live.LibraryVersion != "" || out.Finding.Endpoint.LibraryVersion != "" {
		t.Errorf("library version recorded from the stand-in: live=%+v endpoint=%q", out.Live, out.Finding.Endpoint.LibraryVersion)
	}
	if s1, ok := out.After.Test("S1"); !ok || !s1.Pass {
		t.Errorf("server log cross-check: %+v", s1)
	}
}

// The real ConfigMap next to a 0.47.0 controller: the baseline confirms TLS
// 1.2 with classical curves, and the job ends blocked on the controller's
// OpenSSL, with no change.
func TestEngineBlocksOldController(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.NginxIngressControllerAction)
	out := engine(t, dir, named(t, dir, "nginx-ingress-controller"))
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("status %s: %s\n%s", out.Status, out.Blocker, out.Diff)
	}
	if !strings.Contains(out.Blocker, "OpenSSL 1.1.1") || !strings.Contains(out.Blocker, "retired") {
		t.Errorf("blocker: %s", out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || out.Finding.Code != finding.LibTooOld {
		t.Errorf("before=%v code=%s", out.Before, out.Finding.Code)
	}
	if t6, _ := out.Before.Test("T6"); t6.Observed != "connected" {
		t.Errorf("baseline TLS 1.2: %+v", t6)
	}
}

// A chart that templates the ConfigMap from a value: the engine traces the
// value and edits values.yaml.
func TestEngineFixesTemplatedConfigMapAtItsValue(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"chart/Chart.yaml":        "apiVersion: v2\nname: edge\nversion: 0.1.0\n",
		"chart/values.yaml":       "tls:\n  curves: \"X25519:prime256v1\"\n",
		"chart/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  ssl-ecdh-curve: {{ .Values.tls.curves }}\n",
	})
	out := engine(t, dir, named(t, dir, "ingress-nginx-controller"))
	if out.Status != fix.Fixed || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "chart/values.yaml" ||
		!strings.Contains(out.Diff, `+  curves: "X25519MLKEM768/secp384r1"`) {
		t.Fatalf("%s %s %v\n%s", out.Status, out.Blocker, out.ChangedFiles, out.Diff)
	}
}

// An Envoy Gateway ClientTrafficPolicy, run as the tls_params it becomes.
func TestEngineFixesClientTrafficPolicy(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"gw.yaml": manifests})
	out := engine(t, dir, named(t, dir, "edge-tls"))
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.TLS12Only || !strings.Contains(out.Diff, "+    maxVersion: \"1.3\"") || !strings.Contains(out.Diff, "+    - X25519MLKEM768") {
		t.Errorf("%s\n%s", out.Finding.Code, out.Diff)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract:") || !strings.Contains(out.RigNotes[0], "Envoy Gateway itself was not started") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
	// A backend (client-side) setting is run as an upstream cluster and
	// judged by the client suite.
	out = engine(t, dir, named(t, dir, "proxy"))
	if out.Status != fix.Fixed || !harness.IsClientReport(out.After) || !out.After.Pass {
		t.Fatalf("backend TLS: %s %s", out.Status, out.Blocker)
	}
	if c1, _ := out.Before.Test("C1"); c1.Pass || c1.Observed != "P-256" {
		t.Errorf("backend TLS baseline C1: %+v", c1)
	}
	if !strings.Contains(out.Diff, "+    ecdhCurves: [X25519MLKEM768, P-384]") {
		t.Errorf("backend TLS diff:\n%s", out.Diff)
	}
}
