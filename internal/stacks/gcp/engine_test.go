package gcp

import (
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/testutil"
)

// fix.Engine opens a sandbox session before it asks for a rig, so even the
// staging path needs a Docker daemon.
func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func engine(t *testing.T, dir string, ep finding.Endpoint, pol *policy.Policy) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf, NoExternalClients: true}).Fix(context.Background(), dir, ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func stagingPolicy(t *testing.T, path, addr string) *policy.Policy {
	t.Helper()
	pol, err := policy.Parse([]byte("version: 1\nstaging:\n  - path: " + path + "\n    endpoint: " + addr + "\n    server_name: kx.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

// Without a staging endpoint nothing can be measured: the finding is
// reported as unverified and the repository is left alone, even where the
// file plainly defers the hybrid.
func TestEngineUnverifiedWithoutStaging(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.PiDelivery)
	out := engine(t, dir, named(t, dir, "google_compute_ssl_policy.ssl_policy"), policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || out.Before != nil {
		t.Fatalf("%s diff=%q", out.Status, out.Diff)
	}
	if out.Finding.Code != finding.Ready || out.Finding.Status != finding.StatusUnverified || out.Finding.Confirmed {
		t.Errorf("finding: %+v", out.Finding)
	}
	for _, want := range []string{".pledge/policy.yaml", "staging:", "main.tf", "Google Cloud"} {
		if !strings.Contains(out.Blocker, want) {
			t.Errorf("reason lacks %q: %s", want, out.Blocker)
		}
	}

	dir = writeTree(t, map[string]string{"lb.tf": tfSeeded})
	out = engine(t, dir, named(t, dir, "google_compute_ssl_policy.deferred"), policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || out.Finding.Code != finding.PQDisabled || out.Finding.Confirmed {
		t.Fatalf("deferred: %s %s diff=%q", out.Status, out.Finding.Code, out.Diff)
	}
}

// With a staging endpoint the baseline is measured there. A local Go TLS
// server stands in for the load balancer: it offers classical groups only,
// which is what Google documents for a policy before the default changed.
// The one documented switch is written, and can only be proposed: nothing
// here can apply it to Google Cloud.
func TestEngineProposesAgainstStaging(t *testing.T) {
	needDocker(t)
	addr := testutil.HTTPSServer(t, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, tls.VersionTLS12, tls.VersionTLS13)
	dir := realrepo.Checkout(t, realrepo.PiDelivery)
	// The repository pins google ~> 4.47.0, which lacks the argument; raise
	// the pin so the edit path runs (the pinned case is TestProviderPinBlocksTheEdit).
	tf := filepath.Join(dir, "main.tf")
	src, err := os.ReadFile(tf)
	if err != nil {
		t.Fatal(err)
	}
	raised := strings.Replace(string(src), `version = "~> 4.47.0"`, `version = ">= 7.34.0"`, 1)
	if raised == string(src) {
		t.Fatal("pin not found")
	}
	if err := os.WriteFile(tf, []byte(raised), 0o644); err != nil {
		t.Fatal(err)
	}
	out := engine(t, dir, named(t, dir, "google_compute_ssl_policy.ssl_policy"), stagingPolicy(t, "main.tf", addr))
	if out.Status != fix.Proposed {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || out.After != nil {
		t.Fatalf("before=%+v after=%+v", out.Before, out.After)
	}
	// The static guess (the default allows the hybrid) was wrong for this
	// endpoint, and the finding now says what was measured.
	if !out.Finding.Confirmed || out.Finding.Code != finding.PinnedClassical || !strings.Contains(out.Finding.Message, "X25519") {
		t.Errorf("finding: %s confirmed=%v %s", out.Finding.Code, out.Finding.Confirmed, out.Finding.Message)
	}
	if !strings.Contains(out.Diff, "+  post_quantum_key_exchange = \"ENABLED\"") || strings.Count(out.Diff, "\n+ ") != 1 ||
		strings.Contains(out.Diff, "\n- ") || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "main.tf" {
		t.Errorf("changed %v\n%s", out.ChangedFiles, out.Diff)
	}
	notes := strings.Join(out.Notes, " ")
	if !strings.Contains(notes, "T4 and T5") || !strings.Contains(notes, "staging endpoint") || !strings.Contains(notes, "not tested the change against Google Cloud") || len(out.Affected) != 0 {
		t.Errorf("notes: %v affected: %v", out.Notes, out.Affected)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "staging:") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
}

// A policy defined in another module is a blocker, stated as one.
func TestEngineBlocksUntraceablePolicy(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.SigstoreTerraformModules)
	var ep finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.File == "gcp/modules/tiles_tlog/global/network.tf" {
			ep = e
		}
	}
	out := engine(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "module.shared.ssl_policy_id") || !strings.Contains(out.Blocker, "could not be traced") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}
