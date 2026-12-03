package aws

import (
	"context"
	"crypto/tls"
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
// reported as unverified and the repository is left alone.
func TestEngineUnverifiedWithoutStaging(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.TFEnterpriseHVD)
	out := engine(t, dir, named(t, dir, "aws_lb_listener.alb_443"), policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || out.Before != nil {
		t.Fatalf("%s diff=%q", out.Status, out.Diff)
	}
	if out.Finding.Code != finding.ManagedPolicy || out.Finding.Status != finding.StatusUnverified || out.Finding.Confirmed {
		t.Errorf("finding: %+v", out.Finding)
	}
	for _, want := range []string{".pledge/policy.yaml", "staging:", "load_balancer.tf"} {
		if !strings.Contains(out.Blocker, want) {
			t.Errorf("reason lacks %q: %s", want, out.Blocker)
		}
	}
}

// With a staging endpoint the baseline is measured there. A local Go TLS
// server stands in for the load balancer's staging listener: it offers
// classical groups only, as ELBSecurityPolicy-2016-08 does. The change is
// written but can only be proposed: nothing here can apply it to AWS.
func TestEngineProposesAgainstStaging(t *testing.T) {
	needDocker(t)
	addr := testutil.HTTPSServer(t, []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}, tls.VersionTLS12, tls.VersionTLS13)
	dir := realrepo.Checkout(t, realrepo.TFEnterpriseHVD)
	out := engine(t, dir, named(t, dir, "aws_lb_listener.alb_443"), stagingPolicy(t, "load_balancer.tf", addr))
	if out.Status != fix.Proposed {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || out.After != nil {
		t.Fatalf("before=%+v after=%+v", out.Before, out.After)
	}
	if t1, _ := out.Before.Test("T1"); t1.Observed != "X25519" {
		t.Errorf("baseline T1 = %q", t1.Observed)
	}
	if !out.Finding.Confirmed || out.Finding.Code != finding.ManagedPolicy {
		t.Errorf("finding: %s confirmed=%v", out.Finding.Code, out.Finding.Confirmed)
	}
	for _, want := range []string{"-  ssl_policy        = \"ELBSecurityPolicy-2016-08\"", "+  ssl_policy        = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\""} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	// Only the listener that was asked for changes.
	if strings.Count(out.Diff, "\n+ ") != 1 || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "load_balancer.tf" {
		t.Errorf("changed %v\n%s", out.ChangedFiles, out.Diff)
	}
	notes := strings.Join(out.Notes, " ")
	if !strings.Contains(notes, "T4 and T5") || !strings.Contains(notes, "staging endpoint") || len(out.Affected) != 0 {
		t.Errorf("notes: %v affected: %v", out.Notes, out.Affected)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "staging:") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
}

// A policy the repository does not define is a blocker, stated as one.
func TestEngineBlocksUntraceablePolicy(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"lb.tf": tfSynthetic})
	out := engine(t, dir, named(t, dir, "aws_lb_listener.caller"), policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "var.from_caller") || !strings.Contains(out.Blocker, "could not be traced") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}
