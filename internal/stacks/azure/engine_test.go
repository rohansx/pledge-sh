package azure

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

// Without a staging endpoint: unverified, no change, and the reason says
// what to nominate.
func TestEngineUnverifiedWithoutStaging(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.AKSArgo)
	out := engine(t, dir, detect(t, dir)[0], policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || out.Before != nil {
		t.Fatalf("%s diff=%q", out.Status, out.Diff)
	}
	if out.Finding.Code != finding.ManagedPolicy || out.Finding.Status != finding.StatusUnverified || out.Finding.Confirmed {
		t.Errorf("finding: %+v", out.Finding)
	}
	for _, want := range []string{".pledge/policy.yaml", "staging:", "main.tf", "Azure"} {
		if !strings.Contains(out.Blocker, want) {
			t.Errorf("reason lacks %q: %s", want, out.Blocker)
		}
	}
}

// With a staging endpoint that negotiates classical groups only (a local Go
// TLS server stands in for the gateway), the measurement is recorded and the
// outcome is a blocker: there is no documented policy to move to, so no diff.
func TestEngineBlocksAgainstStaging(t *testing.T) {
	needDocker(t)
	addr := testutil.HTTPSServer(t, []tls.CurveID{tls.CurveP256, tls.CurveP384}, tls.VersionTLS12, tls.VersionTLS13)
	dir := realrepo.Checkout(t, realrepo.AKSArgo)
	pol, err := policy.Parse([]byte("version: 1\nstaging:\n  - path: main.tf\n    endpoint: " + addr + "\n    server_name: kx.test\n"))
	if err != nil {
		t.Fatal(err)
	}
	out := engine(t, dir, detect(t, dir)[0], pol)
	if out.Status != fix.Blocked || out.Diff != "" || len(out.ChangedFiles) != 0 {
		t.Fatalf("%s diff=%q: %s", out.Status, out.Diff, out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || !out.Finding.Confirmed || out.Finding.Code != finding.ManagedPolicy {
		t.Errorf("before=%+v finding=%s confirmed=%v", out.Before, out.Finding.Code, out.Finding.Confirmed)
	}
	for _, want := range []string{"no post-quantum policy", "will not invent a policy name", "P-256 with a client that offers X25519MLKEM768"} {
		if !strings.Contains(out.Blocker, want) {
			t.Errorf("blocker lacks %q: %s", want, out.Blocker)
		}
	}
}

// A policy built by a dynamic block cannot be traced.
func TestEngineBlocksDynamicPolicy(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.HMCTSApplicationGateway)
	out := engine(t, dir, detect(t, dir)[0], policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "could not be traced") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}
