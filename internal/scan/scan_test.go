package scan_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/scan"
	_ "github.com/pledge-dev/pledge/internal/stacks/nginx"
)

var now = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

func TestScanH5BP(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.H5BPNginx)
	pol, err := scan.LoadPolicy(dir)
	if err != nil {
		t.Fatal(err)
	}
	res := scan.Run(dir, pol, scan.Options{Stacks: []string{"nginx"}}, now)
	if len(res.Findings) != 2 || len(res.Errors) != 0 {
		t.Fatalf("%+v", res)
	}
	if c := scan.Count(res.Findings); c.Pending != 2 || c.Ready != 0 {
		t.Fatalf("%+v", c)
	}
	// A push that touches one file rescans only what that file governs.
	res = scan.Run(dir, pol, scan.Options{Stacks: []string{"nginx"}, Only: []string{"h5bp/tls/policy_strict.conf"}}, now)
	if len(res.Findings) != 1 || res.Findings[0].Code != finding.PinnedClassical {
		t.Fatalf("%+v", res.Findings)
	}
	res = scan.Run(dir, pol, scan.Options{Stacks: []string{"nginx"}, Only: []string{"README.md"}}, now)
	if len(res.Findings) != 0 {
		t.Fatal("unrelated file produced findings")
	}
}

// Changing the policy re-evaluates stored endpoints with no new scan.
func TestPolicyChangeReevaluatesWithoutScanning(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.H5BPNginx)
	eps, _ := scan.Detect(dir, scan.Options{Stacks: []string{"nginx"}})
	os.RemoveAll(dir) // the clone is gone; only stored endpoints remain

	pol := policy.Default()
	before := scan.Evaluate(eps, pol, now)
	// An endpoint already on the aligned group list...
	ready := eps[0]
	ready.TLS13, ready.GroupsSet = true, true
	ready.Groups = []string{"X25519MLKEM768", "P-384"}
	ready.Tiers = [][]string{{"X25519MLKEM768"}, {"P-384"}}
	if f := scan.Evaluate([]finding.Endpoint{ready}, pol, now); f[0].Code != finding.Ready {
		t.Fatalf("aligned: %s", f[0].Code)
	}
	// ...stops being ready when the baseline assumes P-384 is affected too.
	broad, err := policy.Parse([]byte("version: 1\nbaseline: assume-all-classical\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f := scan.Evaluate([]finding.Endpoint{ready}, broad, now); f[0].Code != finding.ProfileMismatch {
		t.Fatalf("after baseline change: %s", f[0].Code)
	}
	if len(before) != 2 {
		t.Fatal("stored endpoints lost")
	}
}

func TestExpiredOverrideIsAFinding(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, ".pledge"), 0o755)
	os.WriteFile(filepath.Join(dir, ".pledge/policy.yaml"), []byte(`version: 1
overrides:
  - path: legacy/**
    profile: compatible
    reason: partner devices
    expires: 2026-06-30
`), 0o644)
	pol, err := scan.LoadPolicy(dir)
	if err != nil {
		t.Fatal(err)
	}
	res := scan.Run(dir, pol, scan.Options{}, now)
	if len(res.Findings) != 1 || res.Findings[0].Code != finding.OverrideExpired {
		t.Fatalf("%+v", res.Findings)
	}
	os.WriteFile(filepath.Join(dir, ".pledge/policy.yaml"), []byte("version: 7\n"), 0o644)
	if _, err := scan.LoadPolicy(dir); err == nil {
		t.Fatal("invalid policy accepted")
	}
}
