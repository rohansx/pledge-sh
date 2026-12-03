package policy

import (
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/probe"
)

const sample = `
version: 1
baseline: nsa-2026-12
algorithms:
  urgent:  [X25519, P-256, Ed25519, DH-finite-field]
  stopgap: [P-384, P-521, RSA-3072]
  target:  [X25519MLKEM768, SecP384r1MLKEM1024, ML-KEM-768, ML-DSA-65]
key_exchange:
  profile: aligned
  tls12: keep
  log_negotiated_group: true
overrides:
  - path: services/legacy-gateway/**
    profile: compatible
    reason: "Partner devices support X25519 only until Q2 2027"
    expires: 2027-06-30
  - path: old/**
    profile: compatible
    reason: "expired one"
    expires: 2026-01-01
pull_requests:
  max_open_per_repo: 5
  reviewers: [platform-team]
  labels: [post-quantum]
`

func TestParseAndResolve(t *testing.T) {
	p, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	kx := p.ForPath("deploy/nginx/site.conf", now)
	if kx.Profile != Aligned || len(kx.Classical) != 1 || kx.Classical[0] != probe.P384 {
		t.Fatalf("aligned: %+v", kx)
	}
	if kx.Hybrids[0] != probe.X25519MLKEM768 || kx.TLS12 != "keep" || !kx.LogGroup {
		t.Fatalf("aligned: %+v", kx)
	}
	kx = p.ForPath("services/legacy-gateway/nginx/nginx.conf", now)
	if kx.Profile != Compatible || len(kx.Classical) != 2 {
		t.Fatalf("override: %+v", kx)
	}
	// Expired override no longer applies and is reported.
	kx = p.ForPath("old/x.conf", now)
	if kx.Profile != Aligned {
		t.Fatalf("expired override applied: %+v", kx)
	}
	exp := p.ExpiredOverrides(now)
	if len(exp) != 1 || exp[0].Path != "old/**" {
		t.Fatalf("expired: %+v", exp)
	}
	if p.PullRequests.MaxOpenPerRepo != 5 {
		t.Fatal("max open")
	}
}

func TestProfiles(t *testing.T) {
	cases := map[Profile]struct {
		hybrid    probe.Group
		classical []probe.Group
	}{
		Aligned:    {probe.X25519MLKEM768, []probe.Group{probe.P384}},
		Compatible: {probe.X25519MLKEM768, []probe.Group{probe.X25519, probe.P384}},
		Strict:     {probe.X25519MLKEM768, nil},
		CNSA2:      {probe.SecP384r1MLKEM1024, []probe.Group{probe.P384}},
	}
	for prof, want := range cases {
		kx, err := ProfileKX(prof)
		if err != nil {
			t.Fatal(err)
		}
		if kx.Hybrids[0] != want.hybrid || len(kx.Classical) != len(want.classical) {
			t.Errorf("%s: %+v", prof, kx)
		}
	}
	if _, err := ProfileKX("bogus"); err == nil {
		t.Fatal("bogus profile accepted")
	}
}

func TestValidation(t *testing.T) {
	bad := []string{
		"version: 2\n",
		"version: 1\nkey_exchange: {profile: nope}\n",
		"version: 1\noverrides:\n  - path: a/**\n    profile: strict\n    expires: 2027-01-01\n",          // no reason
		"version: 1\noverrides:\n  - path: a/**\n    profile: strict\n    reason: because\n",               // no expiry
		"version: 1\nkey_exchange: {tls12: maybe}\n",
		"version: 1\nbaseline: unknown-baseline\n",
	}
	for _, b := range bad {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("accepted invalid policy:\n%s", b)
		}
	}
}

func TestDefaultAndClassify(t *testing.T) {
	p := Default()
	if p.Baseline != "nsa-2026-12" || p.KeyExchange.Profile != Aligned {
		t.Fatalf("%+v", p)
	}
	for alg, want := range map[string]Class{
		"X25519": Urgent, "P-256": Urgent, "prime256v1": Urgent, "Ed25519": Urgent,
		"P-384": Stopgap, "RSA-3072": Stopgap, "RSA-2048": Urgent, "RSA-4096": Stopgap,
		"X25519MLKEM768": Target, "ML-DSA-65": Target, "ML-DSA-44": Target, "whatever": Unknown,
	} {
		if got := p.Classify(alg); got != want {
			t.Errorf("Classify(%s) = %s, want %s", alg, got, want)
		}
	}
	// Baselines are data: the broad baseline treats RSA and P-384 as urgent too.
	b, err := Parse([]byte("version: 1\nbaseline: assume-all-classical\n"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Classify("P-384") != Urgent || b.Classify("RSA-3072") != Urgent {
		t.Fatal("assume-all-classical baseline should mark P-384 and RSA urgent")
	}
	if b.KeyExchange.Profile != Strict {
		t.Fatalf("assume-all-classical default profile = %s", b.KeyExchange.Profile)
	}
}

func TestExceptions(t *testing.T) {
	p, err := Parse([]byte("version: 1\nkey_exchange:\n  profile: aligned\n  exceptions: [P-256]\n"))
	if err != nil {
		t.Fatal(err)
	}
	kx := p.ForPath("x", time.Now())
	if len(kx.Exceptions) != 1 || kx.Exceptions[0] != probe.P256 {
		t.Fatalf("%+v", kx)
	}
}
