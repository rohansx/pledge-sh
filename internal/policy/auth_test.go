package policy

import (
	"strings"
	"testing"
)

func TestAuthDefaults(t *testing.T) {
	p := Default()
	if p.Auth.Stopgap != "P-384" || p.Auth.Target != "ML-DSA-65" || p.Auth.Mode != AuthModeStopgap {
		t.Fatalf("defaults: %+v", p.Auth)
	}
	if got := p.Auth.Goal(); got != "P-384" {
		t.Fatalf("goal = %q", got)
	}
	if p.Auth.WantsTarget() {
		t.Fatal("the default mode is the stopgap")
	}
}

func TestAuthTargetMode(t *testing.T) {
	p, err := Parse([]byte("version: 1\nauthentication:\n  mode: target\n  target: ML-DSA-87\n  stopgap: RSA-3072\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Auth.WantsTarget() || p.Auth.Goal() != "ML-DSA-87" || p.Auth.Stopgap != "RSA-3072" {
		t.Fatalf("%+v", p.Auth)
	}
}

func TestAuthRejectsUnknownMode(t *testing.T) {
	_, err := Parse([]byte("version: 1\nauthentication:\n  mode: fastest\n"))
	if err == nil || !strings.Contains(err.Error(), "authentication.mode") {
		t.Fatalf("err = %v", err)
	}
}

// What counts as satisfied depends on the baseline: under the broader reading
// of the advisory P-384 is itself urgent, so only the target satisfies.
func TestAuthSatisfied(t *testing.T) {
	p := Default()
	for alg, want := range map[string]bool{"P-256": false, "RSA-2048": false, "Ed25519": false, "P-384": true,
		"RSA-3072": true, "RSA-4096": true, "ML-DSA-65": true, "mystery": false} {
		if got := p.AuthSatisfied(alg); got != want {
			t.Errorf("AuthSatisfied(%s) = %v, want %v", alg, got, want)
		}
	}
	strict, err := Parse([]byte("version: 1\nbaseline: assume-all-classical\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strict.AuthSatisfied("P-384") || !strict.AuthSatisfied("ML-DSA-65") {
		t.Fatal("assume-all-classical: only the target satisfies")
	}
	target, _ := Parse([]byte("version: 1\nauthentication:\n  mode: target\n"))
	if target.AuthSatisfied("P-384") || !target.AuthSatisfied("ML-DSA-44") {
		t.Fatal("target mode: a stopgap does not satisfy")
	}
}
