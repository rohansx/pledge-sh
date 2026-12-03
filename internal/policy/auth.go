package policy

import "fmt"

// AuthMode says how far authentication endpoints are moved.
type AuthMode string

const (
	// AuthModeStopgap moves internal certificate authorities to the stopgap
	// (P-384 or RSA-3072). It is the default: ML-DSA is not yet usable end
	// to end in most estates.
	AuthModeStopgap AuthMode = "stopgap"
	// AuthModeTarget moves straight to the target (ML-DSA) where the tool
	// that issues the certificate is known to support it. Everything else
	// becomes a blocker that names the component without ML-DSA.
	AuthModeTarget AuthMode = "target"
)

// Auth is the authentication block of the policy file (version 3).
type Auth struct {
	// Stopgap is what internal certificate authorities move to when ML-DSA is
	// not yet usable end to end: P-384 or RSA-3072, the NSA's stated stopgaps.
	Stopgap string `yaml:"stopgap,omitempty" json:"stopgap,omitempty"`
	// Target is the signature algorithm to use where every relying party
	// supports it.
	Target string `yaml:"target,omitempty" json:"target,omitempty"`
	// Mode is stopgap (default) or target. See AuthMode.
	Mode AuthMode `yaml:"mode,omitempty" json:"mode,omitempty"`
}

func (a *Auth) validate() error {
	switch a.Stopgap {
	case "":
		a.Stopgap = "P-384"
	case "P-384", "RSA-3072", "RSA-4096":
	default:
		return fmt.Errorf("policy: authentication.stopgap must be P-384, RSA-3072 or RSA-4096, got %q", a.Stopgap)
	}
	switch a.Target {
	case "":
		a.Target = "ML-DSA-65"
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
	default:
		return fmt.Errorf("policy: authentication.target must be ML-DSA-44, ML-DSA-65 or ML-DSA-87, got %q", a.Target)
	}
	switch a.Mode {
	case "":
		a.Mode = AuthModeStopgap
	case AuthModeStopgap, AuthModeTarget:
	default:
		return fmt.Errorf("policy: authentication.mode must be stopgap or target, got %q", a.Mode)
	}
	return nil
}

// WantsTarget reports whether the policy asks for ML-DSA now.
func (a Auth) WantsTarget() bool { return a.Mode == AuthModeTarget }

// Goal is the algorithm a fix moves to under this policy's mode.
func (a Auth) Goal() string {
	if a.WantsTarget() {
		return a.Target
	}
	return a.Stopgap
}

// AuthSatisfied reports whether a signature key algorithm needs no change
// under this policy: a target algorithm always, a stopgap unless the mode is
// target. Algorithms the policy does not know never satisfy it.
func (p *Policy) AuthSatisfied(alg string) bool {
	switch p.Classify(alg) {
	case Target:
		return true
	case Stopgap:
		return !p.Auth.WantsTarget()
	}
	return false
}
