package policy

import "fmt"

// Auth is the authentication block of the policy file (version 3).
type Auth struct {
	// Stopgap is what internal certificate authorities move to when ML-DSA is
	// not yet usable end to end: P-384 or RSA-3072, the NSA's stated stopgaps.
	Stopgap string `yaml:"stopgap,omitempty" json:"stopgap,omitempty"`
	// Target is the signature algorithm to use where every relying party
	// supports it.
	Target string `yaml:"target,omitempty" json:"target,omitempty"`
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
	return nil
}
