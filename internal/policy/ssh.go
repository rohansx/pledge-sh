package policy

import "fmt"

// SSH is the ssh block of the policy file (version 2).
type SSH struct {
	// Profile mirrors key_exchange.profile for SSH key exchange:
	// aligned keeps no classical KEX besides the hybrids, compatible keeps
	// curve25519-sha256 for old clients, strict allows hybrids only.
	Profile Profile `yaml:"profile,omitempty" json:"profile,omitempty"`
	// RotateHostKeys enables the staged host key rotation to the hybrid
	// signature type. Old keys are kept until removal is confirmed safe.
	RotateHostKeys *bool `yaml:"rotate_host_keys,omitempty" json:"rotate_host_keys,omitempty"`
}

func (s *SSH) validate() error {
	switch s.Profile {
	case "":
		s.Profile = Aligned
	case Aligned, Compatible, Strict:
	default:
		return fmt.Errorf("policy: ssh.profile must be aligned, compatible or strict, got %q", s.Profile)
	}
	return nil
}
