package policy

import "fmt"

// SSH is the ssh block of the policy file (version 2).
type SSH struct {
	// Profile mirrors key_exchange.profile for SSH key exchange:
	// aligned keeps no classical KEX besides the hybrids, compatible keeps
	// curve25519-sha256 for old clients, strict allows hybrids only.
	//
	// "Hybrids" differ between the two: aligned keeps both post-quantum
	// hybrids OpenSSH ships (mlkem768x25519-sha256 and the older
	// sntrup761x25519-sha512, the default from 9.0 to 9.9), so clients back
	// to OpenSSH 8.5 still connect; strict keeps only the ML-KEM hybrid.
	Profile Profile `yaml:"profile,omitempty" json:"profile,omitempty"`
	// RotateHostKeys enables the staged host key rotation to the hybrid
	// signature type. Old keys are kept until removal is confirmed safe.
	// Unset means enabled: phase 1 only adds a key and breaks no client.
	RotateHostKeys *bool `yaml:"rotate_host_keys,omitempty" json:"rotate_host_keys,omitempty"`
	// RemoveOldHostKeys enables phase 2 of the rotation: the classical host
	// keys are removed. It is a separate, later change. Even when enabled,
	// the recipe refuses to run while the compatibility report lists a host
	// or client that cannot accept the hybrid key type yet.
	RemoveOldHostKeys bool `yaml:"remove_old_host_keys,omitempty" json:"remove_old_host_keys,omitempty"`
}

// SSH algorithm names and the OpenSSH releases that introduced them.
const (
	SSHKexMLKEM      = "mlkem768x25519-sha256"              // OpenSSH 9.9; default first choice from 10.0
	SSHKexSNTRUP     = "sntrup761x25519-sha512"             // OpenSSH 9.9 under this name
	SSHKexSNTRUPOld  = "sntrup761x25519-sha512@openssh.com" // OpenSSH 8.5; default from 9.0
	SSHKexCurve      = "curve25519-sha256"
	SSHKexCurveOld   = "curve25519-sha256@libssh.org"
	SSHHybridHostKey = "ssh-mldsa44-ed25519" // OpenSSH 10.6
)

// Minimum OpenSSH releases, as major*100+minor.
const (
	SSHMinKex     = 909  // mlkem768x25519-sha256
	SSHMinHostKey = 1006 // ssh-mldsa44-ed25519 under its final name
)

func (s *SSH) validate() error {
	switch s.Profile {
	case "":
		s.Profile = Aligned
	case Aligned, Compatible, Strict:
	default:
		return fmt.Errorf("policy: ssh.profile must be aligned, compatible or strict, got %q", s.Profile)
	}
	if s.RemoveOldHostKeys && !s.Rotate() {
		return fmt.Errorf("policy: ssh.remove_old_host_keys needs ssh.rotate_host_keys; the old keys are only removed after the new one was added")
	}
	return nil
}

// Rotate reports whether the staged host key rotation is enabled.
func (s SSH) Rotate() bool { return s.RotateHostKeys == nil || *s.RotateHostKeys }

// Kex returns the server's KexAlgorithms list for the profile, most
// preferred first.
func (s SSH) Kex() []string {
	switch s.Profile {
	case Strict:
		return []string{SSHKexMLKEM}
	case Compatible:
		return []string{SSHKexMLKEM, SSHKexSNTRUP, SSHKexSNTRUPOld, SSHKexCurve, SSHKexCurveOld}
	}
	return []string{SSHKexMLKEM, SSHKexSNTRUP, SSHKexSNTRUPOld}
}

// AllowsKex reports whether a client offering only this method must be accepted.
func (s SSH) AllowsKex(name string) bool {
	for _, k := range s.Kex() {
		if k == name {
			return true
		}
	}
	return false
}
