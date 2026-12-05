package openssh

import (
	"strings"
	"testing"
)

// Measured 5 December 2026 on builds of V_10_4_P1 and V_10_5_P1: ssh-keygen
// -t mldsa44-ed25519 succeeds there but writes the experimental
// ssh-mldsa44-ed25519@openssh.com type, and OpenSSH 10.6p2 refuses to load
// that key ("unknown or unsupported key type").
func TestKeygenSupportOn104(t *testing.T) {
	for v, want := range map[string]string{
		"10.4p1": "ssh-mldsa44-ed25519@openssh.com",
		"10.5p1": "ssh-mldsa44-ed25519@openssh.com",
		"10.2p1": "has no mldsa44-ed25519",
		"10.6p2": "yes",
	} {
		k := keygenSite{tool: toolKeygen, keyType: "ed25519", ro: runsOn{Version: v}}
		got := keygenSupport(k)
		if !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
		if strings.HasPrefix(v, "10.4") && !strings.Contains(got, "10.6 refuses") {
			t.Errorf("%s: %q", v, got)
		}
	}
}
