package policy

import (
	"strings"
	"testing"
)

func TestSSHDefaults(t *testing.T) {
	p := Default()
	if p.SSH.Profile != Aligned || !p.SSH.Rotate() || p.SSH.RemoveOldHostKeys {
		t.Fatalf("%+v", p.SSH)
	}
	if got := strings.Join(p.SSH.Kex(), ","); got != "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com" {
		t.Errorf("aligned kex: %s", got)
	}
	if p.SSH.AllowsKex("curve25519-sha256") {
		t.Error("aligned keeps no classical key exchange")
	}
}

func TestSSHProfiles(t *testing.T) {
	p, err := Parse([]byte("version: 1\nssh:\n  profile: compatible\n  rotate_host_keys: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.SSH.AllowsKex("curve25519-sha256") || !p.SSH.AllowsKex("curve25519-sha256@libssh.org") || p.SSH.AllowsKex("ecdh-sha2-nistp256") || p.SSH.Rotate() {
		t.Errorf("%+v %v", p.SSH, p.SSH.Kex())
	}
	p, err = Parse([]byte("version: 1\nssh:\n  profile: strict\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.SSH.Kex(), ","); got != "mlkem768x25519-sha256" {
		t.Errorf("strict kex: %s", got)
	}
	if _, err := Parse([]byte("version: 1\nssh:\n  profile: cnsa2\n")); err == nil {
		t.Error("cnsa2 is not an SSH profile")
	}
}

// Phase 2 cannot be switched on without phase 1.
func TestSSHRemoveNeedsRotate(t *testing.T) {
	if _, err := Parse([]byte("version: 1\nssh:\n  rotate_host_keys: false\n  remove_old_host_keys: true\n")); err == nil {
		t.Fatal("remove_old_host_keys without rotate_host_keys must be rejected")
	}
	p, err := Parse([]byte("version: 1\nssh:\n  remove_old_host_keys: true\n"))
	if err != nil || !p.SSH.RemoveOldHostKeys {
		t.Fatalf("%v %+v", err, p)
	}
}
