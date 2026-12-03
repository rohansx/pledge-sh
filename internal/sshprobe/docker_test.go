package sshprobe_test

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/sshprobe"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/sshtest"
)

// These tests talk to real sshd binaries in containers. Versions verified
// (read from each server's banner on the wire):
//
//	OpenSSH 9.6p1  (Ubuntu 24.04 package): offers sntrup761x25519-sha512@openssh.com, no mlkem
//	OpenSSH 10.2p1 (Ubuntu 26.04 package): offers mlkem768x25519-sha256 first; no ssh-mldsa44-ed25519
//	OpenSSH 10.6p2 (built from source):    offers both mlkem768x25519-sha256 and ssh-mldsa44-ed25519

var classicalHostKeys = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"}

func TestRealSSHD106(t *testing.T) {
	srv := sshtest.Start(t, images.OpenSSH106, "")
	res, err := sshprobe.Probe(srv.Addr, sshprobe.Spec{
		Kex:     []string{sshprobe.KexMLKEM768X25519, sshprobe.KexCurve25519, "ext-info-c", "kex-strict-c-v00@openssh.com"},
		HostKey: append([]string{sshprobe.HostKeyMLDSA44Ed25519}, classicalHostKeys...)})
	if err != nil {
		t.Fatal(err)
	}
	t.Log(res.Transcript)
	if res.Version != "10.6" {
		t.Errorf("version %q", res.Version)
	}
	if res.Outcome != sshprobe.Negotiated || res.Kex != sshprobe.KexMLKEM768X25519 || res.HostKey != sshprobe.HostKeyMLDSA44Ed25519 {
		t.Fatalf("%s kex=%s hostkey=%s", res.Outcome, res.Kex, res.HostKey)
	}
	// The server accepted the hybrid exchange and its ML-DSA-44+Ed25519
	// signature over the exchange hash verifies in pure Go.
	if !res.Exchanged || !res.SignatureChecked || !res.SignatureOK || !res.NewKeys {
		t.Fatalf("exchanged=%v checked=%v ok=%v newkeys=%v reason=%s", res.Exchanged, res.SignatureChecked, res.SignatureOK, res.NewKeys, res.Reason)
	}
	// The fingerprint read from the wire is the one ssh-keygen prints.
	out, err := srv.Exec("ssh-keygen", "-lf", "/etc/ssh/ssh_host_mldsa44_ed25519_key.pub")
	if err != nil || !strings.Contains(out, res.Fingerprint) {
		t.Errorf("fingerprint %s not in %q (%v)", res.Fingerprint, out, err)
	}

	// Every classical host key algorithm, over every exchange the probe drives.
	for _, kex := range []string{sshprobe.KexCurve25519, "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", sshprobe.KexMLKEM768X25519} {
		for _, hk := range classicalHostKeys {
			res, err := sshprobe.Probe(srv.Addr, sshprobe.Spec{Kex: []string{kex}, HostKey: []string{hk}})
			if err != nil {
				t.Fatal(err)
			}
			if res.Outcome != sshprobe.Negotiated || !res.Exchanged || !res.SignatureOK {
				t.Errorf("%s/%s: %s exchanged=%v sig=%v %s", kex, hk, res.Outcome, res.Exchanged, res.SignatureOK, res.Reason)
			}
		}
	}

	// The earlier hybrid is negotiated but the probe cannot drive it.
	res, err = sshprobe.Probe(srv.Addr, sshprobe.Spec{Kex: []string{sshprobe.KexSNTRUP761X25519}, HostKey: classicalHostKeys})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != sshprobe.Negotiated || res.Kex != sshprobe.KexSNTRUP761X25519 || res.Exchanged {
		t.Errorf("sntrup: %s %s exchanged=%v", res.Outcome, res.Kex, res.Exchanged)
	}
}

func TestRealSSHD102(t *testing.T) {
	srv := sshtest.Start(t, images.OpenSSH102, "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512\n")
	res, err := sshprobe.Probe(srv.Addr, sshprobe.Spec{Kex: []string{sshprobe.KexMLKEM768X25519, sshprobe.KexCurve25519}, HostKey: classicalHostKeys})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "10.2p1" || res.Kex != sshprobe.KexMLKEM768X25519 || !res.Exchanged || !res.SignatureOK {
		t.Fatalf("version=%s kex=%s exchanged=%v sig=%v\n%s", res.Version, res.Kex, res.Exchanged, res.SignatureOK, res.Transcript)
	}
	if res.OffersHostKey(sshprobe.HostKeyMLDSA44Ed25519) {
		t.Error("OpenSSH 10.2 cannot offer ssh-mldsa44-ed25519")
	}
	// A classical-only client is refused, and the server hangs up.
	res, err = sshprobe.Probe(srv.Addr, sshprobe.Spec{Kex: []string{sshprobe.KexCurve25519, "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}, HostKey: classicalHostKeys})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != sshprobe.NoMatch || !strings.Contains(res.Transcript, "connection closed") {
		t.Fatalf("%s\n%s", res.Outcome, res.Transcript)
	}
}

func TestRealSSHD96(t *testing.T) {
	srv := sshtest.Start(t, images.OpenSSH96, "")
	res, err := sshprobe.Probe(srv.Addr, sshprobe.Spec{Kex: []string{sshprobe.KexMLKEM768X25519, sshprobe.KexSNTRUP761X25519, sshprobe.KexSNTRUP761X25519O, sshprobe.KexCurve25519}, HostKey: classicalHostKeys})
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "9.6p1" || res.OffersKex(sshprobe.KexMLKEM768X25519) || res.Kex != sshprobe.KexSNTRUP761X25519O {
		t.Fatalf("version=%s kex=%s offered=%v", res.Version, res.Kex, res.ServerKex)
	}
}
