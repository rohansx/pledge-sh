package sshharness_test

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/sshharness"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/sshtest"
)

// Verified against real sshd binaries: OpenSSH 9.6p1 (Ubuntu 24.04),
// 10.2p1 (Ubuntu 26.04) and 10.6p2 (built from source, tag V_10_6_P2).

const alignedKex = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\n"

func sshPolicy(t *testing.T, yaml string) policy.SSH {
	t.Helper()
	p, err := policy.Parse([]byte("version: 1\nssh:\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	return p.SSH
}

func run(t *testing.T, srv *sshtest.Server, ssh policy.SSH, hostKeys bool, base *harness.Report) *harness.Report {
	t.Helper()
	rep, err := sshharness.Run(sshharness.Options{Addr: srv.Addr, SSH: ssh, HostKeys: hostKeys, Baseline: base,
		ConfigTest: func() (string, error) { return srv.Exec("/usr/sbin/sshd", "-t", "-f", "/pledge/sshd_config") },
		Client: func(args string) (string, error) {
			return srv.Exec("sh", "-c", "ssh -V 2>&1; ssh -Q kex; ssh -Q key; ssh -v -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none "+args+" pledge-probe@127.0.0.1 true 2>&1; true")
		}})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range rep.Tests {
		t.Logf("%s pass=%v skipped=%v expected=%q before=%q observed=%q detail=%q", x.ID, x.Pass, x.Skipped, x.Expected, x.Before, x.Observed, x.Detail)
	}
	return rep
}

func failed(rep *harness.Report) string { return strings.Join(rep.Failed(), ",") }

// A stock 10.6 server already prefers the hybrid, but its defaults keep
// classical key exchange: under the aligned profile only S2 fails.
func TestDefaults106(t *testing.T) {
	srv := sshtest.Start(t, images.OpenSSH106, "")
	// The host key suite records the key exchange without judging it.
	hk := run(t, srv, policy.Default().SSH, true, nil)
	if failed(hk) != "" {
		t.Fatalf("host key suite failed=%s", failed(hk))
	}
	if _, ok := hk.Test("E1"); ok {
		t.Error("E1 belongs to the key exchange suite")
	}
	if x, ok := hk.Test("E2"); !ok || !x.Pass || x.Skipped {
		t.Errorf("E2: %+v", x)
	}
	rep := run(t, srv, policy.Default().SSH, false, nil)
	if failed(rep) != "S2" || rep.Negotiated != "mlkem768x25519-sha256" || rep.Profile != policy.Aligned {
		t.Fatalf("failed=%s negotiated=%s", failed(rep), rep.Negotiated)
	}
	s2, _ := rep.Test("S2")
	if s2.Observed != "curve25519-sha256: connected; ecdh-sha2-nistp*: connected; diffie-hellman-*: refused; sntrup761x25519-sha512: connected" {
		t.Errorf("S2 observed %q", s2.Observed)
	}
	// ssh-keygen -A on 10.6 creates the hybrid host key, so S3 holds, and
	// the image's own client authenticates the host with it.
	for _, id := range []string{"S3", "S6", "E1"} {
		if x, ok := rep.Test(id); !ok || !x.Pass || x.Skipped {
			t.Errorf("%s: %+v", id, x)
		}
	}
	if len(rep.ChainSHA256) != 4 || rep.TranscriptsSHA256 == "" || !strings.Contains(rep.Transcripts, "KEX_ECDH_REPLY") {
		t.Errorf("host keys recorded: %v", rep.ChainSHA256)
	}
}

func TestProfiles106(t *testing.T) {
	aligned := sshtest.Start(t, images.OpenSSH106, alignedKex)
	if rep := run(t, aligned, policy.Default().SSH, true, nil); !rep.Pass {
		t.Fatalf("aligned config under aligned profile: failed %s", failed(rep))
	}
	// The same server is too permissive for strict (it keeps sntrup) and too
	// narrow for compatible (it refuses curve25519).
	if rep := run(t, aligned, sshPolicy(t, "  profile: strict\n"), false, nil); failed(rep) != "S2" {
		t.Errorf("strict: failed %s", failed(rep))
	}
	if rep := run(t, aligned, sshPolicy(t, "  profile: compatible\n"), false, nil); failed(rep) != "S2" {
		t.Errorf("compatible: failed %s", failed(rep))
	}
	compat := sshtest.Start(t, images.OpenSSH106, "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org\n")
	rep := run(t, compat, sshPolicy(t, "  profile: compatible\n"), false, nil)
	if !rep.Pass {
		t.Fatalf("compatible config under compatible profile: failed %s", failed(rep))
	}
	if s2, _ := rep.Test("S2"); !strings.Contains(s2.Cases[0].Observed, "connected (curve25519-sha256)") {
		t.Errorf("S2 %+v", s2.Cases)
	}
}

// S5 compares keys with the baseline: the same server passes, a server with
// different keys (as if the old key had been replaced) fails.
func TestBaselineComparison(t *testing.T) {
	a := sshtest.Start(t, images.OpenSSH106, alignedKex)
	base := run(t, a, policy.Default().SSH, true, nil)
	again := run(t, a, policy.Default().SSH, true, base)
	if !again.Pass {
		t.Fatalf("same server: failed %s", failed(again))
	}
	if s5, _ := again.Test("S5"); s5.Before == "" || s5.Expected != "every host key served before is still served, unchanged" {
		t.Errorf("S5 %+v", s5)
	}
	b := sshtest.Start(t, images.OpenSSH106, alignedKex)
	other := run(t, b, policy.Default().SSH, true, base)
	if s5, _ := other.Test("S5"); s5.Pass || !strings.Contains(s5.Detail, "ssh-ed25519 changed from SHA256:") {
		t.Fatalf("replaced keys must fail S5: %+v", s5)
	}
	// Dropping a key type that was served before fails S3 and S5.
	c := sshtest.Start(t, images.OpenSSH106, alignedKex+"HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\n")
	dropped := run(t, c, policy.Default().SSH, true, base)
	s3, _ := dropped.Test("S3")
	s5, _ := dropped.Test("S5")
	if s3.Pass || !strings.Contains(s3.Detail, "no longer offered") || s5.Pass || !strings.Contains(s5.Detail, "ssh-rsa is no longer served") {
		t.Fatalf("S3 %+v\nS5 %+v", s3, s5)
	}
}

// OpenSSH 10.2 has the hybrid key exchange but no hybrid host keys: the key
// exchange suite passes, the host key suite fails S3 and says why.
func TestRotationNeeds106(t *testing.T) {
	srv := sshtest.Start(t, images.OpenSSH102, alignedKex)
	if rep := run(t, srv, policy.Default().SSH, false, nil); !rep.Pass || rep.LeafKeyType != "OpenSSH 10.2p1" {
		t.Fatalf("kex suite on 10.2: failed %s (%s)", failed(rep), rep.LeafKeyType)
	}
	rep := run(t, srv, policy.Default().SSH, true, nil)
	s3, _ := rep.Test("S3")
	if failed(rep) != "S3" || s3.Detail != "the server does not offer ssh-mldsa44-ed25519" {
		t.Fatalf("failed=%s S3=%+v", failed(rep), s3)
	}
	// E2 is skipped, not failed: the 10.2 client does not know the key type.
	if e2, _ := rep.Test("E2"); !e2.Skipped {
		t.Errorf("E2 %+v", e2)
	}
	// With rotation switched off in the policy, S3 is only recorded.
	if rep := run(t, srv, sshPolicy(t, "  rotate_host_keys: false\n"), true, nil); !rep.Pass {
		t.Errorf("rotation off: failed %s", failed(rep))
	}
}

// OpenSSH 9.6 cannot negotiate the hybrid at all.
func TestNoMLKEMOn96(t *testing.T) {
	srv := sshtest.Start(t, images.OpenSSH96, "")
	rep := run(t, srv, policy.Default().SSH, false, nil)
	s1, _ := rep.Test("S1")
	if s1.Pass || s1.Observed != "sntrup761x25519-sha512@openssh.com" || s1.Detail != "the server does not offer mlkem768x25519-sha256" {
		t.Fatalf("S1 %+v", s1)
	}
	if e1, _ := rep.Test("E1"); !e1.Skipped {
		t.Errorf("E1 %+v", e1)
	}
}

// Phase 2: once the hybrid key is served and the policy asks for removal,
// the suite expects the classical keys to be gone and old clients refused.
func TestPhase2Expectations(t *testing.T) {
	remove := sshPolicy(t, "  remove_old_host_keys: true\n")
	both := sshtest.Start(t, images.OpenSSH106, alignedKex)
	base := run(t, both, remove, true, nil)
	if failed(base) != "S3,S6" {
		t.Fatalf("server that still has classical keys: failed %s", failed(base))
	}
	// The same server, judged as the result of phase 2, still fails: nothing was removed.
	if rep := run(t, both, remove, true, base); failed(rep) != "S3,S6" {
		t.Fatalf("failed %s", failed(rep))
	}
	// Without the policy switch the same server is simply in phase 1.
	if rep := run(t, both, policy.Default().SSH, true, nil); !rep.Pass {
		t.Fatalf("phase 1: failed %s", failed(rep))
	}
}
