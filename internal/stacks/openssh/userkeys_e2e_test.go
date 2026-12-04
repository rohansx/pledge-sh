package openssh_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stacks/openssh"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/sshtest"
)

// End-to-end proofs for client configurations and user keys, with the real
// OpenSSH client and ssh-keygen against real sshd binaries (9.6p1 and
// 10.6p2 peers on the rig's network).

func allImages(t *testing.T) {
	t.Helper()
	for _, im := range []string{images.OpenSSH96, images.OpenSSH102, images.OpenSSH106} {
		sshtest.Image(t, im)
	}
}

func mustTest(t *testing.T, rep *harness.Report, id string) harness.Test {
	t.Helper()
	if rep == nil {
		t.Fatalf("no report for %s", id)
	}
	x, ok := rep.Test(id)
	if !ok {
		t.Fatalf("no test %s in the report", id)
	}
	return x
}

// cyphar/dotfiles pins HostKeyAlgorithms without the hybrid and puts
// mlkem768x25519-sha256 third. After the change the real OpenSSH 10.6p2
// client negotiates mlkem768x25519-sha256, verifies a host that has only an
// ssh-mldsa44-ed25519 host key, logs in with a hybrid user key, and still
// reaches OpenSSH 9.6p1.
func TestClientConfigCypharDotfiles(t *testing.T) {
	allImages(t)
	dir := realrepo.Checkout(t, realrepo.CypharDotfiles)
	ep := endpoint(t, dir, ".ssh/config", openssh.KindClient)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	// Before: the pinned HostKeyAlgorithms cannot verify a hybrid-only host.
	if k3 := mustTest(t, out.Before, "K3"); k3.Pass {
		t.Errorf("baseline K3 must fail: %+v", k3)
	}
	for _, id := range []string{"K1", "K2", "K3", "K4", "K6"} {
		if x := mustTest(t, out.After, id); !x.Pass {
			t.Errorf("%s failed after the change: %+v", id, x)
		}
	}
	if k2 := mustTest(t, out.After, "K2"); !strings.Contains(k2.Observed, "mlkem768x25519-sha256") {
		t.Errorf("K2 %+v", k2)
	}
	if k3 := mustTest(t, out.After, "K3"); !strings.Contains(k3.Observed, "ssh-mldsa44-ed25519") {
		t.Errorf("K3 %+v", k3)
	}
	if k4 := mustTest(t, out.After, "K4"); !strings.Contains(k4.Observed, "logged in") {
		t.Errorf("K4 %+v", k4)
	}
	wantDiff(t, out.Diff, "ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519", "+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512,curve25519-sha256@libssh.org")
	if added, removed := changed(out.Diff); added != 2 || removed != 2 {
		t.Errorf("two lines rewritten, nothing else: %s", out.Diff)
	}
}

// konstruktoid/ansible-role-hardening renders the client's HostKeyAlgorithms
// from the list sshd_config.j2 also renders, on platforms whose OpenSSH
// refuses ssh-mldsa44-ed25519 ("Bad key types"): a blocker, no change.
func TestClientConfigHardeningRoleBlocked(t *testing.T) {
	allImages(t)
	dir := realrepo.Checkout(t, realrepo.AnsibleRoleHardening)
	ep := endpoint(t, dir, "templates/etc/ssh/ssh_config.j2", openssh.KindClient)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("status %s diff %q", out.Status, out.Diff)
	}
	if !strings.Contains(out.Blocker, "10.0p1") || !strings.Contains(out.Blocker, "Bad key types") {
		t.Errorf("blocker must name the platform's OpenSSH and its error: %s", out.Blocker)
	}
}

// A client configuration copied into an Ubuntu 24.04 image: OpenSSH 9.6p1
// cannot read mlkem768x25519-sha256, so the change is blocked (seeded).
func TestClientConfigBlockedOn96(t *testing.T) {
	allImages(t)
	dir := writeTree(t, map[string]string{
		"ssh_config": "Host *\n    KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha256\n",
		"Dockerfile": "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y openssh-client\nCOPY ssh_config /etc/ssh/ssh_config\n",
	})
	ep := endpoint(t, dir, "ssh_config", openssh.KindClient)
	if ep.StackVersion != "9.6p1" {
		t.Fatalf("client version %q", ep.StackVersion)
	}
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || out.Finding.Code != finding.SSHTooOld || !strings.Contains(out.Blocker, "Bad SSH2 KexAlgorithms") {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
}

// strboul/workbench generates keys with community.crypto.openssh_keypair.
// After the change, ssh-keygen 10.6p2 run with the task's type makes an
// ssh-mldsa44-ed25519 key that logs in to sshd 10.6p2; OpenSSH 9.6p1
// refuses the same key.
func TestKeygenWorkbenchOpensshKeypair(t *testing.T) {
	allImages(t)
	dir := realrepo.Checkout(t, realrepo.StrboulWorkbench)
	ep := endpoint(t, dir, "system/arch/main/playbooks/ssh/keypairs_ed25519.yml", openssh.KindKeygen)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	if g1 := mustTest(t, out.Before, "G1"); g1.Pass || g1.Observed != "ssh-ed25519" {
		t.Errorf("baseline G1 %+v", g1)
	}
	if g1 := mustTest(t, out.After, "G1"); !g1.Pass || g1.Observed != "ssh-mldsa44-ed25519" {
		t.Errorf("G1 %+v", g1)
	}
	if g2 := mustTest(t, out.After, "G2"); !g2.Pass {
		t.Errorf("G2 %+v", g2)
	}
	if g3 := mustTest(t, out.After, "G3"); !strings.HasPrefix(g3.Observed, "refused (OpenSSH 9.6") {
		t.Errorf("G3 must show 9.6 refusing the key: %+v", g3)
	}
	wantDiff(t, out.Diff, "+    type: mldsa44-ed25519", "-    type: ed25519", "+    regenerate: never")
}

// libfuse/sshfs runs ssh-keygen on ubuntu-24.04 runners (OpenSSH 9.6p1).
func TestKeygenSSHFSBlockedOnRunner(t *testing.T) {
	allImages(t)
	dir := realrepo.Checkout(t, realrepo.LibfuseSSHFS)
	var ep finding.Endpoint
	for _, e := range detectAll(t, dir) {
		if e.File == ".github/workflows/build-ubuntu.yml" && e.Attrs["kind"] == openssh.KindKeygen {
			ep = e
		}
	}
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || !strings.Contains(out.Blocker, "ubuntu-24.04") || !strings.Contains(out.Blocker, "9.6p1") {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	// The baseline ran the site's flags in OpenSSH 9.6p1 itself.
	if out.Live.StackVersion != "9.6p1" {
		t.Errorf("live %q", out.Live.StackVersion)
	}
}

// hashicorp/hashicat-aws: Terraform's tls provider has no hybrid key type.
func TestKeygenTerraformBlocked(t *testing.T) {
	allImages(t)
	dir := realrepo.Checkout(t, realrepo.HashicatAWS)
	ep := endpoint(t, dir, "main.tf", openssh.KindKeygen)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || !strings.Contains(out.Blocker, "RSA, ECDSA and ED25519") {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
}

// ZeusWPI keeps its team's keys in an Ansible variable. Phase one for each
// holder is a blocker naming their keys and the steps; nothing changes.
func TestAuthorizedKeysZeusPhaseOne(t *testing.T) {
	allImages(t)
	dir := realrepo.Checkout(t, realrepo.ZeusAnsibleConfig)
	var holders []finding.Endpoint
	for _, e := range detectAll(t, dir) {
		if e.File == "vars/authorized_keys.yml" && e.Attrs["kind"] == openssh.KindKeyHolder {
			holders = append(holders, e)
		}
	}
	if len(holders) != 5 {
		t.Fatalf("%d holders", len(holders))
	}
	ran := 0
	for _, h := range holders {
		// The two holders with two keys each: one with security keys, one
		// with Ed25519 keys.
		if h.Attrs["classical"] != "2" {
			continue
		}
		sk := strings.Contains(h.Attrs["keys"], "sk-ssh-ed25519@openssh.com")
		ran++
		out := run(t, dir, h, policy.Default())
		if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "ssh-keygen -t mldsa44-ed25519") {
			t.Errorf("%s: %s %s", h.Attrs["holder"], out.Status, out.Blocker)
		}
		if sk != strings.Contains(out.Blocker, "hardware security key") {
			t.Errorf("sk keys must be called out: %s", out.Blocker)
		}
		// The baseline installed the list (throwaway keys) and found no
		// hybrid key for the holder.
		if a2 := mustTest(t, out.Before, "A2"); a2.Pass {
			t.Errorf("A2 %+v", a2)
		}
	}
	if ran != 2 {
		t.Errorf("%d holders with two keys, want 2", ran)
	}
}

// Phase two (seeded: no pinned repository commits a hybrid key beside a
// classical one). The classical line is removed, the hybrid key's line
// still logs in to OpenSSH 10.6p2, and the removed key no longer does.
func TestAuthorizedKeysPhaseTwo(t *testing.T) {
	allImages(t)
	hy, err := os.ReadFile(filepath.Join("testdata", "mldsa44_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	dir := writeTree(t, map[string]string{
		"deploy/authorized_keys": "restrict " + ed + " dana@laptop\n" + strings.TrimSpace(string(hy)) + " dana@laptop\n",
	})
	ep := endpoint(t, dir, "deploy/authorized_keys", openssh.KindKeyHolder)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	// Before: both keys log in; A3 fails because the classical key still does.
	if a3 := mustTest(t, out.Before, "A3"); a3.Pass {
		t.Errorf("baseline A3 %+v", a3)
	}
	if a2 := mustTest(t, out.After, "A2"); !a2.Pass {
		t.Errorf("A2 %+v", a2)
	}
	if a3 := mustTest(t, out.After, "A3"); !a3.Pass || !strings.Contains(a3.Observed, "refused") {
		t.Errorf("A3 %+v", a3)
	}
	wantDiff(t, out.Diff, "-restrict ssh-ed25519 ")
	if added, removed := changed(out.Diff); added != 0 || removed != 1 {
		t.Errorf("one line removed: %s", out.Diff)
	}
}

// Phase two is held back while a server in the repository runs OpenSSH
// 9.6p1 (seeded).
func TestAuthorizedKeysPhaseTwoBlockedBy96(t *testing.T) {
	allImages(t)
	hy, err := os.ReadFile(filepath.Join("testdata", "mldsa44_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	const ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	dir := writeTree(t, map[string]string{
		"deploy/authorized_keys": ed + " dana@laptop\n" + strings.TrimSpace(string(hy)) + " dana@laptop\n",
		"Dockerfile":             "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y openssh-server\nCOPY sshd_config /etc/ssh/sshd_config\n",
		"sshd_config":            "Port 22\nPasswordAuthentication no\n",
	})
	ep := endpoint(t, dir, "deploy/authorized_keys", openssh.KindKeyHolder)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || !strings.Contains(out.Blocker, "OpenSSH 9.6p1") || out.Diff != "" {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
}

// Part of the server recipe: a server that already has the hybrid host key
// but pins PubkeyAcceptedAlgorithms without the type gains it (seeded), and
// sshd -T on OpenSSH 10.6p2 shows the type accepted.
func TestServerPubkeyAcceptedExtended(t *testing.T) {
	allImages(t)
	dir := writeTree(t, map[string]string{
		"sshd_config": "Port 22\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\nPubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512\nPasswordAuthentication no\n",
	})
	ep := endpoint(t, dir, "sshd_config", openssh.KindHostKey)
	out := run(t, dir, withImage(ep, images.OpenSSH106), policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.SSHUserKeyClassical {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if e3 := mustTest(t, out.Before, "E3"); e3.Pass {
		t.Errorf("baseline E3 %+v", e3)
	}
	if e3 := mustTest(t, out.After, "E3"); !e3.Pass {
		t.Errorf("E3 %+v", e3)
	}
	wantDiff(t, out.Diff, "+PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512")
}

func detectAll(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := openssh.Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}
