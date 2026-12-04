package openssh_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/openssh"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/sshtest"
)

// End-to-end tests through fix.Engine against real sshd binaries:
// OpenSSH 9.6p1 (Ubuntu 24.04 package), 10.2p1 (Ubuntu 26.04 package) and
// 10.6p2 (built from source, tag V_10_6_P2). The stock images are built by
// package sshtest on first use.

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func endpoint(t *testing.T, dir, file, kind string) finding.Endpoint {
	t.Helper()
	st, _ := stack.Get("openssh")
	eps, err := st.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.File == file && e.Attrs["kind"] == kind {
			return e
		}
	}
	t.Fatalf("no %s endpoint in %s (have %d)", kind, file, len(eps))
	return finding.Endpoint{}
}

func withImage(ep finding.Endpoint, img string) finding.Endpoint {
	attrs := map[string]string{"test_image": img}
	for k, v := range ep.Attrs {
		attrs[k] = v
	}
	ep.Attrs = attrs
	return ep
}

func pol(t *testing.T, ssh string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte("version: 1\nssh:\n" + ssh))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t *testing.T, dir string, ep finding.Endpoint, p *policy.Policy) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status=%s code=%s blocker=%q rig=%v live=%q", out.Status, out.Finding.Code, out.Blocker, out.RigNotes, out.Live.StackVersion)
	if out.After != nil {
		for _, x := range out.After.Tests {
			t.Logf("  %s pass=%v before=%q after=%q %s", x.ID, x.Pass, x.Before, x.Observed, x.Detail)
		}
	} else if out.Before != nil {
		for _, x := range out.Before.Tests {
			t.Logf("  baseline %s pass=%v observed=%q %s", x.ID, x.Pass, x.Observed, x.Detail)
		}
	}
	if out.Diff != "" {
		t.Logf("diff:\n%s", out.Diff)
	}
	return out
}

func wantDiff(t *testing.T, diff string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(diff, l) {
			t.Errorf("diff lacks %q", l)
		}
	}
}

const alignedList = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"

// splunk/eventgen pins classical key exchange in the sshd_config its image
// ships. Pledge confirms that on the wire, rewrites the one line, and proves
// the result. The repository's image cannot be built from a checkout (it
// copies a build artefact), so the file is tested as written on stock
// OpenSSH 10.6p2.
func TestFixEventgenKex(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	dir := realrepo.Checkout(t, realrepo.SplunkEventgen)
	ep := endpoint(t, dir, "dockerfiles/sshd_config", openssh.KindKex)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Before.Pass || !out.After.Pass || !out.Finding.Confirmed || out.Finding.Code != finding.SSHKexClassical {
		t.Fatalf("before.pass=%v after.pass=%v finding=%+v", out.Before.Pass, out.After.Pass, out.Finding)
	}
	s1, _ := out.After.Test("S1")
	if s1.Before != "curve25519-sha256@libssh.org" || s1.Observed != "mlkem768x25519-sha256" {
		t.Errorf("S1 before=%q after=%q", s1.Before, s1.Observed)
	}
	wantDiff(t, out.Diff,
		"-KexAlgorithms curve25519-sha256@libssh.org,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256",
		"+KexAlgorithms "+alignedList)
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "dockerfiles/sshd_config" || strings.Count(out.Diff, "\n+") != 2 {
		t.Errorf("exactly one line may change: %v\n%s", out.ChangedFiles, out.Diff)
	}
	if out.Recipe != openssh.RecipeVersion || len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "full:") || out.Live.StackVersion != "10.6p2" {
		t.Errorf("recipe=%q rig=%v live=%q", out.Recipe, out.RigNotes, out.Live.StackVersion)
	}
	// Three kinds of classical-only clients connected before and are refused now.
	if len(out.Affected) != 3 {
		t.Errorf("affected: %v", out.Affected)
	}
	// The host key was not touched by a key exchange change.
	if s5, _ := out.After.Test("S5"); !s5.Pass || s5.Before == "" {
		t.Errorf("S5 %+v", s5)
	}
	// The customer's checkout is never modified.
	data, _ := os.ReadFile(filepath.Join(dir, "dockerfiles/sshd_config"))
	if !strings.Contains(string(data), "KexAlgorithms curve25519-sha256@libssh.org") {
		t.Error("original working copy was modified")
	}
}

// The same repository's host key: phase 1 of the staged rotation on OpenSSH
// 10.6p2. A HostKey line is added, the RSA key stays and keeps its
// fingerprint, and the Dockerfile gets the step that creates the new key.
func TestFixEventgenHostKeyPhase1(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	dir := realrepo.Checkout(t, realrepo.SplunkEventgen)
	ep := endpoint(t, dir, "dockerfiles/sshd_config", openssh.KindHostKey)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.SSHHostKeyClassical {
		t.Fatalf("status %s code %s: %s %+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	if failed := strings.Join(out.Before.Failed(), ","); !strings.Contains(failed, "S3") {
		t.Errorf("baseline must fail S3, failed: %s", failed)
	}
	s3, _ := out.After.Test("S3")
	if s3.Before != "rsa-sha2-512,rsa-sha2-256" || s3.Observed != "rsa-sha2-512,rsa-sha2-256,ssh-mldsa44-ed25519" {
		t.Errorf("S3 before=%q after=%q", s3.Before, s3.Observed)
	}
	// The old key was not replaced: same fingerprint before and after.
	s5, _ := out.After.Test("S5")
	if !s5.Pass || len(s5.Cases) != 2 || s5.Cases[1].Client != "ssh-rsa" || s5.Cases[1].Expected != s5.Cases[1].Observed || s5.Cases[0].Expected != "new key" {
		t.Errorf("S5 %+v", s5)
	}
	if s6, _ := out.After.Test("S6"); !s6.Pass || s6.Observed != "host authenticated with rsa-sha2-512" {
		t.Errorf("S6 %+v", s6)
	}
	// The real OpenSSH 10.6 client authenticates the host by its hybrid key.
	if e2, _ := out.After.Test("E2"); !e2.Pass || e2.Skipped {
		t.Errorf("E2 %+v", e2)
	}
	wantDiff(t, out.Diff, "+HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key",
		`+RUN ssh-keygen -q -t mldsa44-ed25519 -N "" -f /etc/ssh/ssh_host_mldsa44_ed25519_key`)
	if added, removed := changed(out.Diff); added != 2 || removed != 0 || len(out.ChangedFiles) != 2 {
		t.Errorf("only two added lines expected: %v\n%s", out.ChangedFiles, out.Diff)
	}
	if strings.Contains(out.Diff, "PRIVATE KEY") {
		t.Error("a private key must never appear in a change")
	}
}

// The same change on OpenSSH 10.2p1, which has no ssh-mldsa44-ed25519: the
// outcome is an SSH-TOO-OLD blocker naming the version read from the
// running sshd, and no change.
func TestHostKeyRotationBlockedOn102(t *testing.T) {
	sshtest.Image(t, images.OpenSSH102)
	dir := realrepo.Checkout(t, realrepo.SplunkEventgen)
	ep := withImage(endpoint(t, dir, "dockerfiles/sshd_config", openssh.KindHostKey), images.OpenSSH102)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || out.After != nil {
		t.Fatalf("status %s diff %q", out.Status, out.Diff)
	}
	if out.Finding.Code != finding.SSHTooOld || out.Finding.Status != finding.StatusBlocked || !strings.Contains(out.Blocker, "OpenSSH 10.2p1") || !strings.Contains(out.Blocker, "10.6") {
		t.Fatalf("finding %s %s: %s", out.Finding.Code, out.Finding.Status, out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || out.Live.StackVersion != "10.2p1" {
		t.Fatalf("a blocked outcome still carries the baseline: %+v live=%q", out.Before, out.Live.StackVersion)
	}
	// The key exchange of the same file is fixable on 10.2.
	kex := withImage(endpoint(t, dir, "dockerfiles/sshd_config", openssh.KindKex), images.OpenSSH102)
	if out := run(t, dir, kex, policy.Default()); out.Status != fix.Fixed || out.Live.StackVersion != "10.2p1" {
		t.Fatalf("kex on 10.2: %s %s", out.Status, out.Blocker)
	}
}

// drduh/config already lists the hybrid first but keeps classical methods.
// Under aligned they go; under compatible curve25519 stays.
func TestFixDrduhProfiles(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	dir := realrepo.Checkout(t, realrepo.DrduhConfig)
	ep := endpoint(t, dir, "sshd_config", openssh.KindKex)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	if failed := strings.Join(out.Before.Failed(), ","); failed != "S2" {
		t.Errorf("only S2 fails before: %s", failed)
	}
	wantDiff(t, out.Diff, "-KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group16-sha512",
		"+KexAlgorithms "+alignedList)
	out = run(t, dir, ep, pol(t, "  profile: compatible\n"))
	if out.Status != fix.Fixed {
		t.Fatalf("compatible: status %s: %s", out.Status, out.Blocker)
	}
	wantDiff(t, out.Diff, "+KexAlgorithms "+alignedList+",curve25519-sha256,curve25519-sha256@libssh.org")
	if s2, _ := out.After.Test("S2"); !strings.HasPrefix(s2.Observed, "curve25519-sha256: connected; ecdh-sha2-nistp*: refused") {
		t.Errorf("S2 %q", s2.Observed)
	}
	// Host keys: /etc/ssh/ssh_host_key with HostKeyAlgorithms pinned.
	hk := endpoint(t, dir, "sshd_config", openssh.KindHostKey)
	out = run(t, dir, hk, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("host keys: status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	wantDiff(t, out.Diff, "+HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key",
		"-HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256,ssh-ed25519", "+HostKeyAlgorithms ssh-mldsa44-ed25519,rsa-sha2-512,rsa-sha2-256,ssh-ed25519")
	manual := false
	for _, n := range out.Notes {
		manual = manual || strings.Contains(n, "Generate the new host key on each host")
	}
	if !manual {
		t.Errorf("no provisioning exists in this repository; the manual step must be stated: %v", out.Notes)
	}
}

// roots/trellis: the list lives in the role's defaults. The edit goes there,
// and the role gets a task that creates the new host key on the host.
func TestFixTrellis(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	dir := realrepo.Checkout(t, realrepo.RootsTrellis)
	ep := endpoint(t, dir, "roles/sshd/defaults/main.yml", openssh.KindKex)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	wantDiff(t, out.Diff, "-  - curve25519-sha256@libssh.org", "-  - diffie-hellman-group-exchange-sha256",
		"+  - mlkem768x25519-sha256", "+  - sntrup761x25519-sha512", "+  - sntrup761x25519-sha512@openssh.com")
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "roles/sshd/defaults/main.yml" || !strings.HasPrefix(out.RigNotes[0], "extract:") {
		t.Errorf("files %v rig %v", out.ChangedFiles, out.RigNotes)
	}
	hk := endpoint(t, dir, "roles/sshd/defaults/main.yml", openssh.KindHostKey)
	out = run(t, dir, hk, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("host keys: status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	wantDiff(t, out.Diff, "+  - /etc/ssh/ssh_host_mldsa44_ed25519_key", "+  command: ssh-keygen -q -t mldsa44-ed25519", "+    creates: /etc/ssh/ssh_host_mldsa44_ed25519_key")
	if strings.Contains(out.Diff, "\n-  - /etc/ssh") || len(out.ChangedFiles) != 2 {
		t.Errorf("existing keys must stay: %v\n%s", out.ChangedFiles, out.Diff)
	}
}

// ovh/the-bastion computes its lists in template code: nothing is guessed,
// nothing is changed.
func TestBastionIsNotGuessedAt(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.OVHBastion)
	ep := endpoint(t, dir, "etc/ssh/sshd_config.tmpl", openssh.KindKex)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || out.Before != nil {
		t.Fatalf("status %s diff %q", out.Status, out.Diff)
	}
}

const ubuntuDockerfile = `FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd && ssh-keygen -A
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
`

// The repository builds its own image on Ubuntu 24.04, whose OpenSSH 9.6 has
// no ML-KEM. The prerequisite step moves the base image; the suite proves
// the hybrid on the rebuilt image. The host key rotation on the same image
// is blocked: the newest Ubuntu ships OpenSSH 10.2.
func TestBuildRigUpgradesBaseImage(t *testing.T) {
	sshtest.NeedDocker(t)
	dir := writeTree(t, map[string]string{"Dockerfile": ubuntuDockerfile,
		"sshd_config": "Port 22\nPermitRootLogin no\nKexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\nSubsystem sftp /usr/lib/openssh/sftp-server\n"})
	ep := endpoint(t, dir, "sshd_config", openssh.KindKex)
	if ep.StackVersion != "9.6p1" {
		t.Errorf("static version %q", ep.StackVersion)
	}
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.SSHTooOld {
		t.Fatalf("status %s code %s: %s %+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	wantDiff(t, out.Diff, "-FROM ubuntu:24.04", "+FROM ubuntu:26.04", "+KexAlgorithms "+alignedList)
	if !strings.HasPrefix(out.RigNotes[0], "build:") || out.Live.StackVersion != "10.2p1" || !strings.Contains(out.Finding.Message, "9.6p1") {
		t.Errorf("rig %v live %q finding %q", out.RigNotes, out.Live.StackVersion, out.Finding.Message)
	}
	hk := endpoint(t, dir, "sshd_config", openssh.KindHostKey)
	out = run(t, dir, hk, policy.Default())
	if out.Status != fix.Blocked || out.Finding.Code != finding.SSHTooOld || !strings.Contains(out.Blocker, "OpenSSH 9.6p1") || out.Diff != "" {
		t.Fatalf("host keys: status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if tried := strings.Join(out.Tried, "; "); !strings.Contains(tried, "ubuntu:26.04 ships OpenSSH 10.2p1") {
		t.Errorf("tried: %s", tried)
	}
}

const bothKeys = "KexAlgorithms " + alignedList + "\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\n"

func TestAlreadyReady(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	dir := writeTree(t, map[string]string{"sshd_config": bothKeys})
	for _, kind := range []string{openssh.KindKex, openssh.KindHostKey} {
		out := run(t, dir, endpoint(t, dir, "sshd_config", kind), policy.Default())
		if out.Status != fix.Ready || out.Diff != "" || out.Finding.Code != finding.SSHReady || !out.Finding.Confirmed {
			t.Fatalf("%s: %s %s %q", kind, out.Status, out.Finding.Code, out.Diff)
		}
	}
}

// Phase 2 is a separate mode. It runs only when the policy enables it, the
// hybrid key is already in place, and the compatibility report is clean.
func TestPhase2RemovesOldKeysOnlyWhenReportIsClean(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	remove := pol(t, "  remove_old_host_keys: true\n")
	ed := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

	// A client in the repository still trusts only the classical key.
	dir := writeTree(t, map[string]string{"sshd_config": bothKeys, "deploy/known_hosts": "bastion.example.com " + ed + "\n"})
	out := run(t, dir, endpoint(t, dir, "sshd_config", openssh.KindHostKey), remove)
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "compatibility report lists 1 host") {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	if tried := strings.Join(out.Tried, "; "); !strings.Contains(tried, "bastion.example.com") || !strings.Contains(tried, "deploy/known_hosts:1") {
		t.Errorf("tried: %s", tried)
	}

	// Without the policy switch nothing is removed, whatever the report says.
	clean := writeTree(t, map[string]string{"sshd_config": bothKeys})
	out = run(t, clean, endpoint(t, clean, "sshd_config", openssh.KindHostKey), policy.Default())
	if out.Status != fix.Ready || out.Diff != "" {
		t.Fatalf("default policy: %s %q", out.Status, out.Diff)
	}

	// Policy on, report clean: the classical key line goes, the suite
	// confirms only the hybrid is served and an old client is refused.
	out = run(t, clean, endpoint(t, clean, "sshd_config", openssh.KindHostKey), remove)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	wantDiff(t, out.Diff, "-HostKey /etc/ssh/ssh_host_ed25519_key")
	if added, removed := changed(out.Diff); added != 0 || removed != 1 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	s3, _ := out.After.Test("S3")
	s6, _ := out.After.Test("S6")
	s5, _ := out.After.Test("S5")
	if s3.Observed != "ssh-mldsa44-ed25519" || !strings.HasPrefix(s6.Observed, "refused") || !s5.Pass || len(out.Affected) == 0 {
		t.Errorf("S3 %+v\nS6 %+v\nS5 %+v affected %v", s3, s6, s5, out.Affected)
	}

	// Policy on, but phase 1 not done yet: the recipe adds first, never removes.
	fresh := writeTree(t, map[string]string{"sshd_config": "HostKey /etc/ssh/ssh_host_ed25519_key\n"})
	out = run(t, fresh, endpoint(t, fresh, "sshd_config", openssh.KindHostKey), remove)
	if out.Status != fix.Fixed || strings.Contains(out.Diff, "\n-HostKey") || !strings.Contains(out.Diff, "+HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key") {
		t.Fatalf("staged: %s %s\n%s", out.Status, out.Blocker, out.Diff)
	}
}

// A ConfigMap: the edit lands inside the block scalar with its indentation,
// and an sshd_config with no HostKey lines gets explicit ones.
func TestEmbeddedAndDefaults(t *testing.T) {
	sshtest.Image(t, images.OpenSSH106)
	dir := writeTree(t, map[string]string{"k8s/cm.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: sshd\ndata:\n  sshd_config: |\n    Port 2222\n    PasswordAuthentication no\n  other: x\n"})
	out := run(t, dir, endpoint(t, dir, "k8s/cm.yaml", openssh.KindKex), policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.SSHKexClassical {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	wantDiff(t, out.Diff, "+    KexAlgorithms "+alignedList, "   other: x")
	if added, removed := changed(out.Diff); added != 1 || removed != 0 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	out = run(t, dir, endpoint(t, dir, "k8s/cm.yaml", openssh.KindHostKey), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("host keys: status %s: %s", out.Status, out.Blocker)
	}
	wantDiff(t, out.Diff, "+    HostKey /etc/ssh/ssh_host_rsa_key", "+    HostKey /etc/ssh/ssh_host_ecdsa_key", "+    HostKey /etc/ssh/ssh_host_ed25519_key", "+    HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key")
	if s5, _ := out.After.Test("S5"); !s5.Pass || len(s5.Cases) != 4 {
		t.Errorf("S5 %+v", s5)
	}
}

// OpenSSH 9.6 on a stock image with no Dockerfile to upgrade: blocked, with
// the version read from the running sshd.
func TestKexBlockedOn96WithoutImageControl(t *testing.T) {
	sshtest.Image(t, images.OpenSSH96)
	dir := writeTree(t, map[string]string{"sshd_config": "KexAlgorithms curve25519-sha256\n"})
	ep := withImage(endpoint(t, dir, "sshd_config", openssh.KindKex), images.OpenSSH96)
	out := run(t, dir, ep, policy.Default())
	if out.Status != fix.Blocked || out.Finding.Code != finding.SSHTooOld || !strings.Contains(out.Blocker, "OpenSSH 9.6p1") || out.Diff != "" {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
}

// changed counts the added and removed lines of a unified diff.
func changed(diff string) (added, removed int) {
	for _, l := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(l, "+++") || strings.HasPrefix(l, "---"):
		case strings.HasPrefix(l, "+"):
			added++
		case strings.HasPrefix(l, "-"):
			removed++
		}
	}
	return added, removed
}
