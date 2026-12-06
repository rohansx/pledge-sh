package openssh

import (
	"errors"
	"github.com/pledge-dev/pledge/internal/stack"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
)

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

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

// summary renders endpoints as "file:line kind" for exact comparisons.
func summary(eps []finding.Endpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.File+":"+itoa(e.Line)+" "+e.Attrs["kind"])
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func kind(t *testing.T, eps []finding.Endpoint, file, kind string) finding.Endpoint {
	t.Helper()
	for _, e := range eps {
		if e.File == file && e.Attrs["kind"] == kind {
			return e
		}
	}
	t.Fatalf("no %s endpoint in %s; have %v", kind, file, summary(eps))
	return finding.Endpoint{}
}

func code(ep finding.Endpoint, pol *policy.Policy) finding.Finding {
	return finding.ClassifyAny(ep, pol, policy.KX{})
}

// splunk/eventgen ships an sshd_config in its Docker image: classical key
// exchange pinned, one RSA host key.
func TestDetectEventgen(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.SplunkEventgen))
	want := []string{"dockerfiles/sshd_config:12 sshd-hostkey", "dockerfiles/sshd_config:15 sshd-kex"}
	if got := summary(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints (no false positives allowed):\n got %v\nwant %v", got, want)
	}
	kex := eps[1]
	if kex.Layer != "ssh" || kex.Stack != "openssh" || !kex.GroupsSet || kex.Templated ||
		!reflect.DeepEqual(kex.Groups, []string{"curve25519-sha256@libssh.org", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256", "diffie-hellman-group-exchange-sha256"}) {
		t.Errorf("kex: %+v", kex)
	}
	if kex.Attrs["dockerfile"] != "dockerfiles/Dockerfile" || kex.Attrs["image"] != "redis:5.0.5-alpine" || kex.StackVersion != "" {
		t.Errorf("image facts: %v version %q", kex.Attrs, kex.StackVersion)
	}
	if f := code(kex, policy.Default()); f.Code != finding.SSHKexClassical || f.Status != finding.StatusFixable {
		t.Errorf("kex finding: %+v", f)
	}
	hk := eps[0]
	if hk.Attrs["host_keys"] != "/etc/ssh/ssh_host_rsa_key" || hk.Attrs["host_key_types"] != "rsa" {
		t.Errorf("host keys: %v", hk.Attrs)
	}
	if f := code(hk, policy.Default()); f.Code != finding.SSHHostKeyClassical || f.Status != finding.StatusFixable {
		t.Errorf("host key finding: %+v", f)
	}
	// IDs do not depend on line numbers.
	if kex.ID == hk.ID || kex.ID != finding.MakeID("openssh", "dockerfiles/sshd_config", "\x00kex") {
		t.Errorf("ids %s %s", kex.ID, hk.ID)
	}
}

// drduh/config: the hybrid is already first on the server and the client,
// but classical methods are kept and host key algorithms are pinned.
func TestDetectDrduh(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.DrduhConfig))
	want := []string{"ssh_config:39 ssh-client", "sshd_config:6 sshd-hostkey", "sshd_config:10 sshd-kex"}
	if got := summary(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints:\n got %v\nwant %v", got, want)
	}
	kex := eps[2]
	if !reflect.DeepEqual(kex.Groups, []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "diffie-hellman-group16-sha512"}) {
		t.Errorf("kex groups %v", kex.Groups)
	}
	f := code(kex, policy.Default())
	if f.Code != finding.SSHKexClassical || !strings.Contains(f.Message, "curve25519-sha256,diffie-hellman-group16-sha512") {
		t.Errorf("aligned: %+v", f)
	}
	// Under the compatible profile only the finite-field method is in the way.
	compat, _ := policy.Parse([]byte("version: 1\nssh:\n  profile: compatible\n"))
	if f := code(kex, compat); f.Code != finding.SSHKexClassical || strings.Contains(f.Message, "curve25519") || !strings.Contains(f.Message, "diffie-hellman-group16-sha512") {
		t.Errorf("compatible: %+v", f)
	}
	hk := eps[1]
	if hk.Attrs["host_keys"] != "/etc/ssh/ssh_host_key" || hk.Attrs["hostkeyalgorithms"] != "rsa-sha2-512,rsa-sha2-256,ssh-ed25519" {
		t.Errorf("host key attrs %v", hk.Attrs)
	}
	if f := code(hk, policy.Default()); f.Code != finding.SSHHostKeyClassical || !strings.Contains(f.Message, "pinned") {
		t.Errorf("%+v", f)
	}
	// The client pins HostKeyAlgorithms for every host: it cannot accept a
	// rotated key. The pinned list is a literal, so it is rewritten.
	cl := eps[0]
	if cl.Direction != finding.Outbound {
		t.Errorf("client direction %s", cl.Direction)
	}
	if f := code(cl, policy.Default()); f.Code != finding.SSHHostKeyClassical || f.Status != finding.StatusFixable || !strings.Contains(f.Message, "ssh-mldsa44-ed25519") {
		t.Errorf("client: %+v", f)
	}
	// With rotation switched off the server's host keys are only recorded.
	off, _ := policy.Parse([]byte("version: 1\nssh:\n  rotate_host_keys: false\n"))
	if f := code(hk, off); f.Status != finding.StatusRecorded {
		t.Errorf("rotation off: %+v", f)
	}
}

// roots/trellis renders sshd_config from role defaults. The lists are traced
// to roles/sshd/defaults/main.yml, where the change has to be made.
func TestDetectTrellis(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.RootsTrellis))
	want := []string{
		"group_vars/all/known_hosts.yml:8 known-host", "group_vars/all/known_hosts.yml:10 known-host",
		"group_vars/all/known_hosts.yml:12 known-host", "group_vars/all/known_hosts.yml:14 known-host",
		"group_vars/all/known_hosts.yml:16 known-host", "group_vars/all/known_hosts.yml:18 known-host",
		"roles/sshd/defaults/main.yml:34 sshd-hostkey", "roles/sshd/defaults/main.yml:38 sshd-kex",
		"roles/sshd/templates/ssh_config.j2:13 ssh-client",
	}
	if got := summary(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints:\n got %v\nwant %v", got, want)
	}
	kex := kind(t, eps, "roles/sshd/defaults/main.yml", KindKex)
	if kex.Templated || !reflect.DeepEqual(kex.Groups, []string{"curve25519-sha256@libssh.org", "diffie-hellman-group-exchange-sha256"}) {
		t.Errorf("kex: templated=%v groups=%v", kex.Templated, kex.Groups)
	}
	var roles []string
	for _, s := range kex.Sources {
		roles = append(roles, s.Role+" "+s.File+":"+itoa(s.Line))
	}
	if !reflect.DeepEqual(roles, []string{"template roles/sshd/templates/sshd_config.j2:28", "value roles/sshd/defaults/main.yml:38", "value roles/sshd/defaults/main.yml:42"}) {
		t.Errorf("sources: %v", roles)
	}
	hk := kind(t, eps, "roles/sshd/defaults/main.yml", KindHostKey)
	if hk.Attrs["host_key_types"] != "ed25519,rsa" {
		t.Errorf("host keys: %v", hk.Attrs)
	}
	// The client template's expression is too involved to trace: it is
	// reported as untraced, not guessed at.
	cl := kind(t, eps, "roles/sshd/templates/ssh_config.j2", KindClient)
	if f := code(cl, policy.Default()); !cl.Templated || f.Status != finding.StatusRecorded || f.Code == finding.SSHReady {
		t.Errorf("client: %+v", f)
	}
	// github.com's RSA key is 3072 bits: a stopgap, not urgent, under the default baseline.
	gh := eps[0]
	f := code(gh, policy.Default())
	if gh.Attrs["hosts"] != "github.com" || gh.Attrs["algorithm"] != "RSA-3072" || gh.Attrs["fingerprint"] != "SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s" ||
		f.Code != finding.SSHUserKeyClassical || f.Status != finding.StatusRecorded || !strings.Contains(f.Message, "stopgap") {
		t.Errorf("github known host: %v %+v", gh.Attrs, f)
	}
}

// ovh/the-bastion computes KexAlgorithms in Perl inside the template. Pledge
// sees the two literal HostKey lines and says the rest is template code; it
// does not invent a list.
func TestDetectBastion(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.OVHBastion))
	// The install script and the tests generate user keys with ssh-keygen;
	// the workflow's "-f /tmp/jumphost_hostkey" is a host key and not listed.
	var servers []finding.Endpoint
	var sites []string
	for _, e := range eps {
		if e.Attrs["kind"] == KindKeygen {
			sites = append(sites, e.File+":"+itoa(e.Line))
		} else {
			servers = append(servers, e)
		}
	}
	want := []string{"etc/ssh/sshd_config.tmpl:1 sshd-kex", "etc/ssh/sshd_config.tmpl:55 sshd-hostkey"}
	if got := summary(servers); !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints:\n got %v\nwant %v", got, want)
	}
	wantSites := []string{".github/workflows/freebsd.yml:71", ".github/workflows/freebsd.yml:72",
		"bin/admin/install:815", "bin/admin/install:816", "bin/admin/install:817", "bin/admin/install:861", "bin/admin/install:862", "bin/admin/install:863",
		"bin/admin/install:876", "bin/admin/install:877", "bin/admin/install:878",
		"tests/functional/docker/docker_build_and_run_tests.sh:117", "tests/functional/docker/docker_build_and_run_tests.sh:120",
		"tests/functional/launch_tests_on_instance.sh:253"}
	if !reflect.DeepEqual(sites, wantSites) {
		t.Errorf("keygen sites:\n got %v\nwant %v", sites, wantSites)
	}
	eps = servers
	if !eps[0].Templated || len(eps[0].Groups) != 0 || !eps[1].Templated || eps[1].Attrs["host_key_types"] != "ed25519,rsa" {
		t.Errorf("%+v\n%+v", eps[0], eps[1])
	}
}

func TestModifiersAndIncludes(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\nKexAlgorithms curve25519-sha256\nHostKey /etc/ssh/ssh_host_ed25519_key\n" +
			"Match User legacy\n    PubkeyAcceptedAlgorithms +ssh-rsa\n",
		"etc/ssh/sshd_config.d/10-kex.conf": "# first value wins: this file is read before the rest of sshd_config\nKexAlgorithms -diffie-hellman-*,ecdh-sha2-*\n",
		"docs/sshd_config.5":                "KexAlgorithms curve25519-sha256\n",
		"README.md":                         "Set `KexAlgorithms curve25519-sha256` in sshd_config.\n",
		"app/config.yml":                    "kex: curve25519\n",
	})
	eps := detect(t, dir)
	want := []string{"etc/ssh/sshd_config:4 sshd-hostkey", "etc/ssh/sshd_config.d/10-kex.conf:2 sshd-kex"}
	if got := summary(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	kex := eps[1]
	// "-" removes from the defaults; what is left still has classical curve25519.
	if kex.Attrs["kex_modifier"] != "-" || !reflect.DeepEqual(kex.Groups, []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org"}) {
		t.Errorf("groups %v attrs %v", kex.Groups, kex.Attrs)
	}
	if got := ApplyList("+diffie-hellman-group14-sha256", []string{"a", "b"}); !reflect.DeepEqual(got, []string{"a", "b", "diffie-hellman-group14-sha256"}) {
		t.Errorf("+: %v", got)
	}
	if got := ApplyList("^b,c", []string{"a", "b"}); !reflect.DeepEqual(got, []string{"b", "c", "a"}) {
		t.Errorf("^: %v", got)
	}
}

func TestEmbeddedConfigs(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"k8s/sshd-configmap.yaml": `apiVersion: v1
kind: ConfigMap
metadata:
  name: bastion-sshd
data:
  sshd_config: |
    Port 2222
    HostKey /etc/ssh/keys/ssh_host_ed25519_key
    KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
    PasswordAuthentication no
  motd: |
    KexAlgorithms is set above
`,
		"cloud/user-data": `#cloud-config
ssh_authorized_keys:
  - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl ops@example
write_files:
  - path: /etc/ssh/sshd_config.d/50-hardening.conf
    content: |
      KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256
  - path: /etc/motd
    content: |
      KexAlgorithms nothing
`,
	})
	eps := detect(t, dir)
	want := []string{"cloud/user-data:1 sshd-hostkey", "cloud/user-data:3 authorized-key-holder", "cloud/user-data:7 sshd-kex",
		"k8s/sshd-configmap.yaml:8 sshd-hostkey", "k8s/sshd-configmap.yaml:9 sshd-kex"}
	if got := summary(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	cm := eps[4]
	if cm.Attrs["embedded"] != "key sshd_config" || !reflect.DeepEqual(cm.Groups, []string{"curve25519-sha256", "ecdh-sha2-nistp256"}) {
		t.Errorf("%+v", cm)
	}
}

func TestKeyInventoryNeverReadsPrivateKeys(t *testing.T) {
	ed := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	dir := writeTree(t, map[string]string{
		"keys/deploy.pub":          ed + " deploy@ci\n",
		"keys/id_ed25519":          "-----BEGIN OPENSSH PRIVATE KEY-----\n" + ed + "\n-----END OPENSSH PRIVATE KEY-----\n",
		"files/authorized_keys":    "# ops\nno-pty " + ed + " alice@laptop\n\n",
		"files/ssh_known_hosts":    "|1|abc=|def= " + ed + "\n@cert-authority *.example.com " + ed + " ca\n",
		"etc/ssh_host_ed25519_key": "PRIVATE",
		"infra/keys.tf": `resource "tls_private_key" "deploy" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_private_key" "unrelated" {
  algorithm = "ECDSA"
}

resource "aws_key_pair" "deploy" {
  key_name   = "deploy"
  public_key = tls_private_key.deploy.public_key_openssh
}

resource "aws_key_pair" "ops" {
  key_name   = "ops"
  public_key = "` + ed + ` ops@example"
}

resource "github_repository_deploy_key" "ci" {
  repository = "app"
  key        = "` + ed + ` ci"
}
`,
	})
	eps := detect(t, dir)
	// The authorized_keys line is one holder's (alice) list; the Terraform
	// tls_private_key used as an SSH key is a key generation site. Both are
	// fixable findings (the engine turns phase 1 and Terraform into
	// blockers); the rest is inventory.
	want := []string{"files/authorized_keys:2 authorized-key-holder", "files/ssh_known_hosts:1 known-host", "files/ssh_known_hosts:2 known-host",
		"infra/keys.tf:1 ssh-keygen-site", "infra/keys.tf:17 userkey", "infra/keys.tf:22 userkey", "keys/deploy.pub:1 userkey"}
	if got := summary(eps); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
	for _, e := range eps {
		f := code(e, policy.Default())
		wantStatus := finding.StatusRecorded
		if k := e.Attrs["kind"]; k == KindKeyHolder || k == KindKeygen {
			wantStatus = finding.StatusFixable
		}
		if f.Code != finding.SSHUserKeyClassical || f.Status != wantStatus {
			t.Errorf("%s: %+v", e.File, f)
		}
	}
	if h := eps[0]; h.Attrs["holder"] != "alice" || h.Attrs["classical"] != "1" || !strings.Contains(h.Attrs["keys"], "alice@laptop") {
		t.Errorf("holder: %v", h.Attrs)
	}
	tf := eps[3]
	if tf.Attrs["algorithm"] != "RSA-4096" || tf.Attrs["source"] != "terraform tls_private_key.deploy" {
		t.Errorf("terraform: %v", tf.Attrs)
	}
	if eps[2].Attrs["hosts"] != "*.example.com" {
		t.Errorf("known_hosts: %v", eps[2].Attrs)
	}
}

func TestClassifyVersions(t *testing.T) {
	ep := finding.Endpoint{Layer: "ssh", StackVersion: "9.6p1", GroupsSet: true, Groups: []string{"curve25519-sha256"}, Attrs: map[string]string{"kind": KindKex}}
	if f := code(ep, policy.Default()); f.Code != finding.SSHTooOld || !strings.Contains(f.Message, "9.6p1") {
		t.Errorf("%+v", f)
	}
	hk := finding.Endpoint{Layer: "ssh", StackVersion: "10.5p1", Attrs: map[string]string{"kind": KindHostKey, "host_keys": "/etc/ssh/ssh_host_ed25519_key", "host_key_types": "ed25519"}}
	if f := code(hk, policy.Default()); f.Code != finding.SSHTooOld || !strings.Contains(f.Message, "experimental") {
		t.Errorf("%+v", f)
	}
	hk.StackVersion = "10.6p2"
	if f := code(hk, policy.Default()); f.Code != finding.SSHHostKeyClassical {
		t.Errorf("%+v", f)
	}
	hk.Attrs["host_keys"] += ",/etc/ssh/ssh_host_mldsa44_ed25519_key"
	hk.Attrs["host_key_types"] += ",mldsa44_ed25519"
	if f := code(hk, policy.Default()); f.Code != finding.SSHReady {
		t.Errorf("%+v", f)
	}
	remove, _ := policy.Parse([]byte("version: 1\nssh:\n  remove_old_host_keys: true\n"))
	if f := code(hk, remove); f.Code != finding.SSHHostKeyClassical || !strings.Contains(f.Message, "phase 2") {
		t.Errorf("%+v", f)
	}
	ready := finding.Endpoint{Layer: "ssh", StackVersion: "10.2p1", GroupsSet: true, Groups: policy.Default().SSH.Kex(), Attrs: map[string]string{"kind": KindKex}}
	if f := code(ready, policy.Default()); f.Code != finding.SSHReady || f.Status != finding.StatusReady {
		t.Errorf("%+v", f)
	}
}

// A hardening script keeps one sshd_config per release it supports
// (Jsitech/JShielder) and has no Dockerfile. OpenSSH 7.2 refuses to start on
// a KexAlgorithms name it does not know, so the right outcome is a blocker,
// whatever a newer sshd in a test container accepts.
func TestHostReleaseFromPath(t *testing.T) {
	for rel, want := range map[string]string{
		"UbuntuServer_16.04LTS/templates/sshd_config":  "7.2p2",
		"UbuntuServer_18.04LTS/templates/sshd_config":  "7.6p1",
		"roles/ssh/files/ubuntu-24.04/sshd_config":     "9.6p1",
		"debian12/sshd_config":                         "9.2p1",
		"centos7/etc/ssh/sshd_config":                  "7.4p1",
		"etc/ssh/sshd_config":                          "",
		"ubuntu/sshd_config":                           "",
		"roles/ssh/templates/16.04/ssh_sshd_config.j2": "7.2p2",
		"roles/ssh/templates/22.04/sshd_config":        "8.9p1",
		"v1.16.04/sshd_config":                         "",
	} {
		if got, _ := HostReleaseOfPath(rel); got != want {
			t.Errorf("%s: OpenSSH %q, want %q", rel, got, want)
		}
	}
	dir := writeTree(t, map[string]string{"UbuntuServer_16.04LTS/templates/sshd_config": "Port 22\nKexAlgorithms curve25519-sha256@libssh.org,ecdh-sha2-nistp256\n"})
	r := repo.Open(dir)
	eps, err := Stack{}.Detect(r)
	if err != nil {
		t.Fatal(err)
	}
	var kex *finding.Endpoint
	for i := range eps {
		if eps[i].Attrs["kind"] == KindKex {
			kex = &eps[i]
		}
	}
	if kex == nil || kex.StackVersion != "7.2p2" || kex.Attrs["host_release"] != "Ubuntu 16.04" {
		t.Fatalf("%+v", eps)
	}
	if f := Classify(*kex, policy.Default(), policy.KX{}); f.Code != finding.SSHTooOld {
		t.Fatalf("classified %s", f.Code)
	}
	// The test container runs OpenSSH 10: it must not overrule the path.
	_, err = (Stack{}).Fix(r, *kex, policy.KX{}, stack.FixContext{Policy: policy.Default(), Live: stack.LiveFacts{StackVersion: "10.2p1"}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "Ubuntu 16.04") {
		t.Fatalf("want a blocker naming the release, got %v", err)
	}
}

// A directive written as one Jinja expression that joins the keyword and a
// list variable is traced like "Keyword {{ list | join(',') }}".
func TestInlineJoinExpressionIsADirective(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"templates/etc/ssh/sshd_config.j2": "Port 22\n{% if not crypto_policies %}\n{{ 'Ciphers ' ~ sshd_ciphers | join(',') if sshd_ciphers }}\n" +
			"{{ 'KexAlgorithms ' ~ sshd_kex_algorithms | join(',') if sshd_kex_algorithms }}\n{% endif %}\n{{ 'yes' if x else 'no' }}\n",
		"defaults/main.yml": "---\nsshd_kex_algorithms:\n  - \"mlkem768x25519-sha256\"\n  - \"curve25519-sha256\"\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.Attrs["kind"] != KindKex {
			continue
		}
		if e.Templated || e.File != "defaults/main.yml" || e.Line != 2 || e.Attrs["via"] != "ansible-list" ||
			!reflect.DeepEqual(e.Groups, []string{"mlkem768x25519-sha256", "curve25519-sha256"}) {
			t.Fatalf("%+v", e)
		}
		return
	}
	t.Fatalf("no key exchange endpoint: %+v", eps)
}

// Role templates often carry a prefix: ssh_sshd_config.j2 (mgcrea),
// etc_ssh_sshd_config.j2 (nodiscc/xsrv). Code that merely mentions the name
// is not a config.
func TestPrefixedConfigNames(t *testing.T) {
	for rel, want := range map[string]bool{
		"roles/ssh/templates/ssh_sshd_config.j2":        true,
		"roles/common/templates/etc_ssh_sshd_config.j2": true,
		"files/my-sshd_config":                          true,
		"roles/ssh/templates/etc_ssh_ssh_config.j2":     true,
		"tests/test_sshd_config.py":                     false,
		"lib/parse_sshd_config.go":                      false,
	} {
		if got := serverNameRE.MatchString(rel) || clientNameRE.MatchString(rel); got != want {
			t.Errorf("%s: %v", rel, got)
		}
	}
	dir := realrepo.Checkout(t, realrepo.MgcreaPlaybooks)
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range eps {
		if e.File == "roles/system/ssh/templates/16.04/ssh_sshd_config.j2" && e.Attrs["kind"] == KindKex {
			found = true
			if e.StackVersion != "7.2p2" {
				t.Errorf("16.04 template: %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("ssh_sshd_config.j2 not read")
	}
}
