package openssh

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// testEd25519 is the key detect_test.go uses; testSK is a syntactically
// valid security-key public key built from bytes 1..32 (no device made it).
// testdata/mldsa44_ed25519.pub was generated once with OpenSSH 10.6p2; its
// private half was discarded.
const (
	testEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
	testSK      = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gAAAABHNzaDo="
)

func hybridKey(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "mldsa44_ed25519.pub"))
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(string(data))
	return f[0] + " " + f[1]
}

func endpointsOf(t *testing.T, dir, kind string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []finding.Endpoint
	for _, e := range eps {
		if e.Attrs["kind"] == kind {
			out = append(out, e)
		}
	}
	return out
}

func fixOf(t *testing.T, dir string, ep finding.Endpoint) (*stack.Change, error) {
	t.Helper()
	return Stack{}.Fix(repo.Open(dir), ep, policy.KX{}, stack.FixContext{Policy: policy.Default()})
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestHoldersAcrossSources(t *testing.T) {
	hy := hybridKey(t)
	dir := writeTree(t, map[string]string{
		"users/alice/authorized_keys": testEd25519 + " laptop\n",
		"keys/authorized_keys":        "# team\n" + testEd25519 + " bob@desktop\nfrom=\"10.0.0.0/8\" " + hy + " bob@desktop\n" + testSK + " carol@yubikey\n",
		"cloud/user-data":             "#cloud-config\nssh_authorized_keys:\n  - " + testEd25519 + " dave@laptop\n",
		"group_vars/all.yml":          "users:\n  - user_name: erin\n    user_authorized_keys: '" + testEd25519 + "'\n",
		"tasks/main.yml":              "- ansible.posix.authorized_key:\n    user: frank\n    key: \"" + testEd25519 + " frank\"\n",
	})
	var got []string
	for _, e := range endpointsOf(t, dir, KindKeyHolder) {
		got = append(got, e.File+" "+e.Attrs["holder"]+" "+e.Attrs["classical"]+"/"+e.Attrs["hybrid"])
	}
	want := []string{"cloud/user-data dave 1/0", "group_vars/all.yml account erin 1/0", "keys/authorized_keys bob 1/1",
		"keys/authorized_keys carol 1/0", "tasks/main.yml frank 1/0", "users/alice/authorized_keys account alice 1/0"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("holders:\n got %v\nwant %v", got, want)
	}
	// The per-holder rows carry their phase in the compatibility report.
	rep := CompatReport(repo.Open(dir), nil)
	phases := map[string]string{}
	for _, h := range rep.Holders {
		phases[h.Holder] = h.Phase
	}
	if phases["bob"] != "2" || phases["carol"] != "1" || phases["account alice"] != "1" {
		t.Errorf("phases %v", phases)
	}
}

func TestHolderPhaseOneIsABlockerWithSteps(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"keys/authorized_keys": testEd25519 + " bob@desktop\n" + testSK + " bob@yubikey\n",
	})
	eps := endpointsOf(t, dir, KindKeyHolder)
	if len(eps) != 1 {
		t.Fatalf("%+v", eps)
	}
	if f := Classify(eps[0], policy.Default(), policy.KX{}); f.Code != finding.SSHUserKeyClassical || f.Status != finding.StatusFixable {
		t.Errorf("%+v", f)
	}
	_, err := fixOf(t, dir, eps[0])
	var bl *stack.Blocked
	if !errors.As(err, &bl) {
		t.Fatalf("want a blocker, got %v", err)
	}
	for _, s := range []string{"ssh-keygen -t mldsa44-ed25519 -C \"bob@desktop\"", "bob@yubikey", "hardware security key", "IdentitiesOnly=yes", "only the holder can"} {
		if !strings.Contains(bl.Reason, s) {
			t.Errorf("blocker lacks %q:\n%s", s, bl.Reason)
		}
	}
	if len(bl.Tried) != 2 {
		t.Errorf("one entry per classical key: %v", bl.Tried)
	}
}

func TestHolderPhaseTwo(t *testing.T) {
	hy := hybridKey(t)
	files := map[string]string{
		"keys/authorized_keys": testEd25519 + " bob@desktop\n" + hy + " bob@desktop\n" + testEd25519 + " carol@laptop\n",
		"cloud/user-data":      "#cloud-config\nssh_authorized_keys:\n  - " + testEd25519 + " bob@desktop\n  - \"" + hy + " bob@desktop\"\n",
		"tasks/main.yml": "- ansible.posix.authorized_key:\n    user: deploy\n    key: \"" + testEd25519 + " deploy\"\n    state: present\n" +
			"- ansible.posix.authorized_key:\n    user: deploy\n    key: \"" + hy + " deploy\"\n",
	}
	dir := writeTree(t, files)
	for _, ep := range endpointsOf(t, dir, KindKeyHolder) {
		if ep.Attrs["holder"] == "carol" {
			continue
		}
		ch, err := fixOf(t, dir, ep)
		if err != nil {
			t.Fatalf("%s %s: %v", ep.File, ep.Attrs["holder"], err)
		}
		if len(ch.Affected) != 1 {
			t.Errorf("affected %v", ch.Affected)
		}
	}
	if got := read(t, dir, "keys/authorized_keys"); got != hy+" bob@desktop\n"+testEd25519+" carol@laptop\n" {
		t.Errorf("authorized_keys:\n%s", got)
	}
	if got := read(t, dir, "cloud/user-data"); got != "#cloud-config\nssh_authorized_keys:\n  - \""+hy+" bob@desktop\"\n" {
		t.Errorf("user-data:\n%s", got)
	}
	if got := read(t, dir, "tasks/main.yml"); !strings.Contains(got, "deploy\"\n    state: absent\n- ansible") || strings.Count(got, "state: absent") != 1 {
		t.Errorf("tasks:\n%s", got)
	}

	// An sshd in the repository that is older than 10.6 blocks phase 2.
	files["Dockerfile"] = "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y openssh-server\nCOPY sshd_config /etc/ssh/sshd_config\n"
	files["sshd_config"] = "Port 22\n"
	dir = writeTree(t, files)
	for _, ep := range endpointsOf(t, dir, KindKeyHolder) {
		if ep.File != "keys/authorized_keys" || ep.Attrs["holder"] != "bob" {
			continue
		}
		_, err := fixOf(t, dir, ep)
		var bl *stack.Blocked
		if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "OpenSSH 9.6p1") {
			t.Fatalf("want a blocker naming 9.6p1, got %v", err)
		}
	}
	// So does a server that pins PubkeyAcceptedAlgorithms without the type.
	delete(files, "Dockerfile")
	files["sshd_config"] = "Port 22\nPubkeyAcceptedAlgorithms ssh-ed25519\n"
	dir = writeTree(t, files)
	for _, ep := range endpointsOf(t, dir, KindKeyHolder) {
		if ep.File == "keys/authorized_keys" && ep.Attrs["holder"] == "bob" {
			_, err := fixOf(t, dir, ep)
			var bl *stack.Blocked
			if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "PubkeyAcceptedAlgorithms ssh-ed25519") {
				t.Fatalf("want a blocker naming the pinned list, got %v", err)
			}
		}
	}
}

func TestKeygenSites(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"scripts/keys.sh": "#!/bin/sh\nssh-keygen -t rsa -b 4096 -N '' -f id_deploy\nssh-keygen -N '' -f id_default\n" +
			"ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key\nssh-keygen -t ed25519 -f /tmp/jump_hostkey\nssh-keygen -l -f id_deploy.pub\n",
		"roles/app/meta/main.yml":  "galaxy_info:\n  platforms:\n    - name: Ubuntu\n      versions: [noble]\n",
		"roles/app/tasks/main.yml": "- ansible.builtin.user:\n    name: app\n    generate_ssh_key: true\n    ssh_key_type: ed25519\n",
		"playbook.yml": "- hosts: all\n  tasks:\n    - community.crypto.openssh_keypair:\n        path: /home/app/.ssh/id_app\n" +
			"    - community.crypto.openssh_keypair:\n        path: /home/app/.ssh/id_pw\n        passphrase: x\n",
		".github/workflows/ci.yml": "jobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ''\n",
	})
	var got []string
	eps := endpointsOf(t, dir, KindKeygen)
	for _, e := range eps {
		got = append(got, e.File+":"+itoa(e.Line)+" "+e.Attrs["tool"]+" "+e.StackVersion)
	}
	want := []string{".github/workflows/ci.yml:5 ssh-keygen 9.6p1", "playbook.yml:3 community.crypto.openssh_keypair ", "playbook.yml:5 community.crypto.openssh_keypair ",
		"roles/app/tasks/main.yml:1 ansible.builtin.user 9.6p1", "scripts/keys.sh:2 ssh-keygen ", "scripts/keys.sh:3 ssh-keygen "}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sites:\n got %v\nwant %v", got, want)
	}
	outcome := func(i int) (string, error) {
		_, err := fixOf(t, dir, eps[i])
		var bl *stack.Blocked
		if errors.As(err, &bl) {
			return "blocked: " + bl.Reason, nil
		}
		return "", err
	}
	// The CI runner and the role's platform are OpenSSH 9.6p1: blocked.
	for _, i := range []int{0, 3} {
		if s, err := outcome(i); err != nil || !strings.Contains(s, "9.6p1") {
			t.Errorf("%s: %q %v", got[i], s, err)
		}
	}
	// A passphrase selects the cryptography backend, which refuses the type.
	if s, err := outcome(2); err != nil || !strings.Contains(s, "cryptography backend") {
		t.Errorf("passphrase: %q %v", s, err)
	}
	for _, i := range []int{1, 4, 5} {
		if _, err := fixOf(t, dir, eps[i]); err != nil {
			t.Fatalf("%s: %v", got[i], err)
		}
	}
	if s := read(t, dir, "scripts/keys.sh"); !strings.Contains(s, "ssh-keygen -t mldsa44-ed25519 -b 4096 -N '' -f id_deploy\n") ||
		!strings.Contains(s, "ssh-keygen -t mldsa44-ed25519 -N '' -f id_default\n") || !strings.Contains(s, "-t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key") {
		t.Errorf("script:\n%s", s)
	}
	if s := read(t, dir, "playbook.yml"); !strings.Contains(s, "path: /home/app/.ssh/id_app\n        type: mldsa44-ed25519\n        regenerate: never\n") {
		t.Errorf("playbook:\n%s", s)
	}
}

func TestClientEndpointNeeds(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".ssh/config": "Host *\n    KexAlgorithms curve25519-sha256\n    HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519\n" +
			"    PubkeyAcceptedAlgorithms ssh-ed25519\n    CASignatureAlgorithms ssh-ed25519\nHost legacy\n    KexAlgorithms +diffie-hellman-group14-sha1\n",
	})
	eps := endpointsOf(t, dir, KindClient)
	if len(eps) != 1 {
		t.Fatalf("%+v", eps)
	}
	if f := Classify(eps[0], policy.Default(), policy.KX{}); f.Status != finding.StatusFixable || f.Code != finding.SSHKexClassical {
		t.Fatalf("%+v", f)
	}
	if _, err := fixOf(t, dir, eps[0]); err != nil {
		t.Fatal(err)
	}
	want := "Host *\n    KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n" +
		"    HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,ssh-mldsa44-ed25519-cert,ssh-mldsa44-ed25519\n" +
		"    PubkeyAcceptedAlgorithms ssh-ed25519,ssh-mldsa44-ed25519\n    CASignatureAlgorithms ssh-ed25519,ssh-mldsa44-ed25519\n" +
		"Host legacy\n    KexAlgorithms +diffie-hellman-group14-sha1\n"
	if got := read(t, dir, ".ssh/config"); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	// Rewritten, the configuration is ready.
	if f := Classify(endpointsOf(t, dir, KindClient)[0], policy.Default(), policy.KX{}); f.Status != finding.StatusReady {
		t.Errorf("after: %+v", f)
	}
}

func TestServerPubkeyAcceptedWithHybridHostKey(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"sshd_config": "Port 22\nHostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\nPubkeyAcceptedAlgorithms ssh-ed25519\n",
	})
	hk := endpointsOf(t, dir, KindHostKey)[0]
	if f := Classify(hk, policy.Default(), policy.KX{}); f.Code != finding.SSHUserKeyClassical || f.Status != finding.StatusFixable {
		t.Fatalf("%+v", f)
	}
	if _, err := fixOf(t, dir, hk); err != nil {
		t.Fatal(err)
	}
	if got := read(t, dir, "sshd_config"); !strings.Contains(got, "\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519,ssh-ed25519\n") {
		t.Errorf("%s", got)
	}
	if f := Classify(endpointsOf(t, dir, KindHostKey)[0], policy.Default(), policy.KX{}); f.Code != finding.SSHReady {
		t.Errorf("after: %+v", f)
	}
}
