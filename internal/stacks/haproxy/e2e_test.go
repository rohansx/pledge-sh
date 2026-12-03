package haproxy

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
	"github.com/pledge-dev/pledge/internal/sandbox"
)

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func endpoint(t *testing.T, dir, file string) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file {
			return e
		}
	}
	t.Fatalf("no haproxy endpoint in %s", file)
	return finding.Endpoint{}
}

func run(t *testing.T, dir string, ep finding.Endpoint) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("status=%s code=%s rig=%v live=%s/%s", out.Status, out.Finding.Code, out.RigNotes, out.Live.StackVersion, out.Live.LibraryVersion)
	return out
}

// The whole loop on a real repository: rustyip's haproxy.cfg pins classical
// curves. Pledge must confirm that with a live handshake against HAProxy
// running the repository's own file, fix it, and prove the fix.
func TestFixRustyIP(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.RustyIPHAProxy)
	out := run(t, dir, endpoint(t, dir, "haproxy/haproxy.cfg"))
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Before.Pass || !out.After.Pass {
		t.Fatalf("before.pass=%v after.pass=%v failed=%v", out.Before.Pass, out.After.Pass, out.After.Failed())
	}
	t1, _ := out.After.Test("T1")
	if t1.Before != "X25519" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", t1.Before, t1.Observed)
	}
	if !out.Finding.Confirmed || out.Finding.Code != finding.PinnedClassical {
		t.Errorf("finding %+v", out.Finding)
	}
	for _, want := range []string{"-    ssl-default-bind-curves X25519:prime256v1:secp384r1", "+    ssl-default-bind-curves X25519MLKEM768/secp384r1"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "haproxy/haproxy.cfg" {
		t.Errorf("changed files: %v", out.ChangedFiles)
	}
	// The repository's own file was started, not an extract of it.
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "full:") {
		t.Errorf("rig: %v", out.RigNotes)
	}
	if out.ImageID == "" || out.Recipe != RecipeVersion || !strings.HasPrefix(out.Live.LibraryVersion, "3.5") {
		t.Errorf("record facts: image=%q recipe=%q live=%+v", out.ImageID, out.Recipe, out.Live)
	}
	// The customer's checkout is never modified; the change lives in the diff.
	if data, _ := os.ReadFile(filepath.Join(dir, "haproxy/haproxy.cfg")); !strings.Contains(string(data), "ssl-default-bind-curves X25519:prime256v1") {
		t.Error("original working copy was modified")
	}
}

// The Ansible template of the same file cannot be started as written; its
// TLS settings are tested in a minimal frontend, with the server's own log
// as a second witness.
func TestFixRustyIPTemplate(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.RustyIPHAProxy)
	out := run(t, dir, endpoint(t, dir, "deploy/ansible/roles/app/templates/haproxy.cfg.j2"))
	if out.Status != fix.Fixed || !strings.HasPrefix(out.RigNotes[0], "extract:") {
		t.Fatalf("status %s: %s %v\n%+v", out.Status, out.Blocker, out.RigNotes, out.Attempts)
	}
	if !strings.Contains(out.Diff, "+    ssl-default-bind-curves X25519MLKEM768/secp384r1") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if s1, ok := out.After.Test("S1"); !ok || !s1.Pass {
		t.Errorf("server log cross-check: %+v", s1)
	}
}

// The fallback trap in the wild: shoe-string-server lists the hybrid first,
// so a modern client gets it, but a client that sends only a classical key
// share is never asked to retry.
func TestFixShoeStringFallbackTrap(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.ShoeStringHAProxy)
	out := run(t, dir, endpoint(t, dir, "e2e/conf/haproxy/haproxy.cfg"))
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.FallbackTrap || !out.Finding.Confirmed {
		t.Errorf("finding %+v", out.Finding)
	}
	t1, _ := out.After.Test("T1")
	t2, _ := out.After.Test("T2")
	if t1.Before != "X25519MLKEM768" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
	if b2, _ := out.Before.Test("T2"); b2.Pass || !t2.Pass {
		t.Errorf("T2 before %+v after %+v", b2, t2)
	}
	if !strings.Contains(out.Diff, "-    ssl-default-bind-curves X25519MLKEM768:X25519:prime256v1:secp384r1") ||
		!strings.Contains(out.Diff, "+    ssl-default-bind-curves X25519MLKEM768/secp384r1") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if strings.Contains(out.Diff, "ssl-default-server-curves X25519MLKEM768/") {
		t.Errorf("outbound curves must not be touched:\n%s", out.Diff)
	}
}

// Ubuntu 24.04's HAProxy links OpenSSL 3.0. The prerequisite step moves the
// base image; the harness proves the hybrid afterwards.
func TestLibTooOldUpgradesBaseImage(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Dockerfile": `FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends haproxy && rm -rf /var/lib/apt/lists/*
COPY haproxy.cfg /etc/haproxy/haproxy.cfg
CMD ["haproxy", "-db", "-f", "/etc/haproxy/haproxy.cfg"]
`,
		"haproxy.cfg": `global
    ssl-default-bind-curves X25519:prime256v1
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend shop
    bind :443 ssl crt /etc/haproxy/site.pem
    http-request return status 200 content-type text/plain string "ok\n"
`})
	out := run(t, dir, endpoint(t, dir, "haproxy.cfg"))
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.LibTooOld {
		t.Errorf("code %s", out.Finding.Code)
	}
	if !strings.Contains(out.Diff, "-FROM ubuntu:24.04") || !strings.Contains(out.Diff, "+FROM ubuntu:26.04") ||
		!strings.Contains(out.Diff, "+    ssl-default-bind-curves X25519MLKEM768/secp384r1") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if !strings.HasPrefix(out.RigNotes[0], "build:") || !strings.HasPrefix(out.Live.LibraryVersion, "3.5") {
		t.Errorf("rig %v live %+v", out.RigNotes, out.Live)
	}
	if len(out.Affected) == 0 {
		t.Errorf("X25519-only and P-256-only clients connected before and are refused now; the outcome must say so")
	}
}

// TLS 1.3 switched off and no group list: nothing but TLS 1.2 before, the
// hybrid after.
func TestFixTLS13DisabledAndGroupsUnset(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"lb/haproxy.cfg": `global
    ssl-default-bind-options ssl-max-ver TLSv1.2
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend web
    bind :8443 ssl crt /etc/haproxy/certs/site.pem
    http-request return status 200 content-type text/plain string "ok\n"
`})
	out := run(t, dir, endpoint(t, dir, "lb/haproxy.cfg"))
	if out.Status != fix.Fixed || out.Finding.Code != finding.TLS12Only {
		t.Fatalf("status %s code %s: %s %+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	for _, want := range []string{"-    ssl-default-bind-options ssl-max-ver TLSv1.2", "+    ssl-default-bind-options ssl-max-ver TLSv1.3",
		"+    ssl-default-bind-curves X25519MLKEM768/secp384r1"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	if t1, _ := out.After.Test("T1"); t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
}

// A group list that is already right is confirmed by handshake and left alone.
func TestAlreadyReadyProducesNoChange(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"haproxy.cfg": "global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\nfrontend fe\n    bind :443 ssl crt /c.pem\n"})
	out := run(t, dir, endpoint(t, dir, "haproxy.cfg"))
	if out.Status != fix.Ready || out.Diff != "" || out.Finding.Code != finding.Ready || !out.Finding.Confirmed {
		t.Fatalf("%s %s %q", out.Status, out.Finding.Code, out.Diff)
	}
}

// A Helm value is traced and fixed where it is defined; the engine renders
// and parses the list through this stack's GroupSyntax.
func TestHelmValueIsFixedAtItsSource(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"chart/Chart.yaml":            "apiVersion: v2\nname: lb\nversion: 0.1.0\n",
		"chart/values.yaml":           "tls:\n  curves: \"X25519:prime256v1\"\n",
		"chart/templates/haproxy.cfg": "global\n    ssl-default-bind-curves {{ .Values.tls.curves }}\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
	})
	out := run(t, dir, endpoint(t, dir, "chart/templates/haproxy.cfg"))
	if out.Status != fix.Fixed || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "chart/values.yaml" {
		t.Fatalf("%s %s %v", out.Status, out.Blocker, out.ChangedFiles)
	}
	if !strings.Contains(out.Diff, `+  curves: "X25519MLKEM768/secp384r1"`) {
		t.Fatalf("diff:\n%s", out.Diff)
	}
}
