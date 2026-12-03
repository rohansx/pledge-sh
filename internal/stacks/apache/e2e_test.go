package apache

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
	t.Fatalf("no apache endpoint in %s", file)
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

// The whole loop on a real repository: wp_app_api's ssl-params.conf pins
// classical curves. Pledge must confirm that with a live handshake against
// httpd loading the repository's own file, fix it, and prove the fix.
func TestFixWPAppAPI(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.WPAppAPIApache)
	out := run(t, dir, endpoint(t, dir, "ssl-params.conf"))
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
	for _, want := range []string{"-SSLOpenSSLConfCmd Curves X25519:secp521r1:secp384r1:prime256v1", "+SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "ssl-params.conf" {
		t.Errorf("changed files: %v", out.ChangedFiles)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "fragment:") {
		t.Errorf("rig: %v", out.RigNotes)
	}
	if out.ImageID == "" || out.Recipe != RecipeVersion || !strings.HasPrefix(out.Live.LibraryVersion, "3.5") || !strings.HasPrefix(out.Live.StackVersion, "2.4") {
		t.Errorf("record facts: image=%q recipe=%q live=%+v", out.ImageID, out.Recipe, out.Live)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "ssl-params.conf")); !strings.Contains(string(data), "Curves X25519:secp521r1") {
		t.Error("original working copy was modified")
	}
}

// The fallback trap in the wild: JBlond's ssl.conf lists the hybrid first,
// so a modern client gets it, but a client that sends only a classical key
// share is never asked to retry.
func TestFixJBlondFallbackTrap(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.JBlondApache)
	out := run(t, dir, endpoint(t, dir, "config/ssl.conf"))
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
	// The overridden ECDHParameters line above it is left alone.
	if !strings.Contains(out.Diff, "+SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1") ||
		!strings.Contains(out.Diff, "-SSLOpenSSLConfCmd Curves X25519MLKEM768:X25519:secp521r1:secp384r1:secp256r1") ||
		strings.Contains(out.Diff, "-SSLOpenSSLConfCmd ECDHParameters") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

// h5bp's strict policy pins X25519 with ECDHParameters, which takes one
// curve only: the recipe replaces it with a Curves list.
func TestFixH5BPStrictPolicy(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.H5BPApache)
	out := run(t, dir, endpoint(t, dir, "h5bp/tls/policy_strict.conf"))
	if out.Status != fix.Fixed || out.Finding.Code != finding.PinnedClassical {
		t.Fatalf("status %s code %s: %s\n%+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	if !strings.Contains(out.Diff, "-    SSLOpenSSLConfCmd ECDHParameters X25519") || !strings.Contains(out.Diff, "+    SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if t1, _ := out.After.Test("T1"); t1.Before != "X25519" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
}

// Ubuntu 24.04's Apache links OpenSSL 3.0. The prerequisite step moves the
// base image; the harness proves the hybrid afterwards.
func TestLibTooOldUpgradesBaseImage(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Dockerfile": `FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends apache2 && a2enmod ssl && rm -rf /var/lib/apt/lists/*
COPY site.conf /etc/apache2/sites-enabled/000-default.conf
CMD ["apache2ctl", "-D", "FOREGROUND"]
`,
		"site.conf": `<VirtualHost *:443>
    ServerName shop.test
    SSLEngine on
    SSLCertificateFile /etc/tls/tls.crt
    SSLCertificateKeyFile /etc/tls/tls.key
    SSLOpenSSLConfCmd Curves X25519:prime256v1
</VirtualHost>
`})
	out := run(t, dir, endpoint(t, dir, "site.conf"))
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.LibTooOld {
		t.Errorf("code %s", out.Finding.Code)
	}
	if !strings.Contains(out.Diff, "-FROM ubuntu:24.04") || !strings.Contains(out.Diff, "+FROM ubuntu:26.04") ||
		!strings.Contains(out.Diff, "+    SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1") {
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
	dir := writeTree(t, map[string]string{"site.conf": `<VirtualHost *:443>
    ServerName shop.test
    SSLEngine on
    SSLCertificateFile /etc/tls/tls.crt
    SSLCertificateKeyFile /etc/tls/tls.key
    SSLProtocol TLSv1.2
</VirtualHost>
`})
	out := run(t, dir, endpoint(t, dir, "site.conf"))
	if out.Status != fix.Fixed || out.Finding.Code != finding.TLS12Only {
		t.Fatalf("status %s code %s: %s %+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	for _, want := range []string{"-    SSLProtocol TLSv1.2", "+    SSLProtocol -all +TLSv1.2 +TLSv1.3", "+SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	if t1, _ := out.After.Test("T1"); t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
}

func TestAlreadyReadyProducesNoChange(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"ssl.conf": "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\n"})
	out := run(t, dir, endpoint(t, dir, "ssl.conf"))
	if out.Status != fix.Ready || out.Diff != "" || out.Finding.Code != finding.Ready || !out.Finding.Confirmed {
		t.Fatalf("%s %s %q", out.Status, out.Finding.Code, out.Diff)
	}
}

// An environment variable is traced to the Dockerfile that defines it.
func TestEnvValueIsFixedAtItsSource(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"docker/ssl.conf":   "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Curves ${KX_GROUPS}\n",
		"docker/Dockerfile": "FROM httpd:2.4\nENV KX_GROUPS=X25519:prime256v1\nCOPY ssl.conf /usr/local/apache2/conf/extra/ssl.conf\n",
	})
	out := run(t, dir, endpoint(t, dir, "docker/ssl.conf"))
	if out.Status != fix.Fixed || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "docker/Dockerfile" {
		t.Fatalf("%s %s %v", out.Status, out.Blocker, out.ChangedFiles)
	}
	if !strings.Contains(out.Diff, "+ENV KX_GROUPS=X25519MLKEM768/secp384r1") {
		t.Fatalf("diff:\n%s", out.Diff)
	}
}
