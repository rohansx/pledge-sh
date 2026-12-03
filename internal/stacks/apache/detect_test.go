package apache

import (
	"os"
	"path/filepath"
	"reflect"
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

func byFile(eps []finding.Endpoint) map[string]finding.Endpoint {
	m := map[string]finding.Endpoint{}
	for _, e := range eps {
		m[e.File] = e
	}
	return m
}

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func code(e finding.Endpoint, p policy.Profile) finding.Code {
	kx, _ := policy.ProfileKX(p)
	return finding.Classify(e, kx).Code
}

func dump(t *testing.T, eps []finding.Endpoint) {
	for _, e := range eps {
		t.Logf("%s:%d %q set=%v tls13=%v name=%q", e.File, e.Line, e.GroupsRaw, e.GroupsSet, e.TLS13, e.Name)
	}
}

// ployt0/wp_app_api provisions WordPress behind Apache. Its ssl-params.conf
// is enabled server-wide next to the site's virtual host and pins classical
// curves; the virtual host itself sets nothing and is governed by it.
func TestDetectWPAppAPI(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.WPAppAPIApache))
	if len(eps) != 1 {
		dump(t, eps)
		t.Fatalf("want exactly 1 endpoint (no false positives), got %d", len(eps))
	}
	e := eps[0]
	if e.File != "ssl-params.conf" || e.Line != 4 || !reflect.DeepEqual(e.Groups, []string{"X25519", "P-521", "P-384", "P-256"}) {
		t.Fatalf("%+v", e)
	}
	if !e.TLS13 || e.MinTLS != "TLSv1.2" || e.Name != "localhost" || e.Stack != "apache" || e.Layer != "tls" || e.Direction != finding.Inbound {
		t.Fatalf("%+v", e)
	}
	if c := code(e, policy.Aligned); c != finding.PinnedClassical {
		t.Fatalf("classified %s", c)
	}
}

// JBlond/debian_build_apache24 ships two TLS policies. One lists the hybrid
// in the same tier as classical curves (the fallback trap); the other pins
// classical curves. In both an earlier ECDHParameters line is overridden by
// the Curves line that follows it.
func TestDetectJBlond(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.JBlondApache))
	if len(eps) != 2 {
		dump(t, eps)
		t.Fatalf("want exactly 2 endpoints, got %d", len(eps))
	}
	m := byFile(eps)
	trap := m["config/ssl.conf"]
	if trap.Line != 17 || !reflect.DeepEqual(trap.Groups, []string{"X25519MLKEM768", "X25519", "P-521", "P-384", "P-256"}) || !trap.TLS13 {
		t.Fatalf("ssl.conf: %+v", trap)
	}
	if c := code(trap, policy.Aligned); c != finding.FallbackTrap {
		t.Fatalf("ssl.conf classified %s", c)
	}
	bsi := m["config/ssl-bsi-tr-03116-4.conf"]
	if bsi.Line != 32 || !reflect.DeepEqual(bsi.Groups, []string{"X25519", "P-521", "P-384", "brainpoolP256r1"}) || !bsi.TLS13 {
		t.Fatalf("bsi: %+v", bsi)
	}
	if c := code(bsi, policy.Aligned); c != finding.PinnedClassical {
		t.Fatalf("bsi classified %s", c)
	}
}

// h5bp/server-configs-apache: the strict policy pins X25519 through
// ECDHParameters; the virtual hosts include the balanced policy, which sets
// no group list at all.
func TestDetectH5BP(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.H5BPApache))
	want := map[string]int{
		"h5bp/tls/policy_strict.conf":              29,
		"test/vhosts/000-default.conf":             5,
		"test/vhosts/secure.server.localhost.conf": 1,
		// A default TLS virtual host kept disabled as a dotfile.
		"vhosts/.000-default.conf":          12,
		"vhosts/templates/example.com.conf": 11,
	}
	if len(eps) != len(want) {
		dump(t, eps)
		t.Fatalf("want exactly %d endpoints, got %d", len(want), len(eps))
	}
	m := byFile(eps)
	for f, line := range want {
		if e, ok := m[f]; !ok || e.Line != line {
			dump(t, eps)
			t.Fatalf("%s: want an endpoint at line %d", f, line)
		}
	}
	strict := m["h5bp/tls/policy_strict.conf"]
	if strict.Line != 29 || !reflect.DeepEqual(strict.Groups, []string{"X25519"}) || !strict.TLS13 || strict.MinTLS != "TLSv1.3" {
		t.Fatalf("strict: %+v", strict)
	}
	if c := code(strict, policy.Aligned); c != finding.PinnedClassical {
		t.Fatalf("strict classified %s", c)
	}
	sec := m["test/vhosts/secure.server.localhost.conf"]
	if sec.GroupsSet || !sec.TLS13 || sec.MinTLS != "TLSv1.2" || sec.Name != "secure.server.localhost" {
		t.Fatalf("secure vhost: %+v", sec)
	}
}

func TestDetectLibraryTooOldAndNoFalsePositives(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y apache2 && a2enmod ssl\nCOPY site.conf /etc/apache2/sites-enabled/000-default.conf\n",
		"site.conf":  "<VirtualHost *:443>\n    ServerName shop.test\n    SSLEngine on\n    SSLCertificateFile /etc/tls/tls.crt\n    SSLCertificateKeyFile /etc/tls/tls.key\n    SSLOpenSSLConfCmd Curves X25519:prime256v1\n</VirtualHost>\n",
		// None of these is an Apache TLS endpoint.
		"nginx/site.conf":   "server { listen 443 ssl; ssl_ecdh_curve X25519; }\n",
		"README.md":         "SSLOpenSSLConfCmd Curves X25519\n",
		"plain/vhost.conf":  "<VirtualHost *:80>\n    ServerName plain.test\n</VirtualHost>\n",
		"off/vhost.conf":    "<VirtualHost *:443>\n    SSLEngine off\n</VirtualHost>\n",
		"app/settings.conf": "[tls]\ncurves = X25519\n",
	})
	eps := detect(t, dir)
	if len(eps) != 1 {
		dump(t, eps)
		t.Fatalf("got %d endpoints", len(eps))
	}
	e := eps[0]
	if e.File != "site.conf" || e.Line != 6 || e.Name != "shop.test" || e.TLSLibrary != "OpenSSL" || e.LibraryVersion != "3.0.13" || e.Attrs["dockerfile"] != "Dockerfile" {
		t.Fatalf("%+v", e)
	}
	if c := code(e, policy.Aligned); c != finding.LibTooOld {
		t.Fatalf("classified %s", c)
	}
}

func TestDetectFallbackTrapGroupsAndCase(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"trap.conf":  "sslopensslconfcmd groups \"X25519MLKEM768:secp384r1\"\n",
		"ready.conf": "SSLOpenSSLConfCmd Groups X25519MLKEM768/secp384r1\n",
		// "auto" sets nothing; a later ECDHParameters overrides Curves.
		"auto.conf":  "SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\nSSLOpenSSLConfCmd ECDHParameters auto\n",
		"later.conf": "SSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\nSSLOpenSSLConfCmd ECDHParameters prime256v1\n",
	})
	m := byFile(detect(t, dir))
	if len(m) != 4 {
		t.Fatalf("%+v", m)
	}
	for file, want := range map[string]finding.Code{"trap.conf": finding.FallbackTrap, "ready.conf": finding.Ready,
		"auto.conf": finding.Ready, "later.conf": finding.PinnedClassical} {
		if c := code(m[file], policy.Aligned); c != want {
			t.Errorf("%s classified %s, want %s: %+v", file, c, want, m[file])
		}
	}
	if m["later.conf"].Line != 2 {
		t.Errorf("the directive in force is the last one: %+v", m["later.conf"])
	}
}

func TestDetectTLS13Disabled(t *testing.T) {
	for name, proto := range map[string]string{
		"bare 1.2":        "SSLProtocol TLSv1.2",
		"minus 1.3":       "SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1 -TLSv1.3",
		"explicit":        "SSLProtocol -all +TLSv1.2",
		"bare overrides":  "SSLProtocol TLSv1.3 TLSv1.2",
		"continued lines": "SSLProtocol -all \\\n    +TLSv1.2",
	} {
		eps := detect(t, writeTree(t, map[string]string{"ssl.conf": proto + "\nSSLOpenSSLConfCmd Curves X25519\n"}))
		if len(eps) != 1 || eps[0].TLS13 || eps[0].MinTLS != "TLSv1.2" {
			t.Errorf("%s: %+v", name, eps)
			continue
		}
		if c := code(eps[0], policy.Aligned); c != finding.TLS12Only {
			t.Errorf("%s: classified %s", name, c)
		}
	}
	// The virtual host's own SSLProtocol overrides the server-wide one.
	eps := detect(t, writeTree(t, map[string]string{"site.conf": "SSLProtocol -all +TLSv1.2\n<VirtualHost *:443>\n    SSLEngine on\n    SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1\n    SSLOpenSSLConfCmd Curves X25519\n</VirtualHost>\n"}))
	if len(eps) != 1 || !eps[0].TLS13 || eps[0].Line != 5 {
		t.Fatalf("%+v", eps)
	}
}

func TestDetectTemplatedValues(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"roles/web/templates/ssl.conf.j2": "{% if tls %}\nSSLOpenSSLConfCmd Curves {{ apache_curves }}\n{% endif %}\n",
		"docker/ssl.conf":                 "SSLOpenSSLConfCmd Curves ${KX_GROUPS}\n",
		"chart/templates/ssl.conf":        "<VirtualHost *:443>\n    SSLEngine on\n    SSLOpenSSLConfCmd Curves {{ .Values.tls.curves }}\n</VirtualHost>\n",
	})
	eps := detect(t, dir)
	if len(eps) != 3 {
		dump(t, eps)
		t.Fatalf("got %d", len(eps))
	}
	m := byFile(eps)
	for file, raw := range map[string]string{"roles/web/templates/ssl.conf.j2": "{{ apache_curves }}", "docker/ssl.conf": "${KX_GROUPS}",
		"chart/templates/ssl.conf": "{{ .Values.tls.curves }}"} {
		if e := m[file]; !e.Templated || !e.GroupsSet || e.GroupsRaw != raw || len(e.Groups) != 0 {
			t.Errorf("%s: %+v", file, e)
		}
	}
}

func TestDetectUnsetIncludesAndInheritance(t *testing.T) {
	dir := writeTree(t, map[string]string{
		// A tree with a main file: the vhost includes a snippet that sets the list.
		"a/httpd.conf":           "ServerRoot \"/usr/local/apache2\"\nLoadModule ssl_module modules/mod_ssl.so\nInclude conf/vhosts/*.conf\n",
		"a/conf/vhosts/one.conf": "<VirtualHost *:443>\n    ServerName one.test\n    SSLEngine on\n    Include conf/tls.conf\n</VirtualHost>\n",
		"a/conf/tls.conf":        "<IfModule mod_ssl.c>\n    SSLOpenSSLConfCmd Curves X25519\n</IfModule>\n",
		// No list anywhere: one endpoint for the file's two TLS vhosts.
		"b/sites.conf": "<VirtualHost *:80>\n    ServerName plain.test\n</VirtualHost>\n<IfModule mod_ssl.c>\n<VirtualHost *:443>\n    ServerName b1.test\n    SSLEngine on\n</VirtualHost>\n<VirtualHost *:8443>\n    ServerName b2.test\n    SSLEngine on\n</VirtualHost>\n</IfModule>\n",
		// One vhost with its own list beside one without.
		"c/sites.conf": "<VirtualHost *:443>\n    ServerName c1.test\n    SSLEngine on\n    SSLOpenSSLConfCmd Curves prime256v1\n</VirtualHost>\n<VirtualHost *:8443>\n    ServerName c2.test\n    SSLEngine on\n</VirtualHost>\n",
	})
	eps := detect(t, dir)
	if len(eps) != 4 {
		dump(t, eps)
		t.Fatalf("got %d endpoints", len(eps))
	}
	m := byFile(eps)
	if _, ok := m["a/conf/vhosts/one.conf"]; ok {
		t.Fatal("the vhost takes its list from the snippet it includes and must not be its own endpoint")
	}
	if e := m["a/conf/tls.conf"]; e.Line != 2 || e.Name != "one.test" || code(e, policy.Aligned) != finding.PinnedClassical {
		t.Fatalf("snippet: %+v", e)
	}
	if e := m["b/sites.conf"]; e.GroupsSet || e.Attrs["vhosts"] != "2" || e.Line != 5 || e.Name != "b1.test" || !e.TLS13 {
		t.Fatalf("unset: %+v", e)
	}
	var set, unset finding.Endpoint
	for _, e := range eps {
		if e.File == "c/sites.conf" && e.GroupsSet {
			set = e
		} else if e.File == "c/sites.conf" {
			unset = e
		}
	}
	if set.Line != 4 || unset.Line != 6 || unset.Name != "c2.test" || set.ID == unset.ID {
		t.Fatalf("set %+v unset %+v", set, unset)
	}
}

func TestIDsStableAcrossEdits(t *testing.T) {
	files := map[string]string{"ssl.conf": "SSLOpenSSLConfCmd Curves X25519\n"}
	before := detect(t, writeTree(t, files))
	files["ssl.conf"] = "# comment\n\nSSLProtocol all\nSSLOpenSSLConfCmd Curves X25519MLKEM768/secp384r1\n"
	after := detect(t, writeTree(t, files))
	if before[0].ID != after[0].ID {
		t.Fatal("endpoint ID changed when the file was edited")
	}
}
