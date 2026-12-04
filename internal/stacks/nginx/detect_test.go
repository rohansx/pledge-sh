package nginx

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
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

// h5bp/server-configs-nginx is a widely copied nginx boilerplate. At the
// pinned commit both of its TLS policies pin classical curves.
func TestDetectH5BP(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.H5BPNginx)
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 {
		for _, e := range eps {
			t.Logf("%s:%d %s", e.File, e.Line, e.GroupsRaw)
		}
		t.Fatalf("want exactly 2 endpoints (no false positives), got %d", len(eps))
	}
	m := byFile(eps)
	bal := m["h5bp/tls/policy_balanced.conf"]
	if bal.Line != 20 || !reflect.DeepEqual(bal.Groups, []string{"X25519", "P-256", "P-521", "P-384"}) || bal.TLS13 {
		t.Fatalf("balanced: %+v", bal)
	}
	strict := m["h5bp/tls/policy_strict.conf"]
	if strict.Line != 47 || !reflect.DeepEqual(strict.Groups, []string{"X25519"}) || !strict.TLS13 {
		t.Fatalf("strict: %+v", strict)
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	if c := finding.Classify(bal, kx).Code; c != finding.TLS12Only {
		t.Errorf("balanced classified %s", c)
	}
	if c := finding.Classify(strict, kx).Code; c != finding.PinnedClassical {
		t.Errorf("strict classified %s", c)
	}
	if bal.Name == "" {
		t.Error("snippet endpoint should be named after a server that includes it")
	}
}

func TestDetectDockerisedSite(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM nginx:1.27\nCOPY deploy/nginx/site.conf /etc/nginx/conf.d/default.conf\n",
		"deploy/nginx/site.conf": `server {
    listen 443 ssl;
    server_name shop.example;
    ssl_certificate /etc/tls/tls.crt;
    ssl_certificate_key /etc/tls/tls.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;
}
`,
		"deploy/nginx/upstream.conf": "upstream app { server 10.0.0.1:8080; }\n",
		"README.md":                  "server { listen 443 ssl; }",
		"apache/httpd.conf":          "Listen 443\n<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n",
	})
	eps, _ := Stack{}.Detect(repo.Open(dir))
	if len(eps) != 1 {
		t.Fatalf("got %d endpoints: %+v", len(eps), eps)
	}
	e := eps[0]
	if e.StackVersion != "1.27" || e.TLSLibrary != "OpenSSL" || e.LibraryVersion != "3.0.15" || e.Name != "shop.example" {
		t.Fatalf("%+v", e)
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	if c := finding.Classify(e, kx).Code; c != finding.LibTooOld {
		t.Fatalf("classified %s", c)
	}
}

func TestDetectUnsetAndInherited(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"nginx.conf": `events {}
http {
    ssl_ecdh_curve X25519MLKEM768:X25519;
    include conf.d/*.conf;
}
`,
		"conf.d/a.conf":  "server { listen 443 ssl; server_name a; ssl_certificate /c; ssl_certificate_key /k; }\n",
		"conf.d/.b.conf": "server { listen 443 ssl; server_name hidden; }\n",
		"other/standalone.conf": `server { listen 8443 ssl; server_name one; ssl_certificate /c; ssl_certificate_key /k; }
server { listen 80; server_name plain; }
server { listen 9443 ssl; server_name two; ssl_certificate /c; ssl_certificate_key /k; }
`,
	})
	eps, _ := Stack{}.Detect(repo.Open(dir))
	m := byFile(eps)
	if len(eps) != 3 {
		t.Fatalf("got %d endpoints: %+v", len(eps), eps)
	}
	if _, ok := m["conf.d/a.conf"]; ok {
		t.Fatal("a.conf inherits the http-level list and must not be its own endpoint")
	}
	root := m["nginx.conf"]
	kx, _ := policy.ProfileKX(policy.Compatible)
	if c := finding.Classify(root, kx).Code; c != finding.FallbackTrap {
		t.Fatalf("colon list classified %s", c)
	}
	if e := m["conf.d/.b.conf"]; e.GroupsSet {
		t.Fatal("dotfile is not matched by nginx globs, so it does not inherit")
	}
	st := m["other/standalone.conf"]
	if st.GroupsSet || st.Attrs["servers"] != "2" || !st.TLS13 {
		t.Fatalf("standalone: %+v", st)
	}
}

func TestIDsStableAcrossEdits(t *testing.T) {
	files := map[string]string{"site.conf": "server {\n listen 443 ssl;\n ssl_ecdh_curve X25519;\n}\n"}
	before, _ := Stack{}.Detect(repo.Open(writeTree(t, files)))
	files["site.conf"] = "# comment\n\nserver {\n listen 443 ssl;\n ssl_ecdh_curve X25519MLKEM768/secp384r1;\n}\n"
	after, _ := Stack{}.Detect(repo.Open(writeTree(t, files)))
	if before[0].ID != after[0].ID {
		t.Fatal("endpoint ID changed when the file was edited")
	}
}

// A server with no group list is one endpoint ("the TLS servers of this
// file"). After the recipe adds the list, the test rig must still find it:
// it used to fail with "no longer exists", so no such server could be fixed.
func TestUnsetEndpointSurvivesItsOwnFix(t *testing.T) {
	dir := writeTree(t, map[string]string{"site.conf": "server {\n    listen 443 ssl;\n    server_name shop.test;\n" +
		"    ssl_certificate /etc/tls/tls.crt;\n    ssl_certificate_key /etc/tls/tls.key;\n}\n"})
	r := repo.Open(dir)
	eps, err := Stack{}.Detect(r)
	if err != nil || len(eps) != 1 || eps[0].GroupsSet {
		t.Fatalf("%v %+v", err, eps)
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	if _, err := (Stack{}).Fix(r, eps[0], kx, stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	_, s, err := findSite(r, eps[0].ID)
	if err != nil {
		t.Fatalf("the endpoint was lost by its own fix: %v", err)
	}
	if s.curve == nil || s.ep.ID != eps[0].ID || s.ep.GroupsRaw != "X25519MLKEM768/secp384r1" {
		t.Fatalf("%+v", s.ep)
	}
	if _, err := (Stack{}).Rig(r, eps[0]); err != nil {
		t.Fatal(err)
	}
}
