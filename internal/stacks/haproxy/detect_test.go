package haproxy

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

// NetworkCats/rustyip runs HAProxy in front of a Rust service. At the pinned
// commit its haproxy.cfg and the Ansible template of it both pin classical
// curves with ssl-default-bind-curves.
func TestDetectRustyIP(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.RustyIPHAProxy))
	if len(eps) != 2 {
		for _, e := range eps {
			t.Logf("%s:%d %s", e.File, e.Line, e.GroupsRaw)
		}
		t.Fatalf("want exactly 2 endpoints (no false positives), got %d", len(eps))
	}
	m := byFile(eps)
	cfg := m["haproxy/haproxy.cfg"]
	if cfg.Line != 5 || !reflect.DeepEqual(cfg.Groups, []string{"X25519", "P-256", "P-384"}) || !cfg.TLS13 || cfg.MinTLS != "TLSv1.2" {
		t.Fatalf("haproxy.cfg: %+v", cfg)
	}
	if cfg.Name != "https_in" || cfg.Stack != "haproxy" || cfg.Layer != "tls" || cfg.Direction != finding.Inbound {
		t.Fatalf("haproxy.cfg: %+v", cfg)
	}
	// The repository's Dockerfile builds the Rust service, not HAProxy: it
	// says nothing about the TLS library.
	if cfg.LibraryVersion != "" || cfg.Attrs["dockerfile"] != "" {
		t.Fatalf("library facts taken from an unrelated Dockerfile: %+v", cfg)
	}
	tpl := m["deploy/ansible/roles/app/templates/haproxy.cfg.j2"]
	if tpl.Line != 10 || !reflect.DeepEqual(tpl.Groups, []string{"P-256", "X25519", "P-384"}) || tpl.Templated {
		t.Fatalf("template: %+v", tpl)
	}
	for _, e := range eps {
		if c := code(e, policy.Aligned); c != finding.PinnedClassical {
			t.Errorf("%s classified %s", e.File, c)
		}
	}
}

// mnahkies/shoe-string-server generates HAProxy configuration. At the pinned
// commit the hybrid shares one preference tier with three classical curves in
// the generated file and in both templates: the silent fallback trap.
func TestDetectShoeString(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.ShoeStringHAProxy))
	want := map[string]int{
		"e2e/conf/haproxy/haproxy.cfg":                            19,
		"e2e/conf/haproxy/haproxy.cfg.template":                   14,
		"src/registry/templates/haproxy/haproxy.cfg.template.eta": 7,
	}
	if len(eps) != len(want) {
		for _, e := range eps {
			t.Logf("%s:%d %s", e.File, e.Line, e.GroupsRaw)
		}
		t.Fatalf("want exactly %d endpoints, got %d", len(want), len(eps))
	}
	for _, e := range eps {
		if want[e.File] != e.Line {
			t.Errorf("%s: line %d, want %d", e.File, e.Line, want[e.File])
		}
		if !reflect.DeepEqual(e.Groups, []string{"X25519MLKEM768", "X25519", "P-256", "P-384"}) || len(e.Tiers) != 1 || !e.TLS13 {
			t.Errorf("%s: %+v", e.File, e)
		}
		if c := code(e, policy.Aligned); c != finding.FallbackTrap {
			t.Errorf("%s classified %s", e.File, c)
		}
	}
	if n := byFile(eps)["e2e/conf/haproxy/haproxy.cfg"].Name; n != "external" {
		t.Errorf("name %q", n)
	}
}

// The library is too old and a Dockerfile in the repository controls it.
func TestDetectLibraryTooOld(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"Dockerfile":  "FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y haproxy\nCOPY haproxy.cfg /etc/haproxy/haproxy.cfg\n",
		"haproxy.cfg": "global\n    ssl-default-bind-curves X25519:prime256v1\nfrontend fe\n    bind :443 ssl crt /etc/haproxy/site.pem\n",
		// None of these is HAProxy configuration.
		"setup.cfg":        "[metadata]\nname = x\n",
		"ansible.cfg":      "[defaults]\nbind = 1\n",
		"README.md":        "global\n    ssl-default-bind-curves X25519\n",
		"nginx/site.conf":  "server { listen 443 ssl; ssl_ecdh_curve X25519; }\n",
		"nagios/check.cfg": "define service {\n  use global\n}\n",
	})
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("got %d endpoints: %+v", len(eps), eps)
	}
	e := eps[0]
	if e.TLSLibrary != "OpenSSL" || e.LibraryVersion != "3.0.13" || e.Attrs["dockerfile"] != "Dockerfile" || e.Attrs["base_image"] != "ubuntu:24.04" {
		t.Fatalf("%+v", e)
	}
	if c := code(e, policy.Aligned); c != finding.LibTooOld {
		t.Fatalf("classified %s", c)
	}
}

func TestDetectFallbackTrapAndTiers(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"trap.cfg":  "global\n    ssl-default-bind-curves X25519MLKEM768:secp384r1\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"ready.cfg": "global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
	})
	m := byFile(detect(t, dir))
	if c := code(m["trap.cfg"], policy.Aligned); c != finding.FallbackTrap {
		t.Fatalf("colon list classified %s", c)
	}
	if c := code(m["ready.cfg"], policy.Aligned); c != finding.Ready {
		t.Fatalf("tiered list classified %s", c)
	}
}

func TestDetectTLS13Disabled(t *testing.T) {
	for name, cfg := range map[string]string{
		"max-ver in global":  "global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"no-tlsv13 on bind":  "global\n    ssl-default-bind-curves X25519\nfrontend fe\n    bind :443 ssl crt /c.pem no-tlsv13\n",
		"force-tlsv12":       "global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options force-tlsv12\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"one of two binds":   "global\n    ssl-default-bind-curves X25519\nfrontend fe\n    bind :443 ssl crt /c.pem\n    bind :8443 ssl crt /c.pem ssl-max-ver TLSv1.2\n",
		"bind-level curves":  "frontend fe\n    bind :443 ssl crt /c.pem curves X25519 ssl-max-ver TLSv1.2\n",
		"global, no binding": "global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options no-tlsv13\n",
	} {
		eps := detect(t, writeTree(t, map[string]string{"haproxy.cfg": cfg}))
		if len(eps) != 1 || eps[0].TLS13 {
			t.Errorf("%s: %+v", name, eps)
			continue
		}
		if c := code(eps[0], policy.Aligned); c != finding.TLS12Only {
			t.Errorf("%s: classified %s", name, c)
		}
	}
	// A bind that raises the maximum again overrides the global default.
	eps := detect(t, writeTree(t, map[string]string{"haproxy.cfg": "global\n    ssl-default-bind-curves X25519\n    ssl-default-bind-options ssl-max-ver TLSv1.2\nfrontend fe\n    bind :443 ssl crt /c.pem ssl-max-ver TLSv1.3 ssl-min-ver TLSv1.3\n"}))
	if len(eps) != 1 || !eps[0].TLS13 || eps[0].MinTLS != "TLSv1.3" {
		t.Fatalf("%+v", eps)
	}
}

func TestDetectTemplatedValues(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"roles/lb/templates/haproxy.cfg.j2": "global\n    ssl-default-bind-curves {{ haproxy_curves }}\n{% if tls %}\nfrontend fe\n    bind :443 ssl crt /c.pem\n{% endif %}\n",
		"docker/haproxy.cfg":                "global\n    ssl-default-bind-curves \"${KX_GROUPS}\"\nfrontend fe\n    bind :443 ssl crt /c.pem\n",
		"chart/templates/haproxy.cfg":       "frontend fe\n    bind :443 ssl crt /c.pem curves {{ .Values.tls.curves }}\n",
	})
	eps := detect(t, dir)
	if len(eps) != 3 {
		t.Fatalf("got %d: %+v", len(eps), eps)
	}
	m := byFile(eps)
	for file, raw := range map[string]string{
		"roles/lb/templates/haproxy.cfg.j2": "{{ haproxy_curves }}",
		"docker/haproxy.cfg":                "${KX_GROUPS}",
		"chart/templates/haproxy.cfg":       "{{ .Values.tls.curves }}",
	} {
		e := m[file]
		if !e.Templated || !e.GroupsSet || e.GroupsRaw != raw || len(e.Groups) != 0 {
			t.Errorf("%s: %+v", file, e)
		}
	}
}

func TestDetectUnsetBindLevelAndSplitFiles(t *testing.T) {
	dir := writeTree(t, map[string]string{
		// No group list anywhere: one endpoint for the file's TLS binds.
		"plain/haproxy.cfg": "global\n    maxconn 100\nfrontend a\n    bind :80\n    bind :443 ssl crt /c.pem\nlisten b\n    bind :8443 ssl crt /c.pem\nbackend c\n    server s 10.0.0.1:443 ssl verify none\n",
		// A bind with its own list next to binds governed by the default.
		"mixed/haproxy.cfg": "global\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\nfrontend a\n    bind :443 ssl crt /c.pem\n    bind :8443 ssl crt /c.pem curves prime256v1\n",
		// A configuration split over files: the frontends inherit the global default.
		"split/00-global.cfg":    "global\n    ssl-default-bind-curves X25519\n",
		"split/10-frontends.cfg": "frontend a\n    bind :443 ssl crt /c.pem\n",
		// The same, with no default in the global file: the endpoint is where
		// the default belongs.
		"bare/00-global.cfg":    "global\n    ssl-default-bind-options no-tls-tickets\n",
		"bare/10-frontends.cfg": "frontend z\n    bind :443 ssl crt /c.pem no-tlsv13\n",
	})
	eps := detect(t, dir)
	if len(eps) != 5 {
		for _, e := range eps {
			t.Logf("%s:%d %q", e.File, e.Line, e.GroupsRaw)
		}
		t.Fatalf("got %d endpoints", len(eps))
	}
	m := byFile(eps)
	plain := m["plain/haproxy.cfg"]
	if plain.GroupsSet || plain.Attrs["binds"] != "2" || plain.Line != 5 || !plain.TLS13 || plain.Name != "a" {
		t.Fatalf("plain: %+v", plain)
	}
	if _, ok := m["split/10-frontends.cfg"]; ok {
		t.Fatal("frontends inherit the default from the global file and must not be their own endpoint")
	}
	if e := m["split/00-global.cfg"]; code(e, policy.Aligned) != finding.PinnedClassical {
		t.Fatalf("split global: %+v", e)
	}
	if _, ok := m["bare/10-frontends.cfg"]; ok {
		t.Fatal("the endpoint for split files belongs to the file with the global section")
	}
	if e := m["bare/00-global.cfg"]; e.GroupsSet || e.Line != 1 || e.TLS13 || e.Name != "z" {
		t.Fatalf("bare global: %+v", e)
	}
	var def, bind finding.Endpoint
	for _, e := range eps {
		if e.File == "mixed/haproxy.cfg" && e.Line == 2 {
			def = e
		}
		if e.File == "mixed/haproxy.cfg" && e.Line == 5 {
			bind = e
		}
	}
	if code(def, policy.Aligned) != finding.Ready || code(bind, policy.Aligned) != finding.PinnedClassical || def.ID == bind.ID {
		t.Fatalf("mixed: default %+v bind %+v", def, bind)
	}
}

func TestIDsStableAcrossEdits(t *testing.T) {
	files := map[string]string{"haproxy.cfg": "global\n    ssl-default-bind-curves X25519\nfrontend fe\n    bind :443 ssl crt /c.pem\n    bind :8443 ssl crt /c.pem curves X25519\n"}
	before := detect(t, writeTree(t, files))
	files["haproxy.cfg"] = "# comment\n\nglobal\n    maxconn 5\n    ssl-default-bind-curves X25519MLKEM768/secp384r1\nfrontend fe\n    bind :443 ssl crt /c.pem\n    bind :8443 ssl crt /c.pem curves X25519MLKEM768/secp384r1 alpn h2\n"
	after := detect(t, writeTree(t, files))
	if len(before) != 2 || len(after) != 2 || before[0].ID != after[0].ID || before[1].ID != after[1].ID {
		t.Fatalf("endpoint IDs changed when the file was edited: %+v / %+v", before, after)
	}
}
