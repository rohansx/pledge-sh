package caddy_test

import (
	"context"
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
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/caddy"
)

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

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
	eps, err := caddy.Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func aligned() policy.KX {
	kx, _ := policy.ProfileKX(policy.Aligned)
	return kx
}

func fc() stack.FixContext { return stack.FixContext{Attempt: 1, Baseline: &harness.Report{}} }

func run(t *testing.T, dir string, ep finding.Endpoint) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// x86pup/infrastructure: two Caddyfiles, every site pins "curves secp384r1".
// The "protocols h1 h2 h3" line in the global servers block is HTTP
// versions, not TLS, and must not be mistaken for a TLS setting.
func TestDetectX86pupInfrastructure(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.X86pupInfrastructure))
	want := map[string][]int{
		"matrix.girlboss.ceo/etc/caddy/Caddyfile": {48, 103, 151, 181, 214, 244, 276, 308, 340},
		"plem.sapphic.site/etc/caddy/Caddyfile":   {49, 109, 142, 177, 210, 267, 300, 327},
	}
	got := map[string][]int{}
	ids := map[string]bool{}
	for _, e := range eps {
		got[e.File] = append(got[e.File], e.Line)
		ids[e.ID] = true
		if !e.GroupsSet || len(e.Groups) != 1 || e.Groups[0] != "P-384" || !e.TLS13 || e.MinTLS != "" || e.Direction != finding.Inbound {
			t.Errorf("%s:%d %+v", e.File, e.Line, e)
		}
		if c := finding.Classify(e, aligned()).Code; c != finding.PinnedClassical {
			t.Errorf("%s:%d code %s", e.File, e.Line, c)
		}
	}
	if len(eps) != 17 || len(ids) != 17 {
		t.Fatalf("got %d endpoints, %d distinct IDs", len(eps), len(ids))
	}
	for f, lines := range want {
		if len(got[f]) != len(lines) {
			t.Fatalf("%s: lines %v", f, got[f])
		}
		for i := range lines {
			if got[f][i] != lines[i] {
				t.Errorf("%s: lines %v, want %v", f, got[f], lines)
			}
		}
	}
	if eps[9].Name != "git.girlboss.ceo" {
		t.Errorf("name %q", eps[9].Name)
	}
}

const synthetic = `{
	email ops@example.test
	servers {
		protocols h1 h2
	}
}

(hardened) {
	tls {
		curves x25519 secp256r1
		protocols tls1.2 tls1.2
	}
}

a.example.test {
	import hardened
	respond "a"
}

b.example.test, www.b.example.test {
	tls /etc/tls/b.crt /etc/tls/b.key
	reverse_proxy app:8080
}

c.example.test {
	tls {
		curves {$KX_CURVES}
	}
}

d.example.test {
	tls {
		ciphers TLS_AES_256_GCM_SHA384
	}
	respond "d" # {
}

e.example.test {
	respond "e"
}

http://plain.example.test, :80 {
	respond "plain"
}
`

func TestSyntheticCaddyfile(t *testing.T) {
	dir := writeTree(t, map[string]string{"Caddyfile": synthetic})
	eps := detect(t, dir)
	if len(eps) != 3 {
		t.Fatalf("%+v", eps)
	}
	snippet, defaults, tmpl := eps[0], eps[1], eps[2]
	if snippet.Line != 10 || strings.Join(snippet.Groups, ",") != "X25519,P-256" || snippet.TLS13 || snippet.MinTLS != "TLSv1.2" {
		t.Errorf("snippet: %+v", snippet)
	}
	if c := finding.Classify(snippet, aligned()).Code; c != finding.TLS12Only {
		t.Errorf("code %s", c)
	}
	// b, d and e rely on Caddy's default; a and c set curves; plain is HTTP.
	if defaults.GroupsSet || defaults.Attrs["sites"] != "3" || defaults.Name != "b.example.test" {
		t.Errorf("defaults: %+v", defaults)
	}
	if !tmpl.Templated || tmpl.GroupsRaw != "{$KX_CURVES}" {
		t.Errorf("templated: %+v", tmpl)
	}
	r := repo.Open(dir)
	for _, e := range []finding.Endpoint{snippet, defaults} {
		if _, err := (caddy.Stack{}).Fix(r, e, aligned(), fc()); err != nil {
			t.Fatal(err)
		}
	}
	want := strings.Replace(synthetic, "curves x25519 secp256r1\n\t\tprotocols tls1.2 tls1.2", "curves x25519mlkem768 secp384r1\n\t\tprotocols tls1.2", 1)
	want = strings.Replace(want, "tls /etc/tls/b.crt /etc/tls/b.key\n", "tls /etc/tls/b.crt /etc/tls/b.key {\n\t\tcurves x25519mlkem768 secp384r1\n\t}\n", 1)
	want = strings.Replace(want, "\t\tciphers TLS_AES_256_GCM_SHA384\n", "\t\tcurves x25519mlkem768 secp384r1\n\t\tciphers TLS_AES_256_GCM_SHA384\n", 1)
	want = strings.Replace(want, "e.example.test {\n", "e.example.test {\n\ttls {\n\t\tcurves x25519mlkem768 secp384r1\n\t}\n", 1)
	out, _ := r.Read("Caddyfile")
	if string(out) != want {
		t.Errorf("edited Caddyfile:\n%s", out)
	}
	after := detect(t, dir)
	if len(after) != 5 || after[0].ID != snippet.ID || finding.Classify(after[0], aligned()).Code != finding.Ready {
		t.Errorf("after: %d endpoints, %+v", len(after), after[0])
	}
	if _, err := (caddy.Stack{}).Fix(r, tmpl, aligned(), fc()); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Errorf("placeholder: %v", err)
	}
}

const jsonConfig = `{
  "apps": {
    "http": {
      "servers": {
        "edge": {
          "listen": [":443"],
          "tls_connection_policies": [
            {"match": {"sni": ["a.example.test"]}, "curves": ["x25519", "secp256r1"], "protocol_min": "tls1.2", "protocol_max": "tls1.2"},
            {}
          ],
          "routes": [{"handle": [{"handler": "static_response", "body": "curves"}]}]
        }
      }
    },
    "tls": {"certificates": {"load_files": [{"certificate": "/etc/tls/a.crt", "key": "/etc/tls/a.key"}]}}
  }
}
`

// The real binary of the real repository cannot run here (plugins, public
// names, ACME), so the tls block of one site is extracted onto caddy:2.
func TestFixX86pupSite(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.X86pupInfrastructure)
	var ep finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.Name == "git.girlboss.ceo" {
			ep = e
		}
	}
	out := run(t, dir, ep)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: ") || out.Finding.Code != finding.PinnedClassical || !out.Finding.Confirmed {
		t.Errorf("rig %v finding %+v", out.RigNotes, out.Finding)
	}
	t1, _ := out.After.Test("T1")
	if t1.Before != "retry:P-384" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
	if strings.Count(out.Diff, "\n-") != 2 || !strings.Contains(out.Diff, "-                curves secp384r1") || !strings.Contains(out.Diff, "+                curves x25519mlkem768 secp384r1") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	// Caddy v2.11.9 built with go1.27.3 was verified; any 2.x on Go 1.24+ qualifies.
	if out.Live.StackVersion == "" || !strings.HasPrefix(out.Live.LibraryVersion, "1.") {
		t.Errorf("live facts: %+v", out.Live)
	}
	t.Logf("caddy %s, Go %s", out.Live.StackVersion, out.Live.LibraryVersion)
}

// Sites on Caddy's default negotiate the hybrid but accept X25519 and P-256
// and refuse P-384: a profile mismatch that only the handshake shows.
func TestFixDefaultSites(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"Caddyfile": "shop.example.test {\n\treverse_proxy app:8080\n}\n"})
	ep := detect(t, dir)[0]
	out := run(t, dir, ep)
	if out.Status != fix.Fixed || out.Finding.Code != finding.ProfileMismatch {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if out.Before.Negotiated != "X25519MLKEM768" {
		t.Errorf("before negotiated %q", out.Before.Negotiated)
	}
	for id, want := range map[string][2]string{"T3": {"refused", "connected"}, "T4": {"connected", "refused"}, "T5": {"connected", "refused"}} {
		x, _ := out.After.Test(id)
		if x.Before != want[0] || x.Observed != want[1] {
			t.Errorf("%s before=%q after=%q", id, x.Before, x.Observed)
		}
	}
	if !strings.Contains(out.Diff, "+\ttls {\n+\t\tcurves x25519mlkem768 secp384r1\n+\t}") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

func TestFixJSONPolicy(t *testing.T) {
	dir := writeTree(t, map[string]string{"caddy.json": jsonConfig, "package.json": `{"name": "x"}`})
	eps := detect(t, dir)
	if len(eps) != 1 || eps[0].Name != "edge" || eps[0].Line != 8 || strings.Join(eps[0].Groups, ",") != "X25519,P-256" || eps[0].TLS13 {
		t.Fatalf("%+v", eps)
	}
	r := repo.Open(dir)
	if _, err := (caddy.Stack{}).Fix(r, eps[0], aligned(), fc()); err != nil {
		t.Fatal(err)
	}
	out, _ := r.Read("caddy.json")
	want := strings.Replace(jsonConfig, `"curves": ["x25519", "secp256r1"], "protocol_min": "tls1.2", "protocol_max": "tls1.2"`,
		`"curves": ["x25519mlkem768", "secp384r1"], "protocol_min": "tls1.2", "protocol_max": "tls1.3"`, 1)
	if string(out) != want {
		t.Errorf("edited JSON:\n%s", out)
	}
	needDocker(t)
	fresh := writeTree(t, map[string]string{"caddy.json": jsonConfig})
	res := run(t, fresh, detect(t, fresh)[0])
	if res.Status != fix.Fixed || res.Finding.Code != finding.TLS12Only {
		t.Fatalf("status %s code %s: %s", res.Status, res.Finding.Code, res.Blocker)
	}
	if t1, _ := res.After.Test("T1"); t1.Before != "X25519" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
}

// A curve list behind an environment placeholder is traced to where the
// variable is defined, and fixed there.
func TestFixPlaceholderAtItsSource(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Caddyfile":          "api.example.test {\n\ttls {\n\t\tcurves {$KX_CURVES}\n\t}\n}\n",
		"docker-compose.yml": "services:\n  caddy:\n    image: caddy:2\n    environment:\n      KX_CURVES: \"x25519 secp256r1\"\n",
	})
	ep := detect(t, dir)[0]
	out := run(t, dir, ep)
	if out.Status != fix.Fixed || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "docker-compose.yml" {
		t.Fatalf("%s %s %v", out.Status, out.Blocker, out.ChangedFiles)
	}
	if !strings.Contains(out.Diff, `+      KX_CURVES: "x25519mlkem768 secp384r1"`) {
		t.Errorf("diff:\n%s", out.Diff)
	}
}
