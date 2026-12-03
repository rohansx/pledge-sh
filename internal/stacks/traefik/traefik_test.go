package traefik_test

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
	"github.com/pledge-dev/pledge/internal/stacks/traefik"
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
	eps, err := traefik.Stack{}.Detect(repo.Open(dir))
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

// homeserver-compose: tls.options.default in a dynamic TOML file pins P-521
// and P-384. middlewares.toml and the Ansible YAML around it hold no TLS options.
func TestDetectHomeserverCompose(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.HomeserverCompose))
	if len(eps) != 1 {
		t.Fatalf("%+v", eps)
	}
	e := eps[0]
	if e.File != "docker/traefik/config/tls.toml" || e.Line != 15 || e.Name != "default" || strings.Join(e.Groups, ",") != "P-521,P-384" ||
		e.MinTLS != "TLSv1.2" || !e.TLS13 || e.Attrs["base_image"] != "traefik" || e.Attrs["format"] != "toml" {
		t.Errorf("%+v", e)
	}
	if c := finding.Classify(e, aligned()).Code; c != finding.PinnedClassical {
		t.Errorf("code %s", c)
	}
}

// PKI-Traefik-mTLS: option "modern" pins P-521 and P-384; option
// "mtls-required" only sets client authentication and uses default curves.
func TestDetectPKITraefikMTLS(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.PKITraefikMTLS))
	if len(eps) != 2 {
		t.Fatalf("%+v", eps)
	}
	if e := eps[0]; e.File != "traefik_files/config/dyn/conf_dynamic.toml" || e.Name != "mtls-required" || e.Line != 3 || e.GroupsSet {
		t.Errorf("%+v", e)
	}
	if e := eps[1]; e.Name != "modern" || e.Line != 25 || strings.Join(e.Groups, ",") != "P-521,P-384" || e.MinTLS != "TLSv1.2" {
		t.Errorf("%+v", e)
	}
}

const dynamicYAML = `http:
  routers:
    app:
      rule: Host(` + "`app.example.test`" + `)
      service: app
      tls:
        options: legacy
tls:
  options:
    default:
      minVersion: VersionTLS12
      curvePreferences: [CurveP521, "CurveP384"]  # compliance
    legacy:
      maxVersion: VersionTLS12   # old scanners
      curvePreferences:
        - CurveP256
        - X25519
      sniStrict: true
    plain:
      sniStrict: true
`

const crdYAML = `apiVersion: v1
kind: ConfigMap
metadata:
  name: unrelated
data:
  options: "x"
---
apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: modern
  namespace: edge
spec:
  minVersion: VersionTLS12
  curvePreferences:
    - CurveP521
    - CurveP384
`

func TestSyntheticYAMLAndCRD(t *testing.T) {
	dir := writeTree(t, map[string]string{"traefik/dynamic.yml": dynamicYAML, "k8s/tlsoption.yaml": crdYAML,
		"k8s/other.yaml": "tls:\n  - hosts: [a]\n    secretName: options\n"})
	eps := detect(t, dir)
	if len(eps) != 4 {
		t.Fatalf("%+v", eps)
	}
	crd, def, legacy, plain := eps[0], eps[1], eps[2], eps[3]
	if crd.Name != "modern" || crd.Attrs["kubernetes"] != "edge/modern" || strings.Join(crd.Groups, ",") != "P-521,P-384" || crd.Line != 15 {
		t.Errorf("crd: %+v", crd)
	}
	if def.Name != "default" || strings.Join(def.Groups, ",") != "P-521,P-384" || def.Line != 12 {
		t.Errorf("default: %+v", def)
	}
	if legacy.TLS13 || strings.Join(legacy.Groups, ",") != "P-256,X25519" || finding.Classify(legacy, aligned()).Code != finding.TLS12Only {
		t.Errorf("legacy: %+v", legacy)
	}
	if plain.GroupsSet || plain.GroupsRaw != "library default" {
		t.Errorf("plain: %+v", plain)
	}
	r := repo.Open(dir)
	for _, e := range eps {
		if _, err := (traefik.Stack{}).Fix(r, e, aligned(), fc()); err != nil {
			t.Fatalf("%s: %v", e.Name, err)
		}
	}
	want := strings.Replace(dynamicYAML, `[CurveP521, "CurveP384"]`, `["X25519MLKEM768", "CurveP384"]`, 1)
	want = strings.Replace(want, "      maxVersion: VersionTLS12   # old scanners\n", "", 1)
	want = strings.Replace(want, "        - CurveP256\n        - X25519\n", "        - X25519MLKEM768\n        - CurveP384\n", 1)
	want = strings.Replace(want, "    plain:\n", "    plain:\n      curvePreferences:\n        - X25519MLKEM768\n        - CurveP384\n", 1)
	if out, _ := r.Read("traefik/dynamic.yml"); string(out) != want {
		t.Errorf("dynamic.yml:\n%s", out)
	}
	wantCRD := strings.Replace(crdYAML, "    - CurveP521\n    - CurveP384\n", "    - X25519MLKEM768\n    - CurveP384\n", 1)
	if out, _ := r.Read("k8s/tlsoption.yaml"); string(out) != wantCRD {
		t.Errorf("tlsoption.yaml:\n%s", out)
	}
	for _, e := range detect(t, dir) {
		if c := finding.Classify(e, aligned()).Code; c != finding.Ready {
			t.Errorf("%s after: %s", e.Name, c)
		}
	}
}

// The real file from homeserver-compose, extracted onto traefik:v3. The
// repository's Dockerfile says "FROM traefik" with no tag, so the verified
// default image is used.
func TestFixHomeserverCompose(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.HomeserverCompose)
	out := run(t, dir, detect(t, dir)[0])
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
	if !strings.Contains(out.Diff, `-    curvePreferences = ["CurveP521", "CurveP384"]`) || !strings.Contains(out.Diff, `+    curvePreferences = ["X25519MLKEM768", "CurveP384"]`) || strings.Count(out.Diff, "\n+") != 2 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if out.Live.StackVersion == "" || !strings.HasPrefix(out.Live.LibraryVersion, "1.") {
		t.Errorf("live: %+v", out.Live)
	}
	t.Logf("traefik %s, Go %s", out.Live.StackVersion, out.Live.LibraryVersion)
}

// An option that sets no curves runs on crypto/tls defaults: the hybrid is
// negotiated, but X25519 and P-256 clients are accepted.
func TestFixOptionWithoutCurves(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.PKITraefikMTLS)
	out := run(t, dir, detect(t, dir)[0])
	if out.Status != fix.Fixed || out.Finding.Code != finding.ProfileMismatch {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if out.Before.Negotiated != "X25519MLKEM768" {
		t.Errorf("before: %s", out.Before.Negotiated)
	}
	for _, id := range []string{"T4", "T5"} {
		if x, _ := out.After.Test(id); x.Before != "connected" || x.Observed != "refused" {
			t.Errorf("%s %+v", id, x)
		}
	}
	if !strings.Contains(out.Diff, "    [tls.options.mtls-required]\n+      curvePreferences = [\"X25519MLKEM768\", \"CurveP384\"]") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

func TestFixYAMLTLS12Cap(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"dynamic.yml": dynamicYAML})
	out := run(t, dir, detect(t, dir)[1])
	if out.Status != fix.Fixed || out.Finding.Code != finding.TLS12Only {
		t.Fatalf("status %s code %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if t1, _ := out.After.Test("T1"); t1.Before != "X25519" || t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 %+v", t1)
	}
}
