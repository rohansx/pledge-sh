package k8s

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

const backendIngresses = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: tls12
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/proxy-ssl-secret: "ns/upstream"
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.2"
    nginx.ingress.kubernetes.io/proxy-ssl-ciphers: "ECDHE-RSA-AES128-GCM-SHA256"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: secret-only
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "https"
    nginx.ingress.kubernetes.io/proxy-ssl-secret: "ns/upstream"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: no-secret
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.2"
    nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pinned
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/proxy-ssl-secret: "ns/upstream"
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.3 TLSv1.2"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "X-A: b";
      proxy_ssl_conf_command Curves X25519:prime256v1;
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: with-snippet
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "X-A: b";
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: grpc
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "GRPCS"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: plain
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTP"
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.2"
`

func backendEndpoints(t *testing.T, dir string) map[string]finding.Endpoint {
	t.Helper()
	got := map[string]finding.Endpoint{}
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] == KindNginxBackend {
			got[e.Name] = e
		}
	}
	return got
}

// What the controller renders, as read in its source (backend.go): the
// proxy-ssl-* annotations apply only with proxy-ssl-secret, protocols then
// default to TLSv1.2, and an HTTP backend is not an endpoint.
func TestDetectIngressBackends(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"k8s/ing.yaml":         backendIngresses,
		"deploy/helmfile.yaml": "releases:\n- name: ingress\n  chart: ingress-nginx/ingress-nginx\n  version: 4.13.0\n",
	})
	got := backendEndpoints(t, dir)
	if len(got) != 6 {
		t.Fatalf("want 6 backend endpoints, got %d: %v", len(got), got)
	}
	for name, e := range got {
		if e.Direction != finding.Outbound || e.StackVersion != "1.13.0" || e.LibraryVersion != "3.5" || e.TLSLibrary != "OpenSSL" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	if e := got["tls12"]; e.TLS13 || e.MinTLS != "TLSv1.2" || finding.Classify(e, aligned).Code != finding.TLS12Only || e.Line != 6 {
		t.Errorf("tls12: %+v", e)
	}
	if e := got["secret-only"]; e.TLS13 || finding.Classify(e, aligned).Code != finding.TLS12Only {
		t.Errorf("secret without protocols renders TLSv1.2: %+v", e)
	}
	// Without a secret the annotations are ignored; nginx 1.27.1 (controller
	// 1.13.0) allows TLS 1.3 by default.
	if e := got["no-secret"]; !e.TLS13 || e.Attrs["ignored_annotations"] != "proxy-ssl-protocols, proxy-ssl-verify" || finding.Classify(e, aligned).Code != finding.Ready {
		t.Errorf("no-secret: %+v", e)
	}
	if e := got["pinned"]; !e.GroupsSet || e.GroupsRaw != "X25519:prime256v1" || !reflect.DeepEqual(e.Groups, []string{"X25519", "P-256"}) ||
		finding.Classify(e, aligned).Code != finding.ClientPinned || e.Sources[len(e.Sources)-1].Line != 38 {
		t.Errorf("pinned: %+v", e)
	}
	if e := got["grpc"]; e.Attrs["backend_protocol"] != "GRPCS" {
		t.Errorf("grpc: %+v", e)
	}
	if _, ok := got["plain"]; ok {
		t.Errorf("an HTTP backend is not a TLS endpoint")
	}
}

func TestControllerVersionSources(t *testing.T) {
	for _, c := range []struct {
		files map[string]string
		lib   string
	}{
		{map[string]string{"c.yaml": "spec:\n  chart:\n    spec:\n      chart: ingress-nginx\n      version: \"4.12.1\"\n"}, "3.3"},
		{map[string]string{"c.yaml": "spec:\n  source:\n    chart: ingress-nginx\n    targetRevision: 4.11.8\n"}, "3.5"},
		{map[string]string{"Chart.yaml": "dependencies:\n- name: ingress-nginx\n  version: 4.14.2\n  repository: https://kubernetes.github.io/ingress-nginx\n"}, "3.5"},
		{map[string]string{"d.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.9.6@sha256:abc\n"}, "3.1"},
		// Chart 4.9.x does not follow the controller's numbering: 4.9.1 is
		// v1.9.6, by the tag table.
		{map[string]string{"c.yaml": "releases:\n- chart: ingress-nginx/ingress-nginx\n  version: 4.9.1\n"}, "3.1"},
		// A chart release that is not a tag maps to nothing.
		{map[string]string{"c.yaml": "releases:\n- chart: ingress-nginx/ingress-nginx\n  version: 4.9.7\n"}, ""},
		// Two releases: which one serves the Ingress is not known.
		{map[string]string{"a.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.13.0\n", "b.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.12.1\n"}, ""},
	} {
		files := map[string]string{"ing.yaml": backendIngresses}
		for k, v := range c.files {
			files[k] = v
		}
		e := backendEndpoints(t, writeTree(t, files))["tls12"]
		if e.LibraryVersion != c.lib {
			t.Errorf("%v: library %q, want %q", c.files, e.LibraryVersion, c.lib)
		}
		if c.lib == "" && !strings.Contains(e.Attrs["library_note"], "v1.13.0 onwards") {
			t.Errorf("%v: library note %q", c.files, e.Attrs["library_note"])
		}
	}
}

func backendFix(t *testing.T, files map[string]string, name string, kx policy.KX) (string, *stack.Change, error) {
	t.Helper()
	dir := writeTree(t, files)
	ep := backendEndpoints(t, dir)[name]
	ch, err := (Stack{}).Fix(repo.Open(dir), ep, kx, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	return dir, ch, err
}

func TestFixIngressBackend(t *testing.T) {
	files := map[string]string{"k8s/ing.yaml": backendIngresses}

	// A snippet that sets the groups: the value changes in place.
	dir, ch, err := backendFix(t, files, "pinned", aligned)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(backendIngresses, read(t, dir, "k8s/ing.yaml")), "-      proxy_ssl_conf_command Curves X25519:prime256v1;\n+      proxy_ssl_conf_command Curves X25519MLKEM768/secp384r1;\n"; got != want {
		t.Errorf("pinned diff:\n%s", got)
	}
	if !strings.Contains(strings.Join(ch.Notes, " "), stack.OutboundNote) {
		t.Errorf("notes: %v", ch.Notes)
	}

	// A snippet without the directive: the line is added to it.
	dir, _, err = backendFix(t, files, "with-snippet", aligned)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(backendIngresses, read(t, dir, "k8s/ing.yaml")), "+      proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n"; got != want {
		t.Errorf("with-snippet diff:\n%s", got)
	}

	// A policy that disables TLS 1.2: with a secret the annotation changes
	// too; without one the protocols go into the snippet.
	noTLS12, _ := policy.ProfileKX(policy.Strict)
	noTLS12.TLS12 = "disable"
	dir, _, err = backendFix(t, files, "pinned", noTLS12)
	if err != nil {
		t.Fatal(err)
	}
	if d := changed(backendIngresses, read(t, dir, "k8s/ing.yaml")); !strings.Contains(d, `+    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.3"`) ||
		!strings.Contains(d, "+      proxy_ssl_conf_command Curves X25519MLKEM768;") {
		t.Errorf("TLS 1.2 disabled, pinned diff:\n%s", d)
	}
	dir, _, err = backendFix(t, files, "with-snippet", noTLS12)
	if err != nil {
		t.Fatal(err)
	}
	if d := changed(backendIngresses, read(t, dir, "k8s/ing.yaml")); d != "+      proxy_ssl_conf_command Groups X25519MLKEM768;\n+      proxy_ssl_protocols TLSv1.3;\n" {
		t.Errorf("TLS 1.2 disabled, with-snippet diff:\n%s", d)
	}

	// No snippet: no supported key sets the groups. Blocked, nothing written.
	for _, name := range []string{"tls12", "secret-only", "no-secret"} {
		dir, _, err = backendFix(t, files, name, aligned)
		var bl *stack.Blocked
		if !errors.As(err, &bl) {
			t.Fatalf("%s: %v", name, err)
		}
		for _, want := range []string{"no annotation or ConfigMap key", "proxy_ssl_conf_command", "allow-snippet-annotations", "controller-v1.15.1", "not known from this repository"} {
			if !strings.Contains(bl.Reason, want) {
				t.Errorf("%s: blocker lacks %q: %s", name, want, bl.Reason)
			}
		}
		if name != "no-secret" && !strings.Contains(bl.Reason, "TLSv1.2") {
			t.Errorf("%s: blocker does not name the protocol: %s", name, bl.Reason)
		}
		if read(t, dir, "k8s/ing.yaml") != backendIngresses {
			t.Errorf("%s: a blocked fix wrote the file", name)
		}
	}

	// The controller's ConfigMap http-snippet: edited there, and said to be controller-wide.
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  http-snippet: |\n    proxy_ssl_conf_command Groups X25519:secp384r1;\n"
	dir, ch, err = backendFix(t, map[string]string{"k8s/ing.yaml": backendIngresses, "k8s/cm.yaml": cm}, "tls12", aligned)
	if err != nil {
		t.Fatal(err)
	}
	if got := changed(cm, read(t, dir, "k8s/cm.yaml")); got != "-    proxy_ssl_conf_command Groups X25519:secp384r1;\n+    proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n" {
		t.Errorf("configmap diff:\n%s", got)
	}
	if got := changed(backendIngresses, read(t, dir, "k8s/ing.yaml")); got != "-    nginx.ingress.kubernetes.io/proxy-ssl-protocols: \"TLSv1.2\"\n+    nginx.ingress.kubernetes.io/proxy-ssl-protocols: \"TLSv1.2 TLSv1.3\"\n" {
		t.Errorf("protocols diff:\n%s", got)
	}
	if !reflect.DeepEqual(ch.Files, []string{"k8s/cm.yaml", "k8s/ing.yaml"}) || !strings.Contains(strings.Join(ch.Notes, " "), "controller-wide") {
		t.Errorf("files %v notes %v", ch.Files, ch.Notes)
	}

	// A controller built with OpenSSL 3.3.
	_, _, err = backendFix(t, map[string]string{"k8s/ing.yaml": backendIngresses,
		"d.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.12.1\n"}, "pinned", aligned)
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "OpenSSL 3.3") || !strings.Contains(bl.Reason, "v1.13.0 onwards") {
		t.Errorf("old controller: %v", err)
	}
	// A 0.x controller (OpenSSL 1.1.1, measured on v0.34.1 to v0.49.3), and
	// one older than the measured range (only on quay.io).
	for _, img := range []string{"registry.k8s.io/ingress-nginx/controller:v0.47.0", "quay.io/kubernetes-ingress-controller/nginx-ingress-controller:0.26.1"} {
		_, _, err = backendFix(t, map[string]string{"k8s/ing.yaml": backendIngresses, "d.yaml": "containers:\n- image: " + img + "\n"}, "pinned", aligned)
		if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "OpenSSL 1.1.1") || !strings.Contains(bl.Reason, "v1.13.0 onwards") || strings.Contains(bl.Reason, ", ;") {
			t.Errorf("%s: %v", img, err)
		}
	}
}

func TestIngressBackendRig(t *testing.T) {
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": backendIngresses,
		"d.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.13.0\n"})
	eps := backendEndpoints(t, dir)
	conf := func(name string) (string, *stack.Rig) {
		t.Helper()
		rigs, err := (Stack{}).Rig(repo.Open(dir), eps[name])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The repository names controller v1.13.0, a published release in
		// the table: its own image first, stock nginx as the fallback, with
		// the same configuration.
		if len(rigs) != 2 || rigs[0].Image != "registry.k8s.io/ingress-nginx/controller:v1.13.0" || !strings.HasPrefix(rigs[0].Notes[0], "controller:") ||
			!strings.Contains(rigs[0].Notes[0], "nginx 1.27.1, OpenSSL 3.5") || string(rigs[0].Files[0].Content) != string(rigs[1].Files[0].Content) {
			t.Fatalf("%s: rigs %d, first %s %q", name, len(rigs), rigs[0].Image, rigs[0].Notes)
		}
		r := rigs[1]
		if r.Client == nil || r.Port != 0 || len(r.VersionCmd) != 0 {
			t.Fatalf("%s: not a client rig: %+v", name, r)
		}
		return string(r.Files[0].Content), r
	}
	c, r := conf("tls12")
	for _, want := range []string{"proxy_pass https://$http_x_pledge_upstream;", "proxy_ssl_protocols TLSv1.2;", "proxy_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;", "proxy_ssl_server_name off;", "proxy_ssl_trusted_certificate /pledge/roots.pem;"} {
		if !strings.Contains(c, want) {
			t.Errorf("tls12 config lacks %q:\n%s", want, c)
		}
	}
	if !strings.HasPrefix(r.Notes[0], "extract:") || !strings.Contains(r.Notes[0], "was not started") {
		t.Errorf("note: %s", r.Notes[0])
	}
	// No secret: the annotations are not carried; nginx 1.27.1's default is written out.
	c, r = conf("no-secret")
	if strings.Contains(c, "proxy_ssl_ciphers") || !strings.Contains(c, "proxy_ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;") || !strings.Contains(r.Notes[0], "ignores proxy-ssl-protocols") {
		t.Errorf("no-secret:\n%s\n%s", c, r.Notes[0])
	}
	if c, _ = conf("pinned"); !strings.Contains(c, "proxy_ssl_conf_command Curves X25519:prime256v1;") || strings.Contains(c, "more_set_headers") {
		t.Errorf("pinned:\n%s", c)
	}
	var noRig *stack.ErrNoRig
	if c, _ = conf("grpc"); !strings.Contains(c, "grpc_pass grpcs://$http_x_pledge_upstream;") || strings.Contains(c, "proxy_pass") {
		t.Errorf("grpc:\n%s", c)
	}
	// Repository text that is not a plain list never reaches the configuration.
	bad := strings.Replace(backendIngresses, "proxy_ssl_conf_command Curves X25519:prime256v1;", "proxy_ssl_conf_command Curves X25519}x{;", 1)
	d2 := writeTree(t, map[string]string{"k8s/ing.yaml": bad})
	if _, err := (Stack{}).Rig(repo.Open(d2), backendEndpoints(t, d2)["pinned"]); !errors.As(err, &noRig) {
		t.Errorf("unsafe value: %v", err)
	}
}

// --- Docker ---

// A real Ingress with a configuration-snippet and no proxy-ssl-secret: the
// groups line goes into the snippet, and the ClientHello nginx sends is the
// profile's after the change.
func TestEngineFixesErlmcpBackendSnippet(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.Erlmcp)
	var ep finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.Name == "erlmcp-ingress" && e.Direction == finding.Outbound {
			ep = e
		}
	}
	out := engine(t, dir, ep)
	if out.Status != fix.Fixed || !harness.IsClientReport(out.After) || !out.After.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	c5, _ := out.Before.Test("C5")
	if c5.Pass || !strings.HasPrefix(c5.Observed, "X25519MLKEM768, X25519, P-256") || out.Finding.Code != finding.ProfileMismatch {
		t.Errorf("baseline C5 %+v, code %s", c5, out.Finding.Code)
	}
	if !strings.Contains(out.Diff, "+      proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;") || len(out.ChangedFiles) != 1 {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if !strings.Contains(out.RigNotes[0], "ignores proxy-ssl-verify") {
		t.Errorf("rig note: %s", out.RigNotes[0])
	}
}

// proxy-ssl-protocols "TLSv1.2" with chart 4.15.1: TLS 1.2 is confirmed and
// the job is blocked, naming that no key sets the groups.
func TestEngineBlocksSynologyBackend(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.MacgregorHomelab)
	out := engine(t, dir, named(t, dir, "synology-dsm"))
	if out.Status != fix.Blocked || out.Diff != "" || out.Finding.Code != finding.TLS12Only {
		t.Fatalf("%s %s %s", out.Status, out.Finding.Code, out.Diff)
	}
	if c1, _ := out.Before.Test("C1"); c1.Pass || !strings.Contains(c1.Detail, "does not offer TLS 1.3") {
		t.Errorf("baseline C1: %+v", c1)
	}
	if !strings.Contains(out.Blocker, "v1.15.1") || !strings.Contains(out.Blocker, "OpenSSL 3.5") || !strings.Contains(out.Blocker, `"TLSv1.2"`) {
		t.Errorf("blocker: %s", out.Blocker)
	}
	// Chart 4.15.1 names a published release: the baseline ran on the
	// controller's own image (stock nginx only when it cannot be pulled).
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "controller:") || !strings.Contains(out.RigNotes[0], "controller:v1.15.1") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
}

// Envoy Gateway backendTLS from a real repository, as an upstream cluster.
func TestEngineFixesEnvoyProxyBackendTLS(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.M00nwtchrHomelab)
	var ep finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.Name == "internal" && e.Direction == finding.Outbound {
			ep = e
		}
	}
	out := engine(t, dir, ep)
	if out.Status != fix.Fixed || !harness.IsClientReport(out.Before) || !out.After.Pass {
		t.Fatalf("status %s: %s", out.Status, out.Blocker)
	}
	if c5, _ := out.Before.Test("C5"); c5.Observed != "X25519, P-256, P-384" {
		t.Errorf("baseline C5: %+v", c5)
	}
	if !strings.Contains(out.Diff, "+      - X25519MLKEM768") || !strings.Contains(out.Diff, "-      - P-256") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if notes := strings.Join(out.Notes, " "); !strings.Contains(notes, stack.OutboundNote) {
		t.Errorf("notes: %v", out.Notes)
	}
}

// No controller release in the repository, a rebuilt image, or the switch:
// stock nginx only.
func TestBackendRigStockOnly(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no release": {"k8s/ing.yaml": backendIngresses},
		"rebuild":    {"k8s/ing.yaml": backendIngresses, "d.yaml": "containers:\n- image: mcr.microsoft.com/oss/kubernetes/ingress/nginx-ingress-controller:v1.13.0\n"},
	} {
		dir := writeTree(t, files)
		rigs, err := (Stack{}).Rig(repo.Open(dir), backendEndpoints(t, dir)["tls12"])
		if err != nil || len(rigs) != 1 || !strings.HasPrefix(rigs[0].Notes[0], "extract:") {
			t.Errorf("%s: %v %d", name, err, len(rigs))
		}
	}
	t.Setenv("PLEDGE_K8S_STOCK_ONLY", "1")
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": backendIngresses, "d.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.13.0\n"})
	if rigs, _ := (Stack{}).Rig(repo.Open(dir), backendEndpoints(t, dir)["tls12"]); len(rigs) != 1 {
		t.Errorf("switch: %d rigs", len(rigs))
	}
}
