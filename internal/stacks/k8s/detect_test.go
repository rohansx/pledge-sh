package k8s

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// changed is a line diff (longest common subsequence): only lines that were
// removed or added, prefixed with - or +.
func changed(before, after string) string {
	a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var sb strings.Builder
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j == len(b) || (i < len(a) && lcs[i+1][j] >= lcs[i][j+1]):
			sb.WriteString("-" + a[i] + "\n")
			i++
		default:
			sb.WriteString("+" + b[j] + "\n")
			j++
		}
	}
	return sb.String()
}

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func named(t *testing.T, dir, name string) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no endpoint named %s", name)
	return finding.Endpoint{}
}

var aligned, _ = policy.ProfileKX(policy.Aligned)

// NickKeller/NginxIngressController installs ingress-nginx 0.47.0 with a
// ConfigMap that allows TLS 1.2 only and pins classical curves.
func TestDetectNginxIngressControllerConfigMap(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.NginxIngressControllerAction)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %d: %+v", len(eps), eps)
	}
	e := eps[0]
	if e.File != "nginx-ingress-controller.yaml" || e.Line != 82 || e.Name != "nginx-ingress-controller" || e.Stack != "k8s-ingress" ||
		!reflect.DeepEqual(e.Groups, []string{"P-256", "P-384"}) || e.TLS13 || e.MinTLS != "TLSv1.2" || e.Direction != finding.Inbound {
		t.Fatalf("%+v", e)
	}
	// Library age comes from the controller image in the same file.
	if e.StackVersion != "0.47.0" || e.TLSLibrary != "OpenSSL" || e.LibraryVersion != "1.1.1" ||
		e.Attrs["controller_image"] != "mcr.microsoft.com/oss/kubernetes/ingress/nginx-ingress-controller:0.47.0" {
		t.Errorf("image facts: %+v", e)
	}
	if c := finding.Classify(e, aligned).Code; c != finding.LibTooOld {
		t.Errorf("classified %s", c)
	}
	if !strings.Contains(e.Attrs["upstream_status"], "retired") {
		t.Errorf("the finding does not say ingress-nginx is retired upstream: %v", e.Attrs)
	}
	// 0.47.0 cannot negotiate the hybrid whatever the ConfigMap says, and a
	// retired project has no tag Pledge can move to: blocked, with the reason.
	_, err := Stack{}.Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "0.47.0") || !strings.Contains(bl.Reason, "retired") {
		t.Fatalf("fix: %v", err)
	}
}

// The same ConfigMap as it would be edited on a controller whose version
// Pledge has no library data for: both keys change and nothing else.
func TestFixConfigMapExactDiff(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.NginxIngressControllerAction)
	const f = "nginx-ingress-controller.yaml"
	before := strings.Replace(read(t, dir, f), "nginx-ingress-controller:0.47.0", "nginx-ingress-controller:1.11.2", 1)
	os.WriteFile(filepath.Join(dir, f), []byte(before), 0o644)
	e := named(t, dir, "nginx-ingress-controller")
	if e.StackVersion != "1.11.2" || e.LibraryVersion != "" {
		t.Fatalf("library version must stay empty when unknown: %+v", e)
	}
	ch, err := Stack{}.Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	want := "-  ssl-protocols: \"TLSv1.2\"\n+  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n" +
		"-  ssl-ecdh-curve: \"prime256v1:secp384r1\"\n+  ssl-ecdh-curve: \"X25519MLKEM768/secp384r1\"\n"
	if got := changed(before, read(t, dir, f)); got != want {
		t.Fatalf("diff:\n%s", got)
	}
	notes := strings.Join(ch.Notes, " ")
	if !strings.Contains(notes, "retired") || !strings.Contains(notes, "OpenSSL 3.5") {
		t.Errorf("notes: %v", ch.Notes)
	}
	var nc *stack.NoChange
	if _, err := (Stack{}).Fix(repo.Open(dir), named(t, dir, "nginx-ingress-controller"), aligned, stack.FixContext{}); !errors.As(err, &nc) {
		t.Errorf("second run: %v", err)
	}
}

// sergelogvinov/gitops-examples keeps the same keys under controller.config
// in the values of a Flux HelmRelease.
func TestDetectAndFixGitopsHelmValues(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.GitopsExamplesIngress)
	const f = "apps/ingress/ingress-nginx/app/helmvalues.yaml"
	eps := detect(t, dir)
	if len(eps) != 1 {
		for _, e := range eps {
			t.Logf("%s:%d %s", e.File, e.Line, e.Name)
		}
		t.Fatalf("want exactly 1 endpoint, got %d", len(eps))
	}
	e := eps[0]
	if e.File != f || e.Line != 55 || !reflect.DeepEqual(e.Groups, []string{"P-256", "P-384"}) || !e.TLS13 || e.MinTLS != "TLSv1.2" ||
		e.Attrs["kind"] != "helm-values" || e.StackVersion != "" || e.LibraryVersion != "" {
		t.Fatalf("%+v", e)
	}
	if c := finding.Classify(e, aligned).Code; c != finding.PinnedClassical {
		t.Errorf("classified %s", c)
	}
	before := read(t, dir, f)
	if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1}); err != nil {
		t.Fatal(err)
	}
	want := "-    ssl-ecdh-curve: \"prime256v1:secp384r1\"\n+    ssl-ecdh-curve: \"X25519MLKEM768/secp384r1\"\n"
	if got := changed(before, read(t, dir, f)); got != want {
		t.Fatalf("diff:\n%s", got)
	}
}

const manifests = `apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  use-gzip: "true"
---
apiVersion: v1
kind: ConfigMap
metadata: {name: app-settings}
data:
  ssl: "off"
---
apiVersion: v1
kind: ConfigMap
metadata: {name: tcp-services, namespace: ingress-nginx}
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata:
  name: edge-tls
  namespace: gw
spec:
  targetRefs:
  - {group: gateway.networking.k8s.io, kind: Gateway, name: eg}
  tls:
    minVersion: "1.2"
    maxVersion: "1.2"
    ecdhCurves:
    - X25519
    - P-256
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: ClientTrafficPolicy
metadata: {name: timeouts-only, namespace: gw}
spec:
  timeout: {http: {requestReceivedTimeout: 10s}}
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: proxy, namespace: gw}
spec:
  backendTLS:
    ecdhCurves: [P-256]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: eg, namespace: gw}
spec:
  listeners:
  - {name: https, protocol: HTTPS, port: 443}
`

func TestDetectManifestsSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"k8s/all.yaml":            manifests,
		"k8s/controller.yaml":     "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: registry.k8s.io/ingress-nginx/controller:v1.13.0@sha256:abc\n",
		"chart/templates/cm.yaml": "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-ecdh-curve: {{ .Values.curve }}\n",
		"README.md":               "ssl-ecdh-curve: X25519\n",
	})
	eps := detect(t, dir)
	got := map[string]finding.Endpoint{}
	for _, e := range eps {
		got[e.Name] = e
	}
	if len(eps) != 4 {
		t.Fatalf("want 4 endpoints, got %d: %+v", len(eps), eps)
	}
	// A Helm template that takes the list from a value: reported as templated,
	// for the engine to trace, never edited in place.
	tpl := eps[0]
	if tpl.File != "chart/templates/cm.yaml" || !tpl.Templated || tpl.GroupsRaw != "{{ .Values.curve }}" {
		t.Errorf("template: %+v", tpl)
	}
	var un *stack.Unresolved
	if _, err := (Stack{}).Fix(repo.Open(dir), tpl, aligned, stack.FixContext{}); !errors.As(err, &un) {
		t.Errorf("template fix: %v", err)
	}
	// The controller's ConfigMap with neither key: the controller's defaults apply.
	cm := got["ingress-nginx-controller"]
	if cm.GroupsSet || cm.GroupsRaw != "library default" || !cm.TLS13 || cm.Line != 6 || cm.StackVersion != "1.13.0" || cm.LibraryVersion != "3.5" {
		t.Errorf("configmap: %+v", cm)
	}
	ctp := got["edge-tls"]
	if ctp.Direction != finding.Inbound || ctp.Line != 30 || !reflect.DeepEqual(ctp.Groups, []string{"X25519", "P-256"}) || ctp.TLS13 || ctp.MinTLS != "TLSv1.2" ||
		ctp.Attrs["kind"] != "envoy-gateway-client-traffic-policy" || finding.Classify(ctp, aligned).Code != finding.TLS12Only {
		t.Errorf("client traffic policy: %+v", ctp)
	}
	ep := got["proxy"]
	if ep.Direction != finding.Outbound || finding.Classify(ep, aligned).Code != finding.ClientPinned {
		t.Errorf("envoy proxy backend TLS: %+v", ep)
	}

	fix := func(name string, kx policy.KX) string {
		t.Helper()
		d := writeTree(t, map[string]string{"k8s/all.yaml": manifests})
		if _, err := (Stack{}).Fix(repo.Open(d), named(t, d, name), kx, stack.FixContext{Attempt: 1}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := parseYAML([]byte(read(t, d, "k8s/all.yaml"))); err != nil {
			t.Fatalf("%s: result does not parse: %v", name, err)
		}
		return changed(manifests, read(t, d, "k8s/all.yaml"))
	}
	if got, want := fix("ingress-nginx-controller", aligned), "+  ssl-ecdh-curve: \"X25519MLKEM768/secp384r1\"\n"; got != want {
		t.Errorf("configmap diff:\n%s", got)
	}
	if got, want := fix("edge-tls", aligned), "-    maxVersion: \"1.2\"\n+    maxVersion: \"1.3\"\n-    - X25519\n-    - P-256\n+    - X25519MLKEM768\n+    - P-384\n"; got != want {
		t.Errorf("client traffic policy diff:\n%s", got)
	}
	if got, want := fix("proxy", aligned), "-    ecdhCurves: [P-256]\n+    ecdhCurves: [X25519MLKEM768, P-384]\n"; got != want {
		t.Errorf("envoy proxy diff:\n%s", got)
	}
	strict, _ := policy.ProfileKX(policy.Strict)
	strict.TLS12 = "disable"
	if got, want := fix("ingress-nginx-controller", strict), "+  ssl-protocols: \"TLSv1.3\"\n+  ssl-ecdh-curve: \"X25519MLKEM768\"\n"; got != want {
		t.Errorf("strict configmap diff:\n%s", got)
	}
}

// A controller image with nothing else to hang it on is still a finding:
// 0.x images ship OpenSSL 1.1.1.
func TestDetectControllerImageAlone(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"deploy.yaml": "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: nginx-ingress}\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: quay.io/kubernetes-ingress-controller/nginx-ingress-controller:0.30.0\n      - name: sidecar\n        image: nginx:1.27\n",
	})
	eps := detect(t, dir)
	if len(eps) != 1 || eps[0].Line != 9 || eps[0].LibraryVersion != "1.1.1" || eps[0].Attrs["kind"] != "ingress-nginx-controller-image" ||
		finding.Classify(eps[0], aligned).Code != finding.LibTooOld {
		t.Fatalf("%+v", eps)
	}
	_, err := Stack{}.Fix(repo.Open(dir), eps[0], aligned, stack.FixContext{})
	var bl *stack.Blocked
	if !errors.As(err, &bl) {
		t.Fatalf("fix: %v", err)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), eps[0]); err == nil {
		t.Fatal("a controller image has no honest rig")
	}
}

func TestIDsStableAcrossEdits(t *testing.T) {
	before := detect(t, writeTree(t, map[string]string{"a.yaml": manifests}))
	after := detect(t, writeTree(t, map[string]string{"a.yaml": "# moved\n---\n" + strings.Replace(manifests, "- X25519\n", "- X25519MLKEM768\n", 1)}))
	if len(before) != 3 || len(after) != 3 {
		t.Fatalf("%d %d", len(before), len(after))
	}
	for i := range before {
		if before[i].ID != after[i].ID {
			t.Errorf("%s changed ID", before[i].Name)
		}
	}
}

// Charts hand ssl-ecdh-curve to the controller's ConfigMap from places other
// than controller.config: directly under a key of their own
// (egovernments/DIGIT-DevOps) or under controller.config.entries, the F5
// controller's chart (gematik/zeta-guard-helm). Both used to go unseen.
func TestDetectValuesOutsideControllerConfig(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"environments/demo.yaml": "ingress-nginx:\n  cert-issuer: letsencrypt-prod\n  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n  ssl-ecdh-curve: \"X25519:prime256v1:secp384r1\"\n  replicas: 1\n",
		"chart/values.yaml":      "nginx-ingress:\n  controller:\n    config:\n      entries:\n        ssl-protocols: \"TLSv1.2 TLSv1.3\"\n        ssl-ecdh-curve: \"prime256v1:secp384r1\"\n",
		"chart/values-std.yaml":  "controller:\n  config:\n    ssl-ecdh-curve: \"X25519\"\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]finding.Endpoint{}
	for _, e := range eps {
		if _, dup := got[e.File]; dup {
			t.Fatalf("%s reported twice: %+v", e.File, eps)
		}
		got[e.File] = e
	}
	for file, line := range map[string]int{"environments/demo.yaml": 4, "chart/values.yaml": 6, "chart/values-std.yaml": 2} {
		e, ok := got[file]
		if !ok || !e.GroupsSet || !e.TLS13 || e.Attrs["kind"] != KindHelmValues {
			t.Fatalf("%s: %+v", file, e)
		}
		if file != "chart/values-std.yaml" && e.Line != line {
			t.Errorf("%s: line %d, want %d", file, e.Line, line)
		}
	}
}
