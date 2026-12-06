package k8s

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

const chartIngress = `{{- if .Values.web.ingress.enabled -}}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ include "app.fullname" . }}
  {{- with .Values.web.ingress.annotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  rules: []
{{- end }}
`

const chartValues = `web:
  ingress:
    enabled: true
    annotations:
      nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
      nginx.ingress.kubernetes.io/configuration-snippet: |
        more_set_headers "X-Frame-Options: DENY";
unused:
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
`

func valuesEndpoints(t *testing.T, dir string) map[string]finding.Endpoint {
	t.Helper()
	got := map[string]finding.Endpoint{}
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] == KindNginxBackend && e.Attrs["values_path"] != "" {
			got[e.Attrs["values_path"]] = e
		}
	}
	return got
}

// Annotations in a chart's values are an Ingress backend when a template of
// the same chart renders them; values no template reads are not.
func TestDetectHelmValuesBackend(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"chart/Chart.yaml":             "apiVersion: v2\nname: app\nversion: 0.1.0\n",
		"chart/values.yaml":            chartValues,
		"chart/templates/ingress.yaml": chartIngress,
	})
	got := valuesEndpoints(t, dir)
	if len(got) != 1 {
		t.Fatalf("want only web.ingress, got %v", got)
	}
	e := got["web.ingress"]
	if e.File != "chart/values.yaml" || e.Line != 5 || e.Name != "app web.ingress" || e.Direction != finding.Outbound {
		t.Fatalf("%+v", e)
	}
	var tmpl bool
	for _, s := range e.Sources {
		tmpl = tmpl || (s.Role == "template" && s.File == "chart/templates/ingress.yaml" && s.Line == 6)
	}
	if !tmpl {
		t.Errorf("sources: %+v", e.Sources)
	}
	// A values file for a chart that is not in the repository is read too,
	// and says so.
	dir = writeTree(t, map[string]string{"deploy/values.yaml": chartValues})
	got = valuesEndpoints(t, dir)
	if len(got) != 2 || !strings.Contains(got["unused"].Attrs["helm_note"], "not in the repository") {
		t.Fatalf("outside a chart: %v", got)
	}
}

// The groups line goes into the snippet in values.yaml, which the chart
// copies onto the Ingress.
func TestFixHelmValuesBackend(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"chart/Chart.yaml":             "apiVersion: v2\nname: app\nversion: 0.1.0\n",
		"chart/values.yaml":            chartValues,
		"chart/templates/ingress.yaml": chartIngress,
	})
	e := valuesEndpoints(t, dir)["web.ingress"]
	ch, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	if err != nil {
		t.Fatal(err)
	}
	want := "+        proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n"
	if got := changed(chartValues, read(t, dir, "chart/values.yaml")); got != want {
		t.Fatalf("diff:\n%s", got)
	}
	if len(ch.Files) != 1 || ch.Files[0] != "chart/values.yaml" || !strings.Contains(strings.Join(ch.Notes, " "), "chart/templates/ingress.yaml") {
		t.Errorf("files %v notes %v", ch.Files, ch.Notes)
	}
}

func TestDetectEndoriumFortValues(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.EndoriumFortCE)
	got := valuesEndpoints(t, dir)
	e, ok := got["ingress"]
	if len(got) != 1 || !ok || e.File != "deploy/helm/endoriumfort/values.yaml" || e.Line != 86 || e.Name != "endoriumfort ingress" {
		t.Fatalf("%v", got)
	}
}

// The real chart has no snippet: the job measures the default list and stops,
// naming the missing route.
func TestEngineBlocksEndoriumFortValues(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.EndoriumFortCE)
	out := engine(t, dir, valuesEndpoints(t, dir)["ingress"])
	if out.Status != fix.Blocked || out.Diff != "" {
		t.Fatalf("%s %s\n%s", out.Status, out.Blocker, out.Diff)
	}
	if c5, _ := out.Before.Test("C5"); c5.Pass || !strings.HasPrefix(c5.Observed, "X25519MLKEM768, X25519") {
		t.Errorf("baseline C5: %+v", c5)
	}
	if !strings.Contains(out.Blocker, "snippet") || !strings.Contains(out.Blocker, "`ingress.annotations` in `deploy/helm/endoriumfort/values.yaml`") {
		t.Errorf("blocker: %s", out.Blocker)
	}
}

const fluxRelease = `apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: web
  namespace: apps
spec:
  chart:
    spec:
      chart: app-template
      version: 3.0.0
  values:
    ingress:
      main:
        annotations:
          nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
          nginx.ingress.kubernetes.io/configuration-snippet: |
            more_set_headers "X-A: b";
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: api
spec:
  source:
    chart: app
    helm:
      valuesObject:
        ingress:
          annotations:
            nginx.ingress.kubernetes.io/backend-protocol: "GRPCS"
`

// Values written inline in a Flux HelmRelease or an Argo CD Application.
func TestDetectInlineHelmValues(t *testing.T) {
	dir := writeTree(t, map[string]string{"apps/web.yaml": fluxRelease})
	got := valuesEndpoints(t, dir)
	web, api := got["ingress.main"], got["ingress"]
	if len(got) != 2 || web.Name != "web ingress.main" || web.Line != 15 || api.Name != "api ingress" || api.Attrs["backend_protocol"] != "GRPCS" {
		t.Fatalf("%v", got)
	}
	if !strings.Contains(web.Attrs["helm_note"], "app-template") || !strings.Contains(web.Attrs["helm_note"], "not in the repository") {
		t.Errorf("note: %s", web.Attrs["helm_note"])
	}
	ch, err := (Stack{}).Fix(repo.Open(dir), web, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	if err != nil {
		t.Fatal(err)
	}
	if got := changed(fluxRelease, read(t, dir, "apps/web.yaml")); got != "+            proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n" || len(ch.Files) != 1 {
		t.Errorf("diff:\n%s", got)
	}
}

// toboshii/home-ops: Plex's HelmRelease sets HTTPS with a snippet, and the
// repository's ingress-nginx chart is 4.2.3, whose controller v1.3.0 is built
// with OpenSSL 1.1.1q: blocked, with no change.
func TestEngineBlocksToboshiiPlex(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.ToboshiiHomeOps)
	e, ok := valuesEndpoints(t, dir)["ingress.main"]
	if !ok || e.Name != "plex ingress.main" || e.File != "cluster/apps/media/plex/helm-release.yaml" || e.Line != 54 || e.LibraryVersion != "1.1.1" {
		t.Fatalf("%+v", e)
	}
	out := engine(t, dir, e)
	if out.Status != fix.Blocked || out.Diff != "" || out.Finding.Code != finding.LibTooOld {
		t.Fatalf("%s %s %s\n%s", out.Status, out.Finding.Code, out.Blocker, out.Diff)
	}
	for _, want := range []string{"v1.3.0", "OpenSSL 1.1.1", "chart ingress-nginx 4.2.3"} {
		if !strings.Contains(out.Blocker, want) {
			t.Errorf("blocker lacks %q: %s", want, out.Blocker)
		}
	}
}

// Charts before 4.10.0 map to their controller through the tag table, and the
// measured builds say which OpenSSL each one runs.
func TestOldChartControllers(t *testing.T) {
	for chart, want := range map[string]string{"4.0.15": "1.1.1/1.1.1", "4.2.3": "1.3.0/1.1.1", "4.5.2": "1.6.4/3.0", "v4.8.3": "1.9.4/3.1", "4.0.0": "/", "4.11.8": "1.11.8/3.5"} {
		c := chartController(chart)
		if got := c + "/" + controllerBuilds[c].openssl; got != want {
			t.Errorf("chart %s: %s, want %s", chart, got, want)
		}
	}
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": backendIngresses,
		"helmfile.yaml": "releases:\n- name: ingress\n  chart: ingress-nginx/ingress-nginx\n  version: 4.5.2\n"})
	if e := backendEndpoints(t, dir)["pinned"]; e.StackVersion != "1.6.4" || e.LibraryVersion != "3.0" || !e.TLS13 {
		t.Errorf("%+v", e)
	}
}

const helmfileInline = `repositories:
- name: bjw-s
  url: https://bjw-s-labs.github.io/helm-charts
releases:
- name: web
  namespace: apps
  chart: bjw-s/app-template
  values:
  - ./values/common.yaml
  - ingress:
      main:
        annotations:
          nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
- name: dgraph
  chart: dgraph/dgraph
  values:
  - alpha:
      ingress:
        annotations:
          nginx.ingress.kubernetes.io/backend-protocol: GRPC
`

// helmfile: values written inline in a release are read like a HelmRelease's;
// a file reference is a string and a GRPC (plain) backend is not TLS. The
// GRPC shape is darkn3rd/blog_tutorials' dgraph helmfile.
func TestDetectHelmfileInlineValues(t *testing.T) {
	dir := writeTree(t, map[string]string{"helmfile.yaml": helmfileInline})
	got := valuesEndpoints(t, dir)
	web, ok := got["ingress.main"]
	if len(got) != 1 || !ok || web.Name != "web ingress.main" || web.Attrs["helm_release"] != "helmfile release web" ||
		!strings.Contains(web.Attrs["helm_note"], "bjw-s/app-template") {
		t.Fatalf("%v", got)
	}
	// No snippet in the values: blocked, pointing at the helmfile.
	_, err := (Stack{}).Fix(repo.Open(dir), web, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "`ingress.main.annotations` in `helmfile.yaml`") {
		t.Fatalf("%v", err)
	}
}

// HCL's orchestrator chart writes its Ingress as Helm template text, with
// backend-protocol HTTPS literal in the annotations. The template is read
// with its directives masked (same length, so offsets hold).
func TestDetectTemplateTextIngress(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.HCLUnoChart)
	var got []string
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] == KindNginxBackend && strings.Contains(e.File, "hcl-uno-engine-chart/templates/") {
			got = append(got, fmt.Sprintf("%s:%d %s", path.Base(e.File), e.Line, e.Attrs["helm_template"]))
		}
	}
	sort.Strings(got)
	want := []string{"ingress-tenantmanager.yaml:24 true", "ingress.yaml:24 true"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v", got)
	}
}

func TestMaskTemplate(t *testing.T) {
	in := "{{- if .Values.x }}\nmetadata:\n  name: {{ .Release.Name }}-ing\n  labels:\n{{ include \"l\" . | indent 4 }}\n  annotations:\n    a: \"{{ .Values.y }}\"\n{{- end }}\n"
	out := maskTemplate([]byte(in))
	if len(out) != len(in) || strings.Count(string(out), "\n") != strings.Count(in, "\n") || strings.Contains(string(out), "{{") {
		t.Fatalf("%q", out)
	}
	if _, err := parseYAML(out); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

const templateIngress = `{{- if .Values.ingress.enabled }}
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {{ .Release.Name }}-web
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: HTTPS
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "X-Release: {{ .Release.Name }}";
{{- range $k, $v := .Values.ingress.annotations }}
    {{ $k }}: {{ $v | quote }}
{{- end }}
spec:
  defaultBackend:
    service: {name: {{ .Release.Name }}-web, port: {number: 443}}
{{- end }}
`

// A snippet in template text is edited in the template itself, and the
// template actions around it are kept.
func TestFixTemplateTextIngress(t *testing.T) {
	dir := writeTree(t, map[string]string{"chart/Chart.yaml": "apiVersion: v2\nname: web\nversion: 0.1.0\n", "chart/templates/ingress.yaml": templateIngress})
	var ep finding.Endpoint
	for _, e := range detect(t, dir) {
		if e.Attrs["kind"] == KindNginxBackend {
			ep = e
		}
	}
	if ep.Attrs["helm_template"] != "true" || ep.Line != 7 {
		t.Fatalf("%+v", ep)
	}
	if _, err := (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}}); err != nil {
		t.Fatal(err)
	}
	if got := changed(templateIngress, read(t, dir, "chart/templates/ingress.yaml")); got != "+      proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n" {
		t.Errorf("diff:\n%s", got)
	}
}

// A chart version passed to helm in a shell script names the controller
// release: karelgo's bootstrap.sh installs ingress-nginx/ingress-nginx
// --version "${INGRESS_NGINX_VERSION}", defaulting to 4.11.3.
func TestScriptChartVersion(t *testing.T) {
	for _, c := range []struct{ script, want string }{
		{"INGRESS_NGINX_VERSION=\"${INGRESS_NGINX_VERSION:-4.11.3}\"\nhelm upgrade --install ingress-nginx ingress-nginx/ingress-nginx \\\n  --namespace ingress-nginx \\\n  --version \"${INGRESS_NGINX_VERSION}\" \\\n  --wait\n", "1.11.3"},
		{"helm install ingress ingress-nginx/ingress-nginx --version=4.13.2 -n ingress\n", "1.13.2"},
		{"helm install ingress oci://ghcr.io/x/ingress-nginx --version 4.12.0\n", ""},
		{"helm upgrade --install other bitnami/nginx --version 4.11.3\n", ""},
		{"V=$(cat version)\nhelm install i ingress-nginx/ingress-nginx --version $V\n", ""},
	} {
		v := scanScriptVersions("scripts/x.sh", []byte(c.script))
		got := ""
		if len(v) == 1 {
			got = v[0].version
		}
		if got != c.want || len(v) > 1 {
			t.Errorf("%q: %+v", c.script, v)
		}
	}
	dir := realrepo.Checkout(t, realrepo.KarelgoODAP)
	got := valuesEndpoints(t, dir)
	e, ok := got["consoleIngress"]
	if !ok || e.Attrs["controller_version"] != "1.11.3" || e.LibraryVersion != "3.3" {
		t.Fatalf("%+v", e)
	}
}
