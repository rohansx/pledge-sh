package k8s

import (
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
