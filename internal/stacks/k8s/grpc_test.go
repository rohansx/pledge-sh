package k8s

import (
	"errors"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// GRPCS backends: ingress-nginx renders grpc_pass grpcs:// and no grpc_ssl_*
// directive (nginx.tmpl at controller-v1.15.1 renders proxy_ssl_* only), so
// nginx's grpc_ssl_* defaults apply and a snippet's grpc_ssl_conf_command is
// the only way to set the groups.
const grpcIngresses = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: grpc-pinned
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "GRPCS"
    nginx.ingress.kubernetes.io/proxy-ssl-secret: "ns/upstream"
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.2"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      grpc_ssl_conf_command Groups X25519:prime256v1;
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: grpc-snippet
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "GRPCS"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      proxy_ssl_conf_command Groups X25519;
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: grpc-bare
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "GRPCS"
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: https-with-grpc-line
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      grpc_ssl_conf_command Groups X25519;
`

const controller1130 = "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.13.0\n"

func TestDetectGRPCSBackends(t *testing.T) {
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": grpcIngresses, "d.yaml": controller1130})
	got := backendEndpoints(t, dir)
	// proxy-ssl-* annotations are rendered as proxy_ssl_*, which grpc_pass
	// does not read: the protocols are nginx 1.27.1's grpc_ssl default.
	e := got["grpc-pinned"]
	if !e.GroupsSet || e.GroupsRaw != "X25519:prime256v1" || !e.TLS13 || finding.Classify(e, aligned).Code != finding.ClientPinned {
		t.Errorf("grpc-pinned: %+v", e)
	}
	if e.Attrs["ignored_annotations"] != "proxy-ssl-secret, proxy-ssl-protocols" || e.Attrs["proxy_ssl_secret"] != "" {
		t.Errorf("grpc-pinned attrs: %v", e.Attrs)
	}
	if src := e.Sources[len(e.Sources)-1]; !strings.HasPrefix(src.Text, "grpc_ssl_conf_command Groups X25519:prime256v1") || src.Line != 10 {
		t.Errorf("groups source: %+v", src)
	}
	// A proxy_ssl_conf_command line does not configure grpc_pass, and the
	// other way round.
	if e := got["grpc-snippet"]; e.GroupsSet || finding.Classify(e, aligned).Code != finding.Ready {
		t.Errorf("grpc-snippet: %+v", e)
	}
	if e := got["https-with-grpc-line"]; e.GroupsSet {
		t.Errorf("https-with-grpc-line: %+v", e)
	}
	// A controller-wide grpc line applies to GRPCS backends only.
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  http-snippet: |\n    grpc_ssl_conf_command Groups X25519:secp384r1;\n"
	dir = writeTree(t, map[string]string{"k8s/ing.yaml": grpcIngresses, "k8s/cm.yaml": cm, "d.yaml": controller1130})
	got = backendEndpoints(t, dir)
	if e := got["grpc-bare"]; e.GroupsRaw != "X25519:secp384r1" {
		t.Errorf("grpc-bare with configmap: %+v", e)
	}
	if e := got["https-with-grpc-line"]; e.GroupsSet {
		t.Errorf("an HTTPS backend took a grpc line: %+v", e)
	}
}

func TestFixGRPCSBackend(t *testing.T) {
	files := map[string]string{"k8s/ing.yaml": grpcIngresses, "d.yaml": controller1130}
	dir, ch, err := backendFix(t, files, "grpc-pinned", aligned)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(grpcIngresses, read(t, dir, "k8s/ing.yaml")), "-      grpc_ssl_conf_command Groups X25519:prime256v1;\n+      grpc_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n"; got != want {
		t.Errorf("grpc-pinned diff:\n%s", got)
	}
	if !strings.Contains(strings.Join(ch.Notes, " "), "grpc_pass") {
		t.Errorf("notes: %v", ch.Notes)
	}

	dir, _, err = backendFix(t, files, "grpc-snippet", aligned)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := changed(grpcIngresses, read(t, dir, "k8s/ing.yaml")), "+      grpc_ssl_conf_command Groups X25519MLKEM768/secp384r1;\n"; got != want {
		t.Errorf("grpc-snippet diff:\n%s", got)
	}

	// TLS 1.2 disabled: no annotation renders grpc_ssl_protocols, so the
	// snippet carries it; proxy-ssl-protocols is left alone.
	noTLS12, _ := policy.ProfileKX(policy.Strict)
	noTLS12.TLS12 = "disable"
	dir, _, err = backendFix(t, files, "grpc-pinned", noTLS12)
	if err != nil {
		t.Fatal(err)
	}
	if d := changed(grpcIngresses, read(t, dir, "k8s/ing.yaml")); d != "-      grpc_ssl_conf_command Groups X25519:prime256v1;\n+      grpc_ssl_conf_command Groups X25519MLKEM768;\n+      grpc_ssl_protocols TLSv1.3;\n" {
		t.Errorf("TLS 1.2 disabled diff:\n%s", d)
	}

	dir, _, err = backendFix(t, files, "grpc-bare", aligned)
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "grpc_ssl_conf_command") || !strings.Contains(bl.Reason, "allow-snippet-annotations") {
		t.Fatalf("grpc-bare: %v", err)
	}
	if read(t, dir, "k8s/ing.yaml") != grpcIngresses {
		t.Errorf("a blocked fix wrote the file")
	}
}

func TestGRPCSBackendRig(t *testing.T) {
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": grpcIngresses, "d.yaml": controller1130})
	eps := backendEndpoints(t, dir)
	rigs, err := (Stack{}).Rig(repo.Open(dir), eps["grpc-pinned"])
	if err != nil {
		t.Fatal(err)
	}
	c := string(rigs[0].Files[0].Content)
	for _, want := range []string{"grpc_pass grpcs://$http_x_pledge_upstream;", "grpc_ssl_conf_command Groups X25519:prime256v1;", "grpc_ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;",
		"grpc_ssl_trusted_certificate /pledge/roots.pem;", "grpc_ssl_name $http_x_pledge_name;", "grpc_ssl_session_reuse off;"} {
		if !strings.Contains(c, want) {
			t.Errorf("config lacks %q:\n%s", want, c)
		}
	}
	if strings.Contains(c, "proxy_ssl") || strings.Contains(c, "proxy_pass") {
		t.Errorf("a GRPCS rig carries proxy_ssl_*:\n%s", c)
	}
	if n := rigs[0].Notes[0]; !strings.Contains(n, "grpc_pass") || !strings.Contains(n, "ignores proxy-ssl-secret, proxy-ssl-protocols") {
		t.Errorf("note: %s", n)
	}
}

// The GRPCS rig on stock nginx: the baseline ClientHello carries the
// snippet's groups, and after the fix the profile's.
func TestEngineFixesGRPCSBackend(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": grpcIngresses, "d.yaml": controller1130})
	out := engine(t, dir, backendEndpoints(t, dir)["grpc-pinned"])
	if out.Status != fix.Fixed || !harness.IsClientReport(out.After) || !out.After.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if c5, _ := out.Before.Test("C5"); c5.Pass || c5.Observed != "X25519, P-256" {
		t.Errorf("baseline C5: %+v", c5)
	}
	if !strings.Contains(out.Diff, "+      grpc_ssl_conf_command Groups X25519MLKEM768/secp384r1;") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}
