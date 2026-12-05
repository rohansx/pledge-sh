package k8s

import (
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// The released ingress-nginx controller image, when it is on this machine
// (pulling it needs registry.k8s.io, us-east5-docker.pkg.dev and
// cdn.registry.k8s.io). The backend rig then runs the controller's own nginx
// build and OpenSSL instead of stock nginx: what the extract rig assumes
// about the controller is checked against the controller.
const controllerImage = "registry.k8s.io/ingress-nginx/controller:v1.15.1"

func needControllerImage(t *testing.T) {
	t.Helper()
	needDocker(t)
	if exec.Command("docker", "image", "inspect", controllerImage).Run() != nil {
		t.Skip("needs " + controllerImage + " pulled")
	}
}

func onController(eps map[string]finding.Endpoint, name string) finding.Endpoint {
	ep := eps[name]
	attrs := map[string]string{}
	for k, v := range ep.Attrs {
		attrs[k] = v
	}
	attrs["test_image"] = controllerImage
	ep.Attrs = attrs
	return ep
}

func TestControllerImageRunsBackendFixes(t *testing.T) {
	needControllerImage(t)
	for _, c := range []struct {
		files map[string]string
		name  string
		diff  string
	}{
		{map[string]string{"k8s/ing.yaml": backendIngresses, "d.yaml": "containers:\n- image: " + controllerImage + "\n"}, "pinned", "+      proxy_ssl_conf_command Curves X25519MLKEM768/secp384r1;"},
		{map[string]string{"k8s/ing.yaml": grpcIngresses, "d.yaml": "containers:\n- image: " + controllerImage + "\n"}, "grpc-pinned", "+      grpc_ssl_conf_command Groups X25519MLKEM768/secp384r1;"},
	} {
		dir := writeTree(t, c.files)
		out := engine(t, dir, onController(backendEndpoints(t, dir), c.name))
		if out.Status != fix.Fixed || !harness.IsClientReport(out.After) || !out.After.Pass {
			t.Fatalf("%s: status %s: %s\n%+v", c.name, out.Status, out.Blocker, out.Attempts)
		}
		if c5, _ := out.Before.Test("C5"); c5.Observed != "X25519, P-256" {
			t.Errorf("%s: baseline C5 on the controller: %+v", c.name, c5)
		}
		if !strings.Contains(out.Diff, c.diff) {
			t.Errorf("%s: diff:\n%s", c.name, out.Diff)
		}
	}
	// No group line: the controller's OpenSSL 3.5 default list, hybrid first.
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": grpcIngresses, "d.yaml": "containers:\n- image: " + controllerImage + "\n"})
	out := engine(t, dir, onController(backendEndpoints(t, dir), "grpc-bare"))
	if c5, _ := out.Before.Test("C5"); !strings.HasPrefix(c5.Observed, "X25519MLKEM768, X25519") {
		t.Errorf("default list on the controller: %+v", c5)
	}
}

// The controller's ConfigMap (the inbound side) on the controller's nginx.
func TestControllerImageRunsConfigMapFix(t *testing.T) {
	needControllerImage(t)
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: " + controllerImage + "\n"
	dir := writeTree(t, map[string]string{"k8s/controller.yaml": cm})
	ep := named(t, dir, "ingress-nginx-controller")
	ep.Attrs["test_image"] = controllerImage
	out := engine(t, dir, ep)
	if out.Status != fix.Fixed || !out.After.Pass || out.Before.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if t1, _ := out.After.Test("T1"); t1.Observed != "X25519MLKEM768" {
		t.Errorf("T1 after: %+v", t1)
	}
}

// The measured release table applies to the inbound ConfigMap too.
func TestInboundControllerReleaseFromTable(t *testing.T) {
	cm := func(img string) map[string]string {
		return map[string]string{"k8s/controller.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\ndata:\n  ssl-ecdh-curve: \"X25519:prime256v1\"\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: " + img + "\n"}
	}
	dir := writeTree(t, cm("registry.k8s.io/ingress-nginx/controller:v1.15.1"))
	if ep := named(t, dir, "ingress-nginx-controller"); ep.LibraryVersion != "3.5" {
		t.Errorf("v1.15.1: %+v", ep)
	}
	dir = writeTree(t, cm("registry.k8s.io/ingress-nginx/controller:v1.12.1"))
	ep := named(t, dir, "ingress-nginx-controller")
	if ep.LibraryVersion != "3.3" {
		t.Fatalf("v1.12.1: %+v", ep)
	}
	_, err := (Stack{}).Fix(repo.Open(dir), ep, aligned, stack.FixContext{Attempt: 1, Baseline: &harness.Report{}})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "OpenSSL 3.3") || !strings.Contains(bl.Reason, "v1.13.0 onwards") {
		t.Errorf("v1.12.1 fix: %v", err)
	}
}

// A rebuild under another registry carries the tag but not the measured build.
func TestRebuiltControllerImageIsNotLookedUp(t *testing.T) {
	dir := writeTree(t, map[string]string{"k8s/ing.yaml": backendIngresses,
		"d.yaml": "containers:\n- image: mcr.microsoft.com/oss/kubernetes/ingress/nginx-ingress-controller:v1.12.1\n"})
	if e := backendEndpoints(t, dir)["pinned"]; e.StackVersion != "1.12.1" || e.LibraryVersion != "" || e.Attrs["controller_build"] != "" {
		t.Errorf("rebuilt image: %+v", e)
	}
	dir = writeTree(t, map[string]string{"k8s/ing.yaml": backendIngresses,
		"d.yaml": "containers:\n- image: registry.k8s.io/ingress-nginx/controller:v1.12.1@sha256:abc\n"})
	if e := backendEndpoints(t, dir)["pinned"]; e.LibraryVersion != "3.3" {
		t.Errorf("upstream image: %+v", e)
	}
}
