package envoy

import (
	"errors"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func named(t *testing.T, dir, file, name string) finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.File == file && e.Name == name {
			return e
		}
	}
	t.Fatalf("no endpoint %s in %s", name, file)
	return finding.Endpoint{}
}

func TestFixKongGatewayDemoExactDiff(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.KongGatewayDemoEnvoy)
	const f = "Envoy/envoy.yaml"
	before := read(t, dir, f)
	kx, _ := policy.ProfileKX(policy.Aligned)
	ch, err := Stack{}.Fix(repo.Open(dir), named(t, dir, f, "listener_0"), kx, stack.FixContext{Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	want := "-              ecdh_curves: \"P-256\"\n+              ecdh_curves: [\"X25519MLKEM768\", \"P-384\"]\n"
	if got := changed(before, read(t, dir, f)); got != want {
		t.Fatalf("diff:\n%s", got)
	}
	if len(ch.Files) != 1 || ch.Files[0] != f || len(ch.Steps) != 1 {
		t.Errorf("change: %+v", ch)
	}
	// Idempotent: nothing is left to change.
	var nc *stack.NoChange
	if _, err := (Stack{}).Fix(repo.Open(dir), named(t, dir, f, "listener_0"), kx, stack.FixContext{Attempt: 1}); !errors.As(err, &nc) {
		t.Errorf("second run: %v", err)
	}
}

func TestFixEnchantedProxyExactDiffs(t *testing.T) {
	const f = "deploy/envoy/envoy.yaml"
	kx, _ := policy.ProfileKX(policy.Aligned)

	// The listener sets versions only: one line is added to its tls_params.
	dir := realrepo.Checkout(t, realrepo.EnchantedProxyEnvoy)
	before := read(t, dir, f)
	if _, err := (Stack{}).Fix(repo.Open(dir), named(t, dir, f, "ingress_proxy_api"), kx, stack.FixContext{Attempt: 1}); err != nil {
		t.Fatal(err)
	}
	if got, want := changed(before, read(t, dir, f)), "+              ecdh_curves: [X25519MLKEM768, P-384]\n"; got != want {
		t.Fatalf("listener diff:\n%s", got)
	}
	if !strings.Contains(read(t, dir, f), "            tls_params:\n              ecdh_curves: [X25519MLKEM768, P-384]\n              tls_minimum_protocol_version: TLSv1_2\n") {
		t.Error("line added in the wrong place")
	}

	// A cluster that reads the anchor through an alias is fixed at the anchor.
	dir = realrepo.Checkout(t, realrepo.EnchantedProxyEnvoy)
	ch, err := Stack{}.Fix(repo.Open(dir), named(t, dir, f, "internal_dolphin"), kx, stack.FixContext{Attempt: 1})
	if err != nil {
		t.Fatal(err)
	}
	want := "-            - X25519\n-            - P-256\n+            - X25519MLKEM768\n"
	if got := changed(before, read(t, dir, f)); got != want {
		t.Fatalf("cluster diff:\n%s", got)
	}
	if !strings.Contains(strings.Join(ch.Steps, " "), "&mtls_params") {
		t.Errorf("steps do not say the anchor is shared: %v", ch.Steps)
	}
	// The other users of the anchor now have nothing to change.
	var nc *stack.NoChange
	if _, err := (Stack{}).Fix(repo.Open(dir), named(t, dir, f, "internal_anonymizer"), kx, stack.FixContext{Attempt: 1}); !errors.As(err, &nc) {
		t.Errorf("anchor owner after alias fix: %v", err)
	}
}

func TestFixSyntheticCases(t *testing.T) {
	ctx := func(body string) string {
		return "static_resources:\n  listeners:\n  - name: l\n    address: {socket_address: {address: 0.0.0.0, port_value: 8443}}\n    filter_chains:\n    - transport_socket:\n        name: envoy.transport_sockets.tls\n        typed_config:\n          \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n" + body
	}
	compat, _ := policy.ProfileKX(policy.Compatible)
	strict, _ := policy.ProfileKX(policy.Strict)
	strict.TLS12 = "disable"
	aligned, _ := policy.ProfileKX(policy.Aligned)
	for _, c := range []struct {
		name string
		kx   policy.KX
		body string
		want string
	}{
		{"no tls_params", aligned,
			"          common_tls_context:\n            tls_certificates: []\n",
			"+            tls_params:\n+              ecdh_curves: [X25519MLKEM768, P-384]\n"},
		{"max 1.2 and block list", compat,
			"          common_tls_context:\n            tls_params:\n              tls_maximum_protocol_version: TLSv1_2\n              ecdh_curves:\n              - P-256\n",
			"-              tls_maximum_protocol_version: TLSv1_2\n-              ecdh_curves:\n-              - P-256\n+              tls_maximum_protocol_version: TLSv1_3\n+              ecdh_curves:\n+              - X25519MLKEM768\n+              - X25519\n+              - P-384\n"},
		{"tls12 disabled", strict,
			"          common_tls_context:\n            tls_params: {tls_minimum_protocol_version: TLSv1_2, ecdh_curves: [X25519]}\n",
			"-            tls_params: {tls_minimum_protocol_version: TLSv1_2, ecdh_curves: [X25519]}\n+            tls_params: {tls_minimum_protocol_version: TLSv1_3, ecdh_curves: [X25519MLKEM768]}\n"},
		{"tls12 disabled, minimum unset", strict,
			"          common_tls_context:\n            tls_params:\n              ecdh_curves: [X25519MLKEM768]\n",
			"+              tls_minimum_protocol_version: TLSv1_3\n"},
		{"empty context", aligned,
			"          common_tls_context: {}\n",
			"-          common_tls_context: {}\n+          common_tls_context: {tls_params: {ecdh_curves: [X25519MLKEM768, P-384]}}\n"},
	} {
		dir := writeTree(t, map[string]string{"envoy.yaml": ctx(c.body)})
		before := read(t, dir, "envoy.yaml")
		_, err := Stack{}.Fix(repo.Open(dir), named(t, dir, "envoy.yaml", "l"), c.kx, stack.FixContext{Attempt: 1})
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := changed(before, read(t, dir, "envoy.yaml")); got != c.want {
			t.Errorf("%s: diff:\n%s", c.name, got)
		}
		if _, err := parseYAML([]byte(read(t, dir, "envoy.yaml"))); err != nil {
			t.Errorf("%s: result does not parse: %v", c.name, err)
		}
	}
}

// Envoy 1.37 refuses to start with a group it does not know. When the last
// attempt's log shows that, the recipe stops instead of guessing again.
func TestFixBlockedWhenEnvoyRejectsGroup(t *testing.T) {
	dir := writeTree(t, map[string]string{"envoy.yaml": synthetic})
	kx, _ := policy.ProfileKX(policy.CNSA2)
	ep := named(t, dir, "envoy.yaml", "edge")
	_, err := Stack{}.Fix(repo.Open(dir), ep, kx, stack.FixContext{Attempt: 2,
		LastLog: "error `Failed to initialize ECDH curves SecP384r1MLKEM1024:X25519MLKEM768:P-384` initializing config"})
	var bl *stack.Blocked
	if !errors.As(err, &bl) || !strings.Contains(bl.Reason, "SecP384r1MLKEM1024") {
		t.Fatalf("%v", err)
	}
}
