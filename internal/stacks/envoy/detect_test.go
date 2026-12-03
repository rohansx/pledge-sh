package envoy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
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

func byName(eps []finding.Endpoint) map[string]finding.Endpoint {
	m := map[string]finding.Endpoint{}
	for _, e := range eps {
		m[e.File+" "+e.Name] = e
	}
	return m
}

// changed returns the lines that differ between two versions of a file, each
// prefixed with - or +, ignoring the unchanged lines before and after.
func changed(before, after string) string {
	b, a := strings.Split(before, "\n"), strings.Split(after, "\n")
	for len(b) > 0 && len(a) > 0 && b[0] == a[0] {
		b, a = b[1:], a[1:]
	}
	for len(b) > 0 && len(a) > 0 && b[len(b)-1] == a[len(a)-1] {
		b, a = b[:len(b)-1], a[:len(a)-1]
	}
	var sb strings.Builder
	for _, l := range b {
		sb.WriteString("-" + l + "\n")
	}
	for _, l := range a {
		sb.WriteString("+" + l + "\n")
	}
	return sb.String()
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// madhon/KongGatewayDemo fronts a Dapr demo with Envoy. One of its two
// bootstraps serves TLS, and pins the listener to P-256.
func TestDetectKongGatewayDemo(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.KongGatewayDemoEnvoy)
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 {
		for _, e := range eps {
			t.Logf("%s:%d %s %s", e.File, e.Line, e.Name, e.GroupsRaw)
		}
		t.Fatalf("want exactly 1 endpoint (envoy_none_dapr.yaml serves no TLS), got %d", len(eps))
	}
	m := byName(eps)
	e := m["Envoy/envoy.yaml listener_0"]
	if e.Line != 124 || e.Direction != finding.Inbound || !e.GroupsSet || !reflect.DeepEqual(e.Groups, []string{"P-256"}) ||
		!e.TLS13 || e.MinTLS != "TLSv1.2" || e.Stack != "envoy" || e.Layer != "tls" {
		t.Fatalf("envoy.yaml: %+v", e)
	}
	// docker-compose.yml mounts this file into envoyproxy/envoy:distroless-v1.40.2.
	if e.StackVersion != "1.40.2" || e.TLSLibrary != "BoringSSL" || e.Attrs["image"] != "envoyproxy/envoy:distroless-v1.40.2" {
		t.Errorf("image facts: %q %q %v", e.StackVersion, e.TLSLibrary, e.Attrs)
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	if c := finding.Classify(e, kx).Code; c != finding.PinnedClassical {
		t.Errorf("classified %s", c)
	}
}

// EternisAI/enchanted-proxy: one TLS listener that sets versions but no
// curves, and three upstream clusters whose tls_params are one YAML anchor.
func TestDetectEnchantedProxy(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.EnchantedProxyEnvoy)
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 4 {
		for _, e := range eps {
			t.Logf("%s:%d %s %s %s", e.File, e.Line, e.Direction, e.Name, e.GroupsRaw)
		}
		t.Fatalf("want exactly 4 endpoints, got %d", len(eps))
	}
	const f = "deploy/envoy/envoy.yaml"
	m := byName(eps)
	in := m[f+" ingress_proxy_api"]
	if in.Line != 381 || in.Direction != finding.Inbound || in.GroupsSet || in.GroupsRaw != "library default" || !in.TLS13 || in.MinTLS != "TLSv1.2" {
		t.Fatalf("listener: %+v", in)
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	ids := map[string]bool{in.ID: true}
	for _, name := range []string{"internal_anonymizer", "internal_zcash_backend", "internal_dolphin"} {
		e := m[f+" "+name]
		// All three are changed at the anchor, line 493.
		if e.Line != 493 || e.Direction != finding.Outbound || !reflect.DeepEqual(e.Groups, []string{"X25519", "P-256", "P-384"}) ||
			!e.TLS13 || e.MinTLS != "TLSv1.3" {
			t.Errorf("%s: %+v", name, e)
		}
		if c := finding.Classify(e, kx).Code; c != finding.ClientPinned {
			t.Errorf("%s classified %s", name, c)
		}
		if name != "internal_anonymizer" && e.Attrs["anchor"] != "mtls_params" {
			t.Errorf("%s: alias not recorded: %v", name, e.Attrs)
		}
		ids[e.ID] = true
	}
	if len(ids) != 4 {
		t.Errorf("endpoint IDs are not distinct: %v", ids)
	}
}

const synthetic = `# xDS-free bootstrap
static_resources:
  listeners:
  - name: plain
    address: {socket_address: {address: 0.0.0.0, port_value: 8080}}
    filter_chains:
    - filters: []
  - name: edge
    address:
      socket_address: {address: 0.0.0.0, port_value: 8443}
    filter_chains:
    - filter_chain_match: {server_names: ["a.example"]}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params:
              tls_maximum_protocol_version: TLSv1_2
            tls_certificates:
            - certificate_chain: {filename: /certs/a.pem}
              private_key: {filename: /certs/a.key}
    - filter_chain_match: {server_names: ["b.example"]}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params: {ecdh_curves: [X25519, X25519MLKEM768]}
            tls_certificates:
            - certificate_chain: {filename: /certs/b.pem}
              private_key: {filename: /certs/b.key}
    - transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
          common_tls_context:
            tls_params: {ecdh_curves: [X25519MLKEM768, P-384]}
            tls_certificates:
            - certificate_chain: {filename: /certs/c.pem}
              private_key: {filename: /certs/c.key}
`

func TestDetectSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"envoy/envoy.yaml": synthetic,
		"envoy/Dockerfile": "FROM envoyproxy/envoy:v1.31.2\nCOPY envoy.yaml /etc/envoy/envoy.yaml\n",
		// Not Envoy: the same words in other YAML, prose and a template.
		"k8s/deploy.yaml":          "kind: Deployment\nspec:\n  tls_params:\n    ecdh_curves: [X25519]\n",
		"README.md":                "common_tls_context:\n  tls_params:\n    ecdh_curves: [X25519]\n",
		"tpl/envoy.yaml.jinja":     "static_resources: {{ listeners }}\n",
		"broken/envoy.yaml":        "static_resources: [unclosed\n",
		"other/Dockerfile":         "FROM nginx:1.27\n",
		"other/docker-compose.yml": "services:\n  web:\n    image: nginx:1.27\n",
	})
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 3 {
		t.Fatalf("got %d endpoints: %+v", len(eps), eps)
	}
	kx, _ := policy.ProfileKX(policy.Aligned)
	want := []struct {
		line int
		code finding.Code
	}{{18, finding.TLS12Only}, {29, finding.FallbackTrap}, {38, finding.Ready}}
	for i, e := range eps {
		if e.Line != want[i].line || e.Name != "edge" || e.StackVersion != "1.31.2" || e.TLSLibrary != "BoringSSL" {
			t.Errorf("endpoint %d: %+v", i, e)
		}
		if c := finding.Classify(e, kx).Code; c != want[i].code {
			t.Errorf("endpoint %d (line %d) classified %s, want %s", i, e.Line, c, want[i].code)
		}
	}
	if eps[0].TLS13 || !eps[1].TLS13 {
		t.Errorf("TLS 1.3: %v %v", eps[0].TLS13, eps[1].TLS13)
	}
}

func TestIDsStableAcrossEdits(t *testing.T) {
	before, _ := Stack{}.Detect(repo.Open(writeTree(t, map[string]string{"envoy.yaml": synthetic})))
	edited := "# a new comment\n\n" + strings.Replace(synthetic, "[X25519, X25519MLKEM768]", "[X25519MLKEM768, P-384]", 1)
	after, _ := Stack{}.Detect(repo.Open(writeTree(t, map[string]string{"envoy.yaml": edited})))
	if len(before) != 3 || len(after) != 3 {
		t.Fatalf("%d %d", len(before), len(after))
	}
	for i := range before {
		if before[i].ID != after[i].ID {
			t.Errorf("endpoint %d changed ID when the file was edited", i)
		}
	}
}
