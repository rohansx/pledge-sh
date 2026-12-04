package envoy

import (
	"context"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/verify"
)

const tegarisBoot = "envoy/bootstrap/bootstrap.yaml"

func rigConfig(t *testing.T, rig *stack.Rig) map[string]any {
	t.Helper()
	for _, f := range rig.Files {
		if f.Container == "/pledge/envoy-client.yaml" {
			var boot map[string]any
			if err := yaml.Unmarshal(f.Content, &boot); err != nil {
				t.Fatal(err)
			}
			return boot
		}
	}
	t.Fatal("no generated bootstrap")
	return nil
}

// Tegaris' bootstrap: one static cluster (the ADS connection to its control
// plane) with ecdh_curves [P-256] and client certificates from files. The
// full rig keeps the bootstrap and changes only that cluster's address and
// certificates; the control plane and the admin pipe are dropped.
func TestRigUpstreamTegaris(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Tegaris)
	ep := named(t, dir, tegarisBoot, "openpc_fleet_ads")
	if ep.Direction != finding.Outbound || ep.GroupsRaw != "P-256" || !ep.TLS13 || ep.MinTLS != "TLSv1.3" {
		t.Fatalf("endpoint %+v", ep)
	}
	rigs, err := Stack{}.Rig(repo.Open(dir), ep)
	if err != nil {
		t.Fatal(err)
	}
	if len(rigs) != 2 || !strings.HasPrefix(rigs[0].Notes[0], "full:") || !strings.HasPrefix(rigs[1].Notes[0], "extract:") {
		t.Fatalf("rigs %d %v", len(rigs), rigs[0].Notes)
	}
	full := rigs[0]
	if full.Client == nil || len(full.Client.Ready) == 0 || full.Port != 0 || full.Image != DefaultImage {
		t.Fatalf("client %+v port %d image %s", full.Client, full.Port, full.Image)
	}
	boot := rigConfig(t, full)
	for _, k := range []string{"dynamic_resources", "admin"} {
		if _, ok := boot[k]; ok {
			t.Errorf("%s kept", k)
		}
	}
	if boot["node"] == nil || boot["stats_flush_interval"] != "10s" {
		t.Errorf("the rest of the bootstrap was not kept: %v", boot)
	}
	sr := boot["static_resources"].(map[string]any)
	c := sr["clusters"].([]any)[0].(map[string]any)
	if c["type"] != "ORIGINAL_DST" || c["load_assignment"] != nil || c["circuit_breakers"] == nil || c["typed_extension_protocol_options"] == nil {
		t.Errorf("cluster %v", c)
	}
	common := c["transport_socket"].(map[string]any)["typed_config"].(map[string]any)["common_tls_context"].(map[string]any)
	if common["tls_certificates"] != nil || common["alpn_protocols"] == nil {
		t.Errorf("common_tls_context %v", common)
	}
	if ca := common["validation_context"].(map[string]any)["trusted_ca"].(map[string]any)["filename"]; ca != "/pledge/roots.pem" {
		t.Errorf("trusted_ca %v", ca)
	}
	params := common["tls_params"].(map[string]any)
	if curves := params["ecdh_curves"].([]any); len(curves) != 1 || curves[0] != "P-256" || params["tls_maximum_protocol_version"] != "TLSv1_3" {
		t.Errorf("tls_params changed: %v", params)
	}
	if l := sr["listeners"].([]any); len(l) != 1 {
		t.Errorf("listeners %v", l)
	}
	for _, f := range full.Files {
		if f.Cert != "" && f.Cert != "roots" {
			t.Errorf("unexpected certificate mount %+v", f)
		}
	}
	for _, w := range []string{"pc-fleet-control.openpc.svc.cluster.local:18000", "client certificate", "dynamic_resources, admin", "No server the application talks to was contacted"} {
		if !strings.Contains(full.Notes[0], w) {
			t.Errorf("note lacks %q: %s", w, full.Notes[0])
		}
	}
}

// spire-examples' web proxy: two upstream clusters whose certificates and
// validation come from the SPIRE agent over SDS. Both rigs drop the SDS for
// the cluster under test.
func TestRigUpstreamSpireWeb(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.SpireExamples)
	const f = "examples/envoy/docker/web/conf/envoy.yaml"
	ep := named(t, dir, f, "web_to_echo_tls")
	// One ecdh_curves entry naming four groups, as BoringSSL reads it.
	// No tls_maximum_protocol_version: Envoy's upstream default is TLS 1.2.
	if ep.Line != 164 || ep.GroupsRaw != "X25519:P-256:P-521:P-384" || strings.Join(ep.Groups, ", ") != "X25519, P-256, P-521, P-384" || ep.TLS13 {
		t.Fatalf("endpoint %+v", ep)
	}
	rigs, err := Stack{}.Rig(repo.Open(dir), ep)
	if err != nil {
		t.Fatal(err)
	}
	ex := rigs[len(rigs)-1]
	boot := rigConfig(t, ex)
	c := boot["static_resources"].(map[string]any)["clusters"].([]any)[0].(map[string]any)
	common := c["transport_socket"].(map[string]any)["typed_config"].(map[string]any)["common_tls_context"].(map[string]any)
	if common["combined_validation_context"] != nil || c["name"] != "web_to_echo_tls" {
		t.Errorf("cluster %v", c)
	}
	if !strings.Contains(ex.Notes[0], "certificate validation") || !strings.Contains(ex.Notes[0], "echo:8002") {
		t.Errorf("note %s", ex.Notes[0])
	}
}

// What an Envoy 1.37 client (BoringSSL) offers, read from the ClientHello
// it sends to the client suite's test servers. Expected values were written
// before the first run.
//
// First run: the four rows without max13 disagreed. They were written
// expecting TLS 1.3 ClientHellos; Envoy's upstream default maximum is TLS
// 1.2, so each sent a TLS 1.2 ClientHello with no key share, and with
// [X25519MLKEM768, P-384] the hybrid was left out of supported_groups and
// C1 was refused. Those rows now record the measurement; the max13 rows,
// added after it, carry the original predictions with the maximum raised.
func TestMeasuredEnvoyClient(t *testing.T) {
	needDocker(t)
	for _, c := range []struct {
		curves      string // "" leaves ecdh_curves unset
		max13       bool   // tls_maximum_protocol_version: TLSv1_3
		offers      string // C5's observed list
		shares, c1  string
		c7          string
		profilePass bool
	}{
		{curves: "", offers: "X25519, P-256", shares: "key share none, no retry", c1: "X25519", c7: "connected"},
		{curves: "[P-256]", offers: "P-256", shares: "key share none, no retry", c1: "P-256", c7: "connected"},
		{curves: "[X25519, P-256, P-521, P-384]", offers: "X25519, P-256, P-521, P-384", shares: "key share none, no retry", c1: "X25519", c7: "connected"},
		{curves: "[X25519MLKEM768, P-384]", offers: "P-384", shares: "key share none, no retry", c1: "refused", c7: "refused"},
		{curves: "", max13: true, offers: "X25519, P-256", shares: "key share X25519, no retry", c1: "X25519", c7: "connected"},
		{curves: "[P-256]", max13: true, offers: "P-256", shares: "key share P-256, no retry", c1: "P-256", c7: "connected"},
		{curves: "[X25519MLKEM768, P-384]", max13: true, offers: "X25519MLKEM768, P-384", shares: "key share X25519MLKEM768, P-384, no retry", c1: "X25519MLKEM768", c7: "refused", profilePass: true},
	} {
		name := c.curves
		if c.max13 {
			name += " max TLSv1_3"
		}
		t.Run(name, func(t *testing.T) {
			params := ""
			if c.curves != "" {
				params += "            ecdh_curves: " + c.curves + "\n"
			}
			if c.max13 {
				params += "            tls_maximum_protocol_version: TLSv1_3\n"
			}
			if params != "" {
				params = "        common_tls_context:\n          tls_params:\n" + params
			}
			dir := writeTree(t, map[string]string{"envoy.yaml": `static_resources:
  clusters:
  - name: backend
    type: STRICT_DNS
    load_assignment:
      cluster_name: backend
      endpoints:
      - lb_endpoints:
        - endpoint: {address: {socket_address: {address: backend.internal, port_value: 443}}}
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: backend.internal
` + params})
			ep := named(t, dir, "envoy.yaml", "backend")
			rigs, err := Stack{}.Rig(repo.Open(dir), ep)
			if err != nil {
				t.Fatal(err)
			}
			kx, _ := policy.ProfileKX(policy.Aligned)
			sess, err := verify.NewSession(&sandbox.Docker{})
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Close()
			res, err := sess.Run(context.Background(), dir, rigs[0], verify.Options{KX: kx})
			if err != nil {
				t.Fatal(err)
			}
			rep := res.Report
			var parts []string
			for _, tt := range rep.Tests {
				parts = append(parts, tt.ID+"="+tt.Observed)
			}
			t.Logf("envoy %s %s: %s", res.Live.StackVersion, name, strings.Join(parts, " | "))
			for id, want := range map[string]string{"C5": c.offers, "C2": c.shares, "C1": c.c1, "C7": c.c7} {
				if got := obs(rep, id); got != want {
					t.Errorf("%s %s, expected %s", id, got, want)
				}
			}
			if rep.Pass != c.profilePass {
				t.Errorf("pass %v, failed %v", rep.Pass, rep.Failed())
			}
		})
	}
}

func obs(rep *harness.Report, id string) string {
	tt, _ := rep.Test(id)
	return tt.Observed
}

// The whole loop on Tegaris: the baseline confirms the P-256 pin through the
// repository's own bootstrap, and the edited cluster offers the hybrid.
func TestEngineTegarisUpstream(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.Tegaris)
	out := run(t, dir, named(t, dir, tegarisBoot, "openpc_fleet_ads"), policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.ClientPinned {
		t.Fatalf("status %s finding %s blocker %q attempts %+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	if b, a := obs(out.Before, "C1"), obs(out.After, "C1"); b != "P-256" || a != "X25519MLKEM768" {
		t.Errorf("C1 before %s after %s", b, a)
	}
	if !strings.HasPrefix(out.RigNotes[0], "full:") || !strings.Contains(out.Diff, "X25519MLKEM768") {
		t.Errorf("rig %v diff:\n%s", out.RigNotes, out.Diff)
	}
	found := false
	for _, n := range out.Notes {
		found = found || n == stack.OutboundNote
	}
	if !found {
		t.Errorf("notes %v", out.Notes)
	}
}

// The three internal clusters of enchanted-proxy share one tls_params
// anchor (X25519, P-256, P-384, TLS 1.3 only). Changing the anchor changes
// all three; the cluster under test is proved through the client suite.
func TestEngineFixesEnchantedProxyUpstream(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.EnchantedProxyEnvoy)
	out := run(t, dir, named(t, dir, "deploy/envoy/envoy.yaml", "internal_dolphin"), policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.ClientPinned {
		t.Fatalf("%s %s %q %+v", out.Status, out.Finding.Code, out.Blocker, out.Attempts)
	}
	if !strings.Contains(strings.Join(out.Steps, " "), "&mtls_params") {
		t.Errorf("steps %v", out.Steps)
	}
}
