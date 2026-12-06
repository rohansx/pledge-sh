package azure

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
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

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

// describe lists file, line, name, the policy as written ("default" when none
// is set, "?" when it could not be traced) and whether TLS 1.3 is possible.
func describe(eps []finding.Endpoint) string {
	var sb strings.Builder
	for _, e := range eps {
		pol := e.Managed
		switch {
		case e.Attrs["unresolved"] != "":
			pol = "?"
		case pol == "":
			pol = e.Attrs["policy"]
		}
		fmt.Fprintf(&sb, "%s:%d %s [%s] tls13=%s\n", e.File, e.Line, e.Name, pol, e.Attrs["tls13"])
	}
	return sb.String()
}

var aligned, _ = policy.ProfileKX(policy.Aligned)

func classify(e finding.Endpoint) finding.Finding {
	return finding.ClassifyAny(e, policy.Default(), aligned)
}

// honest checks what every Azure finding must have: it is unverified, it
// says nothing was tested, and it names no post-quantum policy to switch to.
func honest(t *testing.T, e finding.Endpoint) finding.Finding {
	t.Helper()
	f := classify(e)
	if f.Status != finding.StatusUnverified || !strings.Contains(f.Message, "Nothing was tested against Azure") {
		t.Errorf("%s: %s %s: %s", e.Name, f.Code, f.Status, f.Message)
	}
	if e.Stack != "azure-lb" || e.Layer != "tls" || e.Direction != finding.Inbound {
		t.Errorf("%s: %+v", e.Name, e)
	}
	return f
}

// blocked checks that the recipe refuses, changes nothing, and says why.
func blocked(t *testing.T, dir string, e finding.Endpoint, want string) {
	t.Helper()
	before, _ := os.ReadFile(filepath.Join(dir, e.File))
	var bl *stack.Blocked
	base := &harness.Report{Tests: []harness.Test{{ID: "T1", Observed: "X25519"}}}
	if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{Baseline: base}); !errors.As(err, &bl) || !strings.Contains(bl.Reason, want) {
		t.Errorf("%s: fix: %v (want a blocker containing %q)", e.Name, err, want)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, e.File)); string(after) != string(before) {
		t.Errorf("%s: a blocked fix changed %s", e.Name, e.File)
	}
}

// hub-and-spoke-aks: a predefined policy that stops at TLS 1.2.
func TestDetectHubAndSpoke(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.HubAndSpokeAKS)
	eps := detect(t, dir)
	if got, want := describe(eps), "terraform/hub/application_gateway.tf:83 azurerm_application_gateway.appgw [AppGwSslPolicy20170401S] tls13=no\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	f := honest(t, e)
	if f.Code != finding.TLS12Only || e.TLS13 || e.Attrs["policy_type"] != "Predefined" {
		t.Errorf("%s %+v", f.Code, e)
	}
	for _, want := range []string{"AppGwSslPolicy20170401S", "TLS 1.2 at most", "names no key exchange group", "proposes no change"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("message lacks %q: %s", want, f.Message)
		}
	}
	blocked(t, dir, e, "no post-quantum policy")
}

// aks-argo: the 2022 policy, which has TLS 1.3. Whether it negotiates the
// hybrid is not documented, and the finding says exactly that.
func TestDetectAKSArgo(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.AKSArgo)
	eps := detect(t, dir)
	if got, want := describe(eps), "main.tf:46 azurerm_application_gateway.agw [AppGwSslPolicy20220101] tls13=yes\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	f := honest(t, e)
	if f.Code != finding.ManagedPolicy || !e.TLS13 || !strings.Contains(f.Message, "cannot say whether this gateway negotiates X25519MLKEM768") {
		t.Errorf("%s: %s", f.Code, f.Message)
	}
	// The shared classifier's sentence would be a claim nobody has checked.
	if strings.Contains(f.Message, "has no post-quantum key exchange groups") || f.Fix != "" {
		t.Errorf("unconfirmed claim: %s / %s", f.Message, f.Fix)
	}
	blocked(t, dir, e, "no post-quantum policy")
}

// The HMCTS module builds ssl_policy with a dynamic block and conditionals.
func TestDetectHMCTSDynamicPolicy(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.HMCTSApplicationGateway)
	eps := detect(t, dir)
	if got, want := describe(eps), "main.tf:65 azurerm_application_gateway.ag [?] tls13=unknown\n"; got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	e := eps[0]
	f := honest(t, e)
	if f.Code != finding.ManagedPolicy || !e.Templated || !strings.Contains(f.Message, "dynamic") {
		t.Errorf("%s %+v: %s", f.Code, e, f.Message)
	}
	var un *stack.Unresolved
	if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned, stack.FixContext{}); !errors.As(err, &un) {
		t.Errorf("fix: %v", err)
	}
}

const tfSeeded = `variable "policy" {
  default = "AppGwSslPolicy20220101S"
}

resource "azurerm_application_gateway" "default_policy" {
  name = "a"
  http_listener {
    name     = "https"
    protocol = "Https"
  }
}

resource "azurerm_application_gateway" "http_only" {
  name = "b"
  http_listener {
    name     = "http"
    protocol = "Http"
  }
}

resource "azurerm_application_gateway" "custom" {
  name = "c"
  ssl_policy {
    policy_type          = "CustomV2"
    min_protocol_version = "TLSv1_3"
    cipher_suites        = ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"]
  }
  ssl_profile {
    name = "legacy"
    ssl_policy {
      policy_type          = "Custom"
      min_protocol_version = "TLSv1_2"
    }
  }
  ssl_profile {
    name = "by-variable"
    ssl_policy {
      policy_type = "Predefined"
      policy_name = var.policy
    }
  }
}

resource "azurerm_application_gateway" "unknown_name" {
  name = "d"
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20991231"
  }
}

resource "azurerm_cdn_frontdoor_custom_domain" "www" {
  name      = "www"
  host_name = "www.example.test"
  tls {
    certificate_type = "ManagedCertificate"
  }
}
`

func TestDetectSeededTerraform(t *testing.T) {
	dir := writeTree(t, map[string]string{"gw.tf": tfSeeded})
	eps := detect(t, dir)
	want := "gw.tf:2 azurerm_application_gateway.custom ssl_profile by-variable [AppGwSslPolicy20220101S] tls13=yes\n" +
		"gw.tf:5 azurerm_application_gateway.default_policy [default] tls13=unknown\n" +
		"gw.tf:23 azurerm_application_gateway.custom [CustomV2, minimum TLSv1_3] tls13=yes\n" +
		"gw.tf:30 azurerm_application_gateway.custom ssl_profile legacy [Custom, minimum TLSv1_2] tls13=no\n" +
		"gw.tf:48 azurerm_application_gateway.unknown_name [AppGwSslPolicy20991231] tls13=unknown\n" +
		"gw.tf:52 azurerm_cdn_frontdoor_custom_domain.www [default] tls13=yes\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints (the gateway with only an HTTP listener is not one):\n%s", got)
	}
	ids := map[string]bool{}
	for _, e := range eps {
		honest(t, e)
		ids[e.ID] = true
	}
	if len(ids) != len(eps) {
		t.Error("endpoint IDs collide")
	}
	if f := classify(eps[1]); f.Code != finding.ManagedPolicy || !strings.Contains(f.Message, "API version") {
		t.Errorf("default policy: %s %s", f.Code, f.Message)
	}
	if f := classify(eps[3]); f.Code != finding.TLS12Only {
		t.Errorf("Custom: %s", f.Code)
	}
	if f := classify(eps[4]); f.Code != finding.ManagedPolicy || !strings.Contains(f.Message, "does not list") {
		t.Errorf("unknown policy name: %s %s", f.Code, f.Message)
	}
	fd := eps[5]
	f := classify(fd)
	if f.Code != finding.Ready || fd.Attrs["product"] != "front-door" || !strings.Contains(f.Message, "\"Standard\" key exchange policy") ||
		!strings.Contains(f.Message, "cannot show which one") {
		t.Errorf("front door: %s %s", f.Code, f.Message)
	}
	blocked(t, dir, fd, "Front Door")
	blocked(t, dir, eps[2], "no post-quantum policy")
}

const armSeeded = `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "policyName": { "type": "string", "defaultValue": "AppGwSslPolicy20170401" },
    "gatewayName": { "type": "string" }
  },
  "resources": [
    {
      "type": "Microsoft.Network/applicationGateways",
      "apiVersion": "2023-09-01",
      "name": "edge",
      "properties": {
        "sslPolicy": {
          "policyType": "Predefined",
          "policyName": "[parameters('policyName')]"
        }
      }
    },
    {
      "type": "Microsoft.Network/applicationGateways",
      "apiVersion": "2023-09-01",
      "name": "[parameters('gatewayName')]",
      "properties": {
        "httpListeners": [ { "name": "l", "properties": { "protocol": "Https" } } ]
      }
    },
    {
      "type": "Microsoft.Network/applicationGateways",
      "apiVersion": "2023-09-01",
      "name": "plain",
      "properties": {
        "httpListeners": [ { "name": "l", "properties": { "protocol": "Http" } } ]
      }
    }
  ]
}
`

func TestDetectARMTemplate(t *testing.T) {
	dir := writeTree(t, map[string]string{"deploy/azuredeploy.json": armSeeded, "package.json": `{"name": "x", "resources": []}`})
	eps := detect(t, dir)
	want := "deploy/azuredeploy.json:5 Microsoft.Network/applicationGateways edge [AppGwSslPolicy20170401] tls13=no\n" +
		"deploy/azuredeploy.json:21 Microsoft.Network/applicationGateways [parameters('gatewayName')] [default] tls13=yes\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	for _, e := range eps {
		honest(t, e)
		if e.Attrs["format"] != "arm" {
			t.Errorf("%+v", e)
		}
	}
	// The API version is in the template, so the default can be named.
	if f := classify(eps[1]); !strings.Contains(f.Message, "2023-09-01") {
		t.Errorf("%s", f.Message)
	}
	blocked(t, dir, eps[0], "no post-quantum policy")
}

func TestRig(t *testing.T) {
	dir := writeTree(t, map[string]string{"gw.tf": tfSeeded})
	e := detect(t, dir)[1]
	var no *stack.ErrNoRig
	if _, err := (Stack{}).Rig(repo.Open(dir), e); !errors.As(err, &no) || !strings.Contains(no.Reason, "staging:") || !strings.Contains(no.Reason, "gw.tf") {
		t.Fatalf("no staging: %v", err)
	}
	e.Attrs["staging"] = "gw.example.test:443"
	rigs, err := (Stack{}).Rig(repo.Open(dir), e)
	if err != nil || len(rigs) != 1 || rigs[0].Staging != "gw.example.test:443" || !strings.HasPrefix(rigs[0].Notes[0], "staging:") {
		t.Fatalf("%v %+v", err, rigs)
	}
}

// Bicep: an applicationGateways resource's sslPolicy, read like ARM.
// MassimoC/bicep-appgw-apim pins AppGwSslPolicy20170401S (TLS 1.2 only),
// timothywarner/az305 AppGwSslPolicy20220101S, and the ACA landing zone
// builds sslPolicy from a conditional expression, which is not traced.
func TestDetectBicepReal(t *testing.T) {
	for _, c := range []struct {
		pin  realrepo.Pin
		file string
		want string
	}{
		{realrepo.MassimoCAppGwAPIM, "src/bicep/04appgw.bicep", "src/bicep/04appgw.bicep:88 Microsoft.Network/applicationGateways appgw [AppGwSslPolicy20170401S] tls13=no\n"},
		{realrepo.WarnerAZ305, "infra/application-gateway-waf.bicep", "infra/application-gateway-waf.bicep:364 Microsoft.Network/applicationGateways applicationGateway [AppGwSslPolicy20220101S] tls13=yes\n"},
		{realrepo.ACALandingZone, "scenarios/shared/bicep/network/application-gateway.bicep", "scenarios/shared/bicep/network/application-gateway.bicep:289 Microsoft.Network/applicationGateways applicationGateway [?] tls13=unknown\n"},
	} {
		var got []finding.Endpoint
		for _, e := range detect(t, realrepo.Checkout(t, c.pin)) {
			if e.File == c.file {
				got = append(got, e)
			}
		}
		if d := describe(got); d != c.want {
			t.Errorf("%s:\n%s", c.pin.Repo, d)
		}
		for _, e := range got {
			if e.Attrs["format"] != "bicep" {
				t.Errorf("%+v", e)
			}
		}
	}
}

// Seeded Bicep: a policy name from a param default and a type from a var,
// a gateway with HTTPS listeners and no sslPolicy (the API version names
// the default), an existing resource (not ours), and a gateway with no TLS.
func TestDetectBicepSeeded(t *testing.T) {
	const bicep = "param policy string = 'AppGwSslPolicy20170401'\nvar kind = 'Predefined'\n\n" +
		"resource edge 'Microsoft.Network/applicationGateways@2021-05-01' = {\n  name: 'edge-gw'\n  properties: {\n" +
		"    sslPolicy: {\n      policyType: kind\n      policyName: policy\n    }\n  }\n}\n\n" +
		"resource plain 'Microsoft.Network/applicationGateways@2023-09-01' = {\n  name: 'plain'\n  properties: {\n    httpListeners: [\n      {\n        name: 'l'\n        properties: {\n          protocol: 'Https'\n        }\n      }\n    ]\n  }\n}\n\n" +
		"resource old 'Microsoft.Network/applicationGateways@2023-09-01' existing = {\n  name: 'old'\n}\n\n" +
		"resource http 'Microsoft.Network/applicationGateways@2023-09-01' = {\n  name: 'http'\n  properties: {\n    httpListeners: [\n      {\n        properties: {\n          protocol: 'Http'\n        }\n      }\n    ]\n  }\n}\n"
	eps := detect(t, writeTree(t, map[string]string{"infra/main.bicep": bicep}))
	want := "infra/main.bicep:1 Microsoft.Network/applicationGateways edge-gw [AppGwSslPolicy20170401] tls13=no\n" +
		"infra/main.bicep:14 Microsoft.Network/applicationGateways plain [default] tls13=yes\n"
	if got := describe(eps); got != want {
		t.Fatalf("endpoints:\n%s", got)
	}
	for _, e := range eps {
		honest(t, e)
	}
}
