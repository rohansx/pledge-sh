package pki

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

const acmeTree = `apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-prod
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    privateKeySecretRef:
      name: le-account
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: www
  namespace: web
spec:
  secretName: www-tls
  dnsNames: [www.example.com]
  privateKey:
    algorithm: ECDSA
    size: 256
  issuerRef:
    name: letsencrypt-prod
    kind: ClusterIssuer
`

// An ACME issuer means a public certificate: reported, never edited.
func TestPublicCertificatesAreReportOnly(t *testing.T) {
	dir := writeTree(t, map[string]string{"k8s/tls.yaml": acmeTree,
		"k8s/other.yaml": "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: api\nspec:\n  secretName: api-tls\n  issuerRef:\n    name: letsencrypt-staging\n    kind: ClusterIssuer\n"})
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"k8s/other.yaml:1 api | cert-manager leaf RSA-2048 | AUTH-PUBLIC-CERT blocked",
		"k8s/tls.yaml:1 ClusterIssuer/letsencrypt-prod | cert-manager leaf ? | AUTH-PUBLIC-CERT blocked",
		"k8s/tls.yaml:11 web/www | cert-manager leaf P-256 | AUTH-PUBLIC-CERT blocked",
	})
	snapshot(t, dir)
	for _, e := range eps {
		_, err := fixIn(t, dir, e, policy.Default())
		var bl *stack.Blocked
		if !asBlocked(err, &bl) || !strings.Contains(bl.Reason, "browsers and public certificate authorities") {
			t.Errorf("%s: %v", e.Name, err)
		}
		if _, err := (Stack{}).Rig(repo.Open(dir), e); err == nil {
			t.Errorf("%s: a public certificate has no rig", e.Name)
		}
	}
	if p, m, _ := gitDiff(t, dir); len(p)+len(m) != 0 {
		t.Fatal("public certificates were edited")
	}
}

func TestCertManagerExistingBlockVariants(t *testing.T) {
	head := "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: c\nspec:\n  secretName: c-tls\n"
	tail := "  issuerRef:\n    name: internal-ca\n"
	cases := []struct {
		name, pk string
		key      string
		minus    []string
		plus     []string
	}{
		{"ed25519, no size", "  privateKey:\n    algorithm: Ed25519\n", "Ed25519",
			[]string{"    algorithm: Ed25519"}, []string{"    rotationPolicy: Always", "    size: 384", "    algorithm: ECDSA"}},
		{"rotation never", "  privateKey:\n    rotationPolicy: Never # keep\n    algorithm: RSA\n    size: 2048\n", "RSA-2048",
			[]string{"    rotationPolicy: Never # keep", "    algorithm: RSA", "    size: 2048"}, []string{"    rotationPolicy: Always # keep", "    algorithm: ECDSA", "    size: 384"}},
		{"only encoding", "  privateKey:\n      encoding: PKCS8\n", "RSA-2048",
			nil, []string{"      rotationPolicy: Always", "      algorithm: ECDSA", "      size: 384"}},
		{"quoted, rotation already always", "  privateKey:\n    rotationPolicy: Always\n    algorithm: \"ECDSA\"\n    size: 256\n", "P-256",
			[]string{"    size: 256"}, []string{"    size: 384"}},
	}
	for _, c := range cases {
		dir := writeTree(t, map[string]string{"cert.yaml": head + c.pk + tail})
		snapshot(t, dir)
		eps := detect(t, dir)
		if len(eps) != 1 || eps[0].Attrs["key"] != c.key {
			t.Fatalf("%s: %v", c.name, eps)
		}
		if _, err := fixIn(t, dir, eps[0], policy.Default()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		p, m, _ := gitDiff(t, dir)
		if strings.Join(m, "|") != strings.Join(c.minus, "|") || strings.Join(p, "|") != strings.Join(c.plus, "|") {
			t.Errorf("%s:\n-%s\n+%s", c.name, strings.Join(m, "\n-"), strings.Join(p, "\n+"))
		}
		if got := detect(t, dir)[0].Attrs["key"]; got != "P-384" {
			t.Errorf("%s: after the fix the file reads %s", c.name, got)
		}
	}
}

// A template Pledge cannot trace is unknown, never guessed: no rig, no edit.
func TestUntraceableTemplateIsUnverified(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"chart/Chart.yaml": "apiVersion: v2\nname: x\nversion: 0.1.0\n",
		"chart/templates/cert.yaml": "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: {{ include \"x.fullname\" . }}\nspec:\n  secretName: x-tls\n" +
			"  privateKey:\n    algorithm: {{ include \"x.keyAlgorithm\" . }}\n    size: 256\n  issuerRef:\n    name: internal-ca\n"})
	eps := detect(t, dir)
	if len(eps) != 1 || eps[0].Attrs["key"] != "" || !strings.Contains(eps[0].Attrs["key_unknown"], "not one Pledge can trace") && !strings.Contains(eps[0].Attrs["key_unknown"], "could not be traced") {
		t.Fatalf("%+v", eps)
	}
	f := finding.ClassifyAny(eps[0], policy.Default(), policy.KX{})
	if f.Status != finding.StatusUnverified {
		t.Fatalf("%s %s", f.Code, f.Status)
	}
	_, err := (Stack{}).Rig(repo.Open(dir), eps[0])
	if _, ok := err.(*stack.ErrNoRig); !ok {
		t.Fatalf("rig: %v", err)
	}
	_, err = fixIn(t, dir, eps[0], policy.Default())
	var bl *stack.Blocked
	if !asBlocked(err, &bl) {
		t.Fatalf("fix: %v", err)
	}
}

const tfTree = `# TLS for the internal API
resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256" # was P224
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem   = tls_private_key.ca.private_key_pem
  is_ca_certificate = true
  subject { common_name = "internal" }
  validity_period_hours = 8760
  allowed_uses = ["cert_signing"]
}

resource "tls_private_key" "server" {
  algorithm = "RSA"
}

resource "tls_cert_request" "server" {
  private_key_pem = tls_private_key.server.private_key_pem
  subject {
    common_name = "api.internal"
  }
}

/* an SSH key is not a certificate key:
resource "tls_private_key" "commented" { algorithm = "RSA" }
*/
resource "tls_private_key" "deploy" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "aws_key_pair" "deploy" {
  key_name   = "deploy"
  public_key = tls_private_key.deploy.public_key_openssh
}

resource "tls_private_key" "passed_in" {
  algorithm = var.algo
}
resource "tls_cert_request" "passed_in" {
  private_key_pem = tls_private_key.passed_in.private_key_pem
  description = <<-EOT
    resource "tls_private_key" "in_heredoc" { algorithm = "RSA" }
  EOT
}
variable "algo" {
  type = string
}

resource "aws_acmpca_certificate_authority" "internal" {
  type = "ROOT"
  certificate_authority_configuration {
    key_algorithm     = "RSA_2048"
    signing_algorithm = "SHA256WITHRSA"
    subject {
      common_name = "internal.example"
    }
  }
}
`

func TestTerraformSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{"infra/tls.tf": tfTree})
	snapshot(t, dir)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"infra/tls.tf:2 tls_private_key.ca | terraform-tls ca P-256 | AUTH-CA-CLASSICAL fixable",
		"infra/tls.tf:15 tls_private_key.server | terraform-tls leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"infra/tls.tf:39 tls_private_key.passed_in | terraform-tls leaf ? | AUTH-CERT-CLASSICAL unverified",
		"infra/tls.tf:52 aws_acmpca_certificate_authority.internal | aws-private-ca ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
	})
	for _, name := range []string{"tls_private_key.ca", "tls_private_key.server", "aws_acmpca_certificate_authority.internal"} {
		if _, err := fixIn(t, dir, pick(t, detect(t, dir), "infra/tls.tf", name), policy.Default()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	wantDiff(t, dir, []string{"infra/tls.tf"},
		[]string{`  ecdsa_curve = "P256" # was P224`, `  algorithm = "RSA"`, `    key_algorithm     = "RSA_2048"`, `    signing_algorithm = "SHA256WITHRSA"`},
		[]string{`  ecdsa_curve = "P384" # was P224`, `  ecdsa_curve = "P384"`, `  algorithm = "ECDSA"`, `    key_algorithm     = "EC_secp384r1"`, `    signing_algorithm = "SHA384WITHECDSA"`})
	in := pick(t, detect(t, dir), "infra/tls.tf", "tls_private_key.passed_in")
	if !strings.Contains(in.Attrs["key_unknown"], "variable algo has no default") {
		t.Errorf("%v", in.Attrs)
	}
	// RSA-3072 as the stopgap keeps ACM PCA on RSA.
	dir = writeTree(t, map[string]string{"infra/tls.tf": tfTree})
	snapshot(t, dir)
	ch, err := fixIn(t, dir, pick(t, detect(t, dir), "infra/tls.tf", "aws_acmpca_certificate_authority.internal"), mustPolicy(t, "authentication:\n  stopgap: RSA-3072\n"))
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"infra/tls.tf"}, []string{`    key_algorithm     = "RSA_2048"`}, []string{`    key_algorithm     = "RSA_3072"`})
	if !has(ch.Notes, "create a new CA") {
		t.Errorf("%v", ch.Notes)
	}
}

func TestCloudFormationACMPCA(t *testing.T) {
	dir := writeTree(t, map[string]string{"cfn/ca.yaml": `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  RootCA:
    Type: AWS::ACMPCA::CertificateAuthority
    Properties:
      Type: ROOT
      KeyAlgorithm: EC_prime256v1
      SigningAlgorithm: SHA256WITHECDSA
      Subject:
        CommonName: !Sub "${AWS::StackName}-root"
  FromParameter:
    Type: AWS::ACMPCA::CertificateAuthority
    Properties:
      KeyAlgorithm: !Ref KeyAlgo
      SigningAlgorithm: SHA256WITHRSA
`})
	snapshot(t, dir)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"cfn/ca.yaml:3 RootCA | aws-private-ca ca P-256 | AUTH-CA-CLASSICAL fixable",
		"cfn/ca.yaml:11 FromParameter | aws-private-ca ca ? | AUTH-CA-CLASSICAL unverified",
	})
	if _, err := fixIn(t, dir, eps[0], policy.Default()); err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"cfn/ca.yaml"}, []string{"      KeyAlgorithm: EC_prime256v1", "      SigningAlgorithm: SHA256WITHECDSA"},
		[]string{"      KeyAlgorithm: EC_secp384r1", "      SigningAlgorithm: SHA384WITHECDSA"})
}

const makefile = `KEY_BITS ?= 2048
CURVE = prime256v1

certs: ca.crt server.crt

# openssl req -x509 -newkey rsa:1024 -keyout old.key   (a comment, not a command)
ca.crt:
	openssl req -x509 -newkey rsa:$(KEY_BITS) -nodes -keyout ca.key -out ca.crt \
	  -subj "/CN=dev ca" -days 365
server.key:
	@openssl ecparam -name $(CURVE) -genkey -noout -out server.key
server.crt: server.key
	openssl req -new -key server.key -out server.csr
	openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -out server.crt
	@echo "run: openssl genrsa -out never.key 1024"
`

const genSh = `#!/bin/sh
set -e
openssl genrsa -out jwt-signing.pem
openssl genrsa -out root-ca.key 2048 && echo done
openssl genpkey -algorithm ED25519 -out ed.key
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key -out tls.crt -subj /CN=x
openssl req -new -newkey rsa:4096 -nodes -keyout big.key -out big.csr
openssl dhparam -out dh.pem 2048
`

func TestOpenSSLCommands(t *testing.T) {
	dir := writeTree(t, map[string]string{"Makefile": makefile, "scripts/gen.sh": genSh})
	snapshot(t, dir)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"Makefile:8 openssl req ca.key | openssl ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"Makefile:11 openssl ecparam server.key | openssl leaf P-256 | AUTH-CERT-CLASSICAL fixable",
		"scripts/gen.sh:3 openssl genrsa jwt-signing.pem | openssl leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"scripts/gen.sh:4 openssl genrsa root-ca.key | openssl ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"scripts/gen.sh:5 openssl genpkey ed.key | openssl leaf Ed25519 | AUTH-CERT-CLASSICAL fixable",
		"scripts/gen.sh:6 openssl req tls.key | openssl leaf P-256 | AUTH-CERT-CLASSICAL fixable",
		"scripts/gen.sh:7 openssl req big.key | openssl leaf RSA-4096 | AUTH-STOPGAP recorded",
	})
	for _, e := range eps {
		if e.Attrs["key"] == "RSA-4096" {
			continue
		}
		if _, err := fixIn(t, dir, pick(t, detect(t, dir), e.File, e.Name), policy.Default()); err != nil {
			t.Fatalf("%s: %v", e.Name, err)
		}
	}
	wantDiff(t, dir, []string{"Makefile", "scripts/gen.sh"},
		[]string{"KEY_BITS ?= 2048", "CURVE = prime256v1",
			"openssl genrsa -out jwt-signing.pem", "openssl genrsa -out root-ca.key 2048 && echo done", "openssl genpkey -algorithm ED25519 -out ed.key",
			"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout tls.key -out tls.crt -subj /CN=x"},
		[]string{"KEY_BITS ?= 3072", "CURVE = secp384r1",
			"openssl genrsa -out jwt-signing.pem 3072", "openssl genrsa -out root-ca.key 3072 && echo done", "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ed.key",
			"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout tls.key -out tls.crt -subj /CN=x"})
}

// Target mode: OpenSSL 3.5 can be both edited and run, so the command moves
// to ML-DSA and the change says which OpenSSL it needs.
func TestOpenSSLTargetMode(t *testing.T) {
	dir := writeTree(t, map[string]string{"gen.sh": "openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj /CN=ca\n"})
	snapshot(t, dir)
	ch, err := fixIn(t, dir, detect(t, dir)[0], mustPolicy(t, "authentication:\n  mode: target\n"))
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"gen.sh"}, []string{"openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj /CN=ca"},
		[]string{"openssl req -x509 -newkey ML-DSA-65 -nodes -keyout ca.key -out ca.crt -subj /CN=ca"})
	if !has(ch.Notes, "OpenSSL 3.5 or newer") || !strings.Contains(ch.Summary, "the policy's target") {
		t.Errorf("%s %v", ch.Summary, ch.Notes)
	}
	if got := detect(t, dir)[0].Attrs["key"]; got != "ML-DSA-65" {
		t.Fatalf("reads %s", got)
	}
}

func TestOpenSSLConfigAndStepDefaults(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"pki/openssl.cnf":           "[ ca ]\ndefault_ca = CA_default\n\n[ req ]\n# default_bits = 1024\ndefault_bits        = 2048   # key size\ndefault_md          = sha256\ndistinguished_name  = dn\n\n[ dn ]\nCN = x\n",
		"leaf.cnf":                  "[req]\ndefault_bits = 4096\nprompt = no\n",
		"step/config/defaults.json": "{\n  \"ca-url\": \"https://ca.internal\",\n  \"kty\": \"EC\",\n  \"crv\": \"P-256\"\n}\n",
		"package.json":              "{\"name\": \"x\", \"key\": {\"algo\": \"none\"}}\n",
	})
	snapshot(t, dir)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"leaf.cnf:2 leaf.cnf [req] | openssl-config leaf RSA-4096 | AUTH-STOPGAP recorded",
		"pki/openssl.cnf:6 openssl.cnf [req] | openssl-config ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"step/config/defaults.json:3 step defaults | step-ca leaf P-256 | AUTH-CERT-CLASSICAL fixable",
	})
	ch, err := fixIn(t, dir, pick(t, eps, "pki/openssl.cnf", ""), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if !has(ch.Notes, "stays RSA and moves to 3072") || pick(t, eps, "pki/openssl.cnf", "").Attrs["digest"] != "sha256" {
		t.Errorf("%v", ch.Notes)
	}
	if _, err := fixIn(t, dir, pick(t, eps, "step/config/defaults.json", ""), policy.Default()); err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"pki/openssl.cnf", "step/config/defaults.json"},
		[]string{"default_bits        = 2048   # key size", `  "crv": "P-256"`}, []string{"default_bits        = 3072   # key size", `  "crv": "P-384"`})
	// Target mode: default_bits cannot name ML-DSA.
	_, err = fixIn(t, dir, pick(t, detect(t, dir), "leaf.cnf", ""), mustPolicy(t, "authentication:\n  mode: target\n"))
	var bl *stack.Blocked
	if !asBlocked(err, &bl) || !strings.Contains(bl.Reason, "default_bits") {
		t.Fatalf("%v", err)
	}
}

func TestRigCarriesTheParameters(t *testing.T) {
	dir := writeTree(t, map[string]string{"k8s/tls.yaml": strings.Replace(strings.Replace(acmeTree, "acme:", "ca:", 1), "server: https://acme-v02.api.letsencrypt.org/directory", "secretName: root", 1)})
	eps := detect(t, dir)
	rigs, err := (Stack{}).Rig(repo.Open(dir), pick(t, eps, "k8s/tls.yaml", "web/www"))
	if err != nil {
		t.Fatal(err)
	}
	r := rigs[0]
	if r.Suite != SuiteName || r.Port == 0 || r.Image != "pledge/client-openssl35:1" {
		t.Fatalf("%+v", r)
	}
	if !strings.HasPrefix(r.Notes[0], "parameters: The customer's certificate authority, cluster and issuing tool (cert-manager) were not started. Only the configured key parameters were exercised") {
		t.Fatalf("notes[0] = %q", r.Notes[0])
	}
	if !has(r.Notes, "cert-manager itself was not run") {
		t.Errorf("%v", r.Notes)
	}
	sh := string(r.Files[0].Content)
	if strings.Count(sh, "ec_paramgen_curve:P-256") != 2 || !strings.Contains(r.Env[specEnv], `"key":"P-256"`) {
		t.Fatalf("script or spec does not carry the configured parameters:\n%s\n%s", sh, r.Env[specEnv])
	}
	// Nothing from the repository reaches the shell: only numbers Pledge wrote.
	if _, ok := genpkeyArgs(keySpec{"ECDSA", 224}); ok {
		t.Fatal("P-224 is not a curve the rig generates")
	}
}

func TestHCLReader(t *testing.T) {
	blocks, ok := parseHCL([]byte(tfTree))
	if !ok {
		t.Fatal("parse")
	}
	var names []string
	for _, b := range blocks {
		names = append(names, b.typ+" "+strings.Join(b.labels, "."))
	}
	if len(blocks) != 10 || names[0] != "resource tls_private_key.ca" || names[8] != "variable algo" {
		t.Fatalf("%v", names)
	}
	a := blocks[0].attr("ecdsa_curve")
	if !a.literal || a.value != "P256" || tfTree[a.vstart:a.vend] != "P256" || a.raw != `"P256"` {
		t.Fatalf("%+v", a)
	}
	if _, ok := parseHCL([]byte("resource \"a\" \"b\" {\n  x = 1\n")); ok {
		t.Fatal("an unterminated block must not parse")
	}
}

func TestJSONReader(t *testing.T) {
	src := "{ \"a\": [1, {\"b\": \"c\\\"d\"}], \"n\": 2048, \"t\": true }"
	v, err := parseJSON([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	n := v.get("n")
	if src[n.start:n.end] != "2048" || v.get("a").vals[1].get("b").str != `c\"d` {
		t.Fatalf("%+v", n)
	}
	for _, bad := range []string{"{", "{\"a\":}", "[1,]", "{\"a\":1} x", "nope"} {
		if _, err := parseJSON([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// Moving a key from RSA to ECDSA drops the rsa_bits line it no longer uses,
// and the reverse drops ecdsa_curve. A value read from a variable is left in
// place, since other resources may read it too.
func TestTerraformAlgorithmSwitchDropsTheOtherSetting(t *testing.T) {
	const tree = `resource "tls_private_key" "web" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "web" {
  private_key_pem = tls_private_key.web.private_key_pem
  subject {
    common_name = "web.internal"
  }
}
`
	dir := writeTree(t, map[string]string{"infra/tls.tf": tree})
	snapshot(t, dir)
	if _, err := fixIn(t, dir, pick(t, detect(t, dir), "infra/tls.tf", "tls_private_key.web"), policy.Default()); err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"infra/tls.tf"},
		[]string{`  algorithm = "RSA"`, `  rsa_bits  = 2048`},
		[]string{`  ecdsa_curve = "P384"`, `  algorithm = "ECDSA"`})

	// RSA-3072 as the stopgap: an ECDSA key moves to RSA and loses its curve.
	const ec = `resource "tls_private_key" "web" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "web" {
  private_key_pem = tls_private_key.web.private_key_pem
  subject {
    common_name = "web.internal"
  }
}
`
	dir = writeTree(t, map[string]string{"infra/tls.tf": ec})
	snapshot(t, dir)
	if _, err := fixIn(t, dir, pick(t, detect(t, dir), "infra/tls.tf", "tls_private_key.web"), mustPolicy(t, "authentication:\n  stopgap: RSA-3072\n")); err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"infra/tls.tf"},
		[]string{`  algorithm   = "ECDSA"`, `  ecdsa_curve = "P256"`},
		[]string{`  rsa_bits = 3072`, `  algorithm   = "RSA"`})
}
