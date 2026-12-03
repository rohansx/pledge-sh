package pki

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func mustPolicy(t *testing.T, y string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte("version: 1\n" + y))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func has(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// A CA on ECDSA P-256: two values change, rotationPolicy is added, and the
// change names every Certificate issued under the CA.
func TestFixMinioCA(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.MinioOperator)
	file := "examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml"
	ch, err := fixIn(t, dir, pick(t, detect(t, dir), file, ""), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{file}, []string{"    size: 256"}, []string{"    rotationPolicy: Always", "    size: 384"})
	if len(ch.Affected) != 2 || !has(ch.Affected, "tenant-certmanager/tenant-certmanager-cert") || !has(ch.Affected, "tenant-certmanager/tenant-certmanager-2-cert") {
		t.Errorf("blast radius: %v", ch.Affected)
	}
	if !has(ch.Notes, "Blast radius") || !has(ch.Notes, "rotationPolicy: Always") || !has(ch.Notes, "2 Certificate(s)") {
		t.Errorf("notes: %v", ch.Notes)
	}
	if !strings.Contains(ch.Summary, "from P-256 to P-384") {
		t.Errorf("summary: %s", ch.Summary)
	}
	// Idempotent: a second run has nothing to change.
	_, err = fixIn(t, dir, pick(t, detect(t, dir), file, ""), policy.Default())
	if _, ok := err.(*stack.NoChange); !ok {
		t.Fatalf("second run: %v", err)
	}
}

// A leaf with privateKey unset: the block is inserted before issuerRef and
// nothing else in the file moves, comments included.
func TestFixMinioLeafInsertsBlock(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.MinioOperator)
	file := "examples/kustomization/tenant-certmanager/tenant-certmanager-myminio-certificate.yaml"
	ch, err := fixIn(t, dir, pick(t, detect(t, dir), file, ""), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{file}, nil, []string{"  privateKey:", "    rotationPolicy: Always", "    algorithm: ECDSA", "    size: 384"})
	if len(ch.Affected) != 0 || has(ch.Notes, "Blast radius") {
		t.Errorf("a leaf has no blast radius: %v %v", ch.Affected, ch.Notes)
	}
	// RSA-3072 as the policy's stopgap.
	dir = realrepo.Checkout(t, realrepo.MinioOperator)
	if _, err := fixIn(t, dir, pick(t, detect(t, dir), file, ""), mustPolicy(t, "authentication:\n  stopgap: RSA-3072\n")); err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{file}, nil, []string{"  privateKey:", "    rotationPolicy: Always", "    algorithm: RSA", "    size: 3072"})
}

// A Helm template: the edit goes to values.yaml, where the values are
// defined, and the template is untouched.
func TestFixIstioCSRHelmValues(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.IstioCSR)
	ch, err := fixIn(t, dir, pick(t, detect(t, dir), "deploy/charts/istio-csr/templates/certificate.yaml", ""), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"deploy/charts/istio-csr/values.yaml"},
		[]string{`    istiodPrivateKeyAlgorithm: ""`, "    istiodPrivateKeySize: 2048"},
		[]string{`    istiodPrivateKeyAlgorithm: "ECDSA"`, "    istiodPrivateKeySize: 384"})
	if !has(ch.Steps, "helm value .Values.app.tls.istiodPrivateKeyAlgorithm") || len(ch.Files) != 1 {
		t.Errorf("steps: %v files: %v", ch.Steps, ch.Files)
	}
}

// Terraform: the key type is set through variables, so their defaults are
// edited; the CA key and the leaf key share them and the change says so.
func TestFixTerraformVariables(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.TerraformAWSVault)
	ch, err := fixIn(t, dir, pick(t, detect(t, dir), "modules/private-tls-cert/main.tf", "tls_private_key.ca"), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"modules/private-tls-cert/variables.tf"},
		[]string{`  default     = "RSA"`, `  default     = "P256"`}, []string{`  default     = "ECDSA"`, `  default     = "P384"`})
	if !has(ch.Notes, "tls_private_key.ca, tls_private_key.cert all read it") || !has(ch.Notes, "Blast radius") || !has(ch.Affected, "tls_locally_signed_cert.cert") {
		t.Errorf("notes: %v\naffected: %v", ch.Notes, ch.Affected)
	}
	// Both endpoints now read P-384.
	for _, e := range detect(t, dir) {
		if e.Attrs["tool"] == toolTerraform && e.Attrs["key"] != "P-384" {
			t.Errorf("%s reads %s", e.Name, e.Attrs["key"])
		}
	}
}

// Vault PKI: key_type and key_bits are unset on the root, so both are added.
func TestFixVaultRootAddsAttributes(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.LearnVaultPKI)
	eps := detect(t, dir)
	ch, err := fixIn(t, dir, pick(t, eps, "terraform/main.tf", "vault_pki_secret_backend_root_cert.root_2023"), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"terraform/main.tf"}, nil, []string{`  key_type = "ec"`, "  key_bits = 384"})
	if !has(ch.Notes, "Blast radius") || !has(ch.Affected, "Role `role`") {
		t.Errorf("%v %v", ch.Notes, ch.Affected)
	}
	// A role already on RSA-4096 is a stopgap: nothing to do.
	_, err = fixIn(t, dir, pick(t, eps, "terraform/main.tf", "vault_pki_secret_backend_role.role"), policy.Default())
	if _, ok := err.(*stack.NoChange); !ok {
		t.Fatalf("stopgap role: %v", err)
	}
}

// cfssl: the two values of the key request, in place.
func TestFixCFSSL(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.EtcdOperator)
	ch, err := fixIn(t, dir, pick(t, detect(t, dir), "example/tls/certs/ca-csr.json", ""), policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	wantDiff(t, dir, []string{"example/tls/certs/ca-csr.json"}, []string{`        "algo": "rsa",`, `        "size": 2048`}, []string{`        "algo": "ecdsa",`, `        "size": 384`})
	if len(ch.Affected) != 3 || !has(ch.Notes, "Blast radius") {
		t.Errorf("%v %v", ch.Affected, ch.Notes)
	}
}

// Target mode: every tool that cannot be both edited and run for ML-DSA is
// a blocker that names the component. Nothing is edited.
func TestTargetModeBlocksUnsupportedTools(t *testing.T) {
	target := mustPolicy(t, "authentication:\n  mode: target\n")
	for _, c := range []struct {
		pin        realrepo.Pin
		file, name string
		want       string
	}{
		{realrepo.MinioOperator, "examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml", "", "feature gate MLDSAPrivateKeys"},
		{realrepo.EtcdOperator, "example/tls/certs/ca-csr.json", "", "cannot run cfssl"},
		{realrepo.TerraformAWSVault, "modules/private-tls-cert/main.tf", "tls_private_key.ca", "Terraform tls provider"},
		{realrepo.LearnVaultPKI, "terraform/main.tf", "vault_pki_secret_backend_role.role", "Vault's PKI secrets engine"},
	} {
		dir := realrepo.Checkout(t, c.pin)
		_, err := fixIn(t, dir, pick(t, detect(t, dir), c.file, c.name), target)
		var bl *stack.Blocked
		if !asBlocked(err, &bl) || !strings.Contains(bl.Reason, c.want) || !strings.Contains(bl.Reason, "ML-DSA-65") {
			t.Errorf("%s: %v", c.pin.Repo, err)
		}
		if p, m, _ := gitDiff(t, dir); len(p)+len(m) != 0 {
			t.Errorf("%s: a blocked fix edited files", c.pin.Repo)
		}
	}
}

// Under the broader baseline P-384 is itself urgent: moving there would not
// satisfy the policy, so the recipe says so instead of editing.
func TestBroadBaselineBlocksStopgap(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.EtcdOperator)
	_, err := fixIn(t, dir, pick(t, detect(t, dir), "example/tls/certs/ca-csr.json", ""), mustPolicy(t, "baseline: assume-all-classical\n"))
	var bl *stack.Blocked
	if !asBlocked(err, &bl) || !strings.Contains(bl.Reason, "itself urgent") {
		t.Fatalf("%v", err)
	}
}
