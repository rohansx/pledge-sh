package pki

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/finding"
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

// row renders an endpoint as "file:line name tool kind key code status".
func row(e finding.Endpoint, pol *policy.Policy) string {
	f := finding.ClassifyAny(e, pol, policy.KX{})
	key := e.Attrs[authreport.AttrKey]
	if key == "" {
		key = "?"
	}
	return fmt.Sprintf("%s:%d %s | %s %s %s | %s %s", e.File, e.Line, e.Name, e.Attrs[authreport.AttrTool], e.Attrs[authreport.AttrKind], key, f.Code, f.Status)
}

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, e := range eps {
		if e.Layer != "auth" || e.Stack != "pki" || ids[e.ID] {
			t.Fatalf("bad or duplicate endpoint %+v", e)
		}
		ids[e.ID] = true
	}
	return eps
}

func rows(eps []finding.Endpoint, pol *policy.Policy, under string) []string {
	var out []string
	for _, e := range eps {
		if strings.HasPrefix(e.File, under) {
			out = append(out, row(e, pol))
		}
	}
	sort.Strings(out)
	return out
}

func same(t *testing.T, got, want []string) {
	t.Helper()
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("endpoints differ.\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func pick(t *testing.T, eps []finding.Endpoint, file, name string) finding.Endpoint {
	t.Helper()
	for _, e := range eps {
		if e.File == file && (name == "" || e.Name == name) {
			return e
		}
	}
	t.Fatalf("no endpoint %s %q among %d", file, name, len(eps))
	return finding.Endpoint{}
}

// minio/operator: two cert-manager CAs on ECDSA P-256 and leaf Certificates
// that leave privateKey unset. Exactly these endpoints, nothing else in a
// 19 MB repository.
func TestDetectMinioOperator(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.MinioOperator)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"examples/kustomization/operator-certmanager/sts-tls-certificate.yaml:1 minio-operator/sts-certmanager-cert | cert-manager leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"examples/kustomization/tenant-certmanager-kes/myminio-kes-certificate.yaml:1 tenant-certmanager/tenant-certmanager-2-cert | cert-manager leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml:1 tenant-certmanager/tenant-certmanager-ca-certificate | cert-manager ca P-256 | AUTH-CA-CLASSICAL fixable",
		"examples/kustomization/tenant-certmanager/tenant-certmanager-myminio-certificate.yaml:1 tenant-certmanager/tenant-certmanager-cert | cert-manager leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
	})
	leaf := pick(t, eps, "examples/kustomization/tenant-certmanager/tenant-certmanager-myminio-certificate.yaml", "")
	if leaf.Attrs["ca_key"] != "P-256" || leaf.Attrs["ca"] != "tenant-certmanager/tenant-certmanager-ca-certificate" || leaf.Attrs["key_default"] == "" {
		t.Errorf("leaf is issued by the P-256 CA through tenant-certmanager-issuer: %v", leaf.Attrs)
	}
	ca := pick(t, eps, "examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml", "")
	if ca.Attrs["issues"] != "2" {
		t.Errorf("the CA issues two Certificates in this repository: %v", ca.Attrs)
	}
	// The second CA lives in operator-ca-tls-secret.yaml. repo.Repo refuses
	// paths that look like secrets, so it is never read: a known miss that
	// errs on the side of not opening secrets.
	if !repo.IsSecretPath("examples/kustomization/operator-certmanager/operator-ca-tls-secret.yaml") {
		t.Error("expected the secret-named manifest to be refused by repo.Repo")
	}
}

// istio-csr: plain test manifests, and a Helm template whose key type comes
// from values.yaml through `default`.
func TestDetectIstioCSR(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.IstioCSR)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"deploy/charts/istio-csr/templates/certificate.yaml:9 {{ .Values.app.istio.namespace }}/istiod | cert-manager leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"make/config/cert-manager-bootstrap-resources.yaml:8 istio-ca | cert-manager ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"test/carotation/issuers/root-1.yaml:1 istio-system/istio-root-1 | cert-manager ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"test/carotation/issuers/root-1.yaml:29 istio-system/istio-int-1 | cert-manager ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"test/carotation/issuers/root-2.yaml:1 istio-system/istio-root-2 | cert-manager ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"test/carotation/issuers/root-2.yaml:30 istio-system/istio-int-2 | cert-manager ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"test/e2e-pure-runtime/manifests/issuer.yaml:1 istio-system/runtimeconfig-ca | cert-manager ca P-256 | AUTH-CA-CLASSICAL fixable",
		"test/e2e/runtimeconfig-manifests/issuers/issuer.yaml:1 istio-system/runtimeconfig-ca | cert-manager ca P-256 | AUTH-CA-CLASSICAL fixable",
		"test/ecc/issuers/root.yaml:1 istio-system/istio-root-1 | cert-manager ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
	})
	helm := pick(t, eps, "deploy/charts/istio-csr/templates/certificate.yaml", "")
	var via []string
	for _, s := range helm.Sources {
		via = append(via, fmt.Sprintf("%s:%d=%s", s.File, s.Line, s.Text))
	}
	if strings.Join(via, " ") != "deploy/charts/istio-csr/values.yaml:231=RSA deploy/charts/istio-csr/values.yaml:233=2048" {
		t.Errorf("the template's key type is traced to values.yaml: %v", via)
	}
	if helm.Templated {
		t.Error("the stack resolves its own templates; the engine's group resolver must not be asked")
	}
	int1 := pick(t, eps, "test/carotation/issuers/root-1.yaml", "istio-system/istio-int-1")
	if int1.Attrs["ca"] != "istio-system/istio-root-1" {
		t.Errorf("intermediate chains to the root: %v", int1.Attrs)
	}
}

// terraform-aws-vault: a CA key and a leaf key, both set through variables
// with defaults; two committed certificates; and a committed private key
// (vault.key.pem) that must never be opened.
func TestDetectTerraformAWSVault(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.TerraformAWSVault)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"examples/vault-consul-ami/tls/ca.crt.pem:1 HashiCorp Vault CA | x509 ca RSA-2048 | AUTH-CA-CLASSICAL blocked",
		"examples/vault-consul-ami/tls/vault.crt.pem:1 HashiCorp Vault Cert | x509 leaf RSA-2048 | AUTH-CERT-CLASSICAL blocked",
		"modules/private-tls-cert/main.tf:12 tls_private_key.ca | terraform-tls ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"modules/private-tls-cert/main.tf:41 tls_private_key.cert | terraform-tls leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
	})
	if _, err := os.Stat(filepath.Join(dir, "examples/vault-consul-ami/tls/vault.key.pem")); err != nil {
		t.Fatal("the pinned repository should contain a committed private key")
	}
	if !keyNameRE.MatchString("vault.key.pem") || keyNameRE.MatchString("vault.crt.pem") || keyNameRE.MatchString("keycloak.pem") {
		t.Fatal("key file names are skipped before reading; certificates are not")
	}
	cert := pick(t, eps, "examples/vault-consul-ami/tls/vault.crt.pem", "")
	for _, k := range []string{"subject", "cert_issuer", "signature_algorithm", "not_after", "sha256"} {
		if cert.Attrs[k] == "" {
			t.Errorf("inventory lacks %s: %v", k, cert.Attrs)
		}
	}
	if cert.Attrs["signature_algorithm"] != "SHA256-RSA" || !strings.Contains(cert.Attrs["cert_issuer"], "HashiCorp Vault CA") {
		t.Errorf("%v", cert.Attrs)
	}
	ca := pick(t, eps, "modules/private-tls-cert/main.tf", "tls_private_key.ca")
	if len(ca.Sources) != 3 || ca.Sources[0].File != "modules/private-tls-cert/variables.tf" || ca.Sources[0].Text != "RSA" || ca.Sources[2].Text != "2048" {
		t.Errorf("sources: %+v", ca.Sources)
	}
}

// A file that holds a private key is dropped unparsed even when its name
// does not say so.
func TestCertificateFilesWithKeysAreDropped(t *testing.T) {
	src, err := realrepo.Path(realrepo.TerraformAWSVault)
	if err != nil {
		t.Skip(err)
	}
	cert, _ := os.ReadFile(filepath.Join(src, "examples/vault-consul-ami/tls/vault.crt.pem"))
	if len(certificatesIn(cert)) != 1 {
		t.Fatal("fixture")
	}
	bundle := string(cert) + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
	dir := writeTree(t, map[string]string{"tls/bundle.pem": bundle, "tls/server.pem": string(cert), "tls/server-key.pem": string(cert), "notes.pem": "not a certificate\n"})
	same(t, rows(detect(t, dir), policy.Default(), ""), []string{
		"tls/server.pem:1 HashiCorp Vault Cert | x509 leaf RSA-2048 | AUTH-CERT-CLASSICAL blocked"})
}

// learn-vault-pki-engine: roots and intermediates that leave key_type unset
// (Vault's default, RSA 2048) and roles on RSA 4096, a stopgap.
func TestDetectLearnVaultPKI(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.LearnVaultPKI)
	same(t, rows(detect(t, dir), policy.Default(), ""), []string{
		"terraform/main.tf:17 vault_pki_secret_backend_root_cert.root_2023 | vault-pki ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"terraform/main.tf:46 vault_pki_secret_backend_role.role | vault-pki leaf RSA-4096 | AUTH-STOPGAP recorded",
		"terraform/main.tf:82 vault_pki_secret_backend_intermediate_cert_request.csr-request | vault-pki ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"terraform/main.tf:138 vault_pki_secret_backend_role.intermediate_role | vault-pki leaf RSA-4096 | AUTH-STOPGAP recorded",
		"terraform/main.tf:197 vault_pki_secret_backend_root_cert.root_2024 | vault-pki ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"terraform/main.tf:216 vault_pki_secret_backend_role.role_2024 | vault-pki leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"terraform/main.tf:232 vault_pki_secret_backend_intermediate_cert_request.new_csr | vault-pki ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
	})
}

// etcd-operator: cfssl CSR files on RSA 2048 and the certificates made from
// them. The private keys next to them (*.key) are never listed.
func TestDetectEtcdOperator(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.EtcdOperator)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), ""), []string{
		"example/tls/certs/ca-csr.json:4 My own CA | cfssl ca RSA-2048 | AUTH-CA-CLASSICAL fixable",
		"example/tls/certs/etcd-client-ca.crt:1 My own CA | x509 ca RSA-2048 | AUTH-CA-CLASSICAL blocked",
		"example/tls/certs/etcd-client.crt:1 etcd client | x509 leaf RSA-2048 | AUTH-CERT-CLASSICAL blocked",
		"example/tls/certs/etcd-client.json:5 etcd client | cfssl leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"example/tls/certs/peer-ca.crt:1 My own CA | x509 ca RSA-2048 | AUTH-CA-CLASSICAL blocked",
		"example/tls/certs/peer.crt:1 etcd peer | x509 leaf RSA-2048 | AUTH-CERT-CLASSICAL blocked",
		"example/tls/certs/peer.json:8 etcd peer | cfssl leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
		"example/tls/certs/server-ca.crt:1 My own CA | x509 ca RSA-2048 | AUTH-CA-CLASSICAL blocked",
		"example/tls/certs/server.crt:1 etcd server | x509 leaf RSA-2048 | AUTH-CERT-CLASSICAL blocked",
		"example/tls/certs/server.json:9 etcd server | cfssl leaf RSA-2048 | AUTH-CERT-CLASSICAL fixable",
	})
	// Under the broader baseline nothing changes for RSA-2048, and a P-384
	// stopgap would itself be urgent.
	f := finding.ClassifyAny(pick(t, eps, "example/tls/certs/ca-csr.json", ""), policy.Default(), policy.KX{})
	if !strings.Contains(f.Message, "RSA-2048") || !strings.Contains(f.Fix, "P-384") {
		t.Errorf("%+v", f)
	}
}

// smallstep/certificates: step-ca provisioner keys (public JWKs on P-256)
// and the example CA certificates. The key files next to them have no
// extension Pledge reads.
func TestDetectStepCA(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.StepCertificates)
	eps := detect(t, dir)
	same(t, rows(eps, policy.Default(), "examples/pki/"), []string{
		"examples/pki/config/ca.json:20 provisioner mariano@smallstep.com | step-ca leaf P-256 | AUTH-CERT-CLASSICAL blocked",
		"examples/pki/config/ca.json:34 provisioner mike@smallstep.com | step-ca leaf P-256 | AUTH-CERT-CLASSICAL blocked",
		"examples/pki/config/ca.json:52 provisioner decade | step-ca leaf P-256 | AUTH-CERT-CLASSICAL blocked",
		"examples/pki/config/ca.json:70 provisioner 90days | step-ca leaf P-256 | AUTH-CERT-CLASSICAL blocked",
		"examples/pki/secrets/intermediate_ca.crt:1 Smallstep Intermediate CA | x509 ca P-256 | AUTH-CA-CLASSICAL blocked",
		"examples/pki/secrets/root_ca.crt:1 Smallstep Root CA | x509 ca P-256 | AUTH-CA-CLASSICAL blocked",
	})
	for _, e := range eps {
		if strings.HasSuffix(e.File, "_key") || strings.Contains(e.File, "ca_key") {
			t.Fatalf("a key file was read: %s", e.File)
		}
		// Every endpoint in this repository is inventory: nothing is fixable.
		if f := finding.ClassifyAny(e, policy.Default(), policy.KX{}); f.Status == finding.StatusFixable {
			t.Errorf("%s is inventory and cannot be fixable", row(e, policy.Default()))
		}
	}
	// Blocked endpoints say why, and the recipe refuses them.
	prov := pick(t, eps, "examples/pki/config/ca.json", "provisioner decade")
	_, err := Stack{}.Fix(repo.Open(dir), prov, policy.KX{}, stack.FixContext{Policy: policy.Default()})
	var bl *stack.Blocked
	if !asBlocked(err, &bl) || !strings.Contains(bl.Reason, "step ca provisioner") {
		t.Fatalf("err = %v", err)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), prov); err == nil {
		t.Fatal("inventory has no rig")
	}
}

func asBlocked(err error, target **stack.Blocked) bool {
	b, ok := err.(*stack.Blocked)
	if ok {
		*target = b
	}
	return ok
}

// gitDiff returns the added and removed lines since the checkout.
func gitDiff(t *testing.T, dir string) (plus, minus []string, files []string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		for _, c := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x"}} {
			cmd := exec.Command("git", c...)
			cmd.Dir = dir
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %s", c, out)
			}
		}
		t.Fatal("gitDiff: call snapshot before editing")
	}
	cmd := exec.Command("git", "diff", "--no-color", "-U0")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(l, "+++ b/"):
			files = append(files, strings.TrimPrefix(l, "+++ b/"))
		case strings.HasPrefix(l, "+++") || strings.HasPrefix(l, "---"):
		case strings.HasPrefix(l, "+"):
			plus = append(plus, l[1:])
		case strings.HasPrefix(l, "-"):
			minus = append(minus, l[1:])
		}
	}
	return plus, minus, files
}

func snapshot(t *testing.T, dir string) {
	t.Helper()
	for _, c := range [][]string{{"init", "-q"}, {"add", "-A"}, {"-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x"}} {
		cmd := exec.Command("git", c...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s", c, out)
		}
	}
}

func fixIn(t *testing.T, dir string, ep finding.Endpoint, pol *policy.Policy) (*stack.Change, error) {
	t.Helper()
	return Stack{}.Fix(repo.Open(dir), ep, policy.KX{}, stack.FixContext{Attempt: 1, Policy: pol})
}

func wantDiff(t *testing.T, dir string, files, minus, plus []string) {
	t.Helper()
	p, m, f := gitDiff(t, dir)
	if strings.Join(f, "|") != strings.Join(files, "|") || strings.Join(m, "\n") != strings.Join(minus, "\n") || strings.Join(p, "\n") != strings.Join(plus, "\n") {
		t.Fatalf("diff differs.\nfiles: %v\n-%s\n+%s", f, strings.Join(m, "\n-"), strings.Join(p, "\n+"))
	}
}
