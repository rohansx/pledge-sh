package pki_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	_ "github.com/pledge-dev/pledge/internal/stacks/pki"
)

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
	for _, img := range []string{sandbox.OpenSSL35Image, sandbox.OpenSSL30Image} {
		if _, err := (&sandbox.Docker{}).ImageID(context.Background(), img); err != nil {
			t.Skipf("needs image %s (build it from clients/)", img)
		}
	}
}

func endpoint(t *testing.T, dir, file, name string) finding.Endpoint {
	t.Helper()
	st, _ := stack.Get("pki")
	eps, err := st.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.File == file && (name == "" || e.Name == name) {
			return e
		}
	}
	t.Fatalf("no pki endpoint %s %q (have %d)", file, name, len(eps))
	return finding.Endpoint{}
}

func run(t *testing.T, dir string, ep finding.Endpoint, pol *policy.Policy) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func test(t *testing.T, r *harness.Report, id string) harness.Test {
	t.Helper()
	x, ok := r.Test(id)
	if !ok {
		t.Fatalf("report has no %s", id)
	}
	return x
}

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

func mustPolicy(t *testing.T, y string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte("version: 1\n" + y))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The whole loop on a real repository: minio/operator's tenant CA is on
// ECDSA P-256. Pledge confirms that by generating with the configured
// parameters, moves the configuration to P-384, generates again, and proves
// that old clients still connect and the key exchange did not move.
func TestFixMinioCAEndToEnd(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.MinioOperator)
	file := "examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml"
	out := run(t, dir, endpoint(t, dir, file, ""), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Before.Pass || !out.After.Pass {
		t.Fatalf("before.pass=%v after.pass=%v failed=%v", out.Before.Pass, out.After.Pass, out.After.Failed())
	}
	if got := out.Before.Failed(); len(got) != 1 || got[0] != "A0" {
		t.Errorf("only the policy test fails on the unchanged configuration: %v", got)
	}
	if out.Finding.Code != finding.CAKeyClassical || !out.Finding.Confirmed || out.Recipe != "pki-stopgap@1.0.0" {
		t.Errorf("finding %s confirmed=%v recipe=%s", out.Finding.Code, out.Finding.Confirmed, out.Recipe)
	}
	a0, a1, a3, a4 := test(t, out.After, "A0"), test(t, out.After, "A1"), test(t, out.After, "A3"), test(t, out.After, "A4")
	if a0.Before != "P-256 (urgent)" || a0.Observed != "P-384 (stopgap)" {
		t.Errorf("A0 %q -> %q", a0.Before, a0.Observed)
	}
	if a1.Before != "CA P-256, leaf P-256" || a1.Observed != "CA P-384, leaf P-384" || !strings.Contains(a1.Detail, "cert-manager itself was not run") {
		t.Errorf("A1 %+v", a1)
	}
	if len(a3.Cases) != 3 {
		t.Fatalf("A3 cases: %+v", a3.Cases)
	}
	for _, c := range a3.Cases {
		if c.Observed != "connected" {
			t.Errorf("A3 %s: %s", c.Client, c.Observed)
		}
	}
	if !strings.Contains(a3.Observed, "OpenSSL 3.0 s_client connected") {
		t.Errorf("the stopgap must not lock out OpenSSL 3.0: %s", a3.Observed)
	}
	if a4.Before != a4.Observed || !strings.Contains(a4.Observed, "X25519MLKEM768") || out.After.Negotiated != "X25519MLKEM768" {
		t.Errorf("A4 %q -> %q", a4.Before, a4.Observed)
	}
	if !test(t, out.After, "A2").Pass {
		t.Error("A2")
	}
	if _, ok := out.After.Test("A5"); ok {
		t.Error("A5 belongs to ML-DSA only")
	}
	for _, want := range []string{"-    size: 256", "+    size: 384", "+    rotationPolicy: Always"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != file || len(out.Affected) != 2 {
		t.Errorf("changed %v affected %v", out.ChangedFiles, out.Affected)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "parameters: The customer's certificate authority, cluster and issuing tool (cert-manager) were not started. Only the configured key parameters were exercised") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
	if !strings.HasPrefix(out.Live.LibraryVersion, "3.5") || out.ImageID == "" {
		t.Errorf("live %+v image %q", out.Live, out.ImageID)
	}
	data, _ := os.ReadFile(filepath.Join(dir, file))
	if !strings.Contains(string(data), "size: 256") {
		t.Error("the original working copy was modified")
	}
	if strings.Contains(out.After.Transcripts+out.Before.Transcripts, "PRIVATE KEY") {
		t.Error("a private key reached the transcript")
	}
}

// A leaf with privateKey unset, issued by a CA that stays on P-256: the
// throwaway CA is generated as P-256 and the leaf as P-384.
func TestFixMinioLeafEndToEnd(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.MinioOperator)
	out := run(t, dir, endpoint(t, dir, "examples/kustomization/tenant-certmanager/tenant-certmanager-myminio-certificate.yaml", ""), policy.Default())
	if out.Status != fix.Fixed || out.Finding.Code != finding.CertKeyClassical {
		t.Fatalf("status %s %s: %s", out.Status, out.Finding.Code, out.Blocker)
	}
	if a1 := test(t, out.After, "A1"); a1.Before != "CA P-256, leaf RSA-2048" || a1.Observed != "CA P-256, leaf P-384" {
		t.Errorf("A1 %+v", a1)
	}
	if !strings.Contains(out.Diff, "+  privateKey:\n+    rotationPolicy: Always\n+    algorithm: ECDSA\n+    size: 384\n") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

// A Helm chart: the fix lands in values.yaml and is proven the same way.
func TestFixIstioCSRHelmEndToEnd(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.IstioCSR)
	out := run(t, dir, endpoint(t, dir, "deploy/charts/istio-csr/templates/certificate.yaml", ""), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "deploy/charts/istio-csr/values.yaml" {
		t.Fatalf("changed %v", out.ChangedFiles)
	}
	if !strings.Contains(out.Diff, `+    istiodPrivateKeyAlgorithm: "ECDSA"`) || !strings.Contains(out.Diff, "+    istiodPrivateKeySize: 384") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	if a1 := test(t, out.After, "A1"); a1.Before != "CA RSA-2048, leaf RSA-2048" || a1.Observed != "CA P-384, leaf P-384" {
		t.Errorf("A1 %+v", a1)
	}
}

// Terraform variables, a CA key.
func TestFixTerraformCAEndToEnd(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.TerraformAWSVault)
	out := run(t, dir, endpoint(t, dir, "modules/private-tls-cert/main.tf", "tls_private_key.ca"), policy.Default())
	if out.Status != fix.Fixed || len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "modules/private-tls-cert/variables.tf" {
		t.Fatalf("status %s: %s %v", out.Status, out.Blocker, out.ChangedFiles)
	}
	if a0 := test(t, out.After, "A0"); a0.Before != "RSA-2048 (urgent)" || a0.Observed != "P-384 (stopgap)" {
		t.Errorf("A0 %+v", a0)
	}
}

// A committed certificate cannot be changed by an edit, and nothing is run.
func TestCommittedCertificateIsBlocked(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.TerraformAWSVault)
	out := run(t, dir, endpoint(t, dir, "examples/vault-consul-ami/tls/ca.crt.pem", ""), policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || out.Before != nil || !strings.Contains(out.Blocker, "issued again with a new key by its CA") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
	if out.Finding.Code != finding.CAKeyClassical || out.Finding.Status != finding.StatusBlocked {
		t.Errorf("%s %s", out.Finding.Code, out.Finding.Status)
	}
}

// Already on a stopgap: confirmed by the suite, recorded, no change.
func TestStopgapIsRecordedNotChanged(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.LearnVaultPKI)
	out := run(t, dir, endpoint(t, dir, "terraform/main.tf", "vault_pki_secret_backend_role.role"), policy.Default())
	if out.Status != fix.Ready || out.Diff != "" || out.Finding.Code != finding.AuthStopgap || !out.Finding.Confirmed || out.Finding.Status != finding.StatusRecorded {
		t.Fatalf("%s %s %s %q", out.Status, out.Finding.Code, out.Finding.Status, out.Diff)
	}
	if !out.Before.Pass || test(t, out.Before, "A0").Observed != "RSA-4096 (stopgap)" {
		t.Errorf("%+v", out.Before.Tests)
	}
}

const mlMakefile = "ca:\n\topenssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -subj \"/CN=dev ca\"\n"

// authentication.mode: target with a tool that can be run: the command
// moves to ML-DSA-65, and the report says plainly that OpenSSL 3.0 is
// locked out instead of hiding it.
func TestTargetModeOpenSSLRecordsLockedOutClients(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"Makefile": mlMakefile})
	out := run(t, dir, endpoint(t, dir, "Makefile", ""), mustPolicy(t, "authentication:\n  mode: target\n"))
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s %+v", out.Status, out.Blocker, out.Attempts)
	}
	if !strings.Contains(out.Diff, "+\topenssl req -x509 -newkey ML-DSA-65 -nodes") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	a1, a3, a5 := test(t, out.After, "A1"), test(t, out.After, "A3"), test(t, out.After, "A5")
	if a1.Observed != "CA ML-DSA-65, leaf ML-DSA-65" || a1.Detail != "" {
		t.Errorf("A1 %+v", a1)
	}
	if len(a3.Cases) != 2 || !a3.Pass {
		t.Errorf("A3 covers the modern clients: %+v", a3)
	}
	if !a5.Pass || !strings.Contains(a5.Observed, "OpenSSL 3.0 s_client refused") || !strings.Contains(a5.Observed, "OpenSSL 3.5 s_client connected") {
		t.Errorf("A5 %+v", a5)
	}
	if _, ok := out.Before.Test("A5"); ok {
		t.Error("the RSA baseline has no A5")
	}
	if a4 := test(t, out.After, "A4"); !a4.Pass || len(a4.Cases) != 2 {
		t.Errorf("A4 compares the clients that still connect: %+v", a4)
	}
}

// authentication.mode: target with cert-manager: the finding is confirmed,
// then blocked with the component that lacks ML-DSA. No change.
func TestTargetModeCertManagerIsBlocked(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.MinioOperator)
	out := run(t, dir, endpoint(t, dir, "examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml", ""), mustPolicy(t, "authentication:\n  mode: target\n"))
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "MLDSAPrivateKeys") || out.Before == nil || out.Before.Pass {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}

// A key type that cannot be read cannot be exercised: unverified, no change.
func TestUnreadableKeyTypeIsUnverified(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"main.tf": "variable \"algo\" {}\nresource \"tls_private_key\" \"k\" {\n  algorithm = var.algo\n}\nresource \"tls_cert_request\" \"r\" {\n  private_key_pem = tls_private_key.k.private_key_pem\n}\n"})
	out := run(t, dir, endpoint(t, dir, "main.tf", ""), policy.Default())
	if out.Status != fix.Unverified || out.Diff != "" || !strings.Contains(out.Blocker, "variable algo has no default") || out.Finding.Status != finding.StatusUnverified {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}
