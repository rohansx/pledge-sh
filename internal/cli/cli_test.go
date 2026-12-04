package cli

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/testutil"
)

func run(t *testing.T, fn func([]string, *bytes.Buffer, *bytes.Buffer) int, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := fn(args, &out, &errb)
	return code, out.String(), errb.String()
}

func pledge(args []string, o, e *bytes.Buffer) int  { return Pledge(args, o, e) }
func kxproof(args []string, o, e *bytes.Buffer) int { return KXProof(args, o, e) }

func TestScanRealRepo(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.H5BPNginx)
	code, out, _ := run(t, pledge, "scan", "-stacks", "nginx", dir)
	if code != Findings || !strings.Contains(out, "KX-TLS12-ONLY") || !strings.Contains(out, "h5bp/tls/policy_strict.conf:47") {
		t.Fatalf("code %d\n%s", code, out)
	}
	code, out, _ = run(t, pledge, "scan", "-json", "-stacks", "nginx", dir)
	var res struct{ Findings []struct{ Code string } }
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Findings) != 2 || code != Findings {
		t.Fatalf("%v %s", err, out)
	}
}

func TestExportAndImport(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.H5BPNginx)
	code, out, errs := run(t, pledge, "export", "-format", "cyclonedx", dir)
	if code != OK || !strings.Contains(out, `"specVersion": "1.6"`) {
		t.Fatalf("%d %s %s", code, out, errs)
	}
	f := filepath.Join(t.TempDir(), "bom.json")
	os.WriteFile(f, []byte(out), 0o644)
	code, out, _ = run(t, pledge, "import", f)
	if code != Findings || !strings.Contains(out, "h5bp/tls/policy_strict.conf:47") {
		t.Fatalf("%d %s", code, out)
	}
	if code, out, _ = run(t, pledge, "export", "-format", "sarif", dir); code != OK || !strings.Contains(out, `"2.1.0"`) {
		t.Fatal(out)
	}
	if code, _, _ = run(t, pledge, "export", "-format", "pdf", dir); code != Usage {
		t.Fatal("unknown format accepted")
	}
}

func TestKeygenAndRecordVerify(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	if code, _, e := run(t, pledge, "keygen", "-key", key, "-id", "test-1"); code != OK {
		t.Fatal(e)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Fatalf("seed mode %v", st.Mode())
	}
	s, _ := record.LoadOrCreateSigner(key, "test-1")
	rec := &record.Record{PledgeVersion: "1", ID: "plg_X", Status: "fixed", Tests: []record.Test{{ID: "T1", Pass: true}}}
	rec.Endpoint.Stack, rec.Endpoint.File = "nginx", "a.conf"
	if err := rec.Sign(s); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(rec)
	rf := filepath.Join(dir, "r.json")
	os.WriteFile(rf, data, 0o644)
	if code, out, _ := run(t, pledge, "record", "verify", "-pub", key+".pub", rf); code != OK || !strings.Contains(out, "valid: plg_X") {
		t.Fatalf("%d %s", code, out)
	}
	os.WriteFile(rf, bytes.Replace(data, []byte(`"fixed"`), []byte(`"ready"`), 1), 0o644)
	if code, out, _ := run(t, pledge, "record", "verify", "-pub", key+".pub", rf); code != Findings || !strings.Contains(out, "INVALID") {
		t.Fatalf("tampered record accepted: %d %s", code, out)
	}
}

func TestKXProof(t *testing.T) {
	// Go's default server offers the hybrid and keeps X25519: compatible passes.
	addr := testutil.HTTPSServer(t, nil, tls.VersionTLS12, tls.VersionTLS13)
	code, out, errs := run(t, kxproof, "-profile", "compatible", "-sni", "pledge.test", "-health", "/", addr)
	if !strings.Contains(out, "T1") || !strings.Contains(out, "X25519MLKEM768") {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	// A classical-only server fails every profile.
	addr = testutil.HTTPSServer(t, []tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS12, tls.VersionTLS13)
	code, out, _ = run(t, kxproof, "-json", "-sni", "pledge.test", addr)
	var rep struct{ Pass bool }
	if err := json.Unmarshal([]byte(out), &rep); err != nil || rep.Pass || code != Findings {
		t.Fatalf("%d %v\n%s", code, err, out)
	}
	if code, _, _ = run(t, kxproof); code != Usage {
		t.Fatal("no usage error")
	}
	if code, _, _ = run(t, kxproof, "-profile", "bogus", addr); code != Usage {
		t.Fatal("bogus profile accepted")
	}
}

// The whole product path on a real repository, from the command line.
func TestFixRealRepoEndToEnd(t *testing.T) {
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
	dir := realrepo.Checkout(t, realrepo.H5BPNginx)
	tmp := t.TempDir()
	key := filepath.Join(tmp, "k")
	run(t, pledge, "keygen", "-key", key)
	code, out, errs := run(t, pledge, "fix", "-apply", "-stacks", "nginx", "-endpoint", "h5bp/tls/policy_balanced.conf", "-out", tmp, "-key", key, dir)
	if code != OK || !strings.Contains(out, "fixed:") || !strings.Contains(out, "applied to") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	recs, _ := filepath.Glob(filepath.Join(tmp, "*.record.json"))
	if len(recs) != 1 {
		t.Fatalf("records: %v", recs)
	}
	if code, out, _ := run(t, pledge, "record", "verify", "-pub", key+".pub", recs[0]); code != OK {
		t.Fatal(out)
	}
	prs, _ := filepath.Glob(filepath.Join(tmp, "*.pr.md"))
	body, _ := os.ReadFile(prs[0])
	if !strings.Contains(string(body), "X25519MLKEM768") || !strings.Contains(string(body), "Rollback") {
		t.Fatal(string(body))
	}
	// After applying, the balanced policy scans clean.
	_, out, _ = run(t, pledge, "scan", "-stacks", "nginx", "-only", "h5bp/tls/policy_balanced.conf", dir)
	if !strings.Contains(out, "1 ready") {
		t.Fatalf("after apply:\n%s", out)
	}
}

func TestReports(t *testing.T) {
	// trellis commits classical known_hosts entries: rotation is not clean.
	dir := realrepo.Checkout(t, realrepo.RootsTrellis)
	code, out, errs := run(t, pledge, "report", "ssh", dir)
	if code != Findings || !strings.Contains(out, "known_hosts") {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	code, out, _ = run(t, pledge, "report", "ssh", "-json", dir)
	if !json.Valid([]byte(out)) {
		t.Fatal(out)
	}
	// apple-auth signs tokens with ES256.
	dir = realrepo.Checkout(t, realrepo.AppleAuthNode)
	code, out, errs = run(t, pledge, "report", "auth", dir)
	if code != OK || !strings.Contains(out, "src/token.js") || !strings.Contains(out, "ES256") || !strings.Contains(out, "ML-DSA-44") {
		t.Fatalf("%d\n%s\n%s", code, out, errs)
	}
	if code, _, _ = run(t, pledge, "report", "tls"); code != Usage {
		t.Fatal("unknown report accepted")
	}
}

// The SSH report lists user keys by holder, key generation sites and client
// configurations, each from a real repository.
func TestReportSSHUserKeysAndClients(t *testing.T) {
	// ZeusWPI keeps a team's authorized_keys in an Ansible variable.
	_, out, errs := run(t, pledge, "report", "ssh", realrepo.Checkout(t, realrepo.ZeusAnsibleConfig))
	if !strings.Contains(out, "## User keys by holder") || !strings.Contains(out, "| sk-ssh-ed25519@openssh.com SHA256:") || !strings.Contains(out, "| 1 |") {
		t.Fatalf("holders:\n%s\n%s", out, errs)
	}
	// libfuse/sshfs generates a key in a job on ubuntu-24.04 (OpenSSH 9.6p1).
	_, out, errs = run(t, pledge, "report", "ssh", realrepo.Checkout(t, realrepo.LibfuseSSHFS))
	if !strings.Contains(out, "## Key generation sites") || !strings.Contains(out, ".github/workflows/build-ubuntu.yml:61") ||
		!strings.Contains(out, "no: ssh-keygen 9.6p1 has no mldsa44-ed25519") {
		t.Fatalf("keygen sites:\n%s\n%s", out, errs)
	}
	// Earnestly/home pins classical key exchange for Host *.
	_, out, errs = run(t, pledge, "report", "ssh", "-json", realrepo.Checkout(t, realrepo.EarnestlyHome))
	var rep struct {
		Clients []struct {
			Source  string   `json:"source"`
			Pins    []string `json:"pins"`
			Accepts bool     `json:"accepts_hybrids"`
		} `json:"client_configurations"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || len(rep.Clients) != 1 || rep.Clients[0].Source != ".ssh/config:44" || rep.Clients[0].Accepts {
		t.Fatalf("clients: %v %+v\n%s", err, rep, errs)
	}
}
