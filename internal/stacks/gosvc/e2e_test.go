package gosvc_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	_ "github.com/pledge-dev/pledge/internal/stacks/gosvc"
)

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func endpoint(t *testing.T, dir, file string, pick func(finding.Endpoint) bool) finding.Endpoint {
	t.Helper()
	st, _ := stack.Get("go")
	eps, err := st.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.File == file && (pick == nil || pick(e)) {
			return e
		}
	}
	t.Fatalf("no go endpoint in %s (have %d)", file, len(eps))
	return finding.Endpoint{}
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

func run(t *testing.T, dir string, ep finding.Endpoint) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func observed(t *testing.T, out *fix.Outcome, id string) (before, after string) {
	t.Helper()
	x, ok := out.After.Test(id)
	if !ok {
		t.Fatalf("no test %s", id)
	}
	return x.Before, x.Observed
}

// The real binary of a real repository: go-httpproxy's demo program is
// compiled without network and started; it serves its own embedded
// certificate and pins P-521, P-384 and P-256.
func TestFixGoHTTPProxyRealBinary(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.GoHTTPProxy)
	ep := endpoint(t, dir, "examples/go-httpproxy-demo/main.go", nil)
	out := run(t, dir, ep)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if len(out.RigNotes) == 0 || !strings.HasPrefix(out.RigNotes[0], "full: compiled the repository's own package examples/go-httpproxy-demo") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
	if out.Before.Pass || !out.After.Pass || !out.Finding.Confirmed || out.Finding.Code != finding.PinnedClassical {
		t.Errorf("before=%v after=%v finding=%+v", out.Before.Pass, out.After.Pass, out.Finding)
	}
	if b, a := observed(t, out, "T1"); b != "retry:P-256" || a != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", b, a)
	}
	if b, a := observed(t, out, "T5"); b != "connected" || a != "refused" {
		t.Errorf("T5 before=%q after=%q", b, a)
	}
	for _, want := range []string{
		"-\t\t\tCurvePreferences:         []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},",
		"+\t\t\tCurvePreferences:         []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},"} {
		if !strings.Contains(out.Diff, want) {
			t.Errorf("diff lacks %q\n%s", want, out.Diff)
		}
	}
	// On go1.24.13 the module's "go 1.18" line (implied tlsmlkem=0) keeps the
	// hybrid off even with the list set: the first attempt fails T1 and the
	// second also raises the go line.
	if len(out.Attempts) != 2 || len(out.Attempts[0].Failed) == 0 || !strings.Contains(out.Diff, "+go 1.24.0") {
		t.Errorf("attempts %+v\n%s", out.Attempts, out.Diff)
	}
	if len(out.ChangedFiles) != 2 || out.Recipe != "go-kx@1.0.0" || !strings.HasPrefix(out.Live.LibraryVersion, "1.24") {
		t.Errorf("changed=%v recipe=%s live=%q", out.ChangedFiles, out.Recipe, out.Live.LibraryVersion)
	}
	if len(out.Affected) == 0 {
		t.Error("P-256-only clients connected before and are refused now; the outcome must say so")
	}
}

// go-fed/testsuite cannot be compiled as it stands (no go.mod, external
// imports), so its tls.Config is extracted into a generated server.
func TestFixGoFedTestsuiteExtract(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.GoFedTestsuite)
	ep := endpoint(t, dir, "main.go", nil)
	out := run(t, dir, ep)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: ") || !strings.Contains(out.RigNotes[0], "The service itself was not started") || !strings.Contains(out.RigNotes[0], "no go.mod") {
		t.Errorf("rig notes: %v", out.RigNotes)
	}
	if b, a := observed(t, out, "T1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", b, a)
	}
	if b, a := observed(t, out, "T3"); b != "refused" || a != "connected" {
		t.Errorf("T3 before=%q after=%q", b, a)
	}
	if !strings.Contains(out.Diff, "+\t\tCurvePreferences:         []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},") {
		t.Errorf("diff:\n%s", out.Diff)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "main.go"))
	if !strings.Contains(string(data), "[]tls.CurveID{tls.CurveP256, tls.X25519}") {
		t.Error("original working copy was modified")
	}
}

const flagServer = `package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/http"
)

func main() {
	cert := flag.String("tls-cert", "", "certificate")
	key := flag.String("tls-key", "", "key")
	flag.Parse()
	srv := &http.Server{
		Addr: ":9443",
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }),
	}
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}
`

// The repository's own Dockerfile, with customer hints for the certificate
// flags. MaxVersion TLS 1.2 switches TLS 1.3 off.
func TestFixOwnDockerfileTLS12Cap(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"go.mod":     "module example.test/svc\n\ngo 1.24\n",
		"main.go":    flagServer,
		"Dockerfile": "FROM golang:1.24\nWORKDIR /src\nCOPY . .\nRUN GOFLAGS=-mod=mod GOPROXY=off go build -o /svc .\nENTRYPOINT [\"/svc\"]\n",
	})
	ep := endpoint(t, dir, "main.go", nil)
	ep.Attrs["cert_flag"], ep.Attrs["key_flag"] = "tls-cert", "tls-key"
	out := run(t, dir, ep)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if !strings.HasPrefix(out.RigNotes[0], "build: ") || out.Finding.Code != finding.TLS12Only {
		t.Errorf("rig %v code %s", out.RigNotes, out.Finding.Code)
	}
	if b, a := observed(t, out, "T1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", b, a)
	}
	if !strings.Contains(out.Diff, "-\t\t\tMaxVersion: tls.VersionTLS12,") || !strings.Contains(out.Diff, "+\t\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},") {
		t.Errorf("diff:\n%s", out.Diff)
	}
}

// tlsmlkem=0 in go.mod of a service that listens: the flag is removed, the
// server's list is set, and the harness proves the result.
func TestFixGodebugDirective(t *testing.T) {
	needDocker(t)
	src := strings.Replace(flagServer, "\t\t\tMaxVersion: tls.VersionTLS12,\n", "", 1)
	dir := writeTree(t, map[string]string{"go.mod": "module example.test/svc\n\ngo 1.24\n\ngodebug tlsmlkem=0\n", "main.go": src})
	ep := endpoint(t, dir, "go.mod", nil)
	out := run(t, dir, ep)
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.PQDisabled || !strings.Contains(out.RigNotes[0], "extract: ") {
		t.Errorf("code %s rig %v", out.Finding.Code, out.RigNotes)
	}
	if b, a := observed(t, out, "T1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("T1 before=%q after=%q", b, a)
	}
	if !strings.Contains(out.Diff, "-godebug tlsmlkem=0") || len(out.ChangedFiles) != 2 {
		t.Errorf("changed %v\n%s", out.ChangedFiles, out.Diff)
	}
	found := false
	for _, n := range out.Notes {
		found = found || strings.Contains(n, "on purpose")
	}
	if !found {
		t.Errorf("notes must ask why the flag was added: %v", out.Notes)
	}
}

// A listener on crypto/tls defaults negotiates the hybrid but accepts X25519
// and P-256 clients. Nothing mechanical fixes that, so it is blocked with the
// baseline that shows it, never reported fixed.
func TestDefaultListenerIsBlockedNotFixed(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"go.mod": "module example.test/svc\n\ngo 1.24\n",
		"main.go": "package main\n\nimport \"net/http\"\n\nfunc main() {\n\thttp.ListenAndServeTLS(\":8443\", \"/etc/tls/tls.crt\", \"/etc/tls/tls.key\", nil)\n}\n"})
	ep := endpoint(t, dir, "main.go", nil)
	out := run(t, dir, ep)
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "no tls.Config") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || out.Before.Negotiated != "X25519MLKEM768" || out.Finding.Code != finding.ProfileMismatch {
		t.Fatalf("baseline %+v code %s", out.Before, out.Finding.Code)
	}
	if !strings.HasPrefix(out.RigNotes[0], "full: ") {
		t.Errorf("rig: %v", out.RigNotes)
	}
}

// An outbound client pin cannot be judged by the server harness: unverified.
func TestOutboundPinIsUnverified(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.DexK8sAuthenticator)
	ep := endpoint(t, dir, "main.go", func(e finding.Endpoint) bool { return e.Direction == finding.Outbound })
	out := run(t, dir, ep)
	if out.Status != fix.Unverified || out.Diff != "" || !strings.Contains(out.Blocker, "outbound client") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
}
