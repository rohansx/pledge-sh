package gosvc_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/gosvc"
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

const clientSrc = `package main

import (
	"crypto/tls"
	"net/http"
)

func main() {
	tr := &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}}
	(&http.Client{Transport: tr}).Get("https://upstream.example/")
}
`

func clientTests(t *testing.T, out *fix.Outcome, want map[string][2]string) {
	t.Helper()
	for id, w := range want {
		b, _ := out.Before.Test(id)
		a, _ := out.After.Test(id)
		if b.Observed != w[0] || a.Observed != w[1] {
			t.Errorf("%s before %q after %q, want %v", id, b.Observed, a.Observed, w)
		}
	}
}

// An outbound tls.Config is proved with the client suite: a generated client
// with the same CurvePreferences is compiled, the ClientHello it sends
// confirms the pin, and after the edit the same suite passes.
func TestFixOutboundSeeded(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"go.mod": "module example.test/cli\n\ngo 1.24\n", "main.go": clientSrc})
	ep := endpoint(t, dir, "main.go", func(e finding.Endpoint) bool { return e.Direction == finding.Outbound })
	out := run(t, dir, ep)
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("%s %q %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s confirmed=%v", out.Finding.Code, out.Finding.Confirmed)
	}
	clientTests(t, out, map[string][2]string{
		"C1": {"X25519", "X25519MLKEM768"},
		"C2": {"key share X25519, no retry", "key share X25519MLKEM768, no retry"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "connected"},
		"C5": {"X25519, P-256", "X25519MLKEM768, P-384"},
		"C6": {"connected", "connected"},
		// crypto/tls does not tie a certificate's curve to CurvePreferences.
		"C7": {"connected", "connected"},
	})
	if !strings.Contains(out.Diff, "+\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},") {
		t.Errorf("diff\n%s", out.Diff)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: compiled a generated Go TLS client with golang:1.24") || len(out.Affected) != 0 {
		t.Errorf("rig %v affected %v", out.RigNotes, out.Affected)
	}
	if out.Live.LibraryVersion == "" {
		t.Error("the Go version must be read from the test container")
	}
}

// Under strict the client keeps no classical group: classical-only and
// TLS 1.2 servers go out of reach, which the suite expects and the outcome lists.
func TestFixOutboundStrict(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"go.mod": "module example.test/cli\n\ngo 1.24\n", "main.go": clientSrc})
	ep := endpoint(t, dir, "main.go", func(e finding.Endpoint) bool { return e.Direction == finding.Outbound })
	pol, err := policy.Parse([]byte("version: 1\nkey_exchange:\n  profile: strict\n  tls12: disable\n"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf}).Fix(context.Background(), dir, ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != fix.Fixed || !out.After.Pass {
		t.Fatalf("%s %q %+v", out.Status, out.Blocker, out.Attempts)
	}
	clientTests(t, out, map[string][2]string{
		"C1": {"X25519", "X25519MLKEM768"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "refused"},
		"C5": {"X25519, P-256", "X25519MLKEM768"},
		"C6": {"connected", "refused"},
	})
	if len(out.Affected) != 2 || !strings.Contains(out.Affected[0], "classical groups") || !strings.Contains(out.Affected[1], "TLS 1.2") {
		t.Errorf("affected %v", out.Affected)
	}
}

// dex-k8s-authenticator pins X25519, P-256, P-384 and P-521 on the
// http.Transport it uses to reach its identity provider. Its Dockerfile
// builds with golang:1.16.4-alpine3.13, an image this environment cannot
// pull, so the test names golang:1.24 as the test image: the pin is
// confirmed and the fix proved on Go 1.24, not on the repository's own
// toolchain. The recipe still judges the toolchain by the Dockerfile and
// moves it, and the handshake shows that the go line must move too.
func TestFixOutboundDexK8sAuthenticator(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.DexK8sAuthenticator)
	ep := endpoint(t, dir, "main.go", func(e finding.Endpoint) bool { return e.Direction == finding.Outbound })
	ep.Attrs[gosvc.AttrTestImage] = "golang:1.24"
	out := run(t, dir, ep)
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("%s %q %+v", out.Status, out.Blocker, out.Attempts)
	}
	if !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the finding")
	}
	clientTests(t, out, map[string][2]string{
		"C1": {"X25519", "X25519MLKEM768"},
		"C3": {"refused", "connected"},
		"C5": {"X25519, P-256, P-384, P-521", "X25519MLKEM768, P-384"},
		"C6": {"connected", "connected"},
	})
	for _, w := range []string{"-FROM golang:1.16.4-alpine3.13", "+FROM golang:1.24-alpine",
		"+\t\tCurvePreferences:         []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},", "-go 1.16", "+go 1.24.0"} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
	if len(out.Attempts) != 2 || len(out.Attempts[0].Failed) == 0 {
		t.Errorf("attempts %+v: the first edit alone must fail while go.mod says go 1.16", out.Attempts)
	}
	if !strings.Contains(out.RigNotes[0], "golang:1.24") {
		t.Errorf("rig %v", out.RigNotes)
	}
}

// gonic's ListenBrainz client pins X25519, P-256 and P-384 on purpose (a
// comment says the peer could not take the larger ClientHello). The
// repository builds with golang:1.27-alpine3.24, which this environment
// cannot pull, so golang:1.27 is named as the test image: the same Go line
// on another base. The pin is confirmed by the generated client's
// ClientHello, the list is rewritten and the client suite passes; the
// outcome tells the reviewer that the real peer was never contacted.
func TestFixOutboundGonic(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.Gonic)
	ep := endpoint(t, dir, "listenbrainz/listenbrainz.go", nil)
	if ep.Direction != finding.Outbound || ep.Line != 42 || finding.Classify(ep, policy.Default().ForPath(ep.File, time.Now())).Code != finding.ClientPinned {
		t.Fatalf("%+v", ep)
	}
	ep.Attrs[gosvc.AttrTestImage] = "golang:1.27"
	out := run(t, dir, ep)
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("%s %q %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s", out.Finding.Code)
	}
	clientTests(t, out, map[string][2]string{
		"C1": {"X25519", "X25519MLKEM768"},
		"C2": {"key share X25519, no retry", "key share X25519MLKEM768, no retry"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "connected"},
		"C5": {"X25519, P-256, P-384", "X25519MLKEM768, P-384"},
		"C6": {"connected", "connected"},
		"C7": {"connected", "connected"},
	})
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "listenbrainz/listenbrainz.go" ||
		!strings.Contains(out.Diff, "+\t\t\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},") {
		t.Errorf("changed %v\n%s", out.ChangedFiles, out.Diff)
	}
	if len(out.Attempts) != 1 {
		t.Errorf("attempts %+v", out.Attempts)
	}
	noted := false
	for _, n := range out.Notes {
		noted = noted || strings.Contains(n, "really talks to were not contacted")
	}
	if !noted {
		t.Errorf("the reviewer must be told the real peer was not contacted: %v", out.Notes)
	}
}

// get.opentofu.org's release generator: a GitHub client with MinVersion
// TLS 1.3 and X25519, P-256, P-384. No Dockerfile and `go 1.21` in go.mod, so
// the generated client is compiled with the default golang:1.24. The first
// edit alone fails, because a go line below 1.24 keeps the hybrid switched
// off; the second moves the go line and passes.
func TestFixOutboundGetOpenTofu(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.GetOpenTofu)
	ep := endpoint(t, dir, "releases-generator/github/github.go", nil)
	if ep.Direction != finding.Outbound || ep.Line != 44 {
		t.Fatalf("%+v", ep)
	}
	out := run(t, dir, ep)
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("%s %q %+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s", out.Finding.Code)
	}
	clientTests(t, out, map[string][2]string{
		"C1": {"X25519", "X25519MLKEM768"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "connected"},
		"C5": {"X25519, P-256, P-384", "X25519MLKEM768, P-384"},
		// MinVersion TLS 1.3: no TLS 1.2 server was ever in reach.
		"C6": {"refused", "refused"},
		"C7": {"refused", "refused"},
	})
	for _, w := range []string{"tls.X25519MLKEM768, tls.CurveP384", "-go 1.21", "+go 1.24.0"} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
	if len(out.Attempts) != 2 || len(out.Attempts[0].Failed) == 0 {
		t.Errorf("attempts %+v", out.Attempts)
	}
}

// "godebug tlsmlkem=0" in the go.mod of a program that only dials out, with
// no tls.Config of its own: the setting governs Go's default client. The rig
// is that default client with the setting, so the finding is confirmed by a
// handshake. Removing the flag brings the hybrid back but leaves Go's own
// list, not the profile's, and no single client configuration exists to
// set one: blocked, saying so, instead of unverified.
func TestOutboundGodebugIsProvedOnTheDefaultClient(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"go.mod":  "module example.test/cli\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
		"main.go": "package main\n\nimport \"net/http\"\n\nfunc main() {\n\tresp, err := http.Get(\"https://example.com/\")\n\tif err == nil {\n\t\tresp.Body.Close()\n\t}\n}\n",
	})
	ep := endpoint(t, dir, "go.mod", nil)
	if ep.Direction != finding.Outbound {
		t.Fatalf("direction %s", ep.Direction)
	}
	st, _ := stack.Get("go")
	rigs, err := st.(stack.Rigger).Rig(repo.Open(dir), ep)
	if err != nil || rigs[0].Client == nil || !strings.Contains(rigs[0].Notes[0], "library defaults") || !strings.Contains(rigs[0].Notes[0], "tlsmlkem=0") {
		t.Fatalf("rig %v: %+v", err, rigs)
	}
	out := run(t, dir, ep)
	if out.Status != fix.Blocked || !out.Finding.Confirmed || out.Finding.Code != finding.PQDisabled {
		t.Fatalf("%s %s confirmed=%v: %s", out.Status, out.Finding.Code, out.Finding.Confirmed, out.Blocker)
	}
	if c1, _ := out.Before.Test("C1"); c1.Observed != "X25519" {
		t.Errorf("baseline C1: %+v", c1)
	}
	t.Logf("blocker: %s", out.Blocker)
	if !strings.Contains(out.Blocker, "CurvePreferences") {
		t.Errorf("blocker: %s", out.Blocker)
	}
}
