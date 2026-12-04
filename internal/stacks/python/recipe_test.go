package python

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
)

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// changed returns the lines that differ, as "-old" and "+new" entries.
func changed(before, after string) []string {
	a, b := strings.Split(before, "\n"), strings.Split(after, "\n")
	var out []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case len(b)-j > len(a)-i:
			out = append(out, "+"+strings.TrimSpace(b[j]))
			j++
		case len(b)-j < len(a)-i:
			out = append(out, "-"+strings.TrimSpace(a[i]))
			i++
		default:
			out = append(out, "-"+strings.TrimSpace(a[i]), "+"+strings.TrimSpace(b[j]))
			i, j = i+1, j+1
		}
	}
	return out
}

func endpointAt(t *testing.T, dir, file string, line int) finding.Endpoint {
	t.Helper()
	for _, e := range detect(t, dir) {
		if e.File == file && (line == 0 || e.Line == line) {
			return e
		}
	}
	t.Fatalf("no endpoint at %s:%d", file, line)
	return finding.Endpoint{}
}

func TestRecipeMammon(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Mammon)
	before := read(t, dir, "mammon/config.py")
	ep := endpointAt(t, dir, "mammon/config.py", 79)
	ch, err := Stack{}.Fix(repo.Open(dir), ep, aligned(), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-context.set_ecdh_curve('secp384r1')", "+context.set_groups('X25519MLKEM768/secp384r1')"}
	if got := changed(before, read(t, dir, "mammon/config.py")); !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q", got)
	}
	if !reflect.DeepEqual(ch.Files, []string{"mammon/config.py"}) || !strings.Contains(strings.Join(ch.Notes, " "), "3.15") {
		t.Errorf("files %v notes %v", ch.Files, ch.Notes)
	}
	after := endpointAt(t, dir, "mammon/config.py", 79)
	if after.ID != ep.ID || !reflect.DeepEqual(after.Tiers, [][]string{{"X25519MLKEM768"}, {"P-384"}}) {
		t.Errorf("after %+v", after)
	}
	if _, err := (Stack{}).Fix(repo.Open(dir), ep, aligned(), stack.FixContext{}); err == nil {
		t.Error("second run should report no change")
	} else if _, ok := err.(*stack.NoChange); !ok {
		t.Errorf("second run: %v", err)
	}
}

// python:3.10.0-buster has neither set_groups nor OpenSSL 3; no verified
// upgrade exists for that tag, so the recipe refuses rather than guesses.
func TestRecipeISO15118Blocked(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.ISO15118)
	ep := endpointAt(t, dir, "iso15118/shared/security.py", 229)
	if c := finding.Classify(ep, aligned()).Code; c != finding.LibTooOld {
		t.Errorf("classified %s", c)
	}
	_, err := Stack{}.Fix(repo.Open(dir), ep, aligned(), stack.FixContext{})
	b, ok := err.(*stack.Blocked)
	if !ok || !strings.Contains(b.Reason, "python:3.10.0-buster") || !strings.Contains(b.Reason, "set_groups") {
		t.Fatalf("want blocked, got %v", err)
	}
}

const serverSrc = `import ssl

def make():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    ctx.options |= ssl.OP_NO_TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ecdh_curve("prime256v1")
    ctx.load_cert_chain("/c", "/k")
    return ctx.wrap_socket(s, server_side=True)

def bare():
    plain = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    return plain
`

func TestRecipeSynthetic(t *testing.T) {
	files := map[string]string{".python-version": "3.13\n", "srv.py": serverSrc}
	dir := writeTree(t, files)
	eps := detect(t, dir)
	if len(eps) != 2 {
		t.Fatalf("endpoints %v", where(eps))
	}
	strict, _ := policy.ProfileKX(policy.Strict)
	strict.TLS12 = "disable"
	if _, err := (Stack{}).Fix(repo.Open(dir), eps[0], strict, stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"-ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)", "+ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)",
		"-ctx.options |= ssl.OP_NO_TLSv1_3",
		"-ctx.maximum_version = ssl.TLSVersion.TLSv1_2", "+ctx.maximum_version = ssl.TLSVersion.TLSv1_3",
		`-ctx.set_ecdh_curve("prime256v1")`, `+ctx.set_groups("X25519MLKEM768")`,
		"+ctx.minimum_version = ssl.TLSVersion.TLSv1_3"}
	got := changed(files["srv.py"], read(t, dir, "srv.py"))
	sortStrings(got)
	sortStrings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q\n%s", got, read(t, dir, "srv.py"))
	}
	if read(t, dir, ".python-version") != "3.15\n" {
		t.Errorf(".python-version %q", read(t, dir, ".python-version"))
	}

	// A server context on library defaults gets the list added after it.
	dir = writeTree(t, files)
	eps = detect(t, dir)
	live := stack.FixContext{Live: stack.LiveFacts{StackVersion: "3.15.2", LibraryVersion: "3.5.9", Raw: "python 3.15.2 openssl 3.5.9 set_groups=True"}}
	if _, err := (Stack{}).Fix(repo.Open(dir), eps[1], aligned(), live); err != nil {
		t.Fatal(err)
	}
	if got, want := changed(files["srv.py"], read(t, dir, "srv.py")), []string{`+plain.set_groups("X25519MLKEM768/secp384r1")`}; !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q", got)
	}
	if !strings.Contains(read(t, dir, "srv.py"), "    plain = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n    plain.set_groups(") {
		t.Error("indentation not kept")
	}
	if read(t, dir, ".python-version") != "3.13\n" {
		t.Error(".python-version must stay when the running interpreter is new enough")
	}
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

func TestRecipeCommandLine(t *testing.T) {
	df := "FROM python:3.15-slim\nCMD [\"uvicorn\", \"app:app\", \"--ssl-keyfile\", \"/k\", \"--ssl-certfile\", \"/c\", \"--ssl-version\", \"5\"]\n"
	dir := writeTree(t, map[string]string{"Dockerfile": df, "run.sh": "exec gunicorn --certfile /c --ssl-version TLSv1_2 app:app\n"})
	for _, e := range detect(t, dir) {
		if _, err := (Stack{}).Fix(repo.Open(dir), e, aligned(), stack.FixContext{Attempt: 1}); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(t, dir, "Dockerfile"); got != "FROM python:3.15-slim\nCMD [\"uvicorn\", \"app:app\", \"--ssl-keyfile\", \"/k\", \"--ssl-certfile\", \"/c\"]\n" {
		t.Errorf("Dockerfile %q", got)
	}
	if got := read(t, dir, "run.sh"); got != "exec gunicorn --certfile /c app:app\n" {
		t.Errorf("run.sh %q", got)
	}
}

func needDocker(t *testing.T) {
	t.Helper()
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
}

func engineFix(t *testing.T, dir string, ep finding.Endpoint, pol *policy.Policy) *fix.Outcome {
	t.Helper()
	out, err := (&fix.Engine{D: &sandbox.Docker{}, Log: t.Logf, NoExternalClients: os.Getenv("PLEDGE_EXTERNAL_CLIENTS") == ""}).Fix(context.Background(), dir, ep, pol)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func observed(out *fix.Outcome, id string) (before, after string) {
	b, _ := out.Before.Test(id)
	a, _ := out.After.Test(id)
	return b.Observed, a.Observed
}

// The whole loop on a real repository.
func TestFixMammon(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.Mammon)
	out := engineFix(t, dir, endpointAt(t, dir, "mammon/config.py", 79), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if b, a := observed(out, "T1"); b != "retry:P-384" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
	if !out.Finding.Confirmed || out.Finding.Code != finding.PinnedClassical {
		t.Errorf("finding %s", out.Finding.Code)
	}
	for _, w := range []string{"-                    context.set_ecdh_curve('secp384r1')", "+                    context.set_groups('X25519MLKEM768/secp384r1')"} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: ") || !strings.Contains(out.RigNotes[0], "not started") || !strings.Contains(out.RigNotes[0], "kEECDH") {
		t.Errorf("notes %v", out.RigNotes)
	}
	if s1, ok := out.After.Test("S1"); !ok || !s1.Pass {
		t.Errorf("server log cross-check: %+v", s1)
	}
	if !strings.HasPrefix(out.Live.StackVersion, "3.15") || !strings.HasPrefix(out.Live.LibraryVersion, "3.5") {
		t.Errorf("live %+v", out.Live)
	}
}

const appPy = `import http.server
import ssl

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("certs/tls.crt", "/run/tls/tls.key")
ctx.set_ecdh_curve("prime256v1")
httpd = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), http.server.SimpleHTTPRequestHandler)
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
`

// A dependency-free image is built and tested as shipped. Python 3.13 links
// OpenSSL 3.5 but has no set_groups, so the base image moves to 3.15.
func TestFixBuildsOwnImageAndMovesTo315(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM python:3.13-slim\nWORKDIR /app\nCOPY app.py .\nEXPOSE 8443\nCMD [\"python\", \"app.py\"]\n",
		"app.py":     appPy,
	})
	out := engineFix(t, dir, endpointAt(t, dir, "app.py", 0), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if !strings.HasPrefix(out.RigNotes[0], "build: ") {
		t.Errorf("rig %v", out.RigNotes)
	}
	for _, w := range []string{"-FROM python:3.13-slim", "+FROM python:3.15-slim", `+ctx.set_groups("X25519MLKEM768/secp384r1")`} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
	if b, a := observed(out, "T1"); b != "retry:P-256" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
	if out.Finding.Code != finding.PinnedClassical {
		t.Errorf("code %s", out.Finding.Code)
	}
}

// A context capped at TLS 1.2 with no group call, pinned to 3.13 by
// .python-version.
func TestFixTLS12OnlyContext(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		".python-version": "3.13\n",
		"srv.py":          "import ssl\n\ndef make(sock):\n    old = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n    return old.wrap_socket(sock, server_side=True)\n",
	})
	ep := endpointAt(t, dir, "srv.py", 0)
	if finding.Classify(ep, aligned()).Code != finding.TLS12Only {
		t.Fatalf("%+v", ep)
	}
	out := engineFix(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if b, a := observed(out, "T1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
	for _, w := range []string{"-3.13", "+3.15", "+    old = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)", `+    old.set_groups("X25519MLKEM768/secp384r1")`} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
}

// uvicorn has no option for groups: removing the version pin lets the hybrid
// through, but the default list fails the profile, and the outcome says so.
func TestCommandLineEndsBlocked(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"run.sh": "#!/bin/sh\nexec uvicorn app:app --ssl-keyfile /k --ssl-certfile /c --ssl-version 5\n"})
	out := engineFix(t, dir, endpointAt(t, dir, "run.sh", 0), policy.Default())
	if out.Status != fix.Blocked || out.Diff != "" || !strings.Contains(out.Blocker, "no command-line option for key exchange groups") {
		t.Fatalf("%s %q", out.Status, out.Blocker)
	}
	if out.Before == nil || out.Before.Pass || out.Finding.Code != finding.TLS12Only {
		t.Errorf("baseline must confirm the finding: %s", out.Finding.Code)
	}
}

// An outbound context is proved with the client suite: the pinned curve is
// confirmed by the ClientHello the generated client sends, set_ecdh_curve
// becomes set_groups, and the same suite passes on the result.
func TestFixOutboundSeeded(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"client.py": "import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve('prime256v1')\n"})
	ep := endpointAt(t, dir, "client.py", 0)
	if c := finding.Classify(ep, aligned()).Code; c != finding.ClientPinned {
		t.Fatalf("code %s", c)
	}
	out := engineFix(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s confirmed=%v", out.Finding.Code, out.Finding.Confirmed)
	}
	for id, want := range map[string][2]string{
		"C1": {"P-256", "X25519MLKEM768"},
		"C2": {"key share P-256, no retry", "key share X25519MLKEM768, no retry"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "connected"},
		"C5": {"P-256", "X25519MLKEM768, P-384"},
		"C6": {"connected", "connected"},
		// Measured: with P-256 gone from the list, OpenSSL 3.5.9 rejects a
		// P-256 certificate under TLS 1.2. Recorded and reported, not hidden.
		"C7": {"connected", "refused"},
	} {
		b, _ := out.Before.Test(id)
		a, _ := out.After.Test(id)
		if b.Observed != want[0] || a.Observed != want[1] {
			t.Errorf("%s before %q after %q, want %v", id, b.Observed, a.Observed, want)
		}
	}
	if !strings.Contains(out.Diff, `+ctx.set_groups('X25519MLKEM768/secp384r1')`) {
		t.Errorf("diff\n%s", out.Diff)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: tested a generated client on python:3.15-slim") {
		t.Errorf("rig %v", out.RigNotes)
	}
	if len(out.Affected) != 1 || !strings.Contains(out.Affected[0], "P-256 ECDSA certificate") {
		t.Errorf("affected %v", out.Affected)
	}
}

// A real repository: ToolUniverse's PubMed helper mounts a requests adapter
// whose context is create_default_context() with set_ecdh_curve("prime256v1").
// Its Dockerfile is FROM python:3.12-slim, which this environment cannot
// pull, so python:3.13-slim stands in for that one image for the baseline.
// The recipe moves the Dockerfile to python:3.15-slim (set_groups needs it)
// and the proof runs on that image.
func TestFixOutboundToolUniverse(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.ToolUniverse)
	ep := endpointAt(t, dir, "src/tooluniverse/pubmed_utils_tool.py", 63)
	if ep.Direction != finding.Outbound || finding.Classify(ep, aligned()).Code != finding.ClientPinned || ep.Attrs["base_image"] != "python:3.12-slim" {
		t.Fatalf("%+v", ep)
	}
	ep.Attrs[AttrStandIn+"python:3.12-slim"] = "python:3.13-slim"
	out := engineFix(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s", out.Finding.Code)
	}
	for id, want := range map[string][2]string{
		"C1": {"P-256", "X25519MLKEM768"},
		"C2": {"key share P-256, no retry", "key share X25519MLKEM768, no retry"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "connected"},
		"C5": {"P-256", "X25519MLKEM768, P-384"},
		"C6": {"connected", "connected"},
		"C7": {"connected", "refused"},
	} {
		b, _ := out.Before.Test(id)
		a, _ := out.After.Test(id)
		if b.Observed != want[0] || a.Observed != want[1] {
			t.Errorf("%s before %q after %q, want %v", id, b.Observed, a.Observed, want)
		}
	}
	for _, w := range []string{"-FROM python:3.12-slim", "+FROM python:3.15-slim", `-        context.set_ecdh_curve("prime256v1")`, `+        context.set_groups("X25519MLKEM768/secp384r1")`} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
	if !strings.Contains(out.RigNotes[0], "python:3.15-slim (the base image of Dockerfile)") {
		t.Errorf("the proof must run on the image the change selects: %v", out.RigNotes)
	}
	noted := false
	for _, n := range out.Notes {
		noted = noted || strings.Contains(n, "really talks to were not contacted")
	}
	if !noted {
		t.Errorf("the reviewer must be told the real peer was not contacted: %v", out.Notes)
	}
}

// A cipher list of RSA-authenticated suites only (rootkiwi/an2linuxserver)
// made the baseline fail every TLS 1.2 handshake against the ECDSA test
// certificate, and the fix was then rejected for "changing" a certificate
// chain the baseline never showed.
func TestRigWidensRSAOnlyCipherList(t *testing.T) {
	got, widened := withECDSATwins("ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-SHA")
	if !widened || got != "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-SHA:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA" {
		t.Fatalf("%q %v", got, widened)
	}
	for _, same := range []string{"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384", "HIGH:!aNULL", "ECDHE+AESGCM"} {
		if got, widened := withECDSATwins(same); widened || got != same {
			t.Fatalf("%q changed to %q", same, got)
		}
	}
}
