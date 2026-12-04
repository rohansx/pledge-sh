package node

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

// changed returns the lines that differ, as "-old" and "+new" entries. It
// fails when the line count changed by anything but the listed insertions.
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

func TestRecipeHTTPSExample(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.NodeHTTPSExample)
	before := read(t, dir, "server.js")
	ep := endpointAt(t, dir, "server.js", 10)
	ch, err := Stack{}.Fix(repo.Open(dir), ep, aligned(), stack.FixContext{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-ecdhCurve: 'prime256v1',", "+ecdhCurve: 'X25519MLKEM768/secp384r1',"}
	if got := changed(before, read(t, dir, "server.js")); !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q", got)
	}
	if !reflect.DeepEqual(ch.Files, []string{"server.js"}) {
		t.Errorf("files %v", ch.Files)
	}
	// The endpoint keeps its identity and a second run has nothing to do.
	after := endpointAt(t, dir, "server.js", 10)
	if after.ID != ep.ID || !reflect.DeepEqual(after.Tiers, [][]string{{"X25519MLKEM768"}, {"P-384"}}) {
		t.Errorf("after: %+v", after)
	}
	if _, err := (Stack{}).Fix(repo.Open(dir), ep, aligned(), stack.FixContext{}); err == nil {
		t.Error("second run should report no change")
	} else if _, ok := err.(*stack.NoChange); !ok {
		t.Errorf("second run: %v", err)
	}
}

// The options live in initialize(); the server is created in another method.
func TestRecipeMillixSharedOptions(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.MillixNode)
	before := read(t, dir, "core/storage/sender.js")
	ep := endpointAt(t, dir, "core/storage/sender.js", 30)
	if _, err := (Stack{}).Fix(repo.Open(dir), ep, aligned(), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	want := []string{"-ecdhCurve: 'prime256v1'", "+ecdhCurve: 'X25519MLKEM768/secp384r1'"}
	if got := changed(before, read(t, dir, "core/storage/sender.js")); !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q", got)
	}
}

func TestRecipeSynthetic(t *testing.T) {
	files := map[string]string{
		".nvmrc":       "v20.11.0\n",
		"package.json": `{"scripts":{"start":"node --tls-max-v1.2 server.js"}}`,
		"server.js": `const https = require("https");
const CURVES = "prime256v1";
const opts = {
  key: k,
  secureProtocol: "TLSv1_2_method",
  ecdhCurve: CURVES,
};
https.createServer(opts, app).listen(8443);
const plain = https.createServer({ key: k, cert: c }, app);
const bare = https.createServer({
    key: k,
    cert: c
}, app);
`}
	dir := writeTree(t, files)
	eps := detect(t, dir)
	if len(eps) != 3 {
		t.Fatalf("endpoints %v", where(eps))
	}
	// OpenSSL 3.0 is known from .nvmrc: the pin moves, the constant changes,
	// the single-version protocol opens up and the flag goes.
	if _, err := (Stack{}).Fix(repo.Open(dir), eps[0], aligned(), stack.FixContext{}); err != nil {
		t.Fatal(err)
	}
	want := []string{`-const CURVES = "prime256v1";`, `+const CURVES = "X25519MLKEM768/secp384r1";`,
		`-secureProtocol: "TLSv1_2_method",`, `+minVersion: "TLSv1.2",`}
	if got := changed(files["server.js"], read(t, dir, "server.js")); !reflect.DeepEqual(got, want) {
		t.Fatalf("diff %q", got)
	}
	if got := read(t, dir, ".nvmrc"); got != "v24\n" {
		t.Errorf(".nvmrc %q", got)
	}
	if got := read(t, dir, "package.json"); got != `{"scripts":{"start":"node server.js"}}` {
		t.Errorf("package.json %q", got)
	}

	// Insertion keeps each object's layout. The live library is new enough.
	dir = writeTree(t, files)
	eps = detect(t, dir)
	live := stack.FixContext{Live: stack.LiveFacts{LibraryVersion: "3.5.9"}}
	strict, _ := policy.ProfileKX(policy.Strict)
	strict.TLS12 = "disable"
	for _, e := range eps[1:] {
		if _, err := (Stack{}).Fix(repo.Open(dir), e, strict, live); err != nil {
			t.Fatal(err)
		}
	}
	got := read(t, dir, "server.js")
	for _, w := range []string{
		"const plain = https.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768', key: k, cert: c }, app);",
		"const bare = https.createServer({\n    minVersion: 'TLSv1.3',\n    ecdhCurve: 'X25519MLKEM768',\n    key: k,\n",
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in\n%s", w, got)
		}
	}
	if read(t, dir, ".nvmrc") != "v20.11.0\n" {
		t.Error(".nvmrc must stay when the running library is new enough")
	}
}

func TestBlockedWithoutVersionControl(t *testing.T) {
	dir := writeTree(t, map[string]string{"s.js": "const tls = require('tls');\ntls.createServer({ ecdhCurve: 'prime256v1' });\n"})
	ep := endpointAt(t, dir, "s.js", 0)
	_, err := Stack{}.Fix(repo.Open(dir), ep, aligned(), stack.FixContext{Live: stack.LiveFacts{LibraryVersion: "3.0.15"}})
	if b, ok := err.(*stack.Blocked); !ok || !strings.Contains(b.Reason, "no ML-KEM") {
		t.Fatalf("want blocked, got %v", err)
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

func observed(t *testing.T, out *fix.Outcome, id string) (before, after string) {
	t.Helper()
	b, _ := out.Before.Test(id)
	a, _ := out.After.Test(id)
	return b.Observed, a.Observed
}

// The whole loop on a real repository: confirm the pin with a handshake,
// fix it, prove the fix.
func TestFixHTTPSExample(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.NodeHTTPSExample)
	out := engineFix(t, dir, endpointAt(t, dir, "server.js", 10), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if b, a := observed(t, out, "T1"); b != "retry:P-256" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
	if !out.Finding.Confirmed || out.Finding.Code != finding.PinnedClassical {
		t.Errorf("finding %s", out.Finding.Code)
	}
	for _, w := range []string{"-  ecdhCurve: 'prime256v1',", "+  ecdhCurve: 'X25519MLKEM768/secp384r1',"} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
	if len(out.ChangedFiles) != 1 || !strings.HasPrefix(out.RigNotes[0], "extract: ") || !strings.Contains(out.RigNotes[0], "not started") {
		t.Errorf("files %v notes %v", out.ChangedFiles, out.RigNotes)
	}
	if !strings.HasPrefix(out.Live.LibraryVersion, "3.5") || out.Recipe != RecipeVersion {
		t.Errorf("live %+v recipe %s", out.Live, out.Recipe)
	}
	if strings.Contains(read(t, dir, "server.js"), "MLKEM") {
		t.Error("the checkout was modified")
	}
}

func TestFixMillixAPI(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.MillixNode)
	out := engineFix(t, dir, endpointAt(t, dir, "api/server.js", 107), policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if b, a := observed(t, out, "T1"); b != "retry:P-256" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
	if !reflect.DeepEqual(out.ChangedFiles, []string{"api/server.js"}) {
		t.Errorf("changed %v", out.ChangedFiles)
	}
}

const appJS = `const https = require('https');
const fs = require('fs');
const server = https.createServer({
  key: fs.readFileSync('/run/tls/tls.key'),
  cert: fs.readFileSync('certs/tls.crt'),
  ecdhCurve: 'prime256v1:secp384r1',
}, (req, res) => res.end('hello\n'));
server.listen(8443);
`

// A dependency-free image is built and tested as shipped. Node.js 20 bundles
// OpenSSL 3.0, so the base image must move before the list can help.
func TestFixBuildsOwnImageAndUpgradesNode20(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM node:20-slim\nWORKDIR /app\nCOPY app.js .\nEXPOSE 8443\nCMD [\"node\", \"app.js\"]\n",
		"app.js":     appJS,
	})
	ep := endpointAt(t, dir, "app.js", 0)
	if ep.LibraryVersion != "3.0" || finding.Classify(ep, aligned()).Code != finding.LibTooOld {
		t.Fatalf("static facts: %+v", ep)
	}
	out := engineFix(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if !strings.HasPrefix(out.RigNotes[0], "build: ") {
		t.Errorf("rig %v", out.RigNotes)
	}
	if out.Finding.Code != finding.LibTooOld || !strings.Contains(out.Diff, "-FROM node:20-slim") || !strings.Contains(out.Diff, "+FROM node:24-slim") {
		t.Errorf("code %s diff\n%s", out.Finding.Code, out.Diff)
	}
	if b, a := observed(t, out, "T1"); b != "P-256" && b != "retry:P-256" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
}

// Node.js 22.23 already bundles OpenSSL 3.5: the image stays.
func TestFixNode22KeepsImage(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM node:22-slim\nWORKDIR /app\nCOPY app.js .\nEXPOSE 8443\nCMD [\"node\", \"app.js\"]\n",
		"app.js":     appJS,
	})
	out := engineFix(t, dir, endpointAt(t, dir, "app.js", 0), policy.Default())
	if out.Status != fix.Fixed || strings.Contains(out.Diff, "FROM") || !reflect.DeepEqual(out.ChangedFiles, []string{"app.js"}) {
		t.Fatalf("status %s %s changed %v\n%s", out.Status, out.Blocker, out.ChangedFiles, out.Diff)
	}
}

// A server with default groups negotiates the hybrid on Node.js 24 but still
// accepts X25519-only and P-256-only clients; a flag caps another at TLS 1.2.
func TestFixDefaultsAndFlag(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{
		"package.json": `{"scripts":{"start":"node --tls-max-v1.2 server.js"}}`,
		"server.js":    "const https = require('https');\nhttps.createServer({ key: k, cert: c }, app).listen(443);\n",
	})
	ep := endpointAt(t, dir, "server.js", 0)
	if finding.Classify(ep, aligned()).Code != finding.TLS12Only {
		t.Fatalf("static: %+v", ep)
	}
	out := engineFix(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if b, a := observed(t, out, "T1"); b != "X25519" || a != "X25519MLKEM768" {
		t.Errorf("T1 before %q after %q", b, a)
	}
	for _, w := range []string{"+https.createServer({ ecdhCurve: 'X25519MLKEM768/secp384r1', key: k, cert: c }, app).listen(443);", `"node server.js"`} {
		if !strings.Contains(out.Diff, w) {
			t.Errorf("diff lacks %q\n%s", w, out.Diff)
		}
	}
}

func TestReadyProducesNoChange(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"server.js": "const https = require('https');\nhttps.createServer({ key: k, cert: c, ecdhCurve: 'X25519MLKEM768/secp384r1' }, app).listen(443);\n"})
	out := engineFix(t, dir, endpointAt(t, dir, "server.js", 0), policy.Default())
	if out.Status != fix.Ready || out.Diff != "" {
		t.Fatalf("%s %q", out.Status, out.Diff)
	}
}

// An outbound call is proved with the client suite: the pinned curve is
// confirmed by the ClientHello the generated client sends, the recipe edits
// the call, and the same suite passes on the result.
func TestFixOutboundSeeded(t *testing.T) {
	needDocker(t)
	dir := writeTree(t, map[string]string{"client.js": "const tls = require('tls');\ntls.connect({ host: 'a', ecdhCurve: 'prime256v1' });\n"})
	ep := endpointAt(t, dir, "client.js", 0)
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
		// P-256 certificate under TLS 1.2. The aligned profile drops P-256,
		// so this is recorded and reported, not hidden.
		"C7": {"connected", "refused"},
	} {
		if b, a := observed(t, out, id); b != want[0] || a != want[1] {
			t.Errorf("%s before %q after %q, want %v", id, b, a, want)
		}
	}
	if !strings.Contains(out.Diff, "+tls.connect({ host: 'a', ecdhCurve: 'X25519MLKEM768/secp384r1' });") {
		t.Errorf("diff\n%s", out.Diff)
	}
	if !strings.HasPrefix(out.RigNotes[0], "extract: tested a generated tls.connect client on node:24-slim") {
		t.Errorf("rig %v", out.RigNotes)
	}
	if len(out.Affected) != 1 || !strings.Contains(out.Affected[0], "P-256 ECDSA certificate") {
		t.Errorf("affected %v", out.Affected)
	}
}

// A real repository: the Mercedes-Benz Homey app builds an https.Agent for
// its WebSocket client with ecdhCurve 'X25519:prime256v1:secp384r1'. The
// generated client carries the agent's ciphers, versions and curve list;
// its ClientHello confirms the pin, and the edited list passes the suite.
func TestFixOutboundMercedesHomey(t *testing.T) {
	needDocker(t)
	dir := realrepo.Checkout(t, realrepo.MercedesHomey)
	ep := endpointAt(t, dir, "lib/websocket.js", 386)
	if ep.Direction != finding.Outbound || finding.Classify(ep, aligned()).Code != finding.ClientPinned {
		t.Fatalf("%+v", ep)
	}
	out := engineFix(t, dir, ep, policy.Default())
	if out.Status != fix.Fixed || out.After == nil || !out.After.Pass {
		t.Fatalf("status %s: %s\n%+v", out.Status, out.Blocker, out.Attempts)
	}
	if out.Finding.Code != finding.ClientPinned || !out.Finding.Confirmed || out.Before.Pass {
		t.Errorf("baseline must confirm the pin: %s", out.Finding.Code)
	}
	for id, want := range map[string][2]string{
		"C1": {"X25519", "X25519MLKEM768"},
		"C2": {"key share X25519, no retry", "key share X25519MLKEM768, no retry"},
		"C3": {"refused", "connected"},
		"C4": {"connected", "connected"},
		"C5": {"X25519, P-256, P-384", "X25519MLKEM768, P-384"},
		"C6": {"connected", "connected"},
		"C7": {"connected", "refused"},
	} {
		if b, a := observed(t, out, id); b != want[0] || a != want[1] {
			t.Errorf("%s before %q after %q, want %v", id, b, a, want)
		}
	}
	if len(out.ChangedFiles) != 1 || out.ChangedFiles[0] != "lib/websocket.js" ||
		!strings.Contains(out.Diff, "-      ecdhCurve: 'X25519:prime256v1:secp384r1',") || !strings.Contains(out.Diff, "+      ecdhCurve: 'X25519MLKEM768/secp384r1',") {
		t.Errorf("changed %v\n%s", out.ChangedFiles, out.Diff)
	}
	// The agent's cipher list is built with join(':'), so it is not a
	// literal and is not carried; the rig says so.
	for _, w := range []string{"https.Agent", "ecdhCurve=X25519MLKEM768/secp384r1", "minVersion=TLSv1.2", "maxVersion=TLSv1.3", "computed at run time: ciphers"} {
		if !strings.Contains(strings.Join(out.RigNotes, " "), w) {
			t.Errorf("rig notes lack %q: %v", w, out.RigNotes)
		}
	}
	if len(out.Affected) != 1 || !strings.Contains(out.Affected[0], "P-256 ECDSA certificate") {
		t.Errorf("affected %v", out.Affected)
	}
}
