package node

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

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

func detect(t *testing.T, dir string) []finding.Endpoint {
	t.Helper()
	eps, err := Stack{}.Detect(repo.Open(dir))
	if err != nil {
		t.Fatal(err)
	}
	return eps
}

func where(eps []finding.Endpoint) []string {
	var out []string
	for _, e := range eps {
		out = append(out, e.File+":"+itoa(e.Line))
	}
	sort.Strings(out)
	return out
}

func aligned() policy.KX {
	kx, _ := policy.ProfileKX(policy.Aligned)
	return kx
}

// 0xdbe-example/nodejs-https-server passes a variable to https.createServer;
// the object it names pins ecdhCurve to prime256v1.
func TestDetectHTTPSExample(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.NodeHTTPSExample)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %v", where(eps))
	}
	e := eps[0]
	if e.File != "server.js" || e.Line != 10 || e.Direction != finding.Inbound || !e.GroupsSet ||
		!reflect.DeepEqual(e.Groups, []string{"P-256"}) || !e.TLS13 || e.MinTLS != "TLSv1.2" {
		t.Fatalf("%+v", e)
	}
	if e.Attrs["sink"] != "https.createServer" || e.LibraryVersion != "" {
		t.Errorf("attrs %v lib %q", e.Attrs, e.LibraryVersion)
	}
	if c := finding.Classify(e, aligned()).Code; c != finding.PinnedClassical {
		t.Errorf("classified %s", c)
	}
}

// millix-node pins prime256v1 on five servers; two of them build the options
// in one method and create the server in another. Its other servers and its
// clients set no group and must not be reported as pinned.
func TestDetectMillix(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.MillixNode)
	eps := detect(t, dir)
	var pinned, deflt []finding.Endpoint
	for _, e := range eps {
		if e.GroupsSet {
			pinned = append(pinned, e)
		} else {
			deflt = append(deflt, e)
		}
	}
	want := []string{"api/server.js:107", "core/storage/receiver.js:36", "core/storage/sender.js:30", "net/network.js:220", "net/vpn/vpn-exit.js:758"}
	if got := where(pinned); !reflect.DeepEqual(got, want) {
		t.Fatalf("pinned endpoints\n got %v\nwant %v", got, want)
	}
	for _, e := range pinned {
		if e.Direction != finding.Inbound || !reflect.DeepEqual(e.Groups, []string{"P-256"}) {
			t.Errorf("%s: %+v", e.File, e)
		}
		if strings.HasPrefix(e.File, "test/") {
			t.Errorf("finding in a test file: %s", e.File)
		}
	}
	// The remaining servers use the library default; no client is listed.
	if got, want := where(deflt), []string{"net/broker/broker.js:683", "net/vpn/forward.js:444"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("default endpoints\n got %v\nwant %v", got, want)
	}
	ids := map[string]bool{}
	for _, e := range eps {
		if ids[e.ID] {
			t.Errorf("duplicate id %s", e.ID)
		}
		ids[e.ID] = true
	}
}

func TestDetectSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".nvmrc":       "v20.11.0\n",
		"package.json": `{"name":"x","engines":{"node":">=20"},"scripts":{"start":"node --tls-max-v1.2 src/server.js"}}`,
		"src/server.js": `// ecdhCurve: 'secp521r1' in a comment is not a finding
const tls = require('node:tls');
import * as h from 'https';
const doc = "https.createServer({ ecdhCurve: 'secp521r1' })";
const CURVES = 'secp384r1:prime256v1';
const srv = tls.createServer({ key, cert, ecdhCurve: CURVES, minVersion: 'TLSv1.2' }, onConn);
const agent = new h.Agent({ ecdhCurve: "X25519", maxVersion: 'TLSv1.2' });
const ctx = tls.createSecureContext({ ecdhCurve: process.env.CURVES });
h.request({ host: 'a' });
const re = /ecdhCurve: 'x'/;
`,
		"test/server.test.js": "require('https').createServer({ecdhCurve:'prime256v1'});\nconst https=require('https');https.createServer({ecdhCurve:'prime256v1'});\n",
		"docs/guide.md":       "https.createServer({ ecdhCurve: 'prime256v1' })\n",
	})
	eps := detect(t, dir)
	if got, want := where(eps), []string{"src/server.js:6", "src/server.js:7", "src/server.js:8"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	srv, agent, ctx := eps[0], eps[1], eps[2]
	if srv.Direction != finding.Inbound || !reflect.DeepEqual(srv.Groups, []string{"P-384", "P-256"}) || srv.TLS13 {
		t.Errorf("server: %+v", srv)
	}
	if srv.StackVersion != "20.11.0" || srv.TLSLibrary != "OpenSSL" || srv.LibraryVersion != "3.0" {
		t.Errorf("server versions: %q %q %q", srv.StackVersion, srv.TLSLibrary, srv.LibraryVersion)
	}
	if c := finding.Classify(srv, aligned()).Code; c != finding.LibTooOld {
		t.Errorf("server classified %s", c)
	}
	if agent.Direction != finding.Outbound || agent.TLS13 || !reflect.DeepEqual(agent.Groups, []string{"X25519"}) {
		t.Errorf("agent: %+v", agent)
	}
	if ctx.Direction != "" || ctx.Attrs["direction"] == "" || !ctx.Templated {
		t.Errorf("secure context: %+v", ctx)
	}
	// An outbound endpoint gets a client rig: a generated client that
	// carries its options, and no server.
	rigs, err := (Stack{}).Rig(repo.Open(dir), agent)
	if err != nil || len(rigs) != 1 || rigs[0].Client == nil || rigs[0].Port != 0 || rigs[0].Build != nil {
		t.Fatalf("outbound endpoint must get one client rig, got %+v %v", rigs, err)
	}
	if js := string(rigs[0].Files[0].Content); !strings.Contains(js, `"ecdhCurve":"X25519"`) || !strings.Contains(js, "tls.connect(options") || strings.Contains(js, "createServer") {
		t.Errorf("generated client:\n%s", js)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), ctx); !isNoRig(err) {
		t.Errorf("undetermined endpoint must have no rig, got %v", err)
	}
}

func isNoRig(err error) bool {
	_, ok := err.(*stack.ErrNoRig)
	return ok
}
