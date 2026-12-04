package python

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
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
		out = append(out, e.File+":"+strconv.Itoa(e.Line))
	}
	sort.Strings(out)
	return out
}

func aligned() policy.KX {
	kx, _ := policy.ProfileKX(policy.Aligned)
	return kx
}

func isNoRig(err error) bool {
	_, ok := err.(*stack.ErrNoRig)
	return ok
}

// mammon creates one context per TLS listener, pins secp384r1 and hands the
// context to create_server: an inbound endpoint.
func TestDetectMammon(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Mammon)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %v", where(eps))
	}
	e := eps[0]
	if e.File != "mammon/config.py" || e.Line != 79 || e.Direction != finding.Inbound || !reflect.DeepEqual(e.Groups, []string{"P-384"}) || !e.TLS13 {
		t.Fatalf("%+v", e)
	}
	if e.StackVersion != "" || e.LibraryVersion != "" || e.TLSLibrary != "OpenSSL" {
		t.Errorf("the repository names no Python version: %q %q", e.StackVersion, e.LibraryVersion)
	}
	if c := finding.Classify(e, aligned()).Code; c != finding.PinnedClassical {
		t.Errorf("classified %s", c)
	}
}

// iso15118 builds server and client contexts in one function that takes a
// server_side flag: the direction cannot be told from the call, and one
// branch creates a TLS 1.2-only context.
func TestDetectISO15118(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.ISO15118)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %v", where(eps))
	}
	e := eps[0]
	if e.File != "iso15118/shared/security.py" || e.Line != 229 || !reflect.DeepEqual(e.Groups, []string{"P-256"}) {
		t.Fatalf("%+v", e)
	}
	if e.Direction != "" || !strings.HasPrefix(e.Attrs["direction"], "undetermined") {
		t.Errorf("direction %q attrs %v", e.Direction, e.Attrs)
	}
	if !e.TLS13 || !strings.Contains(e.Attrs["tls_versions"], "PROTOCOL_TLSv1_2") {
		t.Errorf("tls13=%v attrs %v", e.TLS13, e.Attrs)
	}
	if e.StackVersion != "3.10.0" || e.LibraryVersion != "1.1.1" || e.Attrs["base_image"] != "python:3.10.0-buster" {
		t.Errorf("versions %q %q %v", e.StackVersion, e.LibraryVersion, e.Attrs)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), e); !isNoRig(err) {
		t.Errorf("undetermined direction must have no rig: %v", err)
	}
}

// netius pins prime256v1 on a context its callers pass in.
func TestDetectNetius(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.Netius)
	eps := detect(t, dir)
	if len(eps) != 1 {
		t.Fatalf("want exactly 1 endpoint, got %v", where(eps))
	}
	e := eps[0]
	if e.File != "src/netius/base/common.py" || e.Line != 4784 || e.Direction != "" || !strings.Contains(e.Attrs["direction"], "passed in") {
		t.Fatalf("%+v", e)
	}
}

func TestDetectSynthetic(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".python-version": "3.13\n",
		"pyproject.toml":  "[project]\nrequires-python = \">=3.11\"\n",
		"app/server.py": `"""Docs: ctx.set_ecdh_curve('secp521r1') is only text."""
import ssl
# ctx.set_ecdh_curve('secp521r1')
HELP = "call ctx.set_ecdh_curve('secp521r1')"

def make_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ecdh_curve("prime256v1")
    return ctx

def make_client():
    c = ssl.create_default_context()
    c.set_ecdh_curve(CURVE)
    return c

def legacy():
    old = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
    old.load_cert_chain("cert.pem", "key.pem")
    return old.wrap_socket(sock, server_side=True)

def modern():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_groups("X25519MLKEM768:secp384r1")
    return ctx

def plain_client():
    return ssl.create_default_context()
`,
		"tests/test_tls.py":  "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.set_ecdh_curve('prime256v1')\n",
		"docs/tls.md":        "ctx.set_ecdh_curve('prime256v1')\n",
		"examples/server.py": "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.set_ecdh_curve('prime256v1')\n",
	})
	eps := detect(t, dir)
	if got, want := where(eps), []string{"app/server.py:14", "app/server.py:18", "app/server.py:24", "app/server.py:9"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	by := map[int]finding.Endpoint{}
	for _, e := range eps {
		by[e.Line] = e
	}
	srv, cli, legacy, modern := by[9], by[14], by[18], by[24]
	if srv.Direction != finding.Inbound || srv.TLS13 || !reflect.DeepEqual(srv.Groups, []string{"P-256"}) || srv.StackVersion != "3.13" {
		t.Errorf("server %+v", srv)
	}
	if srv.Attrs["requires_python"] != ">=3.11" {
		t.Errorf("attrs %v", srv.Attrs)
	}
	if c := finding.Classify(srv, aligned()).Code; c != finding.TLS12Only {
		t.Errorf("server classified %s", c)
	}
	if cli.Direction != finding.Outbound || !cli.Templated {
		t.Errorf("client %+v", cli)
	}
	if legacy.Direction != finding.Inbound || legacy.TLS13 || legacy.GroupsSet {
		t.Errorf("legacy %+v", legacy)
	}
	if c := finding.Classify(modern, aligned()).Code; c != finding.FallbackTrap {
		t.Errorf("modern classified %s: %+v", c, modern)
	}
	if _, err := (Stack{}).Rig(repo.Open(dir), cli); !isNoRig(err) {
		t.Errorf("an outbound context whose group list is computed at run time must have no rig: %v", err)
	}
}

// Server command lines that pin the protocol are endpoints too.
func TestDetectCommandLines(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"Dockerfile": "FROM python:3.13-slim\n# uvicorn app:app --ssl-version 5\nCMD [\"uvicorn\", \"app:app\", \"--ssl-keyfile\", \"/k\", \"--ssl-certfile\", \"/c\", \"--ssl-version\", \"5\"]\n",
		"run.sh":     "#!/bin/sh\nexec gunicorn --certfile /c --keyfile /k --ssl-version TLSv1_2 app:app\n",
		"ok.sh":      "#!/bin/sh\nexec gunicorn --certfile /c --keyfile /k app:app\n",
	})
	eps := detect(t, dir)
	if got, want := where(eps), []string{"Dockerfile:3", "ok.sh:2", "run.sh:2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	if !eps[1].TLS13 || eps[1].GroupsSet {
		t.Errorf("unpinned command: %+v", eps[1])
	}
	for _, e := range []finding.Endpoint{eps[0], eps[2]} {
		if e.TLS13 || e.Direction != finding.Inbound || finding.Classify(e, aligned()).Code != finding.TLS12Only {
			t.Errorf("%+v", e)
		}
	}
	if eps[0].StackVersion != "3.13" {
		t.Errorf("version %q", eps[0].StackVersion)
	}
}
