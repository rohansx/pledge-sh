package gosvc

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/repo"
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

func aligned() policy.KX {
	kx, _ := policy.ProfileKX(policy.Aligned)
	return kx
}

type want struct {
	file   string
	line   int
	dir    finding.Direction
	groups []string
	code   finding.Code
}

func check(t *testing.T, eps []finding.Endpoint, wants []want) {
	t.Helper()
	if len(eps) != len(wants) {
		for _, e := range eps {
			t.Logf("  %s:%d %s %v", e.File, e.Line, e.Direction, e.Groups)
		}
		t.Fatalf("got %d endpoints, want %d", len(eps), len(wants))
	}
	for i, w := range wants {
		e := eps[i]
		if e.File != w.file || e.Line != w.line || e.Direction != w.dir || !reflect.DeepEqual(e.Groups, w.groups) {
			t.Errorf("endpoint %d: got %s:%d %s %v, want %s:%d %s %v", i, e.File, e.Line, e.Direction, e.Groups, w.file, w.line, w.dir, w.groups)
		}
		if e.Stack != "go" || e.TLSLibrary != "Go" || e.Layer != "tls" || e.Attrs["direction_basis"] == "" {
			t.Errorf("endpoint %d: incomplete facts %+v", i, e)
		}
		if c := finding.Classify(e, aligned()).Code; c != w.code {
			t.Errorf("endpoint %d (%s:%d): code %s, want %s", i, e.File, e.Line, c, w.code)
		}
	}
}

// go-fed/testsuite pins P-256 and X25519 on the http.Server it serves with.
func TestDetectGoFedTestsuite(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.GoFedTestsuite))
	check(t, eps, []want{{"main.go", 105, finding.Inbound, []string{"P-256", "X25519"}, finding.PinnedClassical}})
	if eps[0].MinTLS != "TLSv1.2" || !eps[0].TLS13 || eps[0].LibraryVersion != "" {
		t.Errorf("%+v", eps[0])
	}
	if eps[0].Attrs["direction_basis"] != "TLSConfig of http.Server" {
		t.Errorf("basis %q", eps[0].Attrs["direction_basis"])
	}
}

// go-httpproxy: the demo server pins three NIST curves; the library's MITM
// path hands an empty tls.Config to tls.Server (library defaults). The
// http.Transport with an empty client config is not an endpoint.
func TestDetectGoHTTPProxy(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.GoHTTPProxy))
	check(t, eps, []want{
		{"context.go", 279, finding.Inbound, nil, finding.Ready}, // only a handshake can judge defaults
		{"examples/go-httpproxy-demo/main.go", 114, finding.Inbound, []string{"P-521", "P-384", "P-256"}, finding.PinnedClassical},
	})
	if eps[1].MinTLS != "SSLv3" || eps[1].Attrs["go_directive"] != "1.18" || eps[1].Attrs["go_directive_implies"] != "tlsmlkem=0" {
		t.Errorf("%+v", eps[1])
	}
	if eps[1].LibraryVersion != "" {
		t.Errorf("the go line is a minimum, not the toolchain: %q", eps[1].LibraryVersion)
	}
}

// Holmes-Gateway: one pinned server; its two InsecureSkipVerify clients use
// library defaults and are not reported.
func TestDetectHolmesGateway(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.HolmesGateway))
	check(t, eps, []want{{"main.go", 53, finding.Inbound, []string{"P-521", "P-384", "P-256"}, finding.PinnedClassical}})
}

// dex-k8s-authenticator: the pinned config goes to an http.Transport, so it
// is outbound; the image is golang:1.16, which has no ML-KEM at all. The
// service's own listener uses http.ListenAndServeTLS with defaults.
func TestDetectDexK8sAuthenticator(t *testing.T) {
	eps := detect(t, realrepo.Checkout(t, realrepo.DexK8sAuthenticator))
	check(t, eps, []want{
		{"main.go", 156, finding.Outbound, []string{"X25519", "P-256", "P-384", "P-521"}, finding.LibTooOld},
		{"main.go", 295, finding.Inbound, nil, finding.LibTooOld},
	})
	if eps[0].LibraryVersion != "1.16" || eps[0].Attrs["base_image"] != "golang:1.16.4-alpine3.13" || eps[0].Attrs["direction_basis"] != "TLSClientConfig of http.Transport" {
		t.Errorf("%+v", eps[0])
	}
	// With a current toolchain the same pin is a client pin.
	e := eps[0]
	e.LibraryVersion = "1.27"
	if c := finding.Classify(e, aligned()).Code; c != finding.ClientPinned {
		t.Errorf("code %s", c)
	}
	// An outbound endpoint gets a client rig, never a server one.
	rigs, err := (Stack{}).Rig(repo.Open(realrepo.Checkout(t, realrepo.DexK8sAuthenticator)), eps[0])
	if err != nil || len(rigs) != 1 || rigs[0].Client == nil || rigs[0].Port != 0 || rigs[0].Image != "golang:1.16.4-alpine3.13" {
		t.Fatalf("rigs %+v err %v", rigs, err)
	}
	var mainGo string
	for _, f := range rigs[0].Files {
		if f.Container == "/pledge/src/main.go" {
			mainGo = string(f.Content)
		}
	}
	for _, w := range []string{"cfg.CurvePreferences = []tls.CurveID{tls.CurveID(29), tls.CurveID(23), tls.CurveID(24), tls.CurveID(25)}", "cfg.MinVersion = 0x0303", "tls.DialWithDialer"} {
		if !strings.Contains(mainGo, w) {
			t.Errorf("generated client lacks %q\n%s", w, mainGo)
		}
	}
	if strings.Contains(mainGo, "ListenAndServe") || !strings.HasPrefix(rigs[0].Notes[0], "extract: compiled a generated Go TLS client") {
		t.Errorf("not a client rig: %v", rigs[0].Notes)
	}
}

// homelab_status_site: ENV GODEBUG=tlsmlkem=0 in the backend image. The
// backend serves plain HTTP, so the setting only affects outbound TLS.
func TestDetectHomelabGodebugEnv(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.HomelabStatusSite)
	eps := detect(t, dir)
	check(t, eps, []want{{"backend/Dockerfile", 22, finding.Outbound, nil, finding.PQDisabled}})
	if eps[0].PQDisabled != "GODEBUG tlsmlkem=0" || eps[0].LibraryVersion != "1.27" || eps[0].Attrs["go_directive"] != "1.27.3" {
		t.Errorf("%+v", eps[0])
	}
	// The recipe removes the instruction and nothing else.
	r := repo.Open(dir)
	before, _ := r.Read("backend/Dockerfile")
	ch, err := Stack{}.Fix(r, eps[0], aligned(), fixContext())
	if err != nil {
		t.Fatal(err)
	}
	after, _ := r.Read("backend/Dockerfile")
	if string(after) != strings.Replace(string(before), "ENV GODEBUG=tlsmlkem=0\n", "", 1) || len(after) == len(before) {
		t.Errorf("Dockerfile after:\n%s", after)
	}
	if len(ch.Notes) == 0 || !strings.Contains(ch.Notes[0], "on purpose") {
		t.Errorf("notes: %v", ch.Notes)
	}
	if len(detect(t, dir)) != 0 {
		t.Error("finding still present after the edit")
	}
}

// grafana-zabbix: "godebug tlsmlkem=0" in go.mod of a plugin that only dials out.
func TestDetectGrafanaZabbixGodebugDirective(t *testing.T) {
	dir := realrepo.Checkout(t, realrepo.GrafanaZabbix)
	eps := detect(t, dir)
	check(t, eps, []want{{"go.mod", 9, finding.Outbound, nil, finding.PQDisabled}})
	// An outbound-only setting is tested on Go's default client with the setting.
	if rigs, err := (Stack{}).Rig(repo.Open(dir), eps[0]); err != nil || rigs[0].Client == nil || !strings.Contains(rigs[0].Notes[0], "GODEBUG tlsmlkem=0 (go.mod)") {
		t.Errorf("outbound-only setting: %v %+v", err, rigs)
	}
	r := repo.Open(dir)
	before, _ := r.Read("go.mod")
	if _, err := (Stack{}).Fix(r, eps[0], aligned(), fixContext()); err != nil {
		t.Fatal(err)
	}
	after, _ := r.Read("go.mod")
	if string(after) != strings.Replace(string(before), "godebug tlsmlkem=0\n", "", 1) || len(after) == len(before) {
		t.Errorf("go.mod edit touched other bytes")
	}
}

// A server governed by "godebug tlsmlkem=0" in its go.mod pins nothing
// itself; its endpoint records which flag switches the hybrid off, so the
// confirmed finding can name it.
func TestServerUnderGodebugRecordsTheFlag(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"go.mod":  "module example.test/web\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
		"main.go": "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\n\nfunc main() {\n\tsrv := &http.Server{Addr: \":8443\", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}\n\tsrv.ListenAndServeTLS(\"tls.crt\", \"tls.key\")\n}\n"})
	var srv, flag *finding.Endpoint
	eps := detect(t, dir)
	for i := range eps {
		switch eps[i].File {
		case "main.go":
			srv = &eps[i]
		case "go.mod":
			flag = &eps[i]
		}
	}
	if srv == nil || flag == nil {
		t.Fatalf("endpoints: %+v", eps)
	}
	if got := srv.Attrs[finding.AttrPQDisabledBy]; got != "GODEBUG tlsmlkem=0 (go.mod:5)" {
		t.Errorf("server endpoint names %q", got)
	}
	if srv.PQDisabled != "" || srv.GroupsSet {
		t.Errorf("server endpoint: %+v", srv)
	}
	if flag.Attrs[finding.AttrPQDisabledBy] != "" {
		t.Errorf("the flag's own endpoint already carries PQDisabled: %+v", flag.Attrs)
	}
}
