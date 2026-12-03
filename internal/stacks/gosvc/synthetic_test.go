package gosvc

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

func fixContext() stack.FixContext {
	return stack.FixContext{Attempt: 1, Baseline: &harness.Report{}}
}

const serverSrc = `package main

import (
	stdtls "crypto/tls"
	"net"
	"net/http"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func server() {
	cfg := &stdtls.Config{
		MinVersion: stdtls.VersionTLS12,
		MaxVersion: stdtls.VersionTLS12, // legacy load balancer
	}
	cfg.CurvePreferences = []stdtls.CurveID{
		stdtls.X25519,
		stdtls.CurveID(23),
	}
	ln, _ := stdtls.Listen("tcp", ":8443", cfg)
	http.Serve(ln, nil)
}

func client() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &stdtls.Config{
		CurvePreferences: []stdtls.CurveID{stdtls.CurveP256}}}}
}

func dial() {
	c := &stdtls.Config{MaxVersion: stdtls.VersionTLS12}
	stdtls.Dial("tcp", "db:5432", c)
}

func grpcServer() *grpc.Server {
	return grpc.NewServer(grpc.Creds(credentials.NewTLS(&stdtls.Config{CurvePreferences: []stdtls.CurveID{stdtls.CurveP384, stdtls.X25519MLKEM768}})))
}

func grpcClient() {
	grpc.Dial("x", grpc.WithTransportCredentials(credentials.NewTLS(&stdtls.Config{CurvePreferences: curves()})))
}

func helper() *stdtls.Config {
	return &stdtls.Config{CurvePreferences: []stdtls.CurveID{stdtls.X25519}}
}

func plain() {
	_ = &stdtls.Config{InsecureSkipVerify: true}
	var l net.Listener
	_ = l
}
`

func TestSyntheticClassification(t *testing.T) {
	dir := writeTree(t, map[string]string{"go.mod": "module x\n\ngo 1.24\n\ntoolchain go1.22.1\n", "srv/main.go": serverSrc,
		"srv/main_test.go": "package main\nimport \"crypto/tls\"\nvar _ = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}\n"})
	eps := detect(t, dir)
	type row struct {
		fn     string
		dir    finding.Direction
		groups string
		tls13  bool
	}
	var got []row
	for _, e := range eps {
		got = append(got, row{e.Name, e.Direction, strings.Join(e.Groups, ","), e.TLS13})
	}
	wantRows := []row{
		{"server", finding.Inbound, "X25519,P-256", false},
		{"client", finding.Outbound, "P-256", true},
		{"dial", finding.Outbound, "", false},
		{"grpcServer", finding.Inbound, "P-384,X25519MLKEM768", true},
		{"grpcClient", finding.Outbound, "", true},
		{"helper", finding.Inbound, "X25519", true}, // unknown use; the file listens
	}
	if len(got) != len(wantRows) {
		t.Fatalf("got %+v", got)
	}
	for i := range wantRows {
		if got[i] != wantRows[i] {
			t.Errorf("row %d: got %+v want %+v", i, got[i], wantRows[i])
		}
	}
	if !strings.HasPrefix(eps[5].Attrs["direction_basis"], "unknown: returned from helper; treated as inbound") {
		t.Errorf("basis: %q", eps[5].Attrs["direction_basis"])
	}
	if eps[4].Attrs["groups_expr"] != "curves()" {
		t.Errorf("non-literal list not flagged: %+v", eps[4])
	}
	// toolchain go1.22.1 has no ML-KEM.
	if eps[0].LibraryVersion != "1.22.1" || finding.Classify(eps[0], aligned()).Code != finding.LibTooOld {
		t.Errorf("%+v", eps[0])
	}
	e := eps[0]
	e.LibraryVersion = "1.27"
	if c := finding.Classify(e, aligned()).Code; c != finding.TLS12Only {
		t.Errorf("MaxVersion TLS 1.2: code %s", c)
	}
	e = eps[3]
	e.LibraryVersion = "1.27"
	if c := finding.Classify(e, aligned()).Code; c != finding.Ready {
		t.Errorf("order is ignored by crypto/tls, so P-384 before the hybrid is still the aligned profile: %s", c)
	}

	// The recipe: exact edits, gofmt-clean, idempotent IDs.
	r := repo.Open(dir)
	ch, err := Stack{}.Fix(r, eps[0], aligned(), fixContext())
	if err != nil {
		t.Fatal(err)
	}
	out, _ := r.Read("srv/main.go")
	wantSrc := strings.Replace(serverSrc, "\t\tMaxVersion: stdtls.VersionTLS12, // legacy load balancer\n", "", 1)
	wantSrc = strings.Replace(wantSrc, "[]stdtls.CurveID{\n\t\tstdtls.X25519,\n\t\tstdtls.CurveID(23),\n\t}", "[]stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.CurveP384}", 1)
	if string(out) != wantSrc {
		t.Errorf("edited file:\n%s", out)
	}
	mod, _ := r.Read("go.mod")
	if !strings.Contains(string(mod), "toolchain go1.24.0\n") || len(ch.Files) != 2 {
		t.Errorf("go.mod:\n%s\nfiles %v", mod, ch.Files)
	}
	after := detect(t, dir)
	if after[0].ID != eps[0].ID || strings.Join(after[0].Groups, ",") != "X25519MLKEM768,P-384" || !after[0].TLS13 {
		t.Errorf("after: %+v", after[0])
	}
	if c := finding.Classify(after[0], aligned()).Code; c != finding.Ready {
		t.Errorf("after: %s", c)
	}
	// Non-literal list: the recipe refuses rather than guesses.
	if _, err := (Stack{}).Fix(r, eps[4], aligned(), fixContext()); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Errorf("want unresolved, got %v", err)
	}
}

func TestInsertAndStrictProfile(t *testing.T) {
	src := "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\n\nfunc main() {\n\ts := &http.Server{\n\t\tAddr: \":8443\",\n\t\tTLSConfig: &tls.Config{\n\t\t\tMinVersion: tls.VersionTLS12,\n\t\t},\n\t}\n\ts.ListenAndServeTLS(\"/etc/tls/tls.crt\", \"/etc/tls/tls.key\")\n\te := &http.Server{TLSConfig: &tls.Config{}}\n\te.ListenAndServeTLS(\"a\", \"b\")\n}\n"
	dir := writeTree(t, map[string]string{"main.go": src})
	eps := detect(t, dir)
	if len(eps) != 2 || eps[0].GroupsSet || eps[0].GroupsRaw != "library default" {
		t.Fatalf("%+v", eps)
	}
	kx, _ := policy.ProfileKX(policy.Strict)
	kx.TLS12 = "disable"
	r := repo.Open(dir)
	for _, e := range eps {
		if _, err := (Stack{}).Fix(r, e, kx, fixContext()); err != nil {
			t.Fatal(err)
		}
	}
	out, _ := r.Read("main.go")
	want := strings.Replace(src, "\t\t\tMinVersion: tls.VersionTLS12,\n", "\t\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768},\n\t\t\tMinVersion:       tls.VersionTLS13,\n", 1)
	want = strings.Replace(want, "&tls.Config{}}", "&tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, MinVersion: tls.VersionTLS13}}", 1)
	if string(out) != want {
		t.Errorf("got:\n%s", out)
	}
}

func TestGodebugEverywhere(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"go.mod":             "module x\n\ngo 1.25\n\ngodebug (\n\thttp2client=0\n\ttlsmlkem=0\n)\n",
		"main.go":            "//go:debug tlsmlkem=0\n//go:debug panicnil=1\npackage main\n\nimport \"net/http\"\n\nfunc main() { http.ListenAndServeTLS(\":8443\", \"c\", \"k\", nil) }\n",
		"Dockerfile":         "FROM golang:1.25 AS build\nRUN go build -o /svc .\nFROM scratch\nENV A=1 GODEBUG=http2client=0,tlsmlkem=0\nCOPY --from=build /svc /svc\n",
		"docker-compose.yml": "services:\n  api:\n    build: .\n    environment:\n      - GODEBUG=tlsmlkem=0,tlskyber=0\n      - PORT=8443\n",
		"k8s/deploy.yaml":    "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: GODEBUG\n              value: \"tlsmlkem=0\"\n",
		"other/values.yaml":  "env:\n  GODEBUG: netdns=go\n",
	})
	eps := detect(t, dir)
	var got []string
	for _, e := range eps {
		if e.PQDisabled != "" {
			got = append(got, e.File+" "+e.PQDisabled+" "+string(e.Direction))
		}
	}
	wantList := []string{"Dockerfile GODEBUG tlsmlkem=0 inbound", "docker-compose.yml GODEBUG tlsmlkem=0 inbound", "docker-compose.yml GODEBUG tlskyber=0 inbound",
		"go.mod GODEBUG tlsmlkem=0 inbound", "k8s/deploy.yaml GODEBUG tlsmlkem=0 inbound", "main.go GODEBUG tlsmlkem=0 inbound"}
	if strings.Join(got, "|") != strings.Join(wantList, "|") {
		t.Fatalf("got %v", got)
	}
	r := repo.Open(dir)
	for _, e := range eps {
		if e.PQDisabled == "" {
			continue
		}
		// The listener has no tls.Config, so only the flag is removed here.
		if _, err := (Stack{}).Fix(r, e, aligned(), fixContext()); err != nil {
			t.Fatalf("%s: %v", e.File, err)
		}
	}
	for file, want := range map[string]string{
		"go.mod":             "module x\n\ngo 1.25\n\ngodebug (\n\thttp2client=0\n)\n",
		"main.go":            "//go:debug panicnil=1\npackage main\n\nimport \"net/http\"\n\nfunc main() { http.ListenAndServeTLS(\":8443\", \"c\", \"k\", nil) }\n",
		"Dockerfile":         "FROM golang:1.25 AS build\nRUN go build -o /svc .\nFROM scratch\nENV A=1 GODEBUG=http2client=0\nCOPY --from=build /svc /svc\n",
		"docker-compose.yml": "services:\n  api:\n    build: .\n    environment:\n      - GODEBUG=\n      - PORT=8443\n",
		"k8s/deploy.yaml":    "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: api\n          env:\n            - name: GODEBUG\n              value: \"\"\n",
	} {
		if out, _ := r.Read(file); string(out) != want {
			t.Errorf("%s:\n%s", file, out)
		}
	}
	// A listener on defaults cannot be brought to the profile mechanically.
	for _, e := range detect(t, dir) {
		_, err := (Stack{}).Fix(r, e, aligned(), fixContext())
		if _, ok := err.(*stack.Blocked); !ok {
			t.Errorf("want blocked for %s:%d, got %v", e.File, e.Line, err)
		}
	}
}
