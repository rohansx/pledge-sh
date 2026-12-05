// Package verify runs one endpoint in the sandbox and judges it with the
// harness. It is used twice per fix: on the unchanged working copy (the
// baseline) and on the branch. No model is involved anywhere in this package.
package verify

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Session holds what must stay constant between the baseline run and the
// run on the branch: above all the throwaway certificate, so T8 can tell
// whether the change touched authentication.
type Session struct {
	D       *sandbox.Docker
	CertPEM []byte
	KeyPEM  []byte
	dir     string
	// StartTimeout bounds how long a service may take to listen.
	StartTimeout time.Duration
	// ExternalClients enables the third-party OpenSSL client containers.
	ExternalClients bool

	// rsaCertPEM and rsaKeyPEM are a second throwaway certificate with an RSA
	// key, made on first use for the client suite's TLS 1.2 test.
	rsaCertPEM, rsaKeyPEM []byte
}

// NewSession creates a session with a fresh throwaway certificate.
func NewSession(d *sandbox.Docker) (*Session, error) {
	if !sandbox.Available() {
		return nil, sandbox.ErrNoDocker
	}
	dir, err := os.MkdirTemp("", "pledge-verify-")
	if err != nil {
		return nil, err
	}
	cert, key, err := throwawayCert()
	if err != nil {
		return nil, err
	}
	return &Session{D: d, CertPEM: cert, KeyPEM: key, dir: dir, StartTimeout: 60 * time.Second, ExternalClients: true}, nil
}

// Close removes the session's staging files.
func (s *Session) Close() { os.RemoveAll(s.dir) }

func throwawayCert() (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pledge-throwaway.test", Organization: []string{"Pledge test certificate, not for production"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(72 * time.Hour),
		DNSNames:     []string{"pledge-throwaway.test", "localhost", "*.test", "*.example", "*.localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), nil
}

// BuildError means the image did not build; Log is what the model sees next.
type BuildError struct{ Log string }

func (e *BuildError) Error() string { return "image build failed" }

// StartError means the service did not come up.
type StartError struct{ Log string }

func (e *StartError) Error() string { return "service did not start: " + firstLine(e.Log) }

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// Result is one verified run.
type Result struct {
	Report  *harness.Report
	ImageID string
	Live    stack.LiveFacts
	Log     string // build and container log
}

// SuiteEnv is what a registered suite gets to work with.
type SuiteEnv struct {
	Session     *Session
	Rig         *stack.Rig
	Opts        Options
	Addr        string // host:port of the running service
	Network     string // the job's internal network
	ContainerID string
	// Exec runs a command inside the service container.
	Exec func(cmd ...string) (string, error)
}

// SuiteFunc judges a running service and returns a report in the same shape
// the TLS harness produces, so records and pull requests treat all layers alike.
type SuiteFunc func(ctx context.Context, env SuiteEnv) (*harness.Report, error)

var suites = map[string]SuiteFunc{}

// RegisterSuite installs the test suite for rigs that name it in Rig.Suite.
func RegisterSuite(name string, fn SuiteFunc) { suites[name] = fn }

// Options tune one run.
type Options struct {
	KX policy.KX
	// Policy is the whole policy, for suites beyond TLS key exchange.
	Policy   *policy.Policy
	Baseline *harness.Report
	// SmokeCmd is the repository's own test command, run in the service image
	// with the working copy mounted read-only and no network.
	SmokeCmd []string
}

// Run stages the rig, builds or pulls its image, starts the service on an
// internal network with no route out, and runs the harness against it.
func (s *Session) Run(ctx context.Context, repoDir string, rig *stack.Rig, opts Options) (*Result, error) {
	if rig.Staging != "" {
		return s.runStaging(rig, opts)
	}
	res := &Result{}
	stage, err := os.MkdirTemp(s.dir, "stage-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	os.Chmod(stage, 0o755)

	var mounts []sandbox.Mount
	staged := map[string]string{} // container dir -> host dir
	for i, d := range rig.Dirs {
		host := filepath.Join(stage, fmt.Sprintf("dir%d", i))
		src := filepath.Join(repoDir, filepath.FromSlash(d.RepoRel))
		if out, err := exec.Command("cp", "-a", src, host).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("verify: stage %s: %v: %s", d.RepoRel, err, out)
		}
		os.RemoveAll(filepath.Join(host, ".git"))
		exec.Command("chmod", "-R", "a+rX", host).Run()
		staged[strings.TrimSuffix(d.Container, "/")] = host
		mounts = append(mounts, sandbox.Mount{Host: host, Container: d.Container})
	}
	for i, f := range rig.Files {
		content := f.Content
		switch f.Cert {
		case "cert", "chain":
			content = s.CertPEM
		case "key":
			content = s.KeyPEM
		case "roots":
			// What a client rig trusts: every certificate the client
			// suite's test servers present.
			roots, err := s.clientRoots()
			if err != nil {
				return nil, err
			}
			content = roots
		case "certkey":
			// One PEM file holding the certificate followed by its key (HAProxy "crt").
			content = append(append([]byte{}, s.CertPEM...), s.KeyPEM...)
		}
		mode := os.FileMode(0o644)
		if f.Mode != 0 {
			mode = os.FileMode(f.Mode)
		}
		placed := false
		for cdir, host := range staged {
			if strings.HasPrefix(f.Container, cdir+"/") {
				p := filepath.Join(host, filepath.FromSlash(strings.TrimPrefix(f.Container, cdir+"/")))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					return nil, err
				}
				os.Remove(p)
				if err := os.WriteFile(p, content, mode); err != nil {
					return nil, err
				}
				placed = true
				break
			}
		}
		if !placed {
			host := filepath.Join(stage, fmt.Sprintf("file%d", i))
			if err := os.WriteFile(host, content, mode); err != nil {
				return nil, err
			}
			mounts = append(mounts, sandbox.Mount{Host: host, Container: f.Container})
		}
	}

	if rig.SessionDir != "" {
		host := filepath.Join(s.dir, "session")
		if err := os.MkdirAll(host, 0o777); err != nil {
			return nil, err
		}
		os.Chmod(host, 0o777)
		mounts = append(mounts, sandbox.Mount{Host: host, Container: rig.SessionDir, RW: true})
	}

	img := rig.Image
	if rig.Build != nil {
		tag := sandbox.RandomName("pledge-build")
		df := ""
		if rig.Build.DockerfileRel != "" {
			df = filepath.Join(repoDir, filepath.FromSlash(rig.Build.DockerfileRel))
		}
		bctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
		spec := sandbox.BuildSpec{ContextDir: filepath.Join(repoDir, filepath.FromSlash(rig.Build.ContextRel)), Dockerfile: df, Tag: tag}
		id, log, err := s.D.Build(bctx, spec)
		if err != nil && transient(log) {
			// Package mirrors fail now and then; one retry keeps that from
			// being mistaken for a broken change.
			id, log, err = s.D.Build(bctx, spec)
		}
		cancel()
		res.Log = log
		if err != nil {
			return res, &BuildError{Log: tailLines(log, 80)}
		}
		img, res.ImageID = tag, id
		defer exec.Command("docker", "image", "rm", "-f", tag).Run()
	} else {
		if err := s.D.Pull(ctx, img); err != nil {
			return nil, fmt.Errorf("verify: %w", err)
		}
		res.ImageID, _ = s.D.ImageID(ctx, img)
	}

	network, err := s.D.NewNetwork(ctx)
	if err != nil {
		return nil, err
	}
	defer s.D.RemoveNetwork(network)

	c, err := s.D.Start(ctx, sandbox.RunSpec{Image: img, Network: network, Mounts: mounts, Env: rig.Env,
		Entrypoint: rig.Entrypoint, Cmd: rig.Cmd, User: rig.User})
	if err != nil {
		return res, &StartError{Log: err.Error()}
	}
	defer s.D.Remove(c.ID)
	if rig.Client != nil {
		return s.runClient(ctx, rig, c, network, opts, res)
	}
	addr := net.JoinHostPort(c.IP, fmt.Sprint(rig.Port))
	if err := s.D.WaitPort(ctx, c, addr, s.StartTimeout); err != nil {
		res.Log += "\n" + err.Error()
		return res, &StartError{Log: err.Error()}
	}

	if len(rig.VersionCmd) > 0 {
		out, _ := s.D.Exec(ctx, c.ID, rig.VersionCmd...)
		res.Live.Raw = strings.TrimSpace(out)
		if rig.ParseVersion != nil {
			res.Live = rig.ParseVersion(out)
			res.Live.Raw = strings.TrimSpace(out)
		}
	}

	if rig.Suite != "" {
		fn, ok := suites[rig.Suite]
		if !ok {
			return nil, fmt.Errorf("verify: no test suite registered as %q", rig.Suite)
		}
		rep, err := fn(ctx, SuiteEnv{Session: s, Rig: rig, Opts: opts, Addr: addr, Network: network, ContainerID: c.ID,
			Exec: func(cmd ...string) (string, error) { return s.D.Exec(ctx, c.ID, cmd...) }})
		if err != nil {
			return res, &StartError{Log: err.Error() + "\n" + tailLines(s.D.Logs(ctx, c.ID), 40)}
		}
		res.Report = rep
		res.Log += "\n" + tailLines(s.D.Logs(ctx, c.ID), 60)
		return res, nil
	}

	hopts := harness.Options{Addr: addr, ServerName: rig.ServerName, KX: opts.KX, Baseline: opts.Baseline, HealthPath: rig.HealthPath}
	if len(rig.ConfigTest) > 0 {
		hopts.ConfigTest = func() (string, error) { return s.D.Exec(ctx, c.ID, rig.ConfigTest...) }
	}
	if len(opts.SmokeCmd) > 0 {
		hopts.Smoke = func() (string, error) {
			sctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			defer cancel()
			return s.D.RunOnce(sctx, sandbox.RunSpec{Image: img, Network: "none", Workdir: "/src",
				Mounts: []sandbox.Mount{{Host: repoDir, Container: "/src"}}, Entrypoint: opts.SmokeCmd[0], Cmd: opts.SmokeCmd[1:]})
		}
	}
	if s.ExternalClients {
		hopts.ExternalClients = s.D.OpenSSLClients(ctx, network, addr, hopts.ServerName)
	}
	rep, err := harness.Run(hopts)
	if err != nil {
		return res, &StartError{Log: err.Error() + "\n" + tailLines(s.D.Logs(ctx, c.ID), 40)}
	}

	// Cross-check the client's view against what the server logged.
	if rig.ServerLog != "" {
		want := rep.HandshakeGroup
		if want == "" {
			want = rep.Negotiated
		}
		// A server can write its line after the client has its answer; give
		// the last handshake's line a moment to arrive before reporting it
		// missing.
		out, _ := s.D.Exec(ctx, c.ID, "cat", rig.ServerLog)
		for i := 0; i < 10 && want != "" && !loggedGroup(out, want); i++ {
			time.Sleep(200 * time.Millisecond)
			out, _ = s.D.Exec(ctx, c.ID, "cat", rig.ServerLog)
		}
		t := harness.Test{ID: "S1", Name: "Server log agrees with the client", Expected: want + " in the server's log"}
		t.Pass = loggedGroup(out, want)
		t.Observed = map[bool]string{true: want + " logged", false: "not logged"}[t.Pass]
		if b, ok := opts.Baseline.Test("S1"); ok {
			t.Before = b.Observed
		}
		rep.Tests = append(rep.Tests, t)
		rep.Transcripts += "### S1 server log\n" + out + "\n"
		rep.Pass = len(rep.Failed()) == 0
	}
	res.Report = rep
	res.Log += "\n" + tailLines(s.D.Logs(ctx, c.ID), 60)
	return res, nil
}

// runStaging verifies a managed service against a customer-nominated endpoint.
func (s *Session) runStaging(rig *stack.Rig, opts Options) (*Result, error) {
	rep, err := harness.Run(harness.Options{Addr: rig.Staging, ServerName: rig.ServerName, KX: opts.KX,
		Baseline: opts.Baseline, HealthPath: rig.HealthPath})
	if err != nil {
		return nil, &StartError{Log: err.Error()}
	}
	return &Result{Report: rep}, nil
}

func transient(log string) bool {
	l := strings.ToLower(log)
	for _, sig := range []string{"temporary failure", "connection reset", "connection timed out", "could not resolve", "failed to fetch", "tls handshake timeout", "i/o timeout", "503 service", "502 bad gateway", "unexpected eof"} {
		if strings.Contains(l, sig) {
			return true
		}
	}
	return false
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// loggedGroup reports whether a server log names the group the client
// negotiated. A log line can name it in any spelling probe accepts
// ("prime256v1" for P-256), or by its codepoint: nginx before 1.27.x writes
// a group with no OpenSSL NID as hex, so the ingress-nginx v1.15.1
// controller (nginx 1.27.1, OpenSSL 3.5.5) logs X25519MLKEM768 as "0x11ec".
func loggedGroup(log, want string) bool {
	g, ok := probe.ParseGroup(want)
	if want == "" || !ok {
		return want != "" && strings.Contains(strings.ToLower(log), strings.ToLower(want))
	}
	for _, f := range strings.FieldsFunc(strings.ToLower(log), func(r rune) bool {
		return !(r == '-' || r == '_' || r == '.' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z'))
	}) {
		if strings.HasPrefix(f, "0x") {
			var v uint64
			if _, err := fmt.Sscanf(f, "0x%x", &v); err == nil && probe.Group(v) == g {
				return true
			}
			continue
		}
		if lg, ok := probe.ParseGroup(f); ok && lg == g {
			return true
		}
	}
	return false
}
