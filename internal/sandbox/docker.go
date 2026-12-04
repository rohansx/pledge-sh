// Package sandbox builds and runs customer services in isolated containers.
//
// Every job gets its own internal network with no route out, so tests run
// with no network access. Containers get hard CPU, memory and process limits
// and are destroyed when the job ends. No credentials are ever passed in.
//
// The container runtime is configurable: runc for local development, gVisor
// (runsc) or a Firecracker-backed runtime in production.
package sandbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
)

// Docker drives a Docker-compatible CLI.
type Docker struct {
	Runtime string // e.g. "runsc"; empty uses the daemon default
	// BuildNetwork is the network mode for image builds. Builds need package
	// registries; production restricts this to an allow-listed egress proxy.
	BuildNetwork string
}

// Available reports whether a Docker daemon answers.
func Available() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "docker", "version", "--format", "{{.Server.Version}}").Run() == nil
}

// Limits are hard resource caps for one container.
type Limits struct {
	Memory string // e.g. "1g"
	CPUs   string // e.g. "2"
	Pids   int
}

// DefaultLimits apply when a RunSpec sets none.
var DefaultLimits = Limits{Memory: "1g", CPUs: "2", Pids: 512}

// Mount is a bind mount; everything is read-only unless RW is set.
type Mount struct {
	Host, Container string
	RW              bool
}

// RunSpec describes one container.
type RunSpec struct {
	Image      string
	Name       string
	Network    string // an internal network from NewNetwork, or "none"
	Mounts     []Mount
	Env        map[string]string
	Entrypoint string
	Cmd        []string
	Limits     Limits
	User       string
	Workdir    string
}

// Container is a started container.
type Container struct {
	ID string
	IP string
}

// RateLimited reports whether a log shows the registry throttling requests.
func RateLimited(log string) bool {
	l := strings.ToLower(log)
	return strings.Contains(l, "429 too many requests") || strings.Contains(l, "toomanyrequests") || strings.Contains(l, "rate limit")
}

func run(ctx context.Context, args ...string) (string, error) { return runEnv(ctx, nil, args...) }

func runEnv(ctx context.Context, env []string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("docker %s: %w", args[0], err)
	}
	return out.String(), nil
}

// RandomName returns a unique resource name with the given prefix.
func RandomName(prefix string) string {
	b := make([]byte, 5)
	rand.Read(b)
	return prefix + "-" + hex.EncodeToString(b)
}

// NewNetwork creates an internal network: containers on it reach each other
// and the host can reach them, but nothing on it can reach the outside.
func (d *Docker) NewNetwork(ctx context.Context) (string, error) {
	name := RandomName("pledge-net")
	if out, err := run(ctx, "network", "create", "--internal", name); err != nil {
		return "", fmt.Errorf("%w: %s", err, out)
	}
	return name, nil
}

// RemoveNetwork deletes a job network.
func (d *Docker) RemoveNetwork(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	run(ctx, "network", "rm", name)
}

// BuildSpec describes an image build.
type BuildSpec struct {
	ContextDir string
	Dockerfile string // path; empty means ContextDir/Dockerfile
	Tag        string
	BuildArgs  map[string]string
}

// Build builds an image and returns its ID and the build log.
func (d *Docker) Build(ctx context.Context, spec BuildSpec) (id, log string, err error) {
	args := []string{"build", "--progress=plain", "-t", spec.Tag}
	if spec.Dockerfile != "" {
		args = append(args, "-f", spec.Dockerfile)
	}
	if d.BuildNetwork != "" {
		args = append(args, "--network", d.BuildNetwork)
	}
	for k, v := range spec.BuildArgs {
		args = append(args, "--build-arg", k+"="+v)
	}
	args = append(args, spec.ContextDir)
	log, err = run(ctx, args...)
	if err != nil && RateLimited(log) {
		// The registry refused a metadata request. The classic builder uses
		// base images already in the local store without asking the registry.
		var legacyLog string
		legacyLog, err = runEnv(ctx, []string{"DOCKER_BUILDKIT=0"}, args...)
		log += "\n[registry rate limit; retried with the classic builder]\n" + legacyLog
	}
	if err != nil {
		return "", log, err
	}
	id, err = d.ImageID(ctx, spec.Tag)
	return id, log, err
}

// ImageID returns the content-addressed ID of a local image.
func (d *Docker) ImageID(ctx context.Context, image string) (string, error) {
	out, err := run(ctx, "image", "inspect", "--format", "{{.Id}}", image)
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return strings.TrimSpace(out), nil
}

// Pull fetches an image if it is not present locally.
func (d *Docker) Pull(ctx context.Context, image string) error {
	if _, err := d.ImageID(ctx, image); err == nil {
		return nil
	}
	var out string
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		out, err = run(ctx, "pull", "-q", image)
		if err == nil {
			return nil
		}
		if !RateLimited(out) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(15*(attempt+1)) * time.Second):
		}
	}
	return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
}

func (d *Docker) runArgs(spec RunSpec) []string {
	lim := spec.Limits
	if lim == (Limits{}) {
		lim = DefaultLimits
	}
	args := []string{"--cap-drop", "NET_RAW", "--security-opt", "no-new-privileges"}
	if d.Runtime != "" {
		args = append(args, "--runtime", d.Runtime)
	}
	if spec.Name != "" {
		args = append(args, "--name", spec.Name)
	}
	network := spec.Network
	if network == "" {
		network = "none"
	}
	args = append(args, "--network", network)
	if lim.Memory != "" {
		args = append(args, "--memory", lim.Memory)
	}
	if lim.CPUs != "" {
		args = append(args, "--cpus", lim.CPUs)
	}
	if lim.Pids > 0 {
		args = append(args, "--pids-limit", fmt.Sprint(lim.Pids))
	}
	for _, m := range spec.Mounts {
		v := m.Host + ":" + m.Container
		if !m.RW {
			v += ":ro"
		}
		args = append(args, "-v", v)
	}
	for k, v := range spec.Env {
		args = append(args, "-e", k+"="+v)
	}
	if spec.User != "" {
		args = append(args, "--user", spec.User)
	}
	if spec.Workdir != "" {
		args = append(args, "-w", spec.Workdir)
	}
	if spec.Entrypoint != "" {
		args = append(args, "--entrypoint", spec.Entrypoint)
	}
	args = append(args, spec.Image)
	return append(args, spec.Cmd...)
}

// Routable reports whether this process can reach containers on a Docker
// network by their addresses. The harness dials test containers directly, so
// the worker must share a network namespace with the daemon (the same host,
// or a sidecar whose namespace it joins). Otherwise a container address
// either goes nowhere or, worse, belongs to some unrelated machine, and the
// handshake tests would judge the wrong server.
func (d *Docker) Routable(ctx context.Context, network string) error {
	out, err := run(ctx, "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", network)
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	return routable(strings.TrimSpace(out), network)
}

func routable(gateways, network string) error {
	local := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			local[ipn.IP.String()] = true
		}
	}
	for _, g := range strings.Fields(gateways) {
		if ip := net.ParseIP(g); ip != nil && local[ip.String()] {
			return nil
		}
	}
	return fmt.Errorf("sandbox: containers on network %s (gateway %q) are not reachable from this process: no local interface holds the gateway address. Run the worker in the Docker daemon's network namespace", network, gateways)
}

// Start runs a container in the background and returns its address.
func (d *Docker) Start(ctx context.Context, spec RunSpec) (*Container, error) {
	if spec.Name == "" {
		spec.Name = RandomName("pledge-svc")
	}
	if n := spec.Network; n != "" && n != "none" && n != "host" {
		if err := d.Routable(ctx, n); err != nil {
			return nil, err
		}
	}
	out, err := run(ctx, append([]string{"run", "-d"}, d.runArgs(spec)...)...)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(out))
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	c := &Container{ID: strings.TrimSpace(lines[len(lines)-1])}
	ip, _ := run(ctx, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", c.ID)
	c.IP = strings.TrimSpace(strings.Split(strings.TrimSpace(ip)+" ", " ")[0])
	return c, nil
}

// RunOnce runs a container to completion and returns its combined output.
func (d *Docker) RunOnce(ctx context.Context, spec RunSpec) (string, error) {
	return run(ctx, append([]string{"run", "--rm"}, d.runArgs(spec)...)...)
}

// Exec runs a command inside a running container.
func (d *Docker) Exec(ctx context.Context, id string, cmd ...string) (string, error) {
	return run(ctx, append([]string{"exec", id}, cmd...)...)
}

// Running reports whether the container is still up.
func (d *Docker) Running(ctx context.Context, id string) bool {
	out, err := run(ctx, "inspect", "--format", "{{.State.Running}}", id)
	return err == nil && strings.TrimSpace(out) == "true"
}

// Logs returns the container's output so far.
func (d *Docker) Logs(ctx context.Context, id string) string {
	out, _ := run(ctx, "logs", "--tail", "400", id)
	return out
}

// Remove force-removes a container.
func (d *Docker) Remove(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run(ctx, "rm", "-f", "-v", id)
}

// WaitPort waits until addr accepts TCP connections, or the container dies.
func (d *Docker) WaitPort(ctx context.Context, c *Container, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			conn.Close()
			return nil
		}
		if c != nil && !d.Running(ctx, c.ID) {
			return fmt.Errorf("container exited before listening on %s:\n%s", addr, tailLines(d.Logs(ctx, c.ID), 40))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	logs := ""
	if c != nil {
		logs = tailLines(d.Logs(ctx, c.ID), 40)
	}
	return fmt.Errorf("nothing listening on %s after %s:\n%s", addr, timeout, logs)
}

func tailLines(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// Pinned client images. Built from clients/ in this repository.
const (
	OpenSSL35Image = "pledge/client-openssl35:1"
	OpenSSL30Image = "pledge/client-openssl30:1"
)

var (
	negotiatedRE = regexp.MustCompile(`Negotiated TLS1\.3 group: (\S+)`)
	tempKeyRE    = regexp.MustCompile(`Server Temp Key: (?:ECDH, )?([A-Za-z0-9-]+)`)
	cipherRE     = regexp.MustCompile(`(?m)^New, (TLSv1\.[23]), Cipher is \S+`)
)

// ParseSClient extracts the negotiated group from openssl s_client output.
func ParseSClient(out string) (group string, connected bool) {
	connected = cipherRE.MatchString(out)
	if m := negotiatedRE.FindStringSubmatch(out); m != nil {
		return m[1], connected
	}
	if m := tempKeyRE.FindStringSubmatch(out); m != nil {
		g := strings.TrimSuffix(m[1], ",")
		switch g {
		case "prime256v1", "secp256r1":
			g = "P-256"
		case "secp384r1":
			g = "P-384"
		case "secp521r1":
			g = "P-521"
		}
		return g, connected
	}
	return "", connected
}

// OpenSSLClients returns the third-party clients of the client matrix, run in
// pinned containers on the job network. Images that are missing are skipped.
func (d *Docker) OpenSSLClients(ctx context.Context, network, addr, serverName string) []harness.ExternalClient {
	sclient := func(image string) func() (string, error) {
		return func() (string, error) {
			cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			script := fmt.Sprintf("openssl s_client -connect %s -servername %s </dev/null 2>&1; true", shellQuote(addr), shellQuote(serverName))
			return d.RunOnce(cctx, RunSpec{Image: image, Network: network, Entrypoint: "sh", Cmd: []string{"-c", script},
				Limits: Limits{Memory: "256m", CPUs: "1", Pids: 64}})
		}
	}
	var out []harness.ExternalClient
	if _, err := d.ImageID(ctx, OpenSSL35Image); err == nil {
		out = append(out, harness.ExternalClient{ID: "X1", Name: "OpenSSL 3.5 s_client, default groups",
			SupportsPQ: true, Run: sclient(OpenSSL35Image), ParseGroup: ParseSClient})
	}
	if _, err := d.ImageID(ctx, OpenSSL30Image); err == nil {
		out = append(out, harness.ExternalClient{ID: "X2", Name: "OpenSSL 3.0 s_client (no ML-KEM), default groups",
			Run: sclient(OpenSSL30Image), ParseGroup: ParseSClient})
	}
	return out
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// ErrNoDocker is returned when no daemon is reachable.
var ErrNoDocker = errors.New("sandbox: no container runtime available")
