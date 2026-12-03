// Package sshtest gives tests real sshd servers: it builds the stock OpenSSH
// images on first use and starts throwaway containers from them.
package sshtest

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
)

var buildMu sync.Mutex

// NeedDocker skips the test when no container runtime answers.
func NeedDocker(tb testing.TB) {
	tb.Helper()
	if testing.Short() || !sandbox.Available() {
		tb.Skip("needs docker")
	}
}

// Image makes sure a stock image exists locally, building it if necessary,
// and returns its tag. The test is skipped when it cannot be built.
func Image(tb testing.TB, tag string) string {
	tb.Helper()
	NeedDocker(tb)
	buildMu.Lock()
	defer buildMu.Unlock()
	if exec.Command("docker", "image", "inspect", tag).Run() == nil {
		return tag
	}
	df, ok := images.Dockerfile(tag)
	if !ok {
		tb.Fatalf("no Dockerfile for stock image %s", tag)
	}
	ctxDir, err := os.MkdirTemp("", "pledge-sshimage-")
	if err != nil {
		tb.Fatal(err)
	}
	defer os.RemoveAll(ctxDir)
	if err := os.WriteFile(filepath.Join(ctxDir, "Dockerfile"), df, 0o644); err != nil {
		tb.Fatal(err)
	}
	if images.NeedsSource(tag) {
		src, err := realrepo.Path(realrepo.OpenSSHPortable)
		if err != nil {
			tb.Skipf("cannot fetch the OpenSSH source (offline?): %v", err)
		}
		dst := filepath.Join(ctxDir, "src")
		if out, err := exec.Command("cp", "-a", src, dst).CombinedOutput(); err != nil {
			tb.Fatalf("copy source: %v: %s", err, out)
		}
		os.RemoveAll(filepath.Join(dst, ".git"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "build", "-t", tag, ctxDir).CombinedOutput(); err != nil {
		tb.Skipf("cannot build stock image %s: %v\n%s", tag, err, tail(string(out), 30))
	}
	return tag
}

func tail(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// startScript generates throwaway host keys inside the container and starts
// sshd. Probes open many unauthenticated connections from one address, which
// OpenSSH 9.8 and newer penalise; the penalty is switched off where the
// option exists.
const startScript = `set -e
ssh-keygen -A >/dev/null
mkdir -p /run/sshd
extra=""
if /usr/sbin/sshd -t -f /dev/null -o PerSourcePenalties=no 2>/dev/null; then extra="-o PerSourcePenalties=no"; fi
exec /usr/sbin/sshd -D -e -f /pledge/sshd_config -o MaxStartups=100 $extra`

// Server is a running sshd in a throwaway container.
type Server struct {
	Addr string
	ID   string
	d    *sandbox.Docker
}

// Exec runs a command inside the server container.
func (s *Server) Exec(cmd ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return s.d.Exec(ctx, s.ID, cmd...)
}

// Start runs sshd from a stock image with the given sshd_config. Host keys
// of every type the image's ssh-keygen knows are generated inside the
// container before sshd starts. The container and its network are removed
// when the test ends.
func Start(tb testing.TB, tag, config string) *Server {
	tb.Helper()
	Image(tb, tag)
	d := &sandbox.Docker{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	network, err := d.NewNetwork(ctx)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { d.RemoveNetwork(network) })
	dir := tb.TempDir()
	os.Chmod(dir, 0o755)
	conf := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(conf, []byte(config), 0o644); err != nil {
		tb.Fatal(err)
	}
	c, err := d.Start(ctx, sandbox.RunSpec{Image: tag, Network: network,
		Mounts:     []sandbox.Mount{{Host: conf, Container: "/pledge/sshd_config"}},
		Entrypoint: "sh", Cmd: []string{"-c", startScript}})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { d.Remove(c.ID) })
	addr := net.JoinHostPort(c.IP, "22")
	if err := d.WaitPort(ctx, c, addr, 30*time.Second); err != nil {
		tb.Fatal(err)
	}
	return &Server{Addr: addr, ID: c.ID, d: d}
}
