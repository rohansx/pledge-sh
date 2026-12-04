package sshharness

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
	"github.com/pledge-dev/pledge/internal/verify"
)

// Peer images: real sshd binaries the client and user key suites log in to.
// They are the stock images the OpenSSH stack tests servers on; the suites
// never pull anything else.
var (
	PeerCurrent = images.OpenSSH106 // has ssh-mldsa44-ed25519 and mlkem768x25519-sha256
	PeerOld     = images.OpenSSH96  // has neither: the staged rotation must keep it reachable
)

// peer is a throwaway sshd started by a suite on the job's internal network.
// Port 22 serves every host key type the image's ssh-keygen -A creates; on
// an image that knows ssh-mldsa44-ed25519, port 2222 serves only that key,
// which is what a server looks like after phase 2 of the host key rotation.
type peer struct {
	image   string
	ip      string
	id      string
	version string
	d       *sandbox.Docker
	ctx     context.Context
	// hostKeys maps a key type to its public key line, as served on port 22.
	hostKeys map[string]string
	hybrid   bool // port 2222 is up
}

// peerScript starts sshd with root login by key only. Probes from one
// address are not penalised (OpenSSH 9.8 and newer would).
const peerScript = `set -e
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
ssh-keygen -A >/dev/null 2>&1
mkdir -p /run/sshd /var/empty /root/.ssh
chmod 700 /root/.ssh
touch /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
cat > /pledge-peer.conf <<'EOF'
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthorizedKeysFile .ssh/authorized_keys
LogLevel VERBOSE
MaxStartups 100
EOF
extra=""
if "$SSHD" -t -f /pledge-peer.conf -o PerSourcePenalties=no 2>/dev/null; then extra="-o PerSourcePenalties=no"; fi
if [ -f /etc/ssh/ssh_host_mldsa44_ed25519_key ]; then
  "$SSHD" -f /pledge-peer.conf -p 2222 -o HostKey=/etc/ssh/ssh_host_mldsa44_ed25519_key -E /tmp/sshd-2222.log $extra
fi
exec "$SSHD" -D -e -f /pledge-peer.conf -p 22 $extra`

var versionLineRE = regexp.MustCompile(`OpenSSH_([0-9][^\s,]*)`)

// startPeer runs one sshd image on the suite's network and reads its host
// keys. The container is removed when stop is called.
func startPeer(ctx context.Context, env verify.SuiteEnv, image string) (*peer, error) {
	if env.Session == nil || env.Session.D == nil || env.Network == "" {
		return nil, fmt.Errorf("sshharness: no sandbox to start a peer sshd in")
	}
	d := env.Session.D
	if err := d.Pull(ctx, image); err != nil {
		return nil, fmt.Errorf("sshharness: peer image %s: %w", image, err)
	}
	c, err := d.Start(ctx, sandbox.RunSpec{Image: image, Network: env.Network, Entrypoint: "sh", Cmd: []string{"-c", peerScript}, User: "0"})
	if err != nil {
		return nil, fmt.Errorf("sshharness: start peer %s: %w", image, err)
	}
	p := &peer{image: image, ip: c.IP, id: c.ID, d: d, ctx: ctx, hostKeys: map[string]string{}}
	if err := d.WaitPort(ctx, c, net.JoinHostPort(c.IP, "22"), 60*time.Second); err != nil {
		p.stop()
		return nil, fmt.Errorf("sshharness: peer %s did not start: %w\n%s", image, err, d.Logs(ctx, c.ID))
	}
	out, _ := p.exec("sh", "-c", "for f in /etc/ssh/ssh_host_*_key.pub; do cat \"$f\"; done; (sshd -V || /usr/sbin/sshd -V) 2>&1; true")
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasPrefix(f[1], "AAAA") {
			p.hostKeys[f[0]] = f[0] + " " + f[1]
		}
	}
	if m := versionLineRE.FindStringSubmatch(out); m != nil {
		p.version = m[1]
	}
	if _, ok := p.hostKeys[HybridKey]; ok {
		if err := d.WaitPort(ctx, c, net.JoinHostPort(c.IP, "2222"), 30*time.Second); err == nil {
			p.hybrid = true
		}
	}
	return p, nil
}

func (p *peer) exec(cmd ...string) (string, error) { return p.d.Exec(p.ctx, p.id, cmd...) }

func (p *peer) stop() {
	if p != nil && p.id != "" {
		p.d.Remove(p.id)
	}
}

// authorize appends public key lines to root's authorized_keys.
func (p *peer) authorize(lines ...string) error {
	var sb strings.Builder
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			sb.WriteString(l + "\n")
		}
	}
	_, err := p.exec("sh", "-c", "cat >> /root/.ssh/authorized_keys <<'EOF'\n"+sb.String()+"EOF")
	return err
}

// knownHosts renders known_hosts lines for an alias from the peer's keys of
// the given types (all classical ones when types is empty).
func (p *peer) knownHosts(alias string, types ...string) string {
	var sb strings.Builder
	if len(types) == 0 {
		for t := range p.hostKeys {
			if t != HybridKey {
				types = append(types, t)
			}
		}
	}
	for _, t := range types {
		if k, ok := p.hostKeys[t]; ok {
			sb.WriteString(alias + " " + k + "\n")
		}
	}
	return sb.String()
}

// HybridKey is the key type the rotation moves to.
const HybridKey = "ssh-mldsa44-ed25519"

// writeFile writes content to a path inside a container through Exec.
func writeFile(exec func(cmd ...string) (string, error), path, content string) error {
	_, err := exec("sh", "-c", "mkdir -p \"$(dirname '"+path+"')\" && cat > '"+path+"' <<'PLEDGE_EOF'\n"+content+"PLEDGE_EOF")
	return err
}

// exitRE reads the exit status the generated command lines append.
var exitRE = regexp.MustCompile(`pledge-exit=(\d+)`)

func exitCode(out string) int {
	m := exitRE.FindAllStringSubmatch(out, -1)
	if len(m) == 0 {
		return -1
	}
	n := 0
	fmt.Sscan(m[len(m)-1][1], &n)
	return n
}
