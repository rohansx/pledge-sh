package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/testutil"
)

func nginxConf(curve string) string {
	return `events {}
http { server { listen 443 ssl; ssl_certificate /c/cert.pem; ssl_certificate_key /c/key.pem;
 ssl_protocols TLSv1.2 TLSv1.3; ` + curve + `
 location / { return 200 "ok\n"; } } }
`
}

func startNginx(t *testing.T, d *Docker, network, curve string) *Container {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	_, cert, key := testutil.SelfSigned(t, "kx.test")
	for name, data := range map[string][]byte{"cert.pem": cert, "key.pem": key, "nginx.conf": []byte(nginxConf(curve))} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	c, err := d.Start(ctx, RunSpec{Image: "nginx:1.29", Network: network, Mounts: []Mount{
		{Host: dir, Container: "/c"}, {Host: filepath.Join(dir, "nginx.conf"), Container: "/etc/nginx/nginx.conf"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Remove(c.ID) })
	if err := d.WaitPort(ctx, c, c.IP+":443", 20*time.Second); err != nil {
		t.Fatal(err)
	}
	return c
}

// The spec's illustrative config uses a colon between the hybrid and P-384.
// On real nginx with OpenSSL 3.5 that is a silent fallback trap; the slash
// (tier separator) form is what passes T2.
func TestNginxColonIsATrapSlashIsNot(t *testing.T) {
	if testing.Short() || !Available() {
		t.Skip("needs docker")
	}
	d := &Docker{}
	ctx := context.Background()
	network, err := d.NewNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.RemoveNetwork(network) })
	kx, _ := policy.ProfileKX(policy.Aligned)

	colon := startNginx(t, d, network, "ssl_ecdh_curve X25519MLKEM768:secp384r1;")
	rep, err := harness.Run(harness.Options{Addr: colon.IP + ":443", ServerName: "kx.test", KX: kx, HealthPath: "/",
		ConfigTest: func() (string, error) { return d.Exec(ctx, colon.ID, "nginx", "-t") }})
	if err != nil {
		t.Fatal(err)
	}
	if got := rep.Failed(); len(got) != 1 || got[0] != "T2" {
		t.Fatalf("colon form: failed = %v, want only T2", got)
	}
	t2, _ := rep.Test("T2")
	if !strings.Contains(t2.Detail, "P-384") {
		t.Fatalf("T2 detail should name the P-384 share: %s", t2.Detail)
	}

	slash := startNginx(t, d, network, "ssl_ecdh_curve X25519MLKEM768/secp384r1;")
	rep, err = harness.Run(harness.Options{Addr: slash.IP + ":443", ServerName: "kx.test", KX: kx, HealthPath: "/",
		ConfigTest:      func() (string, error) { return d.Exec(ctx, slash.ID, "nginx", "-t") },
		ExternalClients: d.OpenSSLClients(ctx, network, slash.IP+":443", "kx.test")})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Pass {
		t.Fatalf("slash form failed %v", rep.Failed())
	}
	x1, ok1 := rep.Test("X1")
	x2, ok2 := rep.Test("X2")
	if !ok1 || !ok2 {
		t.Skip("client images not built; run make clients")
	}
	if x1.Observed != "X25519MLKEM768" || x2.Observed != "connected" || !strings.Contains(x2.Detail, "P-384") {
		t.Fatalf("external clients: %+v %+v", x1, x2)
	}
}

func TestNoNetworkInside(t *testing.T) {
	if testing.Short() || !Available() {
		t.Skip("needs docker")
	}
	d := &Docker{}
	ctx := context.Background()
	network, err := d.NewNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.RemoveNetwork(network) })
	for _, nw := range []string{network, "none"} {
		out, _ := d.RunOnce(ctx, RunSpec{Image: "nginx:1.29", Network: nw, Entrypoint: "sh",
			Cmd: []string{"-c", "curl -s -m 4 -o /dev/null -w '%{http_code}' https://example.com || echo BLOCKED"}})
		if !strings.Contains(out, "BLOCKED") {
			t.Fatalf("network %s: container reached the internet: %s", nw, out)
		}
	}
}

func TestParseSClient(t *testing.T) {
	g, ok := ParseSClient("Negotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")
	if !ok || g != "X25519MLKEM768" {
		t.Fatal(g, ok)
	}
	g, ok = ParseSClient("Server Temp Key: ECDH, secp384r1, 384 bits\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n")
	if !ok || g != "P-384" {
		t.Fatal(g, ok)
	}
	g, ok = ParseSClient("Server Temp Key: X25519, 253 bits\nNew, TLSv1.3, Cipher is X\n")
	if !ok || g != "X25519" {
		t.Fatal(g, ok)
	}
	if _, ok = ParseSClient("New, (NONE), Cipher is (NONE)\n"); ok {
		t.Fatal("refused handshake parsed as connected")
	}
}

// A job network created by a daemon the worker shares a network namespace
// with is routable; one whose gateway no local interface holds is not, and
// probing it would test some other machine.
func TestRoutable(t *testing.T) {
	if !Available() {
		t.Skip("docker not available")
	}
	d := &Docker{}
	ctx := context.Background()
	net, err := d.NewNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer d.RemoveNetwork(net)
	if err := d.Routable(ctx, net); err != nil {
		t.Fatalf("local network reported unroutable: %v", err)
	}
	if err := routable("203.0.113.1", net); err == nil || !strings.Contains(err.Error(), "network namespace") {
		t.Fatalf("foreign gateway accepted: %v", err)
	}
}
