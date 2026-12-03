package probe

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// testServer starts a real crypto/tls server with the given group list and
// version bounds, and returns its address.
func testServer(t *testing.T, groups []tls.CurveID, minV, maxV uint16) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "probe.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"probe.test"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		CurvePreferences: groups,
		MinVersion:       minV,
		MaxVersion:       maxV,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				c.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestHelloHybridShareNegotiatesHybrid(t *testing.T) {
	addr := testServer(t, nil, tls.VersionTLS12, tls.VersionTLS13)
	res, err := Hello(addr, Spec{
		ServerName: "probe.test",
		Groups:     []Group{X25519MLKEM768, X25519},
		KeyShares:  []Group{X25519MLKEM768, X25519},
		TLS13:      true, TLS12: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ServerHello || res.Group != X25519MLKEM768 || res.Version != "TLS1.3" {
		t.Fatalf("got %+v", res)
	}
}

// The Go server prefers a post-quantum group even when the client sent only a
// classical key share, so it must answer with a HelloRetryRequest.
func TestHelloClassicalShareGetsRetryFromGoServer(t *testing.T) {
	addr := testServer(t, nil, tls.VersionTLS12, tls.VersionTLS13)
	res, err := Hello(addr, Spec{
		ServerName: "probe.test",
		Groups:     []Group{X25519MLKEM768, X25519},
		KeyShares:  []Group{X25519},
		TLS13:      true, TLS12: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != HelloRetryRequest || res.Group != X25519MLKEM768 {
		t.Fatalf("got %+v", res)
	}
}

func TestHelloClassicalOnlyServer(t *testing.T) {
	addr := testServer(t, []tls.CurveID{tls.X25519, tls.CurveP256}, tls.VersionTLS12, tls.VersionTLS13)
	res, err := Hello(addr, Spec{
		ServerName: "probe.test",
		Groups:     []Group{X25519MLKEM768, X25519},
		KeyShares:  []Group{X25519MLKEM768, X25519},
		TLS13:      true, TLS12: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ServerHello || res.Group != X25519 {
		t.Fatalf("got %+v", res)
	}
}

func TestHelloRefusedWhenNoCommonGroup(t *testing.T) {
	addr := testServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}, tls.VersionTLS13, tls.VersionTLS13)
	res, err := Hello(addr, Spec{
		ServerName: "probe.test",
		Groups:     []Group{P256},
		KeyShares:  []Group{P256},
		TLS13:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != Alert {
		t.Fatalf("want alert, got %+v", res)
	}
	if res.Connected() {
		t.Fatal("Connected() must be false for an alert")
	}
}

func TestHelloP384Only(t *testing.T) {
	addr := testServer(t, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}, tls.VersionTLS13, tls.VersionTLS13)
	res, err := Hello(addr, Spec{ServerName: "probe.test", Groups: []Group{P384}, KeyShares: []Group{P384}, TLS13: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ServerHello || res.Group != P384 {
		t.Fatalf("got %+v", res)
	}
}

func TestHelloTLS12Client(t *testing.T) {
	addr := testServer(t, nil, tls.VersionTLS12, tls.VersionTLS13)
	res, err := Hello(addr, Spec{ServerName: "probe.test", Groups: []Group{X25519, P256, P384}, TLS12: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ServerHello || res.Version != "TLS1.2" {
		t.Fatalf("got %+v", res)
	}
	if res.Group != X25519 {
		t.Fatalf("want X25519 from ServerKeyExchange, got %v", res.Group)
	}
}

func TestHelloTLS12ClientAgainstTLS13OnlyServer(t *testing.T) {
	addr := testServer(t, nil, tls.VersionTLS13, tls.VersionTLS13)
	res, err := Hello(addr, Spec{ServerName: "probe.test", Groups: []Group{X25519}, TLS12: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Connected() {
		t.Fatalf("TLS 1.2 client must be refused, got %+v", res)
	}
}

func TestHelloSecP384MLKEM1024(t *testing.T) {
	addr := testServer(t, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.CurveP384}, tls.VersionTLS13, tls.VersionTLS13)
	res, err := Hello(addr, Spec{
		ServerName: "probe.test",
		Groups:     []Group{SecP384r1MLKEM1024, P384},
		KeyShares:  []Group{SecP384r1MLKEM1024},
		TLS13:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != ServerHello || res.Group != SecP384r1MLKEM1024 {
		t.Fatalf("got %+v", res)
	}
}

func TestFullHandshake(t *testing.T) {
	addr := testServer(t, nil, tls.VersionTLS12, tls.VersionTLS13)
	res, err := Handshake(addr, "probe.test", []Group{X25519MLKEM768}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Group != X25519MLKEM768 || res.Version != "TLS1.3" || len(res.ChainSHA256) != 1 {
		t.Fatalf("got %+v", res)
	}
}

func TestGroupNames(t *testing.T) {
	for name, g := range map[string]Group{
		"X25519MLKEM768": X25519MLKEM768, "x25519": X25519, "secp384r1": P384,
		"P-384": P384, "prime256v1": P256, "P-256": P256, "SecP384r1MLKEM1024": SecP384r1MLKEM1024,
	} {
		got, ok := ParseGroup(name)
		if !ok || got != g {
			t.Errorf("ParseGroup(%q) = %v, %v", name, got, ok)
		}
	}
	if X25519MLKEM768.String() != "X25519MLKEM768" || P384.String() != "P-384" {
		t.Fatal("canonical names wrong")
	}
	if !X25519MLKEM768.IsHybrid() || X25519.IsHybrid() {
		t.Fatal("IsHybrid wrong")
	}
}
