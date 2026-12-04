package harness

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/testutil"
)

// goClient is a real crypto/tls client with the given settings. It verifies
// the test server's certificate against roots.
func goClient(roots *x509.CertPool, groups []tls.CurveID, minV, maxV uint16) func(addr string) (string, error) {
	return func(addr string) (string, error) {
		cfg := &tls.Config{RootCAs: roots, ServerName: "kx.test", CurvePreferences: groups, MinVersion: minV, MaxVersion: maxV}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			return "failed: " + err.Error(), nil
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(conn)
		return "connected " + string(b), nil
	}
}

func clientOpts(t *testing.T, prof policy.Profile, groups []tls.CurveID, minV, maxV uint16) ClientOptions {
	t.Helper()
	cert, certPEM, _ := testutil.SelfSigned(t, "kx.test")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	return ClientOptions{KX: kx(t, prof), Cert: cert, ListenIP: "127.0.0.1", ServerName: "kx.test",
		Connect: goClient(roots, groups, minV, maxV)}
}

func TestEachProfilePassesItsOwnClient(t *testing.T) {
	// cnsa2 is absent on purpose: see TestGoClientCannotPreferTheLargerHybrid.
	for prof, groups := range map[policy.Profile][]tls.CurveID{
		policy.Aligned: alignedGroups, policy.Compatible: compatibleGroups,
		policy.Strict: strictGroups,
	} {
		rep, err := RunClient(clientOpts(t, prof, groups, tls.VersionTLS12, tls.VersionTLS13))
		if err != nil {
			t.Fatal(err)
		}
		if !rep.Pass {
			t.Errorf("%s client failed %v under its own profile\n%s", prof, failed(rep), rep.Transcripts)
		}
		ids := byID(rep)
		for _, id := range []string{"C1", "C2", "C3", "C4", "C5", "C6"} {
			if _, ok := ids[id]; !ok {
				t.Errorf("%s: report lacks %s", prof, id)
			}
		}
		want := kx(t, prof).Hybrids[0].String()
		if rep.Negotiated != want || ids["C1"].Observed != want {
			t.Errorf("%s: negotiated %q, C1 %q, want %s", prof, rep.Negotiated, ids["C1"].Observed, want)
		}
		if rep.HarnessVersion != "client-"+ClientVersion || rep.TranscriptsSHA256 == "" || rep.Profile != prof {
			t.Errorf("%s: report header %+v", prof, rep)
		}
		// Strict keeps no classical group: a classical-only server and a
		// TLS 1.2 server must both be out of reach.
		wantC4 := map[bool]string{true: "connected", false: "refused"}[prof != policy.Strict]
		if ids["C4"].Observed != wantC4 || ids["C6"].Observed != wantC4 {
			t.Errorf("%s: C4 %q C6 %q, want %s", prof, ids["C4"].Observed, ids["C6"].Observed, wantC4)
		}
	}
}

// Measured on Go 1.27: a crypto/tls client ignores the order of
// CurvePreferences. Given the cnsa2 list it still lists X25519MLKEM768 first
// and sends its only key share for it, so a server that supports both
// hybrids settles on the smaller one. The suite reports that as C1 and C2
// failing; with X25519MLKEM768 left out the same client passes them.
func TestGoClientCannotPreferTheLargerHybrid(t *testing.T) {
	rep, err := RunClient(clientOpts(t, policy.CNSA2, cnsaGroups, tls.VersionTLS12, tls.VersionTLS13))
	if err != nil {
		t.Fatal(err)
	}
	if got := failed(rep); !reflect.DeepEqual(got, []string{"C1", "C2"}) {
		t.Fatalf("failed = %v\n%s", got, rep.Transcripts)
	}
	ids := byID(rep)
	if ids["C1"].Expected != "SecP384r1MLKEM1024" || ids["C1"].Observed != "X25519MLKEM768" || !ids["C3"].Pass || !ids["C5"].Pass {
		t.Errorf("C1 %+v C3 %+v C5 %+v", ids["C1"], ids["C3"], ids["C5"])
	}
	rep, err = RunClient(clientOpts(t, policy.CNSA2, []tls.CurveID{tls.SecP384r1MLKEM1024, tls.CurveP384}, tls.VersionTLS12, tls.VersionTLS13))
	if err != nil {
		t.Fatal(err)
	}
	if got := failed(rep); !reflect.DeepEqual(got, []string{"C5"}) || rep.Negotiated != "SecP384r1MLKEM1024" {
		t.Fatalf("failed = %v negotiated %s", got, rep.Negotiated)
	}
}

func TestClassicalClientFailsC1C2C3C5(t *testing.T) {
	rep, err := RunClient(clientOpts(t, policy.Aligned, classicalGroups, tls.VersionTLS12, tls.VersionTLS13))
	if err != nil {
		t.Fatal(err)
	}
	if got := failed(rep); !reflect.DeepEqual(got, []string{"C1", "C2", "C3", "C5"}) {
		t.Fatalf("failed = %v\n%s", got, rep.Transcripts)
	}
	ids := byID(rep)
	if ids["C1"].Observed != "X25519" || rep.Negotiated != "X25519" {
		t.Errorf("C1 %q negotiated %q", ids["C1"].Observed, rep.Negotiated)
	}
	if ids["C3"].Observed != "refused" || ids["C4"].Observed != "connected" || ids["C6"].Observed != "connected" {
		t.Errorf("C3 %q C4 %q C6 %q", ids["C3"].Observed, ids["C4"].Observed, ids["C6"].Observed)
	}
	if ids["C5"].Observed != "X25519, P-256, P-384" || ids["C5"].Expected != "X25519MLKEM768, P-384" {
		t.Errorf("C5 %+v", ids["C5"])
	}
	if !strings.Contains(ids["C2"].Observed, "X25519") || strings.Contains(ids["C2"].Observed, "MLKEM") {
		t.Errorf("C2 %+v", ids["C2"])
	}
}

// A client that lists the hybrid after a classical group it sends its only
// key share for: the hybrid is offered but costs a retry, or is never used.
func TestClientProfileMismatch(t *testing.T) {
	// The compatible list judged under aligned offers X25519, which aligned drops.
	rep, _ := RunClient(clientOpts(t, policy.Aligned, compatibleGroups, tls.VersionTLS12, tls.VersionTLS13))
	if got := failed(rep); !reflect.DeepEqual(got, []string{"C5"}) {
		t.Fatalf("failed = %v", got)
	}
	// An aligned client judged under strict still reaches classical servers.
	rep, _ = RunClient(clientOpts(t, policy.Strict, alignedGroups, tls.VersionTLS12, tls.VersionTLS13))
	ids := byID(rep)
	if ids["C4"].Pass || ids["C4"].Expected != "refused" || ids["C4"].Observed != "connected" || ids["C5"].Pass {
		t.Fatalf("C4 %+v C5 %+v", ids["C4"], ids["C5"])
	}
}

func TestClientTLS12Only(t *testing.T) {
	rep, err := RunClient(clientOpts(t, policy.Aligned, nil, tls.VersionTLS12, tls.VersionTLS12))
	if err != nil {
		t.Fatal(err)
	}
	ids := byID(rep)
	if ids["C1"].Pass || ids["C2"].Pass || ids["C3"].Pass || ids["C3"].Observed != "refused" {
		t.Fatalf("a TLS 1.2 client cannot use the hybrid: %v", failed(rep))
	}
	if !strings.Contains(ids["C1"].Detail, "TLS 1.3") {
		t.Errorf("C1 detail %q", ids["C1"].Detail)
	}
	if ids["C6"].Observed != "connected" {
		t.Errorf("C6 %+v", ids["C6"])
	}
}

func TestClientTLS12Disable(t *testing.T) {
	opts := clientOpts(t, policy.Aligned, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	opts.KX.TLS12 = "disable"
	rep, _ := RunClient(opts)
	if got := failed(rep); !reflect.DeepEqual(got, []string{"C6"}) {
		t.Fatalf("failed = %v, want [C6]: the client still accepts TLS 1.2", got)
	}
	opts = clientOpts(t, policy.Aligned, alignedGroups, tls.VersionTLS13, tls.VersionTLS13)
	opts.KX.TLS12 = "disable"
	rep, _ = RunClient(opts)
	if !rep.Pass {
		t.Fatalf("a TLS 1.3-only client should pass with tls12: disable: %v", failed(rep))
	}
}

// With a second, RSA, certificate the TLS 1.2 test splits in two. A Go
// client does not tie the certificate's curve to its group list, so both
// stay connected under aligned.
func TestClientRSAAndECDSAUnderTLS12(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "kx.test"}, DNSNames: []string{"kx.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, certPEM, _ := testutil.SelfSigned(t, "kx.test")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	leaf, _ := x509.ParseCertificate(der)
	roots.AddCert(leaf)
	opts := ClientOptions{KX: kx(t, policy.Aligned), Cert: cert, RSACert: &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
		ListenIP: "127.0.0.1", Connect: goClient(roots, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)}
	rep, err := RunClient(opts)
	if err != nil {
		t.Fatal(err)
	}
	ids := byID(rep)
	if !rep.Pass || ids["C6"].Name != "TLS 1.2 server with an RSA certificate" || ids["C6"].Observed != "connected" || ids["C7"].Observed != "connected" {
		t.Fatalf("failed %v C6 %+v C7 %+v", failed(rep), ids["C6"], ids["C7"])
	}
	if !strings.HasPrefix(ids["C7"].Expected, "recorded (the profile drops P-256") {
		t.Errorf("C7 expected %q", ids["C7"].Expected)
	}
	// Strict keeps no classical group, so no TLS 1.2 server is in reach.
	opts.KX = kx(t, policy.Strict)
	opts.Connect = goClient(roots, strictGroups, tls.VersionTLS12, tls.VersionTLS13)
	rep, _ = RunClient(opts)
	ids = byID(rep)
	if !rep.Pass || ids["C6"].Observed != "refused" || ids["C7"].Observed != "refused" {
		t.Fatalf("strict: failed %v C6 %+v C7 %+v", failed(rep), ids["C6"], ids["C7"])
	}
}

func TestClientBaselineComparison(t *testing.T) {
	before := clientOpts(t, policy.Aligned, classicalGroups, tls.VersionTLS12, tls.VersionTLS13)
	base, err := RunClient(before)
	if err != nil {
		t.Fatal(err)
	}
	after := clientOpts(t, policy.Aligned, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	after.Baseline = base
	rep, _ := RunClient(after)
	if !rep.Pass {
		t.Fatalf("failed: %v", failed(rep))
	}
	ids := byID(rep)
	if ids["C1"].Before != "X25519" || ids["C1"].Observed != "X25519MLKEM768" {
		t.Errorf("C1 before/after = %q/%q", ids["C1"].Before, ids["C1"].Observed)
	}
	if ids["C3"].Before != "refused" || ids["C3"].Observed != "connected" {
		t.Errorf("C3 before/after = %q/%q", ids["C3"].Before, ids["C3"].Observed)
	}
	// TLS 1.2 dropped relative to the baseline while the policy keeps it.
	no12 := clientOpts(t, policy.Aligned, alignedGroups, tls.VersionTLS13, tls.VersionTLS13)
	no12.Baseline = base
	rep, _ = RunClient(no12)
	if got := failed(rep); !reflect.DeepEqual(got, []string{"C6"}) {
		t.Fatalf("failed = %v, want [C6]", got)
	}
}

// A client that rejects the test server's certificate never completes a
// handshake, and one that never connects is an error, not a failing report.
func TestClientThatCannotRun(t *testing.T) {
	opts := clientOpts(t, policy.Aligned, alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	opts.Connect = goClient(x509.NewCertPool(), alignedGroups, tls.VersionTLS12, tls.VersionTLS13)
	if _, err := RunClient(opts); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("err = %v", err)
	}
	opts.Connect = func(string) (string, error) { return "Traceback: AttributeError: set_groups", nil }
	opts.Grace = 200 * time.Millisecond
	if _, err := RunClient(opts); err == nil || !strings.Contains(err.Error(), "never connected") || !strings.Contains(err.Error(), "AttributeError") {
		t.Fatalf("err = %v", err)
	}
	opts.Connect = func(string) (string, error) { return "", errors.New("docker exec: no such container") }
	if _, err := RunClient(opts); err == nil || !strings.Contains(err.Error(), "no such container") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseClientHelloFromRealClient(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		tls.Client(c, &tls.Config{ServerName: "kx.test", InsecureSkipVerify: true,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}}).Handshake()
	}()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8192)
	n, _ := io.ReadAtLeast(conn, buf, 5)
	for n < 5+int(buf[3])<<8+int(buf[4]) {
		m, err := conn.Read(buf[n:])
		if err != nil {
			t.Fatal(err)
		}
		n += m
	}
	hs := probe.ClientHellos(buf[:n])
	if len(hs) != 1 {
		t.Fatalf("%d hellos", len(hs))
	}
	h := hs[0]
	if !reflect.DeepEqual(h.Groups, []probe.Group{probe.X25519MLKEM768, probe.P384}) || !h.Shares(probe.X25519MLKEM768) ||
		!h.OffersTLS13() || h.ServerName != "kx.test" {
		t.Fatalf("%+v", h)
	}
	// Truncated or random bytes never parse as a hello.
	if got := probe.ClientHellos(buf[:n-7]); len(got) != 0 {
		t.Errorf("truncated record parsed: %+v", got)
	}
	if _, err := probe.ParseClientHello([]byte{3, 3, 1, 2, 3}); err == nil {
		t.Error("garbage parsed")
	}
}
