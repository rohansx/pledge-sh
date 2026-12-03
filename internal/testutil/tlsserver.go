// Package testutil holds helpers shared by tests.
package testutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"
)

// SelfSigned returns a throwaway P-256 certificate and its PEM encodings.
func SelfSigned(tb testing.TB, cn string) (tls.Certificate, []byte, []byte) {
	tb.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		DNSNames:     []string{cn, "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		tb.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		tb.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, certPEM, keyPEM
}

// HTTPSServer starts a real crypto/tls HTTPS server answering 200 on every
// path, with the given groups and version bounds. It returns host:port.
func HTTPSServer(tb testing.TB, groups []tls.CurveID, minV, maxV uint16) string {
	tb.Helper()
	cert, _, _ := SelfSigned(tb, "kx.test")
	return HTTPSServerWithCert(tb, cert, groups, minV, maxV)
}

// HTTPSServerWithCert is HTTPSServer with a caller-supplied certificate.
func HTTPSServerWithCert(tb testing.TB, cert tls.Certificate, groups []tls.CurveID, minV, maxV uint16) string {
	tb.Helper()
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: groups, MinVersion: minV, MaxVersion: maxV}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		tb.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok\n")) }),
		ErrorLog: nil, ReadHeaderTimeout: 5 * time.Second}
	srv.ErrorLog = discardLogger()
	go srv.Serve(ln)
	tb.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}
