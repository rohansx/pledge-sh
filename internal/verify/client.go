package verify

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/stack"
)

// gateway returns the address this host holds on a job network. Containers
// on an internal network have no route out, but they do reach that address,
// so the client suite's test servers listen there and nowhere else.
func gateway(ctx context.Context, network string) (string, error) {
	out, err := exec.CommandContext(ctx, "docker", "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Gateway}} {{end}}", network).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("verify: inspect network %s: %v: %s", network, err, strings.TrimSpace(string(out)))
	}
	for _, g := range strings.Fields(string(out)) {
		if ip := net.ParseIP(g); ip != nil && ip.To4() != nil {
			return ip.String(), nil
		}
	}
	return "", fmt.Errorf("verify: network %s has no IPv4 gateway address", network)
}

// runClient judges a client rig: the container holds a TLS client, and the
// client suite's test servers, bound to the job network's gateway address,
// record what that client offers. The container still has no route out.
func (s *Session) runClient(ctx context.Context, rig *stack.Rig, c *sandbox.Container, network string, opts Options, res *Result) (*Result, error) {
	logs := func() string { return tailLines(s.D.Logs(ctx, c.ID), 40) }
	deadline := time.Now().Add(s.StartTimeout)
	for len(rig.Client.Ready) > 0 {
		if _, err := s.D.Exec(ctx, c.ID, rig.Client.Ready...); err == nil {
			break
		}
		if !s.D.Running(ctx, c.ID) {
			return res, &StartError{Log: "the client could not be prepared:\n" + logs()}
		}
		if time.Now().After(deadline) {
			return res, &StartError{Log: fmt.Sprintf("the client was not ready after %s:\n%s", s.StartTimeout, logs())}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	if !s.D.Running(ctx, c.ID) {
		return res, &StartError{Log: "the client container exited:\n" + logs()}
	}
	if len(rig.VersionCmd) > 0 {
		out, _ := s.D.Exec(ctx, c.ID, rig.VersionCmd...)
		res.Live.Raw = strings.TrimSpace(out)
		if rig.ParseVersion != nil {
			res.Live = rig.ParseVersion(out)
			res.Live.Raw = strings.TrimSpace(out)
		}
	}
	gw, err := gateway(ctx, network)
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(s.CertPEM, s.KeyPEM)
	if err != nil {
		return nil, err
	}
	name := rig.ServerName
	if name == "" {
		name = "pledge-throwaway.test"
	}
	if _, err := s.clientRoots(); err != nil {
		return nil, err
	}
	rsaCert, err := tls.X509KeyPair(s.rsaCertPEM, s.rsaKeyPEM)
	if err != nil {
		return nil, err
	}
	rep, err := harness.RunClient(harness.ClientOptions{KX: opts.KX, Baseline: opts.Baseline, Cert: cert, RSACert: &rsaCert, ListenIP: gw, ServerName: name,
		Connect: func(addr string) (string, error) {
			cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
			defer cancel()
			// A client that fails its handshake exits non-zero; that is a
			// test result, not a failure to run it.
			out, _ := s.D.Exec(cctx, c.ID, append(append([]string{}, rig.Client.Connect...), addr, name)...)
			if cctx.Err() != nil {
				return out, fmt.Errorf("the client did not finish within 45 seconds")
			}
			return out, nil
		}})
	if err != nil {
		return res, &StartError{Log: err.Error() + "\n" + logs()}
	}
	res.Report = rep
	res.Log += "\n" + logs()
	return res, nil
}

// clientRoots returns, as one PEM file, the certificates a client rig must
// trust: the session's throwaway certificate and a second one with an RSA
// key. The RSA one exists because OpenSSL clients tie the curve of an ECDSA
// certificate to their group list under TLS 1.2; with it the TLS 1.2 test
// can tell a key exchange failure from a certificate one.
func (s *Session) clientRoots() ([]byte, error) {
	if s.rsaCertPEM == nil {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		tmpl := &x509.Certificate{
			SerialNumber: serial,
			Subject:      pkix.Name{CommonName: "pledge-throwaway.test", Organization: []string{"Pledge test certificate (RSA), not for production"}},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(72 * time.Hour),
			DNSNames:     []string{"pledge-throwaway.test", "localhost"},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			return nil, err
		}
		kb, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		s.rsaCertPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		s.rsaKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	}
	return append(append([]byte{}, s.CertPEM...), s.rsaCertPEM...), nil
}
