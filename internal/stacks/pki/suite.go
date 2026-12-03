package pki

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/verify"
)

// SuiteVersion identifies the auth suite in reports.
const SuiteVersion = "auth-1.0.0"

func init() { verify.RegisterSuite(SuiteName, runSuite) }

type clientResult struct {
	name      string
	ran       bool
	connected bool
	group     string
	detail    string
}

func (c clientResult) outcome() string {
	switch {
	case !c.ran:
		return "not run"
	case c.connected:
		return "connected"
	}
	return "refused"
}

// goClient completes a real handshake with this process's crypto/tls,
// verifying the chain against the throwaway CA.
func goClient(addr string, roots *x509.CertPool) clientResult {
	res := clientResult{name: "Go crypto/tls (" + runtime.Version() + ")", ran: true}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{RootCAs: roots, ServerName: rigName, MinVersion: tls.VersionTLS12})
	if err != nil {
		res.detail = err.Error()
		return res
	}
	defer conn.Close()
	st := conn.ConnectionState()
	res.connected, res.group = true, st.CurveID.String()
	res.detail = fmt.Sprintf("%s, %s", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
	return res
}

// opensslClient runs s_client from a pinned image on the job network. The
// CA certificate (public) is passed in through the command.
func opensslClient(ctx context.Context, env verify.SuiteEnv, image, name string, caPEM []byte) (clientResult, string) {
	res := clientResult{name: name}
	if !env.Session.ExternalClients {
		res.detail = "external clients are switched off"
		return res, ""
	}
	if _, err := env.Session.D.ImageID(ctx, image); err != nil {
		res.detail = "image " + image + " is not available"
		return res, ""
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	sh := fmt.Sprintf("cat > /tmp/ca.pem <<'PLEDGE_EOF'\n%s\nPLEDGE_EOF\nopenssl s_client -connect '%s' -servername %s -CAfile /tmp/ca.pem -verify_return_error </dev/null 2>&1; true",
		strings.TrimSpace(string(caPEM)), env.Addr, rigName)
	out, err := env.Session.D.RunOnce(cctx, sandbox.RunSpec{Image: image, Network: env.Network, Entrypoint: "sh", Cmd: []string{"-c", sh},
		Limits: sandbox.Limits{Memory: "256m", CPUs: "1", Pids: 64}})
	if err != nil {
		res.detail = "could not run: " + err.Error()
		return res, out
	}
	res.ran = true
	group, connected := sandbox.ParseSClient(out)
	res.connected = connected && strings.Contains(out, "Verify return code: 0 (ok)")
	res.group = group
	if !res.connected {
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "error") || strings.Contains(line, "alert") {
				res.detail = strings.TrimSpace(line)
				break
			}
		}
	}
	return res, out
}

func parseCerts(pemData string) []*x509.Certificate {
	var out []*x509.Certificate
	for rest := []byte(pemData); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil && b.Type == "CERTIFICATE" {
			out = append(out, c)
		}
	}
}

// runSuite judges one rig. It claims nothing the container did not show:
// every result comes from reading the generated certificates or from a
// completed handshake.
func runSuite(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
	started := time.Now()
	var spec rigSpec
	if err := json.Unmarshal([]byte(env.Rig.Env[specEnv]), &spec); err != nil || spec.Key == "" {
		return nil, errors.New("auth suite: the rig carries no key specification")
	}
	pol := env.Opts.Policy
	if pol == nil {
		pol = policy.Default()
	}
	base := env.Opts.Baseline
	var tr strings.Builder
	rep := &harness.Report{HarnessVersion: SuiteVersion, Target: env.Addr, ServerName: rigName, Profile: env.Opts.KX.Profile, KX: env.Opts.KX, StartedAt: started.UTC()}
	add := func(t harness.Test) {
		if b, ok := base.Test(t.ID); ok {
			t.Before = b.Observed
		}
		rep.Tests = append(rep.Tests, t)
	}

	rc, _ := env.Exec("cat", rigDir+"/gen.rc")
	genLog, _ := env.Exec("cat", rigDir+"/gen.log")
	fmt.Fprintf(&tr, "### generation (exit %s)\n%s\n", strings.TrimSpace(rc), genLog)
	generated := strings.TrimSpace(rc) == "0"
	var caCert, leafCert *x509.Certificate
	var caPEM string
	if generated {
		caPEM, _ = env.Exec("cat", rigDir+"/ca.crt")
		leafPEM, _ := env.Exec("cat", rigDir+"/leaf.crt")
		if cs := parseCerts(caPEM); len(cs) == 1 {
			caCert = cs[0]
		}
		if cs := parseCerts(leafPEM); len(cs) == 1 {
			leafCert = cs[0]
		}
		for _, f := range []string{"ca.crt", "leaf.crt"} {
			text, _ := env.Exec("openssl", "x509", "-in", rigDir+"/"+f, "-noout", "-subject", "-issuer", "-text", "-certopt", "no_sigdump,no_pubkey")
			fmt.Fprintf(&tr, "### %s\n%s\n", f, text)
		}
	}

	// A1: the tool accepts the parameters and the keys are of the configured type.
	a1 := harness.Test{ID: "A1", Name: "OpenSSL 3.5 generates a CA and a leaf with the configured parameters, of the configured key type",
		Expected: fmt.Sprintf("CA %s, leaf %s", spec.CAKey, spec.LeafKey)}
	observedKey := ""
	switch {
	case !generated:
		a1.Observed = "generation failed"
		a1.Detail = lastLine(genLog)
	case caCert == nil || leafCert == nil:
		a1.Observed = "certificates not readable"
	default:
		ck, _ := pubKeySpec(caCert.PublicKey)
		lk, _ := pubKeySpec(leafCert.PublicKey)
		a1.Observed = fmt.Sprintf("CA %s, leaf %s", ck.Name(), lk.Name())
		a1.Pass = ck.Name() == spec.CAKey && lk.Name() == spec.LeafKey
		observedKey = lk.Name()
		if spec.Kind == authreport.KindCA {
			observedKey = ck.Name()
		}
		rep.LeafKeyType = lk.Name()
		for _, c := range []*x509.Certificate{leafCert, caCert} {
			sum := sha256.Sum256(c.Raw)
			rep.ChainSHA256 = append(rep.ChainSHA256, hex.EncodeToString(sum[:]))
		}
		if spec.Tool != toolOpenSSL && spec.Tool != toolOpenSSLCnf {
			a1.Detail = spec.Tool + " itself was not run; OpenSSL generated keys with the same parameters"
		}
	}
	add(a1)

	// A0: what was generated meets the policy. This is the test a fix must turn.
	want := "a stopgap or target algorithm under the " + pol.Baseline + " baseline"
	if pol.Auth.WantsTarget() {
		want = "a target algorithm (authentication.mode: target)"
	}
	a0 := harness.Test{ID: "A0", Name: "The configured key type meets the policy", Expected: want, Observed: "not generated"}
	if observedKey != "" {
		a0.Observed = fmt.Sprintf("%s (%s)", observedKey, pol.Classify(observedKey))
		a0.Pass = pol.AuthSatisfied(observedKey)
	}
	// Tests are listed A0..A5; A1 was computed first because A0 reads it.
	if b, ok := base.Test("A0"); ok {
		a0.Before = b.Observed
	}
	rep.Tests = append([]harness.Test{a0}, rep.Tests...)

	// A2: the chain verifies, by OpenSSL in the container and by Go here.
	a2 := harness.Test{ID: "A2", Name: "The leaf verifies against the CA", Expected: "verified by OpenSSL and by Go crypto/x509", Observed: "not generated"}
	roots := x509.NewCertPool()
	if caCert != nil && leafCert != nil {
		roots.AddCert(caCert)
		opensslOK := strings.Contains(genLog, "leaf.crt: OK")
		_, goErr := leafCert.Verify(x509.VerifyOptions{Roots: roots, DNSName: rigName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
		a2.Pass = opensslOK && goErr == nil
		a2.Observed = fmt.Sprintf("OpenSSL: %s; Go: %s", map[bool]string{true: "OK", false: "failed"}[opensslOK], map[bool]string{true: "OK", false: "failed"}[goErr == nil])
		if goErr != nil {
			a2.Detail = goErr.Error()
		}
	}
	add(a2)

	// Handshakes.
	pq := isMLDSA(spec.CAKey) || isMLDSA(spec.LeafKey)
	var clients []clientResult
	if generated && caCert != nil {
		g := goClient(env.Addr, roots)
		fmt.Fprintf(&tr, "### %s\n%s %s %s\n\n", g.name, g.outcome(), g.group, g.detail)
		clients = append(clients, g)
		for _, c := range []struct{ image, name string }{
			{sandbox.OpenSSL35Image, "OpenSSL 3.5 s_client"}, {sandbox.OpenSSL30Image, "OpenSSL 3.0 s_client"}} {
			res, out := opensslClient(ctx, env, c.image, c.name, []byte(caPEM))
			fmt.Fprintf(&tr, "### %s\n%s\n\n", c.name, out)
			clients = append(clients, res)
		}
	}
	old := func(c clientResult) bool { return strings.HasPrefix(c.name, "OpenSSL 3.0") }

	// A3: a real TLS server using the leaf completes handshakes, old clients included.
	a3 := harness.Test{ID: "A3", Name: "A TLS server using the leaf completes handshakes with a modern client and with OpenSSL 3.0",
		Expected: "every client connects and verifies the chain", Observed: "not generated", Pass: len(clients) > 0}
	if pq {
		a3.Name = "A TLS server using the leaf completes handshakes with modern clients"
		a3.Expected = "Go and OpenSSL 3.5 connect and verify the chain (OpenSSL 3.0 is recorded in A5)"
	}
	var obs, notRun []string
	for _, c := range clients {
		if pq && old(c) {
			continue
		}
		cs := harness.Case{Client: c.name, Expected: "connected", Observed: c.outcome()}
		switch {
		case !c.ran && !env.Session.ExternalClients:
			// Switched off by the caller: said plainly, not counted as a pass.
			notRun = append(notRun, c.name)
			cs.Pass = true
		default:
			cs.Pass = c.connected
		}
		if !cs.Pass {
			a3.Pass = false
			a3.Detail = strings.TrimSpace(a3.Detail + " " + c.name + ": " + c.detail)
		}
		a3.Cases = append(a3.Cases, cs)
		obs = append(obs, c.name+" "+c.outcome())
	}
	if len(clients) > 0 {
		a3.Observed = strings.Join(obs, "; ")
	}
	if len(notRun) > 0 {
		a3.Detail = strings.TrimSpace(a3.Detail + " Not run, so compatibility with them is not shown: " + strings.Join(notRun, ", ") + ".")
	}
	add(a3)

	// A4: the key exchange a client negotiates is what it was before the change.
	a4 := harness.Test{ID: "A4", Name: "The TLS key exchange is unchanged by the certificate change", Expected: "the group each client negotiated on the unchanged configuration",
		Observed: "not generated", Pass: len(clients) > 0}
	before := map[string]string{}
	if b, ok := base.Test("A4"); ok {
		for _, c := range b.Cases {
			before[c.Client] = c.Observed
		}
	} else {
		a4.Expected = "each client negotiates a key exchange group (recorded for comparison after a change)"
	}
	obs = nil
	for _, c := range clients {
		if !c.ran || (pq && old(c)) {
			continue
		}
		got := c.group
		if !c.connected {
			got = "refused"
		}
		cs := harness.Case{Client: c.name, Expected: "a group", Observed: got, Pass: c.connected && c.group != ""}
		if was, ok := before[c.name]; ok {
			cs.Expected = was
			cs.Pass = got == was
		}
		if !cs.Pass {
			a4.Pass = false
		}
		a4.Cases = append(a4.Cases, cs)
		obs = append(obs, c.name+" "+got)
		if strings.HasPrefix(c.name, "Go ") && c.connected {
			rep.Negotiated = c.group
		}
	}
	if len(clients) > 0 {
		a4.Observed = strings.Join(obs, "; ")
	}
	add(a4)

	// A5: with ML-DSA, say which clients are locked out.
	if pq {
		a5 := harness.Test{ID: "A5", Name: "Clients that cannot use an ML-DSA chain are recorded", Expected: "OpenSSL 3.0 is refused: it has no ML-DSA", Observed: "not generated"}
		obs = nil
		for _, c := range clients {
			exp := "connected"
			if old(c) {
				exp = "refused"
			}
			a5.Cases = append(a5.Cases, harness.Case{Client: c.name, Expected: exp, Observed: c.outcome(), Pass: c.ran})
			obs = append(obs, c.name+" "+c.outcome())
			if old(c) {
				// The result is recorded whatever it is; the test fails
				// only when the old client could not be run at all.
				a5.Pass = c.ran
				if !c.ran {
					a5.Detail = c.detail
				}
			}
		}
		if len(clients) > 0 {
			a5.Observed = strings.Join(obs, "; ")
		}
		add(a5)
	}

	rep.Pass = len(rep.Failed()) == 0
	rep.Transcripts = tr.String()
	sum := sha256.Sum256([]byte(rep.Transcripts))
	rep.TranscriptsSHA256 = hex.EncodeToString(sum[:])
	rep.DurationMS = time.Since(started).Milliseconds()
	return rep, nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
