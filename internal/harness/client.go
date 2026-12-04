package harness

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
)

// ClientVersion identifies the client suite. Reports carry it as
// "client-<version>" so a record shows which suite judged the endpoint.
const ClientVersion = "1.0.0"

// The client suite turns the harness around: the endpoint under test is a
// TLS client, and the harness is the server it connects to. Each test server
// records the ClientHello bytes the client sent (its supported_groups in
// order and the groups it sent key shares for) and what was negotiated.
//
//	C1  the client offers the hybrid and negotiates it with a server that supports every group
//	C2  the first ClientHello carries a key share for the hybrid, so no retry is needed
//	C3  the client connects to a server that supports only the policy's hybrid groups
//	C4  a server with classical groups only: reachable when the profile keeps a classical group, out of reach when it keeps none
//	C5  the offered group list is the profile's list, hybrids first
//	C6  a TLS 1.2 server: unchanged from the baseline, or out of reach when the policy says so
//	C7  a TLS 1.2 server with a P-256 ECDSA certificate (only with a second, RSA, certificate for C6):
//	    held to the baseline when the profile keeps P-256, recorded when it does not
//
// The suite is the same before and after a change, like T1 to T9 for servers.

// ClientOptions configures one run of the client suite.
type ClientOptions struct {
	KX       policy.KX
	Baseline *Report // earlier run on the unchanged client, if any

	// Cert is the certificate every test server presents. The client under
	// test is expected to verify it.
	Cert tls.Certificate
	// RSACert, when set, is a second certificate with an RSA key. The TLS 1.2
	// test (C6) then uses it, and C7 repeats the test with Cert, which is
	// expected to hold a P-256 ECDSA key. The split matters for clients built
	// on OpenSSL: under TLS 1.2 they refuse an ECDSA certificate whose curve
	// is not in their group list, which is a certificate effect and not a key
	// exchange one.
	RSACert *tls.Certificate
	// ListenIP is the local address the test servers bind. The client must be
	// able to reach it; for a client in a container it is the gateway address
	// of the job's internal network.
	ListenIP string
	// ServerName is the name the client is told to expect; it is recorded only.
	ServerName string

	// Connect makes the client under test open one TLS connection to addr
	// (host:port) and returns whatever the client printed. An error means the
	// client could not be run at all; a refused handshake is not an error.
	Connect func(addr string) (output string, err error)

	// Grace is how long a test server keeps waiting for a connection after
	// Connect has returned. Zero means two seconds.
	Grace time.Duration
}

// ClientObservation is what one test server saw of one connection.
type ClientObservation struct {
	Hellos    []probe.ClientHello `json:"client_hellos"`
	Connected bool                `json:"connected"`
	Version   string              `json:"version,omitempty"`
	Group     probe.Group         `json:"group,omitempty"`
	Error     string              `json:"error,omitempty"`
	raw       []byte
}

// recConn keeps a copy of everything the client sends before the handshake
// ends, so the ClientHello is read from the wire.
type recConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
}

const recLimit = 64 << 10

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	if room := recLimit - len(c.buf); room > 0 && n > 0 {
		c.buf = append(c.buf, p[:min(n, room)]...)
	}
	c.mu.Unlock()
	return n, err
}

func (c *recConn) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]byte{}, c.buf...)
}

type clientRunner struct {
	opts       ClientOptions
	transcript strings.Builder
}

func curveIDs(groups []probe.Group) []tls.CurveID {
	ids := make([]tls.CurveID, len(groups))
	for i, g := range groups {
		ids[i] = tls.CurveID(g)
	}
	return ids
}

func groupList(groups []probe.Group) string {
	if len(groups) == 0 {
		return "none"
	}
	names := make([]string, len(groups))
	for i, g := range groups {
		names[i] = g.String()
	}
	return strings.Join(names, ", ")
}

func versionList(vs []uint16) string {
	names := make([]string, len(vs))
	for i, v := range vs {
		names[i] = tls.VersionName(v)
	}
	return strings.Join(names, ", ")
}

// serve starts one test server, lets the client connect once and returns
// what the server saw. The first connection that carried a ClientHello
// counts; a connection that sent nothing (a port check) is ignored.
func (r *clientRunner) serve(label string, groups []probe.Group, minV, maxV uint16) (ClientObservation, error) {
	return r.serveCert(label, r.opts.Cert, groups, minV, maxV)
}

func (r *clientRunner) serveCert(label string, cert tls.Certificate, groups []probe.Group, minV, maxV uint16) (ClientObservation, error) {
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: curveIDs(groups), MinVersion: minV, MaxVersion: maxV}
	ln, err := net.Listen("tcp", net.JoinHostPort(r.opts.ListenIP, "0"))
	if err != nil {
		return ClientObservation{}, fmt.Errorf("harness: cannot listen for the client under test: %w", err)
	}
	defer ln.Close()
	seen := make(chan ClientObservation, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(20 * time.Second))
				rc := &recConn{Conn: conn}
				tc := tls.Server(rc, cfg)
				var obs ClientObservation
				if err := tc.Handshake(); err != nil {
					obs.Error = err.Error()
				} else {
					st := tc.ConnectionState()
					obs.Connected, obs.Version, obs.Group = true, tls.VersionName(st.Version), probe.Group(st.CurveID)
					io.WriteString(tc, "pledge-ok\n")
					tc.Close()
				}
				obs.raw = rc.bytes()
				obs.Hellos = probe.ClientHellos(obs.raw)
				select {
				case seen <- obs:
				default:
				}
			}()
		}
	}()

	output, cerr := r.opts.Connect(ln.Addr().String())
	fmt.Fprintf(&r.transcript, "### %s (server groups: %s; %s to %s)\n", label, groupList(groups), tls.VersionName(minV), tls.VersionName(maxV))
	if cerr != nil {
		fmt.Fprintf(&r.transcript, "client could not be run: %v\n%s\n\n", cerr, strings.TrimSpace(output))
		return ClientObservation{}, fmt.Errorf("harness: the client under test could not be run: %w: %s", cerr, tail(output, 600))
	}
	grace := r.opts.Grace
	if grace == 0 {
		grace = 2 * time.Second
	}
	timeout := time.After(grace)
	var obs ClientObservation
	found := false
	for !found {
		select {
		case o := <-seen:
			if len(o.Hellos) > 0 {
				obs, found = o, true
			}
		case <-timeout:
			fmt.Fprintf(&r.transcript, "no ClientHello arrived\nclient output: %s\n\n", strings.TrimSpace(output))
			return ClientObservation{}, fmt.Errorf("harness: the client under test never connected to the test server: %s", tail(output, 600))
		}
	}
	for i, h := range obs.Hellos {
		fmt.Fprintf(&r.transcript, "<< ClientHello %d supported_groups=[%s] key_shares=[%s] supported_versions=[%s] server_name=%q\n",
			i+1, groupList(h.Groups), groupList(h.KeyShares), versionList(h.Versions), h.ServerName)
	}
	fmt.Fprintf(&r.transcript, "%s\n", hex.EncodeToString(obs.raw[:min(len(obs.raw), 4096)]))
	if obs.Connected {
		fmt.Fprintf(&r.transcript, "=> connected %s %s\n", obs.Version, obs.Group)
	} else {
		fmt.Fprintf(&r.transcript, "=> refused: %s\n", obs.Error)
	}
	fmt.Fprintf(&r.transcript, "client output: %s\n\n", strings.TrimSpace(output))
	return obs, nil
}

// RunClient executes the client suite. It returns an error only when the
// client cannot be made to connect at all or rejects the test certificate; a
// client that connects with the wrong groups yields a failing report.
func RunClient(opts ClientOptions) (*Report, error) {
	if len(opts.KX.Hybrids) == 0 {
		return nil, fmt.Errorf("harness: policy names no hybrid group")
	}
	if opts.Connect == nil {
		return nil, fmt.Errorf("harness: no client to test")
	}
	r := &clientRunner{opts: opts}
	kx := opts.KX
	start := time.Now()
	rep := &Report{HarnessVersion: "client-" + ClientVersion, Target: "client under test", ServerName: opts.ServerName,
		Profile: kx.Profile, KX: kx, StartedAt: start.UTC()}
	primary := kx.Hybrids[0]
	classical := []probe.Group{probe.X25519, probe.P256, probe.P384, probe.P521}
	every := append([]probe.Group{probe.X25519MLKEM768, probe.SecP384r1MLKEM1024, probe.SecP256r1MLKEM768}, classical...)

	// The reference server supports every group and TLS 1.2 and 1.3, so what
	// is negotiated is the client's doing.
	ref, err := r.serve("C1 C2 C5 reference server", every, tls.VersionTLS12, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	if !ref.Connected && strings.Contains(ref.Error, "certificate") {
		return nil, fmt.Errorf("harness: the client under test rejected the test server's certificate: %s", ref.Error)
	}
	hello := ref.Hellos[0]

	// C1: the hybrid is offered and used.
	c1 := Test{ID: "C1", Name: "Client offers the hybrid and negotiates it with a server that supports every group", Expected: primary.String()}
	switch {
	case !ref.Connected:
		c1.Observed, c1.Detail = "refused", ref.Error
	default:
		c1.Observed = ref.Group.String()
		rep.Negotiated, rep.HandshakeGroup = c1.Observed, c1.Observed
	}
	c1.Pass = ref.Connected && ref.Group == primary && hello.Offers(primary)
	if !c1.Pass && c1.Detail == "" {
		switch {
		case !hello.OffersTLS13():
			c1.Detail = "the client does not offer TLS 1.3, and the hybrid exists only there"
		case !hello.Offers(primary):
			c1.Detail = "the client offers " + groupList(hello.Groups)
		}
	}
	rep.Tests = append(rep.Tests, c1)

	// C2: no extra round trip.
	c2 := Test{ID: "C2", Name: "First ClientHello carries a key share for the hybrid (no retry)",
		Expected: "key share " + primary.String() + ", no retry"}
	c2.Observed = "key share " + groupList(hello.KeyShares)
	if len(ref.Hellos) > 1 {
		c2.Observed += ", retried"
	} else {
		c2.Observed += ", no retry"
	}
	c2.Pass = ref.Connected && hello.Shares(primary) && len(ref.Hellos) == 1 && ref.Group == primary
	if len(hello.KeyShares) > 1 {
		c2.Detail = "the client sent key shares for " + groupList(hello.KeyShares)
	}
	rep.Tests = append(rep.Tests, c2)

	// C3: a server with nothing but the hybrid.
	only, err := r.serve("C3 hybrid-only server", kx.Hybrids, tls.VersionTLS13, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	c3 := Test{ID: "C3", Name: "Server that supports only " + groupList(kx.Hybrids), Expected: "connected",
		Observed: connectedWord(only.Connected), Pass: only.Connected}
	if only.Connected {
		c3.Detail = "negotiated " + only.Group.String()
		if len(only.Hellos) > 1 {
			c3.Detail += " after a retry"
		}
	} else {
		c3.Detail = only.Error
	}
	rep.Tests = append(rep.Tests, c3)

	// C4: a server with no ML-KEM, such as one built on OpenSSL 3.0.
	old, err := r.serve("C4 classical-only server", classical, tls.VersionTLS12, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	keeps := len(kx.Classical) > 0 || len(kx.Exceptions) > 0
	c4 := Test{ID: "C4", Name: "Server that supports classical groups only", Expected: connectedWord(keeps),
		Observed: connectedWord(old.Connected), Pass: old.Connected == keeps}
	if !keeps {
		c4.Name += " (the profile keeps none)"
	}
	if old.Connected {
		c4.Detail = "negotiated " + old.Group.String() + " over " + old.Version
	} else {
		c4.Detail = old.Error
	}
	rep.Tests = append(rep.Tests, c4)

	// C5: the list on the wire is the profile's list, hybrids first.
	want := kx.Groups()
	c5 := Test{ID: "C5", Name: "Offered group list matches the " + string(kx.Profile) + " profile",
		Expected: groupList(want), Observed: groupList(hello.Groups)}
	c5.Pass = sameGroups(hello.Groups, want) && hybridsFirst(hello.Groups)
	if !c5.Pass && sameGroups(hello.Groups, want) {
		c5.Detail = "a classical group is listed ahead of a hybrid"
	}
	rep.Tests = append(rep.Tests, c5)

	// C6: a TLS 1.2 server.
	cert6, name6 := opts.Cert, "TLS 1.2 server"
	if opts.RSACert != nil {
		cert6, name6 = *opts.RSACert, "TLS 1.2 server with an RSA certificate"
	}
	legacy, err := r.serveCert("C6 "+name6, cert6, classical, tls.VersionTLS12, tls.VersionTLS12)
	if err != nil {
		return nil, err
	}
	c6 := Test{ID: "C6", Name: name6, Observed: connectedWord(legacy.Connected)}
	if legacy.Connected {
		c6.Detail = "TLS 1.2 ECDHE group " + legacy.Group.String()
	} else {
		c6.Detail = legacy.Error
	}
	base6, haveBase6 := opts.Baseline.Test("C6")
	switch {
	case kx.TLS12 == "disable":
		c6.Expected = "refused"
		c6.Pass = !legacy.Connected
	case !keeps:
		c6.Expected = "refused (the profile keeps no classical group)"
		c6.Pass = !legacy.Connected
	case haveBase6:
		c6.Expected = base6.Observed + " (unchanged from baseline)"
		c6.Pass = c6.Observed == base6.Observed
	default:
		c6.Expected = "recorded (no baseline to compare)"
		c6.Pass = true
	}
	rep.Tests = append(rep.Tests, c6)

	// C7: the same server with a P-256 ECDSA certificate. Go clients do not
	// care; OpenSSL clients refuse the certificate once P-256 has left their
	// group list. Where the profile drops P-256 that is the profile's doing,
	// so it is recorded for the reviewer and not held against the change.
	if opts.RSACert != nil {
		ec, err := r.serve("C7 TLS 1.2 server with a P-256 ECDSA certificate", classical, tls.VersionTLS12, tls.VersionTLS12)
		if err != nil {
			return nil, err
		}
		c7 := Test{ID: "C7", Name: "TLS 1.2 server with a P-256 ECDSA certificate", Observed: connectedWord(ec.Connected)}
		if ec.Connected {
			c7.Detail = "TLS 1.2 ECDHE group " + ec.Group.String()
		} else {
			c7.Detail = ec.Error
		}
		base7, haveBase7 := opts.Baseline.Test("C7")
		switch {
		case kx.TLS12 == "disable":
			c7.Expected = "refused"
			c7.Pass = !ec.Connected
		case !keeps:
			c7.Expected = "refused (the profile keeps no classical group)"
			c7.Pass = !ec.Connected
		case !kx.Allows(probe.P256):
			c7.Expected = "recorded (the profile drops P-256, and some TLS libraries then refuse a P-256 certificate under TLS 1.2)"
			c7.Pass = true
		case haveBase7:
			c7.Expected = base7.Observed + " (unchanged from baseline)"
			c7.Pass = c7.Observed == base7.Observed
		default:
			c7.Expected = "recorded (no baseline to compare)"
			c7.Pass = true
		}
		rep.Tests = append(rep.Tests, c7)
	}

	if opts.Baseline != nil {
		for i := range rep.Tests {
			if b, ok := opts.Baseline.Test(rep.Tests[i].ID); ok {
				rep.Tests[i].Before = b.Observed
			}
		}
	}
	rep.Pass = len(rep.Failed()) == 0
	rep.Transcripts = r.transcript.String()
	sum := sha256.Sum256([]byte(rep.Transcripts))
	rep.TranscriptsSHA256 = hex.EncodeToString(sum[:])
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

// IsClientReport reports whether rep was produced by the client suite.
func IsClientReport(rep *Report) bool {
	return rep != nil && strings.HasPrefix(rep.HarnessVersion, "client-")
}

func sameGroups(got, want []probe.Group) bool {
	if len(got) != len(want) {
		return false
	}
	set := map[probe.Group]bool{}
	for _, g := range want {
		set[g] = true
	}
	seen := map[probe.Group]bool{}
	for _, g := range got {
		if !set[g] || seen[g] {
			return false
		}
		seen[g] = true
	}
	return true
}

func hybridsFirst(groups []probe.Group) bool {
	classicalSeen := false
	for _, g := range groups {
		switch {
		case !g.IsPostQuantum():
			classicalSeen = true
		case classicalSeen:
			return false
		}
	}
	return true
}
