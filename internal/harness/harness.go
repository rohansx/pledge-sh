// Package harness is the deterministic verification suite. It judges a
// running TLS service by what it negotiates on the wire and uses no model.
//
// The suite is the same whether it runs before a change (the baseline) or
// after it; a report produced with a Baseline also records what each test
// observed before, so a reviewer sees exactly what changed.
package harness

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
)

// Version identifies the suite; it is stored in every pledge record.
const Version = "1.0.0"

// Options configures one run of the suite against one endpoint.
type Options struct {
	Addr       string // host:port
	ServerName string // SNI; defaults to the host part of Addr
	KX         policy.KX
	Baseline   *Report // earlier run on the unchanged service, if any

	HealthPath string                 // HTTPS path that must answer below 500; empty skips the HTTP check
	ConfigTest func() (string, error) // the stack's own config test, e.g. nginx -t
	Smoke      func() (string, error) // the repository's own test command

	// ExternalClients are real third-party TLS clients (OpenSSL builds) run by
	// the caller, usually in pinned containers. Each returns its raw output.
	ExternalClients []ExternalClient
}

// ExternalClient is an independent TLS implementation driven by the caller.
type ExternalClient struct {
	ID          string // e.g. "X1"
	Name        string // e.g. "OpenSSL 3.5 s_client, default groups"
	SupportsPQ  bool   // whether this client can negotiate the hybrid
	Run         func() (output string, err error)
	ParseGroup  func(output string) (group string, connected bool)
	MustConnect *bool // nil: derived from the policy
}

// Case is one client behaviour within a test.
type Case struct {
	Client   string `json:"client"`
	Expected string `json:"expected"`
	Observed string `json:"observed"`
	Pass     bool   `json:"pass"`
}

// Test is one row of the suite.
type Test struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Expected string `json:"expected"`
	Before   string `json:"before,omitempty"`
	Observed string `json:"after"`
	Pass     bool   `json:"pass"`
	Skipped  bool   `json:"skipped,omitempty"`
	Detail   string `json:"detail,omitempty"`
	Cases    []Case `json:"cases,omitempty"`
}

// Report is the JSON result of a run.
type Report struct {
	HarnessVersion string         `json:"harness_version"`
	Target         string         `json:"target"`
	ServerName     string         `json:"server_name"`
	Profile        policy.Profile `json:"profile"`
	KX             policy.KX      `json:"policy"`
	Pass           bool           `json:"pass"`
	Negotiated     string         `json:"negotiated_group"` // what a modern client gets
	// HandshakeGroup is what the one complete handshake negotiated; it is the
	// group the server's own log must show.
	HandshakeGroup    string    `json:"handshake_group,omitempty"`
	Tests             []Test    `json:"tests"`
	ChainSHA256       []string  `json:"chain_sha256,omitempty"`
	LeafKeyType       string    `json:"leaf_key_type,omitempty"`
	TranscriptsSHA256 string    `json:"transcripts_sha256"`
	StartedAt         time.Time `json:"started_at"`
	DurationMS        int64     `json:"duration_ms"`

	// Transcripts is the full handshake output. It is stored separately and
	// referenced by hash, never inlined in the JSON report.
	Transcripts string `json:"-"`
}

// Test returns the test with the given ID, if present.
func (r *Report) Test(id string) (Test, bool) {
	if r == nil {
		return Test{}, false
	}
	for _, t := range r.Tests {
		if t.ID == id {
			return t, true
		}
	}
	return Test{}, false
}

// Failed lists the IDs of tests that ran and did not pass.
func (r *Report) Failed() []string {
	var out []string
	for _, t := range r.Tests {
		if !t.Pass && !t.Skipped {
			out = append(out, t.ID)
		}
	}
	return out
}

type runner struct {
	opts       Options
	transcript strings.Builder
}

func (r *runner) hello(label string, groups, shares []probe.Group, tls13, tls12 bool) (probe.Result, error) {
	res, err := probe.Hello(r.opts.Addr, probe.Spec{
		ServerName: r.opts.ServerName, Groups: groups, KeyShares: shares, TLS13: tls13, TLS12: tls12,
	})
	fmt.Fprintf(&r.transcript, "### %s\n%s=> %s %s %s\n\n", label, res.Transcript, res.Outcome, res.Version, res.Summary())
	return res, err
}

func connectedWord(ok bool) string {
	if ok {
		return "connected"
	}
	return "refused"
}

// Run executes the suite. It returns an error only when the target cannot be
// reached at all; a reachable but misconfigured service yields a failing report.
func Run(opts Options) (*Report, error) {
	if opts.ServerName == "" {
		host, _, err := net.SplitHostPort(opts.Addr)
		if err != nil {
			return nil, fmt.Errorf("harness: bad address %q: %w", opts.Addr, err)
		}
		opts.ServerName = host
	}
	if len(opts.KX.Hybrids) == 0 {
		return nil, fmt.Errorf("harness: policy names no hybrid group")
	}
	r := &runner{opts: opts}
	kx := opts.KX
	start := time.Now()
	rep := &Report{
		HarnessVersion: Version, Target: opts.Addr, ServerName: opts.ServerName,
		Profile: kx.Profile, KX: kx, StartedAt: start.UTC(),
	}
	H := probe.X25519MLKEM768
	primary := kx.Hybrids[0]

	// T1: a browser-like client that sends a hybrid key share.
	browserGroups := []probe.Group{H, probe.X25519, probe.P256, probe.P384}
	res, err := r.hello("T1 modern client", browserGroups, []probe.Group{H, probe.X25519}, true, true)
	if err != nil {
		return nil, err
	}
	t1 := Test{ID: "T1", Name: "Modern client that sends a hybrid key share", Expected: H.String(), Observed: res.Summary()}
	t1.Cases = append(t1.Cases, Case{Client: "offers X25519MLKEM768, X25519, P-256, P-384; shares X25519MLKEM768 + X25519",
		Expected: H.String(), Observed: res.Summary(), Pass: res.Outcome == probe.ServerHello && res.Group == H})
	rep.Negotiated = res.Group.String()
	if primary != H {
		// A CNSA 2.0 client must get the stronger hybrid.
		res2, err := r.hello("T1 client offering "+primary.String(), []probe.Group{primary, H, probe.P384}, []probe.Group{primary}, true, false)
		if err != nil {
			return nil, err
		}
		t1.Expected = primary.String() + " when offered, else " + H.String()
		t1.Cases = append(t1.Cases, Case{Client: "offers " + primary.String() + ", X25519MLKEM768, P-384; shares " + primary.String(),
			Expected: primary.String(), Observed: res2.Summary(), Pass: res2.Outcome == probe.ServerHello && res2.Group == primary})
		if res2.Outcome == probe.ServerHello && res2.Group == primary && t1.Cases[0].Pass {
			t1.Observed = primary.String()
		}
	}
	finishCases(&t1)
	rep.Tests = append(rep.Tests, t1)

	// T2: hybrid supported but only a classical share sent. The server must
	// ask for a retry rather than settle for the classical share.
	t2 := Test{ID: "T2", Name: "Client supports the hybrid but sends only a classical key share",
		Expected: "retry:" + primary.String()}
	shares := []probe.Group{probe.X25519}
	for _, c := range kx.Classical {
		if c != probe.X25519 {
			shares = append(shares, c)
		}
	}
	for _, hybrid := range kx.Hybrids {
		for _, share := range shares {
			label := fmt.Sprintf("offers %s, %s; shares %s only", hybrid, share, share)
			res, err := r.hello("T2 "+label, []probe.Group{hybrid, share}, []probe.Group{share}, true, false)
			if err != nil {
				return nil, err
			}
			t2.Cases = append(t2.Cases, Case{Client: label, Expected: "retry:" + hybrid.String(), Observed: res.Summary(),
				Pass: res.Outcome == probe.HelloRetryRequest && res.Group == hybrid})
		}
	}
	finishCases(&t2)
	rep.Tests = append(rep.Tests, t2)

	// T3 to T5: classical-only clients.
	for _, c := range []struct {
		id    string
		group probe.Group
	}{{"T3", probe.P384}, {"T4", probe.X25519}, {"T5", probe.P256}} {
		res, err := r.hello(c.id+" "+c.group.String()+" only", []probe.Group{c.group}, []probe.Group{c.group}, true, false)
		if err != nil {
			return nil, err
		}
		want := kx.Allows(c.group)
		got := res.Connected()
		t := Test{ID: c.id, Name: "Client that offers " + c.group.String() + " only",
			Expected: connectedWord(want), Observed: connectedWord(got), Pass: want == got}
		if got {
			t.Detail = "negotiated " + res.Group.String()
		} else if res.AlertName != "" {
			t.Detail = "alert " + res.AlertName
		}
		rep.Tests = append(rep.Tests, t)
	}

	// T6: TLS 1.2 client.
	res, err = r.hello("T6 TLS 1.2 client", []probe.Group{probe.X25519, probe.P256, probe.P384}, nil, false, true)
	if err != nil {
		return nil, err
	}
	t6 := Test{ID: "T6", Name: "TLS 1.2 client", Observed: connectedWord(res.Connected())}
	if res.Connected() {
		t6.Detail = "TLS 1.2 ECDHE group " + res.Group.String()
	}
	base6, haveBase6 := opts.Baseline.Test("T6")
	switch {
	case kx.TLS12 == "disable":
		t6.Expected = "refused"
		t6.Pass = !res.Connected()
	case len(kx.Classical) == 0:
		// TLS 1.2 has no hybrid, so a profile that keeps no classical group
		// leaves a TLS 1.2 client nothing to negotiate.
		t6.Expected = "refused (the profile keeps no classical group)"
		t6.Pass = !res.Connected()
	case haveBase6:
		t6.Expected = base6.Observed + " (unchanged from baseline)"
		t6.Pass = t6.Observed == base6.Observed
	default:
		t6.Expected = "recorded (no baseline to compare)"
		t6.Pass = true
	}
	rep.Tests = append(rep.Tests, t6)

	// A complete handshake with a second, independent implementation.
	all := append(append([]probe.Group{}, kx.Hybrids...), probe.X25519, probe.P256, probe.P384)
	if primary != H {
		all = append([]probe.Group{H}, all...)
	}
	hs, _ := probe.Handshake(opts.Addr, opts.ServerName, all, 0)
	fmt.Fprintf(&r.transcript, "### crypto/tls full handshake\n=> %+v\n\n", hs)
	rep.ChainSHA256, rep.LeafKeyType = hs.ChainSHA256, hs.LeafKeyType
	if hs.Connected {
		rep.HandshakeGroup = hs.Group.String()
	}

	// T7: config test and health check.
	t7 := Test{ID: "T7", Name: "Config test and health check", Expected: "config test passes and service answers", Pass: true}
	var parts []string
	if opts.ConfigTest != nil {
		out, err := opts.ConfigTest()
		fmt.Fprintf(&r.transcript, "### T7 config test\n%s\nerr=%v\n\n", out, err)
		if err != nil {
			t7.Pass = false
			parts = append(parts, "config test failed: "+tail(out, 600))
		} else {
			parts = append(parts, "config test ok")
		}
	}
	if !hs.Connected {
		t7.Pass = false
		parts = append(parts, "no TLS handshake completes: "+hs.Error)
	} else if opts.HealthPath != "" {
		code, err := r.health()
		switch {
		case err != nil:
			t7.Pass = false
			parts = append(parts, "health check failed: "+err.Error())
		case code >= 500:
			t7.Pass = false
			parts = append(parts, fmt.Sprintf("health check returned %d", code))
		default:
			parts = append(parts, fmt.Sprintf("GET %s returned %d", opts.HealthPath, code))
		}
	} else {
		parts = append(parts, "handshake completes ("+hs.Group.String()+" via crypto/tls)")
	}
	t7.Detail = strings.Join(parts, "; ")
	t7.Observed = map[bool]string{true: "ok", false: "failed"}[t7.Pass]
	rep.Tests = append(rep.Tests, t7)

	// T8: the certificate chain must not change; v1 leaves authentication alone.
	t8 := Test{ID: "T8", Name: "Certificate chain", Observed: chainSummary(hs.ChainSHA256)}
	if opts.Baseline != nil {
		t8.Expected = "identical to baseline"
		t8.Pass = len(hs.ChainSHA256) > 0 && strings.Join(hs.ChainSHA256, ",") == strings.Join(opts.Baseline.ChainSHA256, ",")
		if !t8.Pass {
			t8.Detail = "baseline chain " + chainSummary(opts.Baseline.ChainSHA256)
		}
	} else {
		t8.Expected = "recorded (no baseline to compare)"
		t8.Pass = len(hs.ChainSHA256) > 0
	}
	rep.Tests = append(rep.Tests, t8)

	// T9: the repository's own tests.
	t9 := Test{ID: "T9", Name: "Application smoke test", Expected: "repository test command passes"}
	if opts.Smoke == nil {
		t9.Skipped, t9.Pass, t9.Observed = true, true, "skipped"
		t9.Detail = "no test command configured"
	} else {
		out, err := opts.Smoke()
		fmt.Fprintf(&r.transcript, "### T9 smoke test\n%s\nerr=%v\n\n", out, err)
		t9.Pass = err == nil
		t9.Observed = map[bool]string{true: "ok", false: "failed"}[t9.Pass]
		if err != nil {
			t9.Detail = tail(out, 800)
		}
	}
	rep.Tests = append(rep.Tests, t9)

	// Independent third-party clients.
	for _, ec := range opts.ExternalClients {
		rep.Tests = append(rep.Tests, r.external(ec))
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

func (r *runner) external(ec ExternalClient) Test {
	kx := r.opts.KX
	t := Test{ID: ec.ID, Name: ec.Name}
	out, err := ec.Run()
	fmt.Fprintf(&r.transcript, "### %s %s\n%s\nerr=%v\n\n", ec.ID, ec.Name, out, err)
	group, connected := ec.ParseGroup(out)
	if ec.SupportsPQ {
		t.Expected = "X25519MLKEM768"
		t.Observed = group
		if !connected {
			t.Observed = "refused"
		}
		t.Pass = connected && strings.EqualFold(group, "X25519MLKEM768")
		return t
	}
	// A client with no ML-KEM connects only if some classical group is kept.
	must := len(kx.Classical) > 0 || len(kx.Exceptions) > 0
	if ec.MustConnect != nil {
		must = *ec.MustConnect
	}
	t.Expected = connectedWord(must)
	t.Observed = connectedWord(connected)
	t.Pass = must == connected
	if connected {
		t.Detail = "negotiated " + group
	}
	return t
}

func finishCases(t *Test) {
	t.Pass = true
	var notes []string
	for _, c := range t.Cases {
		if !c.Pass {
			if t.Pass {
				t.Observed = c.Observed
			}
			t.Pass = false
			notes = append(notes, fmt.Sprintf("client that %s got %s, want %s", c.Client, c.Observed, c.Expected))
		}
	}
	if t.Pass && len(t.Cases) > 0 && t.Observed == "" {
		t.Observed = t.Cases[0].Observed
	}
	t.Detail = strings.Join(notes, "; ")
}

func (r *runner) health() (int, error) {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: r.opts.ServerName},
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest("GET", "https://"+r.opts.Addr+r.opts.HealthPath, nil)
	if err != nil {
		return 0, err
	}
	req.Host = r.opts.ServerName
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	fmt.Fprintf(&r.transcript, "### T7 health GET %s => %d\n\n", r.opts.HealthPath, resp.StatusCode)
	return resp.StatusCode, nil
}

func chainSummary(chain []string) string {
	if len(chain) == 0 {
		return "none"
	}
	short := make([]string, len(chain))
	for i, c := range chain {
		short[i] = c[:min(12, len(c))]
	}
	return strings.Join(short, ">")
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}
