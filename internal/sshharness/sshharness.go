// Package sshharness is the deterministic SSH suite. It judges a running
// sshd by what it offers and accepts on the wire (see package sshprobe), and
// returns the same report shape as the TLS harness so records and pull
// requests treat every layer alike. No model is involved.
//
// Two suites are registered with package verify:
//
//	"ssh"          key exchange: S1 S2 S4 S5 S6 decide; S3 is recorded.
//	"ssh-hostkey"  staged host key rotation: S3 S4 S5 S6 E2 decide; S1 and S2
//	               are recorded and must not change.
//
// The tests:
//
//	S1  a modern client that prefers mlkem768x25519-sha256 negotiates it,
//	    and the server answers the exchange
//	S2  clients that offer only classical key exchange are refused or
//	    accepted as ssh.profile says
//	S3  the server offers an ssh-mldsa44-ed25519 host key and still offers
//	    every host key algorithm it offered before (phase 1); in phase 2 the
//	    classical algorithms are gone
//	S4  sshd -t accepts the configuration and the daemon answers
//	S5  the fingerprints of the host keys that existed before are unchanged
//	S6  an old client, with classical host key algorithms only, can still
//	    authenticate the host (phase 1); it is refused in phase 2
//	E1  the OpenSSH client shipped in the image completes the hybrid exchange
//	E2  that client authenticates the host by its hybrid key (rotation only)
package sshharness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/sshprobe"
	"github.com/pledge-dev/pledge/internal/verify"
)

// Version identifies the suite; it is stored in every pledge record.
const Version = "1.0.0"

// Suite names for stack.Rig.Suite.
const (
	SuiteKex     = "ssh"
	SuiteHostKey = "ssh-hostkey"
)

func init() {
	verify.RegisterSuite(SuiteKex, func(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
		return fromEnv(env, false)
	})
	verify.RegisterSuite(SuiteHostKey, func(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
		return fromEnv(env, true)
	})
}

func fromEnv(env verify.SuiteEnv, hostKeys bool) (*harness.Report, error) {
	pol := env.Opts.Policy
	if pol == nil {
		pol = policy.Default()
	}
	opts := Options{Addr: env.Addr, SSH: pol.SSH, KX: env.Opts.KX, Baseline: env.Opts.Baseline, HostKeys: hostKeys}
	if env.Rig != nil && len(env.Rig.ConfigTest) > 0 && env.Exec != nil {
		opts.ConfigTest = func() (string, error) { return env.Exec(env.Rig.ConfigTest...) }
		if last := env.Rig.ConfigTest[len(env.Rig.ConfigTest)-1]; strings.Contains(last, " -t -f ") {
			dump := append(append([]string{}, env.Rig.ConfigTest[:len(env.Rig.ConfigTest)-1]...), strings.Replace(last, " -t -f ", " -T -f ", 1)+" 2>&1")
			opts.Effective = func() (string, error) { return env.Exec(dump...) }
		}
	}
	if env.Exec != nil {
		_, port, _ := net.SplitHostPort(env.Addr)
		opts.Client = func(args string) (string, error) {
			// Runs inside the service container, against its own sshd. It never
			// authenticates: the only method allowed is "none".
			return env.Exec("sh", "-c", "command -v ssh >/dev/null 2>&1 || { echo pledge-no-ssh-client; exit 0; }; "+
				"ssh -V 2>&1; ssh -Q kex 2>&1; ssh -Q key 2>&1; ssh -v -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no "+
				"-o UserKnownHostsFile=/dev/null -o PreferredAuthentications=none -o ConnectTimeout=10 "+args+" -p "+port+" pledge-probe@127.0.0.1 true 2>&1; true")
		}
	}
	return Run(opts)
}

// Options configures one run of the suite.
type Options struct {
	Addr     string
	SSH      policy.SSH
	KX       policy.KX
	Baseline *harness.Report
	// HostKeys makes the host key rotation (S3) part of the verdict.
	HostKeys bool
	// ConfigTest runs sshd -t inside the container.
	ConfigTest func() (string, error)
	// Effective prints sshd's effective configuration (sshd -T). Nil skips E3.
	Effective func() (string, error)
	// Client runs the image's own ssh client against the server with extra
	// arguments and returns its verbose output. Nil skips E1 and E2.
	Client func(args string) (string, error)
}

var (
	modernKex = []string{sshprobe.KexMLKEM768X25519, sshprobe.KexSNTRUP761X25519, sshprobe.KexSNTRUP761X25519O,
		sshprobe.KexCurve25519, sshprobe.KexCurve25519LibSSH, "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group14-sha256", "ext-info-c"}
	classicalHostKeys = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"}
	allHostKeys       = append(append([]string{}, classicalHostKeys...), sshprobe.HostKeyMLDSA44Ed25519)
)

// classicalClients are the S2 cases: each offers one family only.
var classicalClients = []struct {
	name string
	kex  []string
}{
	{"curve25519-sha256 only", []string{sshprobe.KexCurve25519, sshprobe.KexCurve25519LibSSH}},
	{"ecdh-sha2-nistp* only", []string{"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}},
	{"diffie-hellman-* only", []string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha1"}},
}

type runner struct {
	opts       Options
	transcript strings.Builder
}

func (r *runner) probe(label string, kex, hostKey []string) (sshprobe.Result, error) {
	res, err := sshprobe.Probe(r.opts.Addr, sshprobe.Spec{Kex: kex, HostKey: hostKey})
	fmt.Fprintf(&r.transcript, "### %s\n%s=> %s\n\n", label, res.Transcript, describe(res))
	return res, err
}

// describe is the observed value of one client: the method, or "refused".
func describe(res sshprobe.Result) string {
	switch {
	case res.Outcome == sshprobe.NoMatch:
		return "refused"
	case res.Outcome == sshprobe.Disconnected:
		return "disconnected"
	}
	return res.Kex
}

// accepted reports whether a client would get through key exchange. Where
// the probe can drive the method it requires the server's reply.
func accepted(res sshprobe.Result) bool {
	if res.Outcome != sshprobe.Negotiated {
		return false
	}
	return res.Exchanged || !sshprobe.CanExchange(res.Kex)
}

func word(ok bool) string {
	if ok {
		return "connected"
	}
	return "refused"
}

func baseCases(b *harness.Report, id string) map[string]string {
	out := map[string]string{}
	if t, ok := b.Test(id); ok {
		for _, c := range t.Cases {
			out[c.Client] = c.Observed
		}
	}
	return out
}

func keyNames(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Run executes the suite. It returns an error only when the server cannot be
// reached at all; a reachable but misconfigured server yields a failing report.
func Run(opts Options) (*harness.Report, error) {
	if opts.SSH.Profile == "" {
		opts.SSH.Profile = policy.Aligned
	}
	r := &runner{opts: opts}
	start := time.Now()
	rep := &harness.Report{HarnessVersion: "ssh-" + Version, Target: opts.Addr, Profile: opts.SSH.Profile, KX: opts.KX, StartedAt: start.UTC()}
	if host, _, err := net.SplitHostPort(opts.Addr); err == nil {
		rep.ServerName = host
	} else {
		return nil, fmt.Errorf("sshharness: bad address %q: %w", opts.Addr, err)
	}

	// S1: a modern client.
	res, err := r.probe("S1 modern client", modernKex, allHostKeys)
	if err != nil {
		return nil, err
	}
	offered := res // the server's lists are the same on every connection
	version := res.Version
	t1 := harness.Test{ID: "S1", Name: "Modern client that prefers the hybrid key exchange", Expected: sshprobe.KexMLKEM768X25519, Observed: describe(res)}
	t1.Pass = res.Outcome == sshprobe.Negotiated && res.Kex == sshprobe.KexMLKEM768X25519 && res.Exchanged
	switch {
	case t1.Pass:
		t1.Detail = "server answered the exchange; host key " + res.HostKeyType
	case res.Kex == sshprobe.KexMLKEM768X25519:
		t1.Detail = "negotiated, but the server did not answer the exchange: " + res.Reason
	case !res.OffersKex(sshprobe.KexMLKEM768X25519):
		t1.Detail = "the server does not offer mlkem768x25519-sha256"
	}
	rep.Negotiated = res.Kex
	rep.Tests = append(rep.Tests, t1)

	// S2: classical-only clients, and a client with only the older hybrid.
	t2 := harness.Test{ID: "S2", Name: "Clients that offer only classical key exchange", Pass: true}
	var observed, expected, notes []string
	clients := classicalClients
	clients = append(clients, struct {
		name string
		kex  []string
	}{"sntrup761x25519-sha512 only (OpenSSH 8.5 to 9.8)", []string{sshprobe.KexSNTRUP761X25519, sshprobe.KexSNTRUP761X25519O}})
	for _, c := range clients {
		res, err := r.probe("S2 "+c.name, c.kex, allHostKeys)
		if err != nil {
			return nil, err
		}
		want := false
		for _, k := range c.kex {
			want = want || opts.SSH.AllowsKex(k)
		}
		got := accepted(res)
		cs := harness.Case{Client: c.name, Expected: word(want), Observed: word(got), Pass: want == got}
		if got {
			cs.Observed += " (" + res.Kex + ")"
		}
		t2.Cases = append(t2.Cases, cs)
		short := strings.Fields(c.name)[0]
		observed = append(observed, short+": "+word(got))
		expected = append(expected, short+": "+word(want))
		if !cs.Pass {
			t2.Pass = false
			notes = append(notes, fmt.Sprintf("client offering %s was %s, want %s", c.name, cs.Observed, cs.Expected))
		}
	}
	t2.Expected, t2.Observed, t2.Detail = strings.Join(expected, "; "), strings.Join(observed, "; "), strings.Join(notes, "; ")
	rep.Tests = append(rep.Tests, t2)

	// The host key suite does not judge the key exchange: that is another
	// endpoint with its own change. It requires that the rotation leaves the
	// key exchange as it was.
	if opts.HostKeys {
		for i := range rep.Tests {
			t := &rep.Tests[i]
			b, ok := harness.Test{}, false
			if opts.Baseline != nil {
				b, ok = opts.Baseline.Test(t.ID)
			}
			t.Expected, t.Cases = "unchanged by the host key rotation", nil
			t.Pass = !ok || b.Observed == t.Observed
			if t.Pass {
				t.Detail = "recorded; the key exchange is judged by the key exchange suite"
			} else {
				t.Detail = "the key exchange changed: it was " + b.Observed
			}
		}
	}

	// What host key algorithms the server offers, and the key behind each.
	// A method the probe can drive is needed to read keys from the wire.
	driver := ""
	for _, k := range offered.ServerKex {
		if sshprobe.CanExchange(k) {
			driver = k
			break
		}
	}
	type hostKey struct {
		alg, keyType, fingerprint string
		verified                  bool
	}
	var keys []hostKey
	fingerprints := map[string]string{} // key type -> fingerprint
	for _, alg := range offered.ServerHostKey {
		if strings.Contains(alg, "-cert") || driver == "" {
			continue
		}
		res, err := r.probe("host key "+alg, []string{driver}, []string{alg})
		if err != nil {
			return nil, err
		}
		if res.Exchanged {
			keys = append(keys, hostKey{alg, res.HostKeyType, res.Fingerprint, res.SignatureChecked && res.SignatureOK})
			fingerprints[res.HostKeyType] = res.Fingerprint
		}
	}
	hybridNow := false
	var classicalNow []string
	for _, k := range keys {
		if sshprobe.IsHybridHostKey(k.alg) {
			hybridNow = k.verified
		} else if k.verified {
			classicalNow = append(classicalNow, k.alg)
		}
	}
	baseAlgs := baseCases(opts.Baseline, "S3")
	hybridBefore := hybridNow
	if opts.Baseline != nil {
		hybridBefore = baseAlgs[sshprobe.HostKeyMLDSA44Ed25519] != ""
	}
	// Phase 2 (removing the old keys) is only expected once the hybrid key
	// was already being served: the rotation is staged.
	phase2 := opts.HostKeys && opts.SSH.Rotate() && opts.SSH.RemoveOldHostKeys && hybridBefore

	// S3: host key algorithms.
	t3 := harness.Test{ID: "S3", Name: "Host key algorithms offered"}
	var offeredNames []string
	for _, k := range keys {
		state := "offered, signature verified"
		if !k.verified {
			state = "offered, signature NOT verified"
		}
		t3.Cases = append(t3.Cases, harness.Case{Client: k.alg, Observed: state, Pass: k.verified})
		offeredNames = append(offeredNames, k.alg)
	}
	t3.Observed = strings.Join(offeredNames, ",")
	if t3.Observed == "" {
		t3.Observed = "none read"
	}
	var missing []string
	for _, alg := range keyNames(baseAlgs) {
		if !sshprobe.IsHybridHostKey(alg) && !contains(classicalNow, alg) {
			missing = append(missing, alg)
		}
	}
	switch {
	case !opts.HostKeys:
		t3.Expected, t3.Pass = "recorded (host key rotation is judged on the host key endpoint)", true
	case !opts.SSH.Rotate():
		t3.Expected, t3.Pass = "recorded (ssh.rotate_host_keys is off)", true
	case phase2:
		t3.Expected = "ssh-mldsa44-ed25519 only (phase 2: classical host keys removed)"
		t3.Pass = hybridNow && len(classicalNow) == 0
	default:
		t3.Expected = "ssh-mldsa44-ed25519 offered, and every host key algorithm offered before still offered (phase 1)"
		t3.Pass = hybridNow && len(classicalNow) > 0 && len(missing) == 0
		switch {
		case !hybridNow && !offered.OffersHostKey(sshprobe.HostKeyMLDSA44Ed25519):
			t3.Detail = "the server does not offer ssh-mldsa44-ed25519"
		case !hybridNow:
			t3.Detail = "ssh-mldsa44-ed25519 is offered but its signature did not verify"
		case len(missing) > 0:
			t3.Detail = "no longer offered: " + strings.Join(missing, ",")
		case len(classicalNow) == 0:
			t3.Detail = "no classical host key is left; clients that only know the old key are locked out"
		}
	}
	rep.Tests = append(rep.Tests, t3)

	// S4: config test and a live daemon.
	t4 := harness.Test{ID: "S4", Name: "Config test and daemon", Expected: "sshd -t passes and the daemon answers", Pass: true}
	var parts []string
	if opts.ConfigTest != nil {
		out, err := opts.ConfigTest()
		fmt.Fprintf(&r.transcript, "### S4 sshd -t\n%s\nerr=%v\n\n", out, err)
		if err != nil {
			t4.Pass = false
			parts = append(parts, "sshd -t failed: "+tail(out, 400))
		} else {
			parts = append(parts, "sshd -t ok")
		}
	} else {
		parts = append(parts, "no config test available")
	}
	if offered.Banner == "" || len(offered.ServerKex) == 0 {
		t4.Pass = false
		parts = append(parts, "the daemon did not answer")
	} else {
		parts = append(parts, "daemon answers as "+offered.Banner)
	}
	t4.Detail = strings.Join(parts, "; ")
	t4.Observed = map[bool]string{true: "ok", false: "failed"}[t4.Pass]
	rep.Tests = append(rep.Tests, t4)

	// S5: the keys that existed before are the keys served now.
	t5 := harness.Test{ID: "S5", Name: "Existing host key fingerprints"}
	for _, kt := range keyNames(fingerprints) {
		t5.Cases = append(t5.Cases, harness.Case{Client: kt, Observed: fingerprints[kt], Pass: true})
		rep.ChainSHA256 = append(rep.ChainSHA256, kt+" "+fingerprints[kt])
	}
	t5.Observed = fmt.Sprintf("%d host key(s): %s", len(fingerprints), strings.Join(keyNames(fingerprints), ","))
	baseKeys := baseCases(opts.Baseline, "S5")
	switch {
	case opts.Baseline == nil:
		t5.Expected = "recorded (no baseline to compare)"
		t5.Pass = len(fingerprints) > 0
	default:
		t5.Expected = "every host key served before is still served, unchanged"
		if phase2 {
			t5.Expected = "the hybrid host key served before is still served, unchanged"
		}
		t5.Pass = len(fingerprints) > 0
		var diffs []string
		for i := range t5.Cases {
			c := &t5.Cases[i]
			if was, ok := baseKeys[c.Client]; ok {
				c.Expected = was
				c.Pass = was == c.Observed
				if !c.Pass {
					diffs = append(diffs, c.Client+" changed from "+was+" to "+c.Observed)
				}
			} else {
				c.Expected = "new key"
			}
		}
		for _, kt := range keyNames(baseKeys) {
			if _, still := fingerprints[kt]; !still && !(phase2 && kt != sshprobe.HostKeyMLDSA44Ed25519) {
				diffs = append(diffs, kt+" is no longer served")
			}
		}
		if len(diffs) > 0 {
			t5.Pass = false
			t5.Detail = strings.Join(diffs, "; ")
		}
	}
	rep.Tests = append(rep.Tests, t5)

	// S6: an old client, which knows no hybrid host key algorithm.
	// It offers a method the server has and the probe can drive, so that the
	// answer is about host keys and not about the key exchange.
	oldKex := modernKex
	if driver != "" {
		oldKex = []string{driver}
	}
	res, err = r.probe("S6 client with classical host key algorithms only", oldKex, classicalHostKeys)
	if err != nil {
		return nil, err
	}
	t6 := harness.Test{ID: "S6", Name: "Old client with classical host key algorithms only"}
	switch {
	case res.Outcome == sshprobe.NoMatch && res.Reason == "no matching host key algorithm":
		t6.Observed = "refused (no host key algorithm in common)"
	case res.Outcome != sshprobe.Negotiated:
		t6.Observed = "refused"
		t6.Detail = "key exchange failed before host authentication: " + res.Reason
	case res.Exchanged && res.SignatureChecked && res.SignatureOK:
		t6.Observed = "host authenticated with " + res.HostKey
	case res.Exchanged:
		t6.Observed = "host signature not verified (" + res.HostKey + ")"
	default:
		t6.Observed = "negotiated " + res.HostKey + ", not confirmed"
		t6.Detail = "the probe cannot drive " + res.Kex
	}
	if phase2 {
		t6.Expected = "refused (phase 2: no classical host key is left)"
		t6.Pass = strings.HasPrefix(t6.Observed, "refused (no host key")
	} else {
		t6.Expected = "host authenticated with a classical host key"
		t6.Pass = strings.HasPrefix(t6.Observed, "host authenticated with ")
	}
	rep.Tests = append(rep.Tests, t6)

	// E1, E2: the real OpenSSH client that ships in the image.
	if opts.Client != nil {
		if !opts.HostKeys {
			rep.Tests = append(rep.Tests, r.client("E1", "OpenSSH client in the image, hybrid key exchange only",
				"-o KexAlgorithms="+sshprobe.KexMLKEM768X25519, sshprobe.KexMLKEM768X25519, "kex: algorithm: "+sshprobe.KexMLKEM768X25519))
		}
		if opts.HostKeys && opts.SSH.Rotate() {
			rep.Tests = append(rep.Tests, r.client("E2", "OpenSSH client in the image, hybrid host key only",
				"-o HostKeyAlgorithms="+sshprobe.HostKeyMLDSA44Ed25519, sshprobe.HostKeyMLDSA44Ed25519, "kex: host key algorithm: "+sshprobe.HostKeyMLDSA44Ed25519))
		}
	}

	// E3: users can log in with ssh-mldsa44-ed25519 keys once the server
	// has the hybrid host key. Read from sshd's own effective configuration.
	if opts.Effective != nil && opts.HostKeys && opts.SSH.Rotate() {
		if t, ok := r.pubkeyAccepted(); ok {
			rep.Tests = append(rep.Tests, t)
		}
	}

	if opts.Baseline != nil {
		for i := range rep.Tests {
			if b, ok := opts.Baseline.Test(rep.Tests[i].ID); ok {
				rep.Tests[i].Before = b.Observed
			}
		}
	}
	if version != "" {
		rep.LeafKeyType = "OpenSSH " + version
	}
	rep.Pass = len(rep.Failed()) == 0
	rep.Transcripts = r.transcript.String()
	sum := sha256.Sum256([]byte(rep.Transcripts))
	rep.TranscriptsSHA256 = hex.EncodeToString(sum[:])
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

// pubkeyAccepted reads PubkeyAcceptedAlgorithms from sshd -T. It applies
// only to an sshd that knows the hybrid key type.
func (r *runner) pubkeyAccepted() (harness.Test, bool) {
	out, err := r.opts.Effective()
	fmt.Fprintf(&r.transcript, "### E3 sshd -T\n%s\nerr=%v\n\n", out, err)
	t := harness.Test{ID: "E3", Name: "sshd accepts ssh-mldsa44-ed25519 user keys (PubkeyAcceptedAlgorithms, from sshd -T)", Expected: "includes " + sshprobe.HostKeyMLDSA44Ed25519}
	value := ""
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && strings.EqualFold(k, "pubkeyacceptedalgorithms") {
			value = v
		}
	}
	if value == "" {
		return t, false
	}
	known := false
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && (strings.EqualFold(k, "hostkeyalgorithms") || strings.EqualFold(k, "casignaturealgorithms")) && contains(strings.Split(v, ","), sshprobe.HostKeyMLDSA44Ed25519) {
			known = true
		}
	}
	if !known && !contains(strings.Split(value, ","), sshprobe.HostKeyMLDSA44Ed25519) {
		// An sshd that does not know the type at all: nothing to judge here.
		return t, false
	}
	t.Pass = contains(strings.Split(value, ","), sshprobe.HostKeyMLDSA44Ed25519)
	if t.Pass {
		t.Observed = "includes " + sshprobe.HostKeyMLDSA44Ed25519
	} else {
		t.Observed = "missing"
	}
	t.Detail = "pubkeyacceptedalgorithms " + value
	return t, true
}

var hostKeyLineRE = regexp.MustCompile(`Server host key: (\S+) (SHA256:\S+)`)

// client runs the image's own ssh client. needs is the algorithm the client
// must know for the test to apply; an image whose client lacks it is
// skipped, since that says nothing about the server.
func (r *runner) client(id, name, args, needs, marker string) harness.Test {
	t := harness.Test{ID: id, Name: name, Expected: needs + ", host authenticated"}
	out, err := r.opts.Client(args)
	fmt.Fprintf(&r.transcript, "### %s %s\n%s\nerr=%v\n\n", id, name, out, err)
	known := false
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == needs {
			known = true
		}
	}
	switch {
	case err != nil || strings.Contains(out, "pledge-no-ssh-client"):
		t.Skipped, t.Pass, t.Observed, t.Detail = true, true, "skipped", "the image has no ssh client"
	case !known:
		t.Skipped, t.Pass, t.Observed = true, true, "skipped"
		t.Detail = "the image's ssh client does not know " + needs + " (" + firstLine(out) + ")"
	default:
		m := hostKeyLineRE.FindStringSubmatch(out)
		authed := m != nil && (strings.Contains(out, "SSH2_MSG_NEWKEYS received") || strings.Contains(out, "Authentications that can continue") || strings.Contains(out, "Permission denied"))
		t.Pass = strings.Contains(out, marker) && authed
		switch {
		case t.Pass:
			t.Observed = needs + ", host authenticated"
			t.Detail = firstLine(out) + "; server host key " + m[1] + " " + m[2]
		case strings.Contains(out, "no matching") || strings.Contains(out, "Unable to negotiate"):
			t.Observed = "refused"
			t.Detail = tail(out, 300)
		default:
			t.Observed = "failed"
			t.Detail = tail(out, 300)
		}
	}
	return t
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "\n"); i >= 0 {
		return s[:i]
	}
	return s
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return "..." + s[len(s)-n:]
	}
	return s
}
