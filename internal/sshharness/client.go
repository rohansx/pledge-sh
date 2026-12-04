package sshharness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/verify"
)

// The client configuration suite judges an ssh_config by running the real
// OpenSSH client in the rig's container with that file, against real sshd
// peers started on the job's network:
//
//	K1  ssh accepts the configuration (ssh -G); an algorithm name the client
//	    does not know makes ssh refuse to start
//	K2  a 10.6 server that still has its classical host keys: the client
//	    negotiates mlkem768x25519-sha256, verifies the host by the classical
//	    key it already trusts, and logs in (phase 1 of the rotation)
//	K3  a 10.6 server that serves only an ssh-mldsa44-ed25519 host key
//	    (phase 2): the client verifies that key and logs in
//	K4  a 9.6 server (no ML-KEM, no hybrid host key): the client still
//	    connects and logs in (staged compatibility)
//	K5  UpdateHostKeys: after logging in to the 10.6 server by its classical
//	    key, the client has learned its ssh-mldsa44-ed25519 key
//	K6  the client offers an ssh-mldsa44-ed25519 user key and the 10.6
//	    server accepts it
//
// Every connection overrides only what would leave the container or hang:
// the address and port, the user, proxies, multiplexing, agents, forwarding
// and remote commands, and the known_hosts file and alias the suite writes.
// Every algorithm setting comes from the configuration under test.
const (
	SuiteClient = "ssh-client"

	// ClientConfigPath is where a client rig places the configuration.
	ClientConfigPath = "/pledge/client/ssh_config"
	// ClientTargetsPath lists the host names to test, one per line: names
	// that select the Host blocks that pin algorithms.
	ClientTargetsPath = "/pledge/client/targets"
)

func init() {
	verify.RegisterSuite(SuiteClient, func(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
		return RunClientConfig(ctx, env)
	})
}

var (
	kexLineRE     = regexp.MustCompile(`kex: algorithm: (\S+)`)
	hostAlgLineRE = regexp.MustCompile(`kex: host key algorithm: (\S+)`)
	noMatchRE     = regexp.MustCompile(`Unable to negotiate[^\n]*`)
)

// connection is what one ssh run showed.
type connection struct {
	out      string
	kex      string
	hostAlg  string
	loggedIn bool
	refused  string // the client's own words when it gave up
}

func (c connection) describe() string {
	switch {
	case c.loggedIn:
		return fmt.Sprintf("logged in (kex %s, host key %s)", c.kex, c.hostAlg)
	case c.refused != "":
		return "refused: " + c.refused
	}
	return "failed: " + tail(c.out, 200)
}

func parseConnection(out string) connection {
	c := connection{out: out}
	if m := kexLineRE.FindStringSubmatch(out); m != nil {
		c.kex = m[1]
	}
	if m := hostAlgLineRE.FindStringSubmatch(out); m != nil {
		c.hostAlg = m[1]
	}
	c.loggedIn = strings.Contains(out, "pledge-login-ok") && exitCode(out) == 0
	switch {
	case c.loggedIn:
	case noMatchRE.MatchString(out):
		c.refused = noMatchRE.FindString(out)
	case strings.Contains(out, "Host key verification failed"):
		c.refused = "host key verification failed"
	case strings.Contains(out, "Permission denied"):
		c.refused = "permission denied (the server did not accept the user key)"
	case strings.Contains(out, "Bad configuration option") || strings.Contains(out, "terminating, ") || strings.Contains(out, "Bad SSH2") || strings.Contains(out, "Bad key types"):
		c.refused = "ssh refused to start: " + firstLine(grepLine(out, "line "))
	}
	return c
}

func grepLine(out, sub string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, sub) {
			return l
		}
	}
	return out
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sshCommand builds one client run against a peer.
func sshCommand(alias, ip string, port int, keyAlias, knownHosts, identity string, extra ...string) string {
	args := []string{"ssh", "-v", "-F", ClientConfigPath,
		"-o", "HostName=" + ip, "-o", fmt.Sprintf("Port=%d", port), "-o", "User=root",
		"-o", "BatchMode=yes", "-o", "IdentityAgent=none", "-o", "IdentityFile=" + identity,
		"-o", "ProxyJump=none", "-o", "ProxyCommand=none", "-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "PermitLocalCommand=no", "-o", "ClearAllForwardings=yes", "-o", "RequestTTY=no", "-o", "RemoteCommand=none",
		"-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlias=" + keyAlias, "-o", "UserKnownHostsFile=" + knownHosts,
		"-o", "GlobalKnownHostsFile=/dev/null", "-o", "CheckHostIP=no", "-o", "ConnectTimeout=10", "-o", "ConnectionAttempts=1"}
	for _, e := range extra {
		args = append(args, "-o", e)
	}
	var q []string
	for _, a := range args {
		q = append(q, shq(a))
	}
	return strings.Join(q, " ") + " " + shq(alias) + " 'sleep 1; echo pledge-login-ok' 2>&1; echo pledge-exit=$?"
}

// RunClientConfig runs the client configuration suite.
func RunClientConfig(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
	start := time.Now()
	if env.Exec == nil {
		return nil, fmt.Errorf("sshharness: the client suite needs to run commands in the rig's container")
	}
	var tr strings.Builder
	run := func(label, script string) string {
		out, err := env.Exec("sh", "-c", script)
		fmt.Fprintf(&tr, "### %s\n$ %s\n%s\nerr=%v\n\n", label, script, out, err)
		return out
	}
	rep := &harness.Report{HarnessVersion: "ssh-client-" + Version, Target: "ssh client configuration", StartedAt: start.UTC()}
	if env.Opts.Policy != nil {
		rep.Profile = env.Opts.Policy.SSH.Profile
	}

	verOut := run("client version", "ssh -V 2>&1; ssh -Q key 2>&1; ssh -Q kex 2>&1")
	clientVersion := ""
	if m := versionLineRE.FindStringSubmatch(verOut); m != nil {
		clientVersion = m[1]
	}
	knowsHybrid, knowsMLKEM := false, false
	for _, l := range strings.Split(verOut, "\n") {
		switch strings.TrimSpace(l) {
		case HybridKey:
			knowsHybrid = true
		case "mlkem768x25519-sha256":
			knowsMLKEM = true
		}
	}
	rep.LeafKeyType = "OpenSSH client " + clientVersion
	var aliases []string
	for _, l := range strings.Split(run("targets", "cat "+ClientTargetsPath), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "pledge-exit") {
			aliases = append(aliases, l)
		}
	}
	if len(aliases) == 0 {
		aliases = []string{"pledge-test.example"}
	}

	// K1: the configuration is accepted.
	k1 := harness.Test{ID: "K1", Name: "ssh accepts the configuration", Expected: "accepted", Pass: true}
	update := map[string]bool{}
	for _, a := range aliases {
		out := run("K1 ssh -G "+a, "ssh -G -F "+ClientConfigPath+" "+shq(a)+" 2>&1 >/tmp/pledge-g; s=$?; cat /tmp/pledge-g | grep -i '^updatehostkeys '; echo pledge-exit=$s")
		cs := harness.Case{Client: "Host " + a, Expected: "accepted"}
		if exitCode(out) == 0 {
			cs.Observed, cs.Pass = "accepted", true
		} else {
			cs.Observed = "refused: " + firstLine(strings.TrimSpace(strings.Split(out, "pledge-exit")[0]))
			k1.Pass = false
		}
		update[a] = strings.Contains(out, "updatehostkeys true")
		k1.Cases = append(k1.Cases, cs)
	}
	k1.Observed = map[bool]string{true: "accepted", false: "refused"}[k1.Pass]
	if !k1.Pass {
		k1.Detail = "ssh refuses to start with this configuration"
	}
	rep.Tests = append(rep.Tests, k1)

	// Throwaway user keys, created inside the client container.
	keysOut := run("user keys", "mkdir -p /tmp/pledge-keys && cd /tmp/pledge-keys && rm -f id_* && "+
		"ssh-keygen -q -t ed25519 -N '' -C pledge-throwaway -f id_ed25519 >/dev/null && cat id_ed25519.pub && "+
		"(ssh-keygen -q -t mldsa44-ed25519 -N '' -C pledge-throwaway -f id_mldsa44_ed25519 >/dev/null 2>&1 && cat id_mldsa44_ed25519.pub; true)")
	var userKeys []string
	for _, l := range strings.Split(keysOut, "\n") {
		if strings.HasPrefix(l, "ssh-") {
			userKeys = append(userKeys, strings.TrimSpace(l))
		}
	}

	cur, err := startPeer(ctx, env, PeerCurrent)
	if err != nil {
		return nil, err
	}
	defer cur.stop()
	old, err := startPeer(ctx, env, PeerOld)
	if err != nil {
		return nil, err
	}
	defer old.stop()
	for _, p := range []*peer{cur, old} {
		if err := p.authorize(userKeys...); err != nil {
			return nil, err
		}
	}
	fmt.Fprintf(&tr, "### peers\n%s OpenSSH %s at %s: %d host key(s), hybrid-only port: %v\n%s OpenSSH %s at %s: %d host key(s)\n\n",
		cur.image, cur.version, cur.ip, len(cur.hostKeys), cur.hybrid, old.image, old.version, old.ip, len(old.hostKeys))

	connect := func(label, alias string, p *peer, port int, keyAlias, known, identity string, extra ...string) connection {
		kh := "/tmp/pledge-kh-" + shortHash(label+alias)
		if err := writeFile(env.Exec, kh, known); err != nil {
			return connection{out: err.Error()}
		}
		return parseConnection(run(label+" "+alias, sshCommand(alias, p.ip, port, keyAlias, kh, identity, extra...)))
	}
	const edKey, hybridKey = "/tmp/pledge-keys/id_ed25519", "/tmp/pledge-keys/id_mldsa44_ed25519"

	// K2: the current server, before its classical keys are removed.
	k2 := harness.Test{ID: "K2", Name: "10.6 server with its classical host keys: hybrid key exchange", Expected: "mlkem768x25519-sha256, logged in", Pass: true}
	for _, a := range aliases {
		c := connect("K2", a, cur, 22, "pledge-peer-current", cur.knownHosts("pledge-peer-current"), edKey)
		cs := harness.Case{Client: "Host " + a, Expected: k2.Expected, Observed: c.describe(), Pass: c.loggedIn && c.kex == "mlkem768x25519-sha256"}
		if !cs.Pass {
			k2.Pass = false
			if !knowsMLKEM {
				k2.Detail = "the client (OpenSSH " + clientVersion + ") does not know mlkem768x25519-sha256"
			}
		}
		k2.Cases = append(k2.Cases, cs)
	}
	k2.Observed = summarize(k2.Cases)
	rep.Tests = append(rep.Tests, k2)
	if len(k2.Cases) > 0 {
		rep.Negotiated = kexLineRE.FindString(k2.Cases[0].Observed)
	}

	// K3: the current server after phase 2.
	k3 := harness.Test{ID: "K3", Name: "10.6 server with only an ssh-mldsa44-ed25519 host key", Expected: "host verified by ssh-mldsa44-ed25519, logged in", Pass: true}
	for _, a := range aliases {
		cs := harness.Case{Client: "Host " + a, Expected: k3.Expected}
		switch {
		case !cur.hybrid:
			cs.Observed, cs.Pass = "not run: the peer serves no hybrid-only port", false
		case !knowsHybrid:
			cs.Observed = "the client (OpenSSH " + clientVersion + ") does not know ssh-mldsa44-ed25519"
		default:
			c := connect("K3", a, cur, 2222, "pledge-peer-current", cur.knownHosts("pledge-peer-current", HybridKey), edKey)
			cs.Observed = c.describe()
			cs.Pass = c.loggedIn && c.hostAlg == HybridKey
		}
		if !cs.Pass {
			k3.Pass = false
		}
		k3.Cases = append(k3.Cases, cs)
	}
	k3.Observed = summarize(k3.Cases)
	rep.Tests = append(rep.Tests, k3)

	// K4: an old server stays reachable.
	k4 := harness.Test{ID: "K4", Name: "9.6 server: staged compatibility", Expected: "logged in", Pass: true}
	for _, a := range aliases {
		c := connect("K4", a, old, 22, "pledge-peer-old", old.knownHosts("pledge-peer-old"), edKey)
		cs := harness.Case{Client: "Host " + a, Expected: "logged in", Observed: c.describe(), Pass: c.loggedIn}
		if !cs.Pass {
			k4.Pass = false
		}
		k4.Cases = append(k4.Cases, cs)
	}
	k4.Observed = summarize(k4.Cases)
	rep.Tests = append(rep.Tests, k4)

	// K5: learning the new host key while the old one is still served.
	k5 := harness.Test{ID: "K5", Name: "UpdateHostKeys learns the ssh-mldsa44-ed25519 host key", Expected: "learned", Pass: true}
	for _, a := range aliases {
		cs := harness.Case{Client: "Host " + a, Expected: "learned"}
		switch {
		case !knowsHybrid:
			cs.Observed = "the client (OpenSSH " + clientVersion + ") does not know ssh-mldsa44-ed25519"
		case !update[a]:
			cs.Expected, cs.Observed, cs.Pass = "recorded", "UpdateHostKeys is off in this configuration; clients must get the new key another way", true
		default:
			kh := "/tmp/pledge-kh-learn-" + shortHash(a)
			if err := writeFile(env.Exec, kh, cur.knownHosts("pledge-peer-current")); err != nil {
				return nil, err
			}
			c := parseConnection(run("K5 "+a, sshCommand(a, cur.ip, 22, "pledge-peer-current", kh, edKey, "UpdateHostKeys=yes")))
			learned := run("K5 known_hosts "+a, "ssh-keygen -F pledge-peer-current -f "+kh+" 2>&1 | grep -c "+HybridKey+"; true")
			switch {
			case !c.loggedIn:
				cs.Observed = c.describe()
			case strings.TrimSpace(strings.Split(learned, "\n")[0]) != "0":
				cs.Observed, cs.Pass = "learned", true
			default:
				cs.Observed = "not learned (logged in with " + c.hostAlg + ")"
			}
		}
		if !cs.Pass {
			k5.Pass = false
		}
		k5.Cases = append(k5.Cases, cs)
	}
	k5.Observed = summarize(k5.Cases)
	rep.Tests = append(rep.Tests, k5)

	// K6: a hybrid user key.
	k6 := harness.Test{ID: "K6", Name: "ssh-mldsa44-ed25519 user key", Expected: "logged in with the hybrid user key", Pass: true}
	for _, a := range aliases {
		cs := harness.Case{Client: "Host " + a, Expected: k6.Expected}
		if !knowsHybrid {
			cs.Observed = "the client (OpenSSH " + clientVersion + ") does not know ssh-mldsa44-ed25519"
		} else {
			c := connect("K6", a, cur, 22, "pledge-peer-current", cur.knownHosts("pledge-peer-current"), hybridKey, "IdentitiesOnly=yes")
			cs.Observed, cs.Pass = c.describe(), c.loggedIn && acceptedKeyType(c.out) == "MLDSA44-ED25519"
			if c.loggedIn && !cs.Pass {
				cs.Observed = "logged in, but not with the hybrid key (server accepted " + acceptedKeyType(c.out) + ")"
			}
		}
		if !cs.Pass {
			k6.Pass = false
		}
		k6.Cases = append(k6.Cases, cs)
	}
	k6.Observed = summarize(k6.Cases)
	rep.Tests = append(rep.Tests, k6)

	if b := env.Opts.Baseline; b != nil {
		for i := range rep.Tests {
			if t, ok := b.Test(rep.Tests[i].ID); ok {
				rep.Tests[i].Before = t.Observed
			}
		}
	}
	rep.Pass = len(rep.Failed()) == 0
	rep.Transcripts = tr.String()
	sum := sha256.Sum256([]byte(rep.Transcripts))
	rep.TranscriptsSHA256 = hex.EncodeToString(sum[:])
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep, nil
}

var acceptedRE = regexp.MustCompile(`Server accepts key: \S+ (\S+)`)

// acceptedKeyType is the type of the user key the server accepted, as the
// client's debug output names it ("MLDSA44-ED25519", "ED25519", "RSA").
func acceptedKeyType(out string) string {
	if m := acceptedRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

func summarize(cases []harness.Case) string {
	var parts []string
	for _, c := range cases {
		parts = append(parts, c.Client+": "+c.Observed)
	}
	return strings.Join(parts, "; ")
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}
