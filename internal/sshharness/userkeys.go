package sshharness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/verify"
)

// Two suites for user keys.
//
// "ssh-keygen" judges a place where the repository generates a user key
// pair (a script, a Dockerfile, CI, an Ansible task). The rig's container
// runs sshd and holds the ssh-keygen of the OpenSSH the site runs on:
//
//	G1  a key generated with the site's type and size flags is ssh-mldsa44-ed25519
//	G2  that key logs in to the sshd in the container
//	G3  recorded: an OpenSSH 9.6 sshd, which predates the key type, is
//	    offered the same key (it refuses a hybrid key, so its users are
//	    locked out until it is upgraded)
//
// "ssh-authkeys" judges the keys one person (a key holder) is authorized
// with in a committed authorized_keys list. Nobody but the holder has the
// private keys, so the rig substitutes every public key in the list with a
// throwaway key of the same type, keeping the line's options, and the suite
// logs in with the throwaway keys:
//
//	A1  recorded: each key in the list, substituted, and whether it logs in
//	A2  the holder has an ssh-mldsa44-ed25519 key that logs in
//	A3  the holder's classical keys no longer log in (phase 2 of the
//	    rotation: they are removed once the hybrid key is in place)
const (
	SuiteKeygen   = "ssh-keygen"
	SuiteAuthKeys = "ssh-authkeys"

	// KeygenArgsPath holds the site's ssh-keygen flags that decide the key
	// (type and size), space separated, on one line.
	KeygenArgsPath = "/pledge/keygen/args"
	// AuthKeysManifestPath lists the holder's keys, one per line:
	// tag <TAB> role (hybrid|classical) <TAB> key type <TAB> bits <TAB> options.
	// The rig's start script installs the substituted lines for root.
	AuthKeysManifestPath = "/pledge/authkeys/manifest"
	// AuthKeysDir is where the start script keeps the throwaway keys, one
	// pair per tag, in the session directory so they survive between the
	// baseline run and the run on the branch.
	AuthKeysDir = "/pledge/session/authkeys"
)

func init() {
	verify.RegisterSuite(SuiteKeygen, func(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
		return RunKeygen(ctx, env)
	})
	verify.RegisterSuite(SuiteAuthKeys, func(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
		return RunAuthKeys(ctx, env)
	})
}

// localLogin logs in to the container's own sshd as root with a key.
func localLogin(identity string) string {
	return "ssh -v -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o IdentityFile=" + shq(identity) +
		" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10 -p 22 root@127.0.0.1 'echo pledge-login-ok' 2>&1; echo pledge-exit=$?"
}

func authenticated(out string) bool {
	return strings.Contains(out, "Authenticated to ") || strings.Contains(out, "pledge-login-ok") && exitCode(out) == 0
}

func finish(rep *harness.Report, env verify.SuiteEnv, tr string, start time.Time) *harness.Report {
	if b := env.Opts.Baseline; b != nil {
		for i := range rep.Tests {
			if t, ok := b.Test(rep.Tests[i].ID); ok {
				rep.Tests[i].Before = t.Observed
			}
		}
	}
	rep.Pass = len(rep.Failed()) == 0
	rep.Transcripts = tr
	sum := sha256.Sum256([]byte(tr))
	rep.TranscriptsSHA256 = hex.EncodeToString(sum[:])
	rep.DurationMS = time.Since(start).Milliseconds()
	return rep
}

// RunKeygen runs the key generation suite.
func RunKeygen(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
	start := time.Now()
	if env.Exec == nil {
		return nil, fmt.Errorf("sshharness: the key generation suite needs to run commands in the rig's container")
	}
	var tr strings.Builder
	run := func(label, script string) string {
		out, err := env.Exec("sh", "-c", script)
		fmt.Fprintf(&tr, "### %s\n$ %s\n%s\nerr=%v\n\n", label, script, out, err)
		return out
	}
	rep := &harness.Report{HarnessVersion: "ssh-keygen-" + Version, Target: "user key generation", StartedAt: start.UTC()}
	ver := run("version", "ssh -V 2>&1")
	if m := versionLineRE.FindStringSubmatch(ver); m != nil {
		rep.LeafKeyType = "OpenSSH " + m[1]
	}
	args := strings.TrimSpace(strings.Split(run("site flags", "cat "+KeygenArgsPath), "\n")[0])

	g1 := harness.Test{ID: "G1", Name: "Key generated with the site's flags", Expected: HybridKey}
	out := run("G1 generate", "rm -rf /tmp/pledge-site && mkdir -p /tmp/pledge-site && ssh-keygen -q "+args+" -N '' -C pledge-throwaway -f /tmp/pledge-site/key 2>&1; echo pledge-exit=$?; head -c 40 /tmp/pledge-site/key.pub 2>/dev/null")
	generated := exitCode(out) == 0
	keyType := ""
	if generated {
		if f := strings.Fields(out[strings.LastIndex(out, "pledge-exit="):]); len(f) >= 2 {
			keyType = f[1]
		}
		g1.Observed = keyType
	} else {
		g1.Observed = "ssh-keygen failed: " + firstLine(out)
	}
	g1.Pass = keyType == HybridKey
	g1.Detail = "ssh-keygen -q " + args + " -N '' -f <throwaway>"
	rep.Tests = append(rep.Tests, g1)

	g2 := harness.Test{ID: "G2", Name: "The generated key logs in to the sshd in the container", Expected: "logged in"}
	pub := ""
	if generated {
		pub = strings.TrimSpace(run("public key", "cat /tmp/pledge-site/key.pub"))
		run("authorize", "mkdir -p /root/.ssh && chmod 700 /root/.ssh && cat /tmp/pledge-site/key.pub >> /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys")
		o := run("G2 login", localLogin("/tmp/pledge-site/key"))
		g2.Pass = authenticated(o)
		g2.Observed = map[bool]string{true: "logged in", false: "refused"}[g2.Pass]
		if !g2.Pass {
			g2.Detail = tail(o, 300)
		}
	} else {
		g2.Observed = "no key"
	}
	rep.Tests = append(rep.Tests, g2)

	g3 := harness.Test{ID: "G3", Name: "OpenSSH 9.6 sshd offered the same key", Expected: "recorded", Pass: true}
	if generated {
		old, err := startPeer(ctx, env, PeerOld)
		if err != nil {
			return nil, err
		}
		defer old.stop()
		if err := old.authorize(pub); err != nil {
			return nil, err
		}
		o := run("G3 login to 9.6", "ssh -v -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none -o IdentityFile=/tmp/pledge-site/key "+
			"-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 root@"+old.ip+" 'echo pledge-login-ok' 2>&1; echo pledge-exit=$?")
		if authenticated(o) {
			g3.Observed = "logged in (OpenSSH " + old.version + ")"
		} else {
			g3.Observed = "refused (OpenSSH " + old.version + ")"
		}
	} else {
		g3.Observed = "no key"
	}
	rep.Tests = append(rep.Tests, g3)
	return finish(rep, env, tr.String(), start), nil
}

// ManifestLine is one key of a holder as the authorized keys rig lists it.
type ManifestLine struct {
	Tag, Role, Type, Bits, Options string
}

// ParseManifest reads AuthKeysManifestPath.
func ParseManifest(text string) []ManifestLine {
	var out []ManifestLine
	for _, l := range strings.Split(text, "\n") {
		f := strings.SplitN(l, "\t", 5)
		if len(f) < 4 {
			continue
		}
		m := ManifestLine{Tag: f[0], Role: f[1], Type: f[2], Bits: f[3]}
		if len(f) == 5 {
			m.Options = f[4]
		}
		out = append(out, m)
	}
	return out
}

// RunAuthKeys runs the authorized keys suite.
func RunAuthKeys(ctx context.Context, env verify.SuiteEnv) (*harness.Report, error) {
	start := time.Now()
	if env.Exec == nil {
		return nil, fmt.Errorf("sshharness: the authorized keys suite needs to run commands in the rig's container")
	}
	var tr strings.Builder
	run := func(label, script string) string {
		out, err := env.Exec("sh", "-c", script)
		fmt.Fprintf(&tr, "### %s\n$ %s\n%s\nerr=%v\n\n", label, script, out, err)
		return out
	}
	rep := &harness.Report{HarnessVersion: "ssh-authkeys-" + Version, Target: "authorized keys of one holder", StartedAt: start.UTC()}
	if m := versionLineRE.FindStringSubmatch(run("version", "ssh -V 2>&1")); m != nil {
		rep.LeafKeyType = "OpenSSH " + m[1]
	}
	manifest := ParseManifest(run("manifest", "cat "+AuthKeysManifestPath))
	run("installed", "cat /root/.ssh/authorized_keys 2>&1 | cut -c1-120")
	login := func(tag string) (bool, string) {
		key := AuthKeysDir + "/" + tag
		o := run("login "+tag, "if [ -f "+key+" ]; then "+localLogin(key)+"; else echo pledge-no-key; fi")
		if strings.Contains(o, "pledge-no-key") {
			return false, "no throwaway key"
		}
		if authenticated(o) {
			return true, "logged in"
		}
		return false, "refused"
	}

	a1 := harness.Test{ID: "A1", Name: "Each key in the list, substituted by a throwaway key of its type", Expected: "recorded", Pass: true}
	var hybridTags []string
	for _, m := range manifest {
		cs := harness.Case{Client: m.Tag + " " + m.Type, Expected: "recorded", Pass: true}
		switch {
		case strings.HasPrefix(m.Type, "sk-"):
			cs.Observed = "not substituted: a security-key type needs the hardware token"
		default:
			_, cs.Observed = login(m.Tag)
		}
		if m.Role == "hybrid" {
			hybridTags = append(hybridTags, m.Tag)
		}
		a1.Cases = append(a1.Cases, cs)
	}
	a1.Observed = fmt.Sprintf("%d key(s)", len(manifest))
	rep.Tests = append(rep.Tests, a1)

	a2 := harness.Test{ID: "A2", Name: "The holder logs in with an ssh-mldsa44-ed25519 key", Expected: "logged in"}
	for _, tag := range hybridTags {
		if ok, _ := login(tag); ok {
			a2.Pass = true
		}
	}
	switch {
	case len(hybridTags) == 0:
		a2.Observed = "no ssh-mldsa44-ed25519 key in the list"
	case a2.Pass:
		a2.Observed = "logged in"
	default:
		a2.Observed = "refused"
	}
	rep.Tests = append(rep.Tests, a2)

	// A3: classical keys of the holder, now and in the baseline.
	a3 := harness.Test{ID: "A3", Name: "The holder's classical keys no longer log in", Expected: "refused", Pass: true}
	seen := map[string]bool{}
	check := func(tag, typ string) {
		if seen[tag] {
			return
		}
		seen[tag] = true
		cs := harness.Case{Client: tag + " " + typ, Expected: "refused"}
		if strings.HasPrefix(typ, "sk-") {
			// A security key cannot be substituted; whether it is still in
			// the list decides.
			still := false
			for _, m := range manifest {
				still = still || m.Tag == tag
			}
			cs.Expected, cs.Pass = "removed from the list", !still
			cs.Observed = map[bool]string{true: "removed from the list", false: "still in the list"}[cs.Pass]
		} else {
			ok, obs := login(tag)
			cs.Observed, cs.Pass = obs, !ok
		}
		if !cs.Pass {
			a3.Pass = false
		}
		a3.Cases = append(a3.Cases, cs)
	}
	for _, m := range manifest {
		if m.Role == "classical" {
			check(m.Tag, m.Type)
		}
	}
	if b := env.Opts.Baseline; b != nil {
		if t, ok := b.Test("A1"); ok {
			for _, c := range t.Cases {
				f := strings.Fields(c.Client)
				if len(f) == 2 && f[1] != HybridKey {
					check(f[0], f[1])
				}
			}
		}
	}
	if a3.Pass {
		a3.Observed = "refused"
		if len(a3.Cases) == 0 {
			a3.Observed = "no classical key"
		}
	} else {
		a3.Observed = "a classical key still logs in"
	}
	rep.Tests = append(rep.Tests, a3)
	return finish(rep, env, tr.String(), start), nil
}
