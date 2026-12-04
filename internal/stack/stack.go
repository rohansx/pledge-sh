// Package stack defines what every supported stack implements: locating
// endpoints, applying a recipe, and describing how to run the result.
package stack

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/probe"
	"github.com/pledge-dev/pledge/internal/repo"
)

// Stack locates endpoints. Detection is deterministic and uses no model.
type Stack interface {
	Name() string
	Detect(r *repo.Repo) ([]finding.Endpoint, error)
}

// Fixer applies a hand-written recipe as structured edits.
type Fixer interface {
	// Recipe names the recipe and its version, e.g. "nginx-kx@1.0.0".
	Recipe() string
	// Fix edits the working copy. It returns *Blocked when no change in this
	// repository can fix the endpoint.
	Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc FixContext) (*Change, error)
}

// Rigger describes how to run an endpoint in the sandbox. Rigs are returned
// in order of fidelity; the pipeline uses the first that starts on the
// unchanged working copy. *ErrNoRig means the endpoint cannot be run at all.
type Rigger interface {
	Rig(r *repo.Repo, ep finding.Endpoint) ([]*Rig, error)
}

// FixContext carries what earlier attempts learned.
type FixContext struct {
	Attempt    int             // 1-based
	Baseline   *harness.Report // the unchanged service
	LastReport *harness.Report // result of the previous attempt, if any
	LastLog    string          // build or start-up log of the previous attempt
	Live       LiveFacts       // read from the running baseline container
	// Policy is the whole policy, for recipes beyond TLS key exchange.
	Policy *policy.Policy
}

// LiveFacts are read from a running container, not from configuration.
type LiveFacts struct {
	LibraryVersion string // e.g. "3.0.13"
	StackVersion   string
	Raw            string
}

// Change describes what a recipe did.
type Change struct {
	Files   []string // repository paths edited
	Summary string   // one plain-language sentence
	Steps   []string // each edit, for the pull request body
	Notes   []string // caveats a reviewer should read
	// Affected lists the client groups that stop working under the profile.
	Affected []string
}

// Blocked means the endpoint cannot be fixed by a change in this repository.
type Blocked struct {
	Reason string
	Tried  []string
}

func (b *Blocked) Error() string { return "blocked: " + b.Reason }

// ErrNoRig is returned when an endpoint cannot be run in a container.
type ErrNoRig struct{ Reason string }

func (e *ErrNoRig) Error() string { return "cannot run in a test container: " + e.Reason }

// Build asks the sandbox to build the repository's own image.
type Build struct {
	ContextRel    string // build context, relative to the repository root
	DockerfileRel string // Dockerfile, relative to the repository root
}

// DirMount copies a repository directory into the container read-only.
type DirMount struct {
	RepoRel   string
	Container string
}

// FileMount places one generated file in the container.
type FileMount struct {
	Container string
	Content   []byte // literal content, unless Cert is set
	Cert      string // "cert" | "key" | "chain" | "certkey" (cert then key in one PEM): the job's throwaway certificate; "roots": the certificates a client rig must trust
	Mode      uint32
}

// Rig is everything the sandbox needs to start one endpoint and test it.
type Rig struct {
	Image      string // stock image; ignored when Build is set
	Build      *Build
	Dirs       []DirMount
	Files      []FileMount
	Env        map[string]string
	Entrypoint string
	Cmd        []string
	User       string

	Port       int
	ServerName string
	HealthPath string

	// SessionDir, when set, is a container path where a writable directory is
	// mounted that persists between the baseline run and the run on the
	// branch of one job. Rigs use it for throwaway state that must stay the
	// same across both runs, such as SSH host keys generated inside the
	// container. It never holds repository content.
	SessionDir string

	// Suite names the test suite that judges this rig. Empty means the TLS
	// key exchange harness; other layers register theirs with verify.RegisterSuite.
	Suite string

	ConfigTest []string // run inside the container; exit 0 means the config is valid
	VersionCmd []string // prints stack and TLS library versions
	// ParseVersion extracts live facts from VersionCmd output.
	ParseVersion func(out string) LiveFacts
	// ServerLog, when set, is a file inside the container where the server
	// writes the negotiated group of each connection, one per line.
	ServerLog string
	// Staging lets a customer nominate an endpoint for managed services that
	// cannot run in a container (cloud load balancers).
	Staging string

	// Client, when set, makes this a client rig: the container holds a TLS
	// client, not a server. Port, ServerLog, ConfigTest and HealthPath are
	// ignored and the client suite (C1 to C6) judges it.
	Client *ClientRig

	Notes []string
}

// ClientRig says how to make the client in a rig's container connect. The
// container's own command (Rig.Cmd) only has to prepare the client and stay
// alive; the test servers run outside it, on the job's internal network.
type ClientRig struct {
	// Ready, when set, is run inside the container until it exits 0, for
	// example once a generated program has been compiled.
	Ready []string
	// Connect is run inside the container once per test server, with the
	// server's host:port and the name on its certificate appended as two
	// arguments. It makes one TLS connection, verifies the certificate
	// mounted from the job's throwaway certificate, and exits.
	Connect []string
}

var registry = map[string]Stack{}

// Register adds a stack. It is called from each stack package's init.
func Register(s Stack) {
	if _, dup := registry[s.Name()]; dup {
		panic("stack: duplicate registration of " + s.Name())
	}
	registry[s.Name()] = s
}

// Get returns a registered stack.
func Get(name string) (Stack, bool) {
	s, ok := registry[name]
	return s, ok
}

// All returns every registered stack in a stable order.
func All() []Stack {
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]Stack, len(names))
	for i, n := range names {
		out[i] = registry[n]
	}
	return out
}

// OpenSSLGroups renders a key exchange policy in OpenSSL 3.5 group list
// syntax. Each hybrid gets its own preference tier ("/"), so a client that
// supports a hybrid but sent only a classical key share is asked to retry;
// with ":" the classical share would win silently.
func OpenSSLGroups(kx policy.KX) string {
	name := map[string]string{"P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1"}
	render := func(g fmt.Stringer) string {
		if n, ok := name[g.String()]; ok {
			return n
		}
		return g.String()
	}
	var tiers []string
	for _, h := range kx.Hybrids {
		tiers = append(tiers, render(h))
	}
	var classical []string
	for _, c := range kx.Classical {
		classical = append(classical, render(c))
	}
	for _, c := range kx.Exceptions {
		classical = append(classical, render(c))
	}
	if len(classical) > 0 {
		tiers = append(tiers, strings.Join(classical, ":"))
	}
	return strings.Join(tiers, "/")
}

// ParseOpenSSLGroups splits an OpenSSL group list into canonical names and
// preference tiers. Unknown names are kept as written.
func ParseOpenSSLGroups(raw string) (groups []string, tiers [][]string) {
	for _, tier := range strings.Split(raw, "/") {
		var t []string
		for _, g := range strings.Split(tier, ":") {
			g = strings.TrimLeft(strings.TrimSpace(g), "?*-")
			if g == "" {
				continue
			}
			t = append(t, CanonicalGroup(g))
		}
		if len(t) > 0 {
			tiers = append(tiers, t)
			groups = append(groups, t...)
		}
	}
	return groups, tiers
}

// AffectedClients lists, in plain words, who stops connecting when the
// endpoint moves from its baseline behaviour to the profile.
func AffectedClients(baseline *harness.Report, kx policy.KX) []string {
	var out []string
	names := map[string]string{"T3": "P-384", "T4": "X25519", "T5": "P-256"}
	for _, id := range []string{"T4", "T5", "T3"} {
		t, ok := baseline.Test(id)
		if ok && t.Observed == "connected" && t.Expected == "refused" {
			out = append(out, fmt.Sprintf("Clients that offer only %s (TLS 1.3) are refused under the %s profile.", names[id], kx.Profile))
		}
	}
	if t, ok := baseline.Test("T6"); ok && t.Observed == "connected" && (len(kx.Classical) == 0 || kx.TLS12 == "disable") {
		out = append(out, fmt.Sprintf("TLS 1.2 clients are refused under the %s profile: TLS 1.2 has no hybrid key exchange.", kx.Profile))
	}
	// An outbound endpoint: it is servers, not clients, that go out of reach.
	if t, ok := baseline.Test("C4"); ok && t.Observed == "connected" && len(kx.Classical) == 0 && len(kx.Exceptions) == 0 {
		out = append(out, fmt.Sprintf("This client can no longer reach servers that support only classical groups: the %s profile keeps none.", kx.Profile))
	}
	if t, ok := baseline.Test("C6"); ok && t.Observed == "connected" && (len(kx.Classical) == 0 && len(kx.Exceptions) == 0 || kx.TLS12 == "disable") {
		out = append(out, fmt.Sprintf("This client can no longer reach servers that speak only TLS 1.2 under the %s profile: TLS 1.2 has no hybrid key exchange.", kx.Profile))
	}
	return out
}

// AffectedServersOpenSSL lists what an outbound client built on OpenSSL
// loses beyond AffectedClients. Measured on OpenSSL 3.5.9 (Node.js 24,
// Python 3.15): under TLS 1.2 the client refuses an ECDSA certificate whose
// curve is not in its group list ("wrong curve"), so dropping P-256 from the
// list also drops TLS 1.2 servers with P-256 certificates. TLS 1.3 servers
// are not affected.
func AffectedServersOpenSSL(baseline *harness.Report, kx policy.KX) []string {
	t, ok := baseline.Test("C7")
	if !ok || t.Observed != "connected" || kx.Allows(probe.P256) || kx.TLS12 == "disable" || len(kx.Classical)+len(kx.Exceptions) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("This client can no longer reach servers that speak only TLS 1.2 and present a P-256 ECDSA certificate: the %s profile drops P-256 from the group list, and OpenSSL then rejects that certificate under TLS 1.2 (test C7). TLS 1.3 servers and TLS 1.2 servers with RSA or P-384 certificates are still reached.", kx.Profile)}
}

// OutboundNote is what every recipe tells the reviewer of a change to an
// outbound endpoint: the client suite proves what the client offers, not
// that its real peers accept it.
const OutboundNote = "This is an outbound connection, and the proof ran against Pledge's own test servers. The servers this client really talks to were not contacted. If the old setting was a workaround for a peer that mishandles a large ClientHello, that peer will now be sent the hybrid key share: check the code's history before merging."

// Unresolved means a recipe found the setting but its value is produced
// somewhere else (a Helm value, an environment variable, a template). The
// resolve stage must trace it before the recipe can run.
type Unresolved struct {
	File   string
	Line   int
	Expr   string
	Reason string
}

func (u *Unresolved) Error() string {
	return fmt.Sprintf("unresolved: %s at %s:%d (%s)", u.Reason, u.File, u.Line, u.Expr)
}

// NoChange means the recipe has nothing left to change.
type NoChange struct{ Reason string }

func (n *NoChange) Error() string { return "no change: " + n.Reason }

// GroupSyntax renders and parses group lists in a stack's own notation. The
// engine uses it when the list is defined outside the stack's config file.
type GroupSyntax interface {
	RenderGroups(kx policy.KX) string
	ParseGroups(raw string) (groups []string, tiers [][]string)
}
