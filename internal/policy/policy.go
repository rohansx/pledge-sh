// Package policy loads .pledge/policy.yaml and resolves it to concrete rules.
//
// Which algorithms count as urgent is data, not code: a baseline is a named
// rule set, and switching baseline re-evaluates findings without a new scan.
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/probe"
)

// Profile selects which classical groups stay enabled next to the hybrid.
type Profile string

const (
	Aligned    Profile = "aligned"
	Compatible Profile = "compatible"
	Strict     Profile = "strict"
	CNSA2      Profile = "cnsa2"
)

// Class is how urgently an algorithm must be replaced.
type Class string

const (
	Urgent  Class = "urgent"
	Stopgap Class = "stopgap"
	Target  Class = "target"
	Unknown Class = "unknown"
)

// KX is the resolved key exchange policy for one endpoint.
type KX struct {
	Profile    Profile       `json:"profile"`
	Hybrids    []probe.Group `json:"hybrids"`   // preferred first
	Classical  []probe.Group `json:"classical"` // classical groups kept
	Exceptions []probe.Group `json:"exceptions,omitempty"`
	TLS12      string        `json:"tls12"` // keep | disable
	LogGroup   bool          `json:"log_negotiated_group"`
}

// Allows reports whether a client offering only group g must be accepted.
func (k KX) Allows(g probe.Group) bool {
	for _, lists := range [][]probe.Group{k.Hybrids, k.Classical, k.Exceptions} {
		for _, x := range lists {
			if x == g {
				return true
			}
		}
	}
	return false
}

// Groups returns hybrids then classical groups then exceptions, in server order.
func (k KX) Groups() []probe.Group {
	out := append([]probe.Group{}, k.Hybrids...)
	out = append(out, k.Classical...)
	return append(out, k.Exceptions...)
}

// ProfileKX returns the built-in definition of a profile.
func ProfileKX(p Profile) (KX, error) {
	kx := KX{Profile: p, TLS12: "keep", LogGroup: true}
	switch p {
	case Aligned:
		kx.Hybrids = []probe.Group{probe.X25519MLKEM768}
		kx.Classical = []probe.Group{probe.P384}
	case Compatible:
		kx.Hybrids = []probe.Group{probe.X25519MLKEM768}
		kx.Classical = []probe.Group{probe.X25519, probe.P384}
	case Strict:
		kx.Hybrids = []probe.Group{probe.X25519MLKEM768}
	case CNSA2:
		// CNSA 2.0 requires ML-KEM-1024. X25519MLKEM768 stays as the second
		// choice because mainstream browsers do not offer the 1024 hybrid.
		kx.Hybrids = []probe.Group{probe.SecP384r1MLKEM1024, probe.X25519MLKEM768}
		kx.Classical = []probe.Group{probe.P384}
	default:
		return KX{}, fmt.Errorf("policy: unknown profile %q (want aligned, compatible, strict or cnsa2)", p)
	}
	return kx, nil
}

// Algorithms lists algorithm names by class.
type Algorithms struct {
	Urgent  []string `yaml:"urgent,omitempty" json:"urgent,omitempty"`
	Stopgap []string `yaml:"stopgap,omitempty" json:"stopgap,omitempty"`
	Target  []string `yaml:"target,omitempty" json:"target,omitempty"`
}

// KeyExchange is the key_exchange block of the file.
type KeyExchange struct {
	Profile            Profile  `yaml:"profile,omitempty" json:"profile"`
	TLS12              string   `yaml:"tls12,omitempty" json:"tls12"`
	LogNegotiatedGroup *bool    `yaml:"log_negotiated_group,omitempty" json:"log_negotiated_group,omitempty"`
	Exceptions         []string `yaml:"exceptions,omitempty" json:"exceptions,omitempty"`
}

// Override changes the profile for a path glob, for a stated reason, until a date.
type Override struct {
	Path    string  `yaml:"path" json:"path"`
	Profile Profile `yaml:"profile" json:"profile"`
	Reason  string  `yaml:"reason" json:"reason"`
	Expires string  `yaml:"expires" json:"expires"`
}

func (o Override) expiry() (time.Time, error) {
	return time.Parse("2006-01-02", strings.TrimSpace(o.Expires))
}

// PullRequests limits and labels what Pledge opens.
type PullRequests struct {
	MaxOpenPerRepo int      `yaml:"max_open_per_repo,omitempty" json:"max_open_per_repo"`
	MaxPerDay      int      `yaml:"max_per_day,omitempty" json:"max_per_day"`
	Reviewers      []string `yaml:"reviewers,omitempty" json:"reviewers,omitempty"`
	Labels         []string `yaml:"labels,omitempty" json:"labels,omitempty"`
}

// Policy is the parsed file with defaults applied.
type Policy struct {
	Version      int          `yaml:"version" json:"version"`
	Baseline     string       `yaml:"baseline,omitempty" json:"baseline"`
	Algorithms   Algorithms   `yaml:"algorithms,omitempty" json:"algorithms"`
	KeyExchange  KeyExchange  `yaml:"key_exchange,omitempty" json:"key_exchange"`
	Overrides    []Override   `yaml:"overrides,omitempty" json:"overrides,omitempty"`
	PullRequests PullRequests `yaml:"pull_requests,omitempty" json:"pull_requests"`
	// Staging nominates live endpoints for managed services that cannot run
	// in a container, such as cloud load balancers.
	Staging []Staging `yaml:"staging,omitempty" json:"staging,omitempty"`
	// SSH and Auth configure versions 2 and 3. See ssh.go and auth.go.
	SSH  SSH  `yaml:"ssh,omitempty" json:"ssh"`
	Auth Auth `yaml:"authentication,omitempty" json:"authentication"`
	// Service says how to exercise the repository's own tests (T9).
	Service Service `yaml:"service,omitempty" json:"service"`
}

// Staging maps files to a customer-nominated endpoint.
type Staging struct {
	Path       string `yaml:"path" json:"path"`
	Endpoint   string `yaml:"endpoint" json:"endpoint"` // host:port
	ServerName string `yaml:"server_name,omitempty" json:"server_name,omitempty"`
}

// Service describes repository-specific test hooks.
type Service struct {
	TestCommand []string `yaml:"test_command,omitempty" json:"test_command,omitempty"`
}

// StagingFor returns the staging endpoint nominated for a file, if any.
func (p *Policy) StagingFor(file string) (Staging, bool) {
	for _, s := range p.Staging {
		if Match(s.Path, file) {
			return s, true
		}
	}
	return Staging{}, false
}

// baseline is a rule set maintained by Pledge and shipped as data.
type baseline struct {
	Algorithms     Algorithms
	DefaultProfile Profile
	Note           string
}

// Baselines are the rule sets a policy can name. When agencies publish which
// algorithms are affected, a new entry is added here and nothing else changes.
var Baselines = map[string]baseline{
	"nsa-2026-12": {
		Algorithms: Algorithms{
			Urgent:  []string{"X25519", "X448", "P-256", "Ed25519", "Ed448", "DH-finite-field", "RSA-2048", "RSA-1024"},
			Stopgap: []string{"P-384", "P-521", "RSA-3072", "RSA-4096", "RSA-7680", "RSA-8192"},
			Target:  []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA"},
		},
		DefaultProfile: Aligned,
		Note:           "Tracks the NSA advisory of 2 December 2026: curves below P-384 and EdDSA are urgent; RSA-3072 and P-384 are stopgaps.",
	},
	"assume-all-classical": {
		Algorithms: Algorithms{
			Urgent: []string{"X25519", "X448", "P-256", "P-384", "P-521", "Ed25519", "Ed448", "DH-finite-field",
				"RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096", "RSA-7680", "RSA-8192"},
			Target: []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA"},
		},
		DefaultProfile: Strict,
		Note:           "Assumes every RSA and elliptic curve algorithm is in scope, the broader reading of the advisory.",
	},
}

// DefaultBaseline is used when a policy names none.
const DefaultBaseline = "nsa-2026-12"

// Default returns the policy used when a repository has no policy file.
func Default() *Policy {
	p, err := Parse([]byte("version: 1\n"))
	if err != nil {
		panic(err)
	}
	return p
}

// Parse reads and validates a policy file, applying baseline defaults.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if p.Version != 1 {
		return nil, fmt.Errorf("policy: unsupported version %d (want 1)", p.Version)
	}
	if p.Baseline == "" {
		p.Baseline = DefaultBaseline
	}
	base, ok := Baselines[p.Baseline]
	if !ok {
		return nil, fmt.Errorf("policy: unknown baseline %q", p.Baseline)
	}
	if len(p.Algorithms.Urgent) == 0 {
		p.Algorithms.Urgent = base.Algorithms.Urgent
	}
	if len(p.Algorithms.Stopgap) == 0 {
		p.Algorithms.Stopgap = base.Algorithms.Stopgap
	}
	if len(p.Algorithms.Target) == 0 {
		p.Algorithms.Target = base.Algorithms.Target
	}
	if p.KeyExchange.Profile == "" {
		p.KeyExchange.Profile = base.DefaultProfile
	}
	if _, err := ProfileKX(p.KeyExchange.Profile); err != nil {
		return nil, err
	}
	switch p.KeyExchange.TLS12 {
	case "":
		p.KeyExchange.TLS12 = "keep"
	case "keep", "disable":
	default:
		return nil, fmt.Errorf("policy: key_exchange.tls12 must be keep or disable, got %q", p.KeyExchange.TLS12)
	}
	for _, e := range p.KeyExchange.Exceptions {
		if _, ok := probe.ParseGroup(e); !ok {
			return nil, fmt.Errorf("policy: unknown group %q in key_exchange.exceptions", e)
		}
	}
	for i, o := range p.Overrides {
		if o.Path == "" {
			return nil, fmt.Errorf("policy: override %d has no path", i+1)
		}
		if _, err := ProfileKX(o.Profile); err != nil {
			return nil, fmt.Errorf("policy: override %q: %w", o.Path, err)
		}
		if strings.TrimSpace(o.Reason) == "" {
			return nil, fmt.Errorf("policy: override %q needs a reason", o.Path)
		}
		if strings.TrimSpace(o.Expires) == "" {
			return nil, fmt.Errorf("policy: override %q needs an expiry date", o.Path)
		}
		if _, err := o.expiry(); err != nil {
			return nil, fmt.Errorf("policy: override %q: expires must be YYYY-MM-DD", o.Path)
		}
	}
	for _, st := range p.Staging {
		if st.Path == "" || !strings.Contains(st.Endpoint, ":") {
			return nil, fmt.Errorf("policy: staging entries need a path and an endpoint of the form host:port")
		}
	}
	if err := p.SSH.validate(); err != nil {
		return nil, err
	}
	if err := p.Auth.validate(); err != nil {
		return nil, err
	}
	if p.PullRequests.MaxOpenPerRepo == 0 {
		p.PullRequests.MaxOpenPerRepo = 5
	}
	if p.PullRequests.MaxPerDay == 0 {
		p.PullRequests.MaxPerDay = 10
	}
	if p.PullRequests.MaxOpenPerRepo < 0 || p.PullRequests.MaxPerDay < 0 {
		return nil, errors.New("policy: pull request limits must be positive")
	}
	return &p, nil
}

// Marshal renders the policy back to YAML.
func (p *Policy) Marshal() ([]byte, error) { return yaml.Marshal(p) }

// ForPath resolves the key exchange policy for a file, honouring live overrides.
func (p *Policy) ForPath(file string, now time.Time) KX {
	profile := p.KeyExchange.Profile
	for _, o := range p.Overrides {
		exp, err := o.expiry()
		if err != nil || !now.Before(exp.Add(24*time.Hour)) {
			continue
		}
		if Match(o.Path, file) {
			profile = o.Profile
		}
	}
	kx, _ := ProfileKX(profile)
	kx.TLS12 = p.KeyExchange.TLS12
	if p.KeyExchange.LogNegotiatedGroup != nil {
		kx.LogGroup = *p.KeyExchange.LogNegotiatedGroup
	}
	for _, e := range p.KeyExchange.Exceptions {
		if g, ok := probe.ParseGroup(e); ok {
			kx.Exceptions = append(kx.Exceptions, g)
		}
	}
	return kx
}

// ExpiredOverrides returns overrides past their expiry; they show as findings.
func (p *Policy) ExpiredOverrides(now time.Time) []Override {
	var out []Override
	for _, o := range p.Overrides {
		if exp, err := o.expiry(); err == nil && !now.Before(exp.Add(24*time.Hour)) {
			out = append(out, o)
		}
	}
	return out
}

var rsaRE = regexp.MustCompile(`^rsa-?(\d+)$`)

// Canonical maps the many spellings of an algorithm to the policy's names.
func Canonical(alg string) string {
	a := strings.ToLower(strings.TrimSpace(alg))
	if g, ok := probe.ParseGroup(a); ok {
		switch g {
		case probe.MLKEM768:
			return "ML-KEM-768"
		case probe.MLKEM1024:
			return "ML-KEM-1024"
		}
		return g.String()
	}
	if m := rsaRE.FindStringSubmatch(a); m != nil {
		return "RSA-" + m[1]
	}
	switch a {
	case "ed25519", "eddsa", "ssh-ed25519":
		return "Ed25519"
	case "ed448":
		return "Ed448"
	case "dh", "dhe", "ffdhe", "dh-finite-field", "ffdhe2048", "ffdhe3072", "ffdhe4096":
		return "DH-finite-field"
	case "ml-dsa-44", "mldsa44":
		return "ML-DSA-44"
	case "ml-dsa-65", "mldsa65":
		return "ML-DSA-65"
	case "ml-dsa-87", "mldsa87":
		return "ML-DSA-87"
	case "es256":
		return "P-256"
	case "es384":
		return "P-384"
	case "es512":
		return "P-521"
	}
	if strings.HasPrefix(a, "slh-dsa") {
		return "SLH-DSA"
	}
	return alg
}

// Classify places an algorithm in the policy's urgent, stopgap or target list.
// RSA sizes not listed are classed by comparison with the listed sizes.
func (p *Policy) Classify(alg string) Class {
	c := Canonical(alg)
	in := func(list []string) bool {
		for _, x := range list {
			if strings.EqualFold(Canonical(x), c) {
				return true
			}
		}
		return false
	}
	switch {
	case in(p.Algorithms.Target):
		return Target
	case in(p.Algorithms.Urgent):
		return Urgent
	case in(p.Algorithms.Stopgap):
		return Stopgap
	}
	if strings.HasPrefix(c, "RSA-") {
		bits, err := strconv.Atoi(strings.TrimPrefix(c, "RSA-"))
		if err != nil {
			return Unknown
		}
		minStop := 0
		for _, s := range p.Algorithms.Stopgap {
			if n, err := strconv.Atoi(strings.TrimPrefix(Canonical(s), "RSA-")); err == nil && (minStop == 0 || n < minStop) {
				minStop = n
			}
		}
		if minStop > 0 && bits >= minStop {
			return Stopgap
		}
		return Urgent
	}
	return Unknown
}

// Match implements the glob used in overrides: ** spans directories.
func Match(pattern, file string) bool {
	pattern, file = path.Clean(pattern), path.Clean(file)
	var re strings.Builder
	re.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch c := pattern[i]; c {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				re.WriteString(".*")
				i++
				if i+1 < len(pattern) && pattern[i+1] == '/' {
					i++
				}
			} else {
				re.WriteString("[^/]*")
			}
		case '?':
			re.WriteString("[^/]")
		default:
			re.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	re.WriteString("$")
	ok, _ := regexp.MatchString(re.String(), file)
	return ok
}
