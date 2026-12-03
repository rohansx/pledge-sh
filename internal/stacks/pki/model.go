// Package pki finds where the key types of certificates and certificate
// authorities are configured, moves that configuration to the policy's
// stopgap, and proves the new parameters by generating a throwaway CA and
// leaf with them and serving real TLS handshakes.
//
// It never opens a private key: key files are skipped by name before they
// are read, and a file that turns out to hold one is dropped unparsed.
package pki

import (
	"fmt"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack is the certificate and CA key configuration stack.
type Stack struct{}

func init() {
	stack.Register(Stack{})
	authreport.Register()
}

// Name implements stack.Stack.
func (Stack) Name() string { return "pki" }

// Tools that read the configuration this stack understands.
const (
	toolCertManager = "cert-manager"
	toolCFSSL       = "cfssl"
	toolStepCA      = "step-ca"
	toolTerraform   = "terraform-tls"
	toolVault       = "vault-pki"
	toolACMPCA      = "aws-private-ca"
	toolOpenSSL     = "openssl"
	toolOpenSSLCnf  = "openssl-config"
	toolX509        = "x509" // a certificate committed to the repository
)

// keySpec is a key type as a tool is asked to generate it.
type keySpec struct {
	Algo string // RSA | ECDSA | Ed25519 | ML-DSA; empty when unknown
	Bits int    // RSA modulus bits, curve size (256, 384, 521), ML-DSA parameter set (44, 65, 87)
}

// Name returns the policy's name for the key type.
func (k keySpec) Name() string {
	switch k.Algo {
	case "RSA":
		return fmt.Sprintf("RSA-%d", k.Bits)
	case "ECDSA":
		return fmt.Sprintf("P-%d", k.Bits)
	case "Ed25519":
		return "Ed25519"
	case "ML-DSA":
		return fmt.Sprintf("ML-DSA-%d", k.Bits)
	}
	return ""
}

func (k keySpec) known() bool { return k.Algo != "" }

// specFromName parses a policy algorithm name.
func specFromName(name string) (keySpec, bool) {
	var n int
	switch {
	case name == "Ed25519":
		return keySpec{Algo: "Ed25519"}, true
	case strings.HasPrefix(name, "RSA-"):
		if _, err := fmt.Sscanf(name, "RSA-%d", &n); err == nil {
			return keySpec{"RSA", n}, true
		}
	case strings.HasPrefix(name, "ML-DSA-"):
		if _, err := fmt.Sscanf(name, "ML-DSA-%d", &n); err == nil {
			return keySpec{"ML-DSA", n}, true
		}
	case strings.HasPrefix(name, "P-"):
		if _, err := fmt.Sscanf(name, "P-%d", &n); err == nil {
			return keySpec{"ECDSA", n}, true
		}
	}
	return keySpec{}, false
}

// edit replaces one exact byte range of one file.
type edit struct {
	file       string
	start, end int
	text       string
}

// plan is what a site would change to reach a key type.
type plan struct {
	edits    []edit
	steps    []string
	notes    []string
	affected []string
}

// site is one place a key type is configured, or one committed certificate.
type site struct {
	ep      finding.Endpoint
	tool    string
	kind    string // authreport.KindCA | KindLeaf
	key     keySpec
	unknown string // why the key type cannot be read
	// caKey is the key of the CA that signs this leaf, when the repository
	// says which CA that is.
	caKey keySpec
	// plan computes the edits that move this site to the goal. nil for
	// sites that are reported only.
	plan func(goal keySpec) (*plan, error)
}

func (s *site) finish(file string, line int, disc, name string) {
	s.ep.ID = finding.MakeID("pki", file, disc)
	s.ep.Layer = authreport.Layer
	s.ep.Stack = "pki"
	s.ep.Direction = finding.Inbound
	s.ep.File, s.ep.Line, s.ep.Name = file, line, name
	if s.ep.Attrs == nil {
		s.ep.Attrs = map[string]string{}
	}
	s.ep.Attrs[authreport.AttrTool] = s.tool
	s.ep.Attrs[authreport.AttrKind] = s.kind
	if s.key.known() {
		s.ep.Attrs[authreport.AttrKey] = s.key.Name()
	} else {
		if s.unknown == "" {
			s.unknown = "the key type is not stated"
		}
		s.ep.Attrs[authreport.AttrKeyUnknown] = s.unknown
	}
	if s.caKey.known() {
		s.ep.Attrs["ca_key"] = s.caKey.Name()
	}
}

func (s *site) source(role, file string, line int, text, via string) {
	s.ep.Sources = append(s.ep.Sources, finding.Source{Role: role, File: file, Line: line, Text: text, Via: via})
}

// scan runs every detector over the working copy.
func scan(r *repo.Repo) []*site {
	var sites []*site
	sites = append(sites, detectCertManager(r)...)
	sites = append(sites, detectJSON(r)...)
	sites = append(sites, detectTerraform(r)...)
	sites = append(sites, detectCloudFormation(r)...)
	sites = append(sites, detectOpenSSLConfig(r)...)
	sites = append(sites, detectOpenSSLCommands(r)...)
	sites = append(sites, detectCertificates(r)...)
	sort.SliceStable(sites, func(i, j int) bool {
		if sites[i].ep.File != sites[j].ep.File {
			return sites[i].ep.File < sites[j].ep.File
		}
		return sites[i].ep.Line < sites[j].ep.Line
	})
	// IDs must be unique; a duplicate means two sites share a discriminator.
	seen := map[string]int{}
	for _, s := range sites {
		seen[s.ep.ID]++
		if n := seen[s.ep.ID]; n > 1 {
			s.ep.ID = finding.MakeID("pki", s.ep.File, fmt.Sprintf("%s#%d", s.ep.ID, n))
		}
	}
	return sites
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	var out []finding.Endpoint
	for _, s := range scan(r) {
		out = append(out, s.ep)
	}
	return out, nil
}

func findSite(r *repo.Repo, id string) (*site, error) {
	for _, s := range scan(r) {
		if s.ep.ID == id {
			return s, nil
		}
	}
	return nil, fmt.Errorf("pki: endpoint %s is no longer in the working copy", id)
}

// lineStarts returns the byte offset of every line.
func lineStarts(data []byte) []int {
	out := []int{0}
	for i, b := range data {
		if b == '\n' {
			out = append(out, i+1)
		}
	}
	return out
}

// lineBounds returns the start of the line holding offset and the offset
// just past its newline.
func lineBounds(data []byte, offset int) (start, next int) {
	start = strings.LastIndexByte(string(data[:offset]), '\n') + 1
	if i := strings.IndexByte(string(data[offset:]), '\n'); i >= 0 {
		return start, offset + i + 1
	}
	return start, len(data)
}

func indentOf(data []byte, lineStart int) string {
	i := lineStart
	for i < len(data) && (data[i] == ' ' || data[i] == '\t') {
		i++
	}
	return string(data[lineStart:i])
}

// applyEdits writes a plan's edits, each file once, and checks that no two
// edits overlap.
func applyEdits(r *repo.Repo, edits []edit) ([]string, error) {
	by := map[string][]edit{}
	for _, e := range edits {
		by[e.file] = append(by[e.file], e)
	}
	var files []string
	for f := range by {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		data, err := r.Read(f)
		if err != nil {
			return nil, err
		}
		es := by[f]
		sort.SliceStable(es, func(i, j int) bool { return es[i].start > es[j].start })
		out := append([]byte{}, data...)
		last := len(data) + 1
		for i, e := range es {
			// The same edit may be planned twice when two settings share a
			// variable; it is applied once.
			if i > 0 && e == es[i-1] {
				continue
			}
			if e.start < 0 || e.end < e.start || e.end > len(data) || e.end > last {
				return nil, fmt.Errorf("pki: overlapping or out-of-range edit in %s", f)
			}
			out = append(append(append([]byte{}, out[:e.start]...), e.text...), out[e.end:]...)
			last = e.start
		}
		if err := r.Write(f, out); err != nil {
			return nil, err
		}
	}
	return files, nil
}

// goalFor decides what key type a site should move to under the policy, or
// why it cannot move.
func goalFor(s *site, pol *policy.Policy) (keySpec, []string, error) {
	var notes []string
	if pol.Auth.WantsTarget() {
		t := toolSupport(s.tool)
		if !t.AutoTarget {
			return keySpec{}, nil, &stack.Blocked{Reason: fmt.Sprintf("The policy asks for %s now (authentication.mode: target), but %s",
				pol.Auth.Target, t.Blocker)}
		}
		goal, _ := specFromName(pol.Auth.Target)
		return goal, []string{t.Note}, nil
	}
	goal, ok := specFromName(pol.Auth.Stopgap)
	if !ok {
		return keySpec{}, nil, fmt.Errorf("pki: cannot read stopgap %q", pol.Auth.Stopgap)
	}
	// OpenSSL settings state a size within a key family. They stay in their
	// family: both RSA-3072 and P-384 are stopgaps, and switching family
	// would change what the surrounding commands expect.
	if s.tool == toolOpenSSL || s.tool == toolOpenSSLCnf {
		switch {
		case s.key.Algo == "RSA" && goal.Algo != "RSA":
			goal = keySpec{"RSA", 3072}
			notes = append(notes, fmt.Sprintf("The policy's stopgap is %s. This setting states an RSA key size, so it stays RSA and moves to 3072 bits, which is also a stopgap; moving it to %s means changing the commands that use the key.", pol.Auth.Stopgap, pol.Auth.Stopgap))
		case s.key.Algo == "ECDSA" && goal.Algo != "ECDSA":
			goal = keySpec{"ECDSA", 384}
			notes = append(notes, fmt.Sprintf("The policy's stopgap is %s. This setting names an elliptic curve, so it stays ECDSA and moves to P-384, which is also a stopgap.", pol.Auth.Stopgap))
		}
	}
	if !pol.AuthSatisfied(goal.Name()) {
		return keySpec{}, nil, &stack.Blocked{Reason: fmt.Sprintf("Under the %s baseline the stopgap %s is itself %s, so only %s would satisfy the policy, and the policy does not ask for it yet (authentication.mode is %s).",
			pol.Baseline, goal.Name(), pol.Classify(goal.Name()), pol.Auth.Target, pol.Auth.Mode)}
	}
	return goal, notes, nil
}
