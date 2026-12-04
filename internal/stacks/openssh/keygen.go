package openssh

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshharness"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
)

// User key generation sites: places where the repository creates a user key
// pair. What each tool supports was read from its source, not assumed:
//
//	ssh-keygen          -t mldsa44-ed25519 from OpenSSH 10.6 (ssh-keygen.1 at
//	                    V_10_6_P2; run in the 10.6p2 image). -b is accepted
//	                    and ignored for this type (run in the same image).
//	ansible.builtin.user  passes ssh_key_type to ssh-keygen -t unchecked, and
//	                    -b only when ssh_key_bits > 0; it never replaces an
//	                    existing key without force (lib/ansible/modules/user.py,
//	                    ansible/ansible 739e29c5cc4d).
//	community.crypto.openssh_keypair  type mldsa44-ed25519 since 3.5.1, with
//	                    the ssh-keygen backend only; with a passphrase the
//	                    "auto" backend is the cryptography one, which refuses
//	                    the type (plugins/module_utils/_openssh/backends/
//	                    keypair_backend.py and CHANGELOG, community.crypto
//	                    cdb1390a0f7f, version 3.7.0).
//	Terraform tls_private_key  RSA, ECDSA and ED25519 only
//	                    (internal/provider/types.go, hashicorp/terraform-
//	                    provider-tls f9e1bf69294c).
//
// cloud-init only generates host keys (cc_ssh ssh_genkeytypes, canonical/
// cloud-init a0f0ea4c9a00); those belong to the host key rotation.
const (
	keygenHybridType          = "mldsa44-ed25519"
	communityCryptoMinVersion = "3.5.1"
)

// keygenSite is one place a user key is generated.
type keygenSite struct {
	rel, tool string
	line      int
	index     int    // n-th site of this tool in the file, for a stable ID
	keyType   string // as written ("ed25519", "rsa"); "" when the tool's default applies
	bits      string
	templated bool
	// The edit: replace [typeStart,typeEnd) with the new type, or insert
	// insertText at insertAt when the type is not written.
	typeStart, typeEnd int
	insertAt           int
	insertText         string
	// Ansible task facts.
	args   map[string]string
	extras []edit // more edits the recipe makes with the type (Ansible: regenerate: never)
	text   string
	ro     runsOn
}

var classicalKeygenTypes = map[string]bool{"rsa": true, "dsa": true, "ecdsa": true, "ed25519": true, "rsa1": true, "ecdsa-sk": true, "ed25519-sk": true}

func isHybridKeygenType(t string) bool {
	return t == keygenHybridType || t == "ssh-"+keygenHybridType
}

const (
	toolKeygen    = "ssh-keygen"
	toolUser      = "ansible.builtin.user"
	toolKeypair   = "community.crypto.openssh_keypair"
	toolTerraform = "terraform tls_private_key"
)

type token struct {
	val        string
	start, end int
}

// shellTokens reads the words of one command starting at offset, stopping
// at the end of the command (newline, ;, &&, ||, |, ), backquote).
func shellTokens(data []byte, offset int) []token {
	var out []token
	i := offset
	for i < len(data) {
		c := data[i]
		switch {
		case c == '\\' && i+1 < len(data) && data[i+1] == '\n':
			i += 2
			continue
		case c == ' ' || c == '\t' || c == '\r':
			i++
			continue
		case c == '\n' || c == ';' || c == '&' || c == '|' || c == ')' || c == '`':
			return out
		}
		start := i
		var sb strings.Builder
		var quote byte
		for i < len(data) {
			c = data[i]
			if quote != 0 {
				if c == quote {
					quote = 0
				} else {
					sb.WriteByte(c)
				}
				i++
				continue
			}
			if c == '\'' || c == '"' {
				quote = c
				i++
				continue
			}
			if c == ' ' || c == '\t' || c == '\n' || c == ';' || c == '&' || c == '|' || c == ')' || c == '`' || c == '\r' || c == '\\' && i+1 < len(data) && data[i+1] == '\n' {
				break
			}
			sb.WriteByte(c)
			i++
		}
		out = append(out, token{sb.String(), start, i})
	}
	return out
}

const (
	keygenArgFlags = "abCDEFfGIJjMmNnOPrsTtVwYZz"
	keygenOpFlags  = "ABcDeFGHiKkLlMpQRsTuYy"
)

var keygenWordRE = regexp.MustCompile(`(^|[\s;&|(` + "`" + `"'=\[])ssh-keygen(\s|$)`)

// shellSites finds ssh-keygen commands that generate a user key.
func shellSites(rel string, data []byte) []keygenSite {
	var out []keygenSite
	n := 0
	for _, m := range keygenWordRE.FindAllIndex(data, -1) {
		at := m[0]
		if at < len(data) && data[at] != 's' {
			at++
		}
		ls := lineStartOffset(data, at)
		if strings.HasPrefix(strings.TrimSpace(string(data[ls:at])), "#") {
			continue
		}
		toks := shellTokens(data, at)
		if len(toks) == 0 || toks[0].val != "ssh-keygen" {
			continue
		}
		flags := map[byte]token{}
		op := false
		for i := 1; i < len(toks); i++ {
			t := toks[i]
			if !strings.HasPrefix(t.val, "-") || len(t.val) < 2 || t.val == "--" {
				continue
			}
			for j := 1; j < len(t.val); j++ {
				c := t.val[j]
				if strings.IndexByte(keygenOpFlags, c) >= 0 {
					op = true
				}
				if strings.IndexByte(keygenArgFlags, c) >= 0 {
					if j+1 < len(t.val) {
						// "-trsa": the value starts inside this token.
						flags[c] = token{t.val[j+1:], t.start + j + 1, t.end}
					} else if i+1 < len(toks) {
						flags[c] = toks[i+1]
						i++
					}
					break
				}
				flags[c] = token{}
			}
		}
		_, hasT := flags['t']
		_, hasF := flags['f']
		if op || !hasT && !hasF {
			continue
		}
		if f := strings.ToLower(flags['f'].val); strings.Contains(f, "ssh_host_") || strings.Contains(f, "hostkey") || strings.Contains(f, "host_key") {
			continue // a host key: the host key rotation covers it
		}
		site := keygenSite{rel: rel, tool: toolKeygen, line: repo.LineOf(data, at), index: n, typeStart: -1}
		n++
		end := toks[len(toks)-1].end
		site.text = string(data[at:end])
		if t, ok := flags['t']; ok {
			site.keyType = t.val
			site.typeStart, site.typeEnd = t.start, t.end
			// A quoted value: replace inside the quotes.
			if raw := string(data[t.start:t.end]); raw != t.val && len(raw) == len(t.val)+2 {
				site.typeStart, site.typeEnd = t.start+1, t.end-1
			}
			if strings.ContainsAny(t.val, "${}") {
				site.templated = true
			}
		} else {
			site.insertAt, site.insertText = toks[0].end, " -t "+keygenHybridType
		}
		if b, ok := flags['b']; ok {
			site.bits = b.val
		}
		if site.keyType != "" && !classicalKeygenTypes[site.keyType] && !isHybridKeygenType(site.keyType) && !site.templated {
			continue
		}
		out = append(out, site)
	}
	return out
}

// ansibleSites finds user and openssh_keypair tasks that generate a key.
func ansibleSites(rel string, data []byte) []keygenSite {
	if !bytes.Contains(data, []byte("generate_ssh_key")) && !bytes.Contains(data, []byte("openssh_keypair")) {
		return nil
	}
	var out []keygenSite
	counts := map[string]int{}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		walkYAML(&doc, func(m *yaml.Node) {
			for i := 0; i+1 < len(m.Content); i += 2 {
				k, v := m.Content[i], m.Content[i+1]
				tool := ""
				switch k.Value {
				case "user", "ansible.builtin.user", "ansible.legacy.user":
					tool = toolUser
				case "openssh_keypair", "community.crypto.openssh_keypair":
					tool = toolKeypair
				}
				if tool == "" || v.Kind != yaml.MappingNode {
					continue
				}
				args := map[string]*yaml.Node{}
				keys := map[string]*yaml.Node{}
				for j := 0; j+1 < len(v.Content); j += 2 {
					args[v.Content[j].Value] = v.Content[j+1]
					keys[v.Content[j].Value] = v.Content[j]
				}
				typeArg, bitsArg := "type", "size"
				if tool == toolUser {
					g := args["generate_ssh_key"]
					if g == nil || !truthy(g.Value) {
						continue
					}
					typeArg, bitsArg = "ssh_key_type", "ssh_key_bits"
				}
				site := keygenSite{rel: rel, tool: tool, line: k.Line, index: counts[tool], typeStart: -1, args: map[string]string{}}
				counts[tool]++
				for name, n := range args {
					if n.Kind == yaml.ScalarNode {
						site.args[name] = n.Value
					}
				}
				if t := args[typeArg]; t != nil && t.Kind == yaml.ScalarNode {
					site.keyType = t.Value
					site.templated = strings.Contains(t.Value, "{{")
					site.typeStart = lineStartOf(data, t.Line) + t.Column - 1
					site.typeEnd = site.typeStart + len(t.Value)
					if t.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
						site.typeStart++
						site.typeEnd++
					}
				} else {
					site.keyType = ""
				}
				if b := args[bitsArg]; b != nil {
					site.bits = b.Value
				}
				// Where a new argument goes: after the last argument's line,
				// indented like the first argument.
				last, indent := 0, 0
				for j := 0; j+1 < len(v.Content); j += 2 {
					if l := lastLine(v.Content[j+1]); l > last {
						last = l
					}
					if j == 0 {
						indent = v.Content[j].Column - 1
					}
				}
				site.insertAt = lineStartOf(data, last+1)
				pad := strings.Repeat(" ", indent)
				prefix := ""
				if site.insertAt == len(data) && len(data) > 0 && data[len(data)-1] != '\n' {
					prefix = "\n"
				}
				site.insertText = prefix + pad + typeArg + ": " + keygenHybridType + "\n"
				if tool == toolKeypair {
					if _, ok := args["regenerate"]; !ok {
						if _, forced := args["force"]; !forced {
							site.extras = append(site.extras, edit{site.insertAt, site.insertAt, prefix + pad + "regenerate: never\n"})
						}
					}
				}
				site.text = fmt.Sprintf("%s task at line %d", tool, k.Line)
				_ = keys
				if site.keyType != "" && !classicalKeygenTypes[site.keyType] && !isHybridKeygenType(site.keyType) && !site.templated {
					continue
				}
				out = append(out, site)
			}
		})
	}
	return out
}

func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "yes", "true", "on", "1", "y":
		return true
	}
	return false
}

func lastLine(n *yaml.Node) int {
	l := n.Line
	if n.Kind == yaml.ScalarNode && (n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0) {
		l += strings.Count(strings.TrimRight(n.Value, "\n"), "\n") + 1
	}
	for _, c := range n.Content {
		if x := lastLine(c); x > l {
			l = x
		}
	}
	return l
}

// lineStartOf returns the byte offset of 1-based line n.
func lineStartOf(data []byte, n int) int {
	pos := 0
	for line := 1; line < n; line++ {
		i := bytes.IndexByte(data[pos:], '\n')
		if i < 0 {
			return len(data)
		}
		pos += i + 1
	}
	return pos
}

// terraformSites finds tls_private_key resources used as SSH keys.
func terraformSites(rel string, data []byte) []keygenSite {
	var out []keygenSite
	for i, k := range terraformKeys(rel, data) {
		if !strings.HasPrefix(k.Source, "terraform tls_private_key.") {
			continue
		}
		typ, bits := "ed25519", ""
		switch {
		case strings.HasPrefix(k.Algorithm, "RSA-"):
			typ, bits = "rsa", strings.TrimPrefix(k.Algorithm, "RSA-")
		case strings.HasPrefix(k.Algorithm, "P-"):
			typ, bits = "ecdsa", strings.TrimPrefix(k.Algorithm, "P-")
		}
		out = append(out, keygenSite{rel: rel, tool: toolTerraform, line: k.Line, index: i, keyType: typ,
			bits: bits, typeStart: -1, text: k.Source, args: map[string]string{"algorithm": k.Algorithm, "source": k.Source}})
	}
	return out
}

func isScript(rel string, data []byte) bool {
	base := path.Base(rel)
	switch {
	case strings.HasSuffix(base, ".sh") || strings.HasSuffix(base, ".bash") || strings.HasSuffix(base, ".zsh") || base == "Makefile":
		return true
	case !strings.Contains(base, ".") && bytes.HasPrefix(data, []byte("#!")):
		first := string(data[:min(len(data), 80)])
		return strings.Contains(first, "sh")
	}
	return false
}

// keygenSites lists every user key generation site.
func keygenSites(r *repo.Repo) []keygenSite {
	var out []keygenSite
	for _, rel := range r.Files() {
		lower := strings.ToLower(rel)
		if docExtRE.MatchString(lower) {
			continue
		}
		base := path.Base(lower)
		isYAML := strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")
		isTF := strings.HasSuffix(base, ".tf")
		isDF := image.IsDockerfile(rel)
		if !isYAML && !isTF && !isDF && !(strings.HasSuffix(base, ".sh") || strings.HasSuffix(base, ".bash") || strings.HasSuffix(base, ".zsh") || base == "makefile" || !strings.Contains(base, ".")) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		var sites []keygenSite
		switch {
		case isTF:
			sites = terraformSites(rel, data)
		case isYAML:
			sites = append(ansibleSites(rel, data), shellSites(rel, data)...)
		case isDF || isScript(rel, data):
			sites = shellSites(rel, data)
		}
		for i := range sites {
			sites[i].ro = whereRuns(r, rel, data, sites[i].line)
		}
		out = append(out, sites...)
	}
	return out
}

func (k keygenSite) id() string {
	return finding.MakeID("openssh", k.rel, fmt.Sprintf("keygen:%s:%d", k.tool, k.index))
}

func (k keygenSite) shownType() string {
	switch {
	case k.keyType != "":
		return k.keyType
	case k.tool == toolKeygen:
		return "the ssh-keygen default (ed25519 since OpenSSH 9.5, rsa before)"
	}
	return "rsa (the module's default)"
}

func keygenEndpoint(k keygenSite) finding.Endpoint {
	ep := finding.Endpoint{ID: k.id(), Layer: "ssh", Stack: "openssh", Direction: finding.Inbound, File: k.rel, Line: k.line,
		Name: k.tool + " key generation", StackVersion: k.ro.Version, Templated: k.templated,
		Attrs: map[string]string{"kind": KindKeygen, "tool": k.tool, "key_type": k.keyType, "shown_type": k.shownType()}}
	if k.templated {
		ep.GroupsRaw = k.keyType
	}
	if k.bits != "" && k.bits != "0" {
		ep.Attrs["bits"] = k.bits
	}
	if k.ro.Source != "" {
		ep.Attrs["runs_on"] = k.ro.Source
	}
	if k.ro.Kind != "" {
		ep.Attrs["runs_on_kind"] = k.ro.Kind
	}
	if isHybridKeygenType(k.keyType) {
		ep.Attrs["post_quantum"] = "true"
	}
	for _, a := range []string{"algorithm", "source"} {
		if v := k.args[a]; v != "" && k.tool == toolTerraform {
			ep.Attrs[a] = v
		}
	}
	ep.Sources = append(ep.Sources, finding.Source{Role: "keygen", File: k.rel, Line: k.line, Text: k.text})
	return ep
}

func classifyKeygen(f finding.Finding, ep finding.Endpoint) finding.Finding {
	if ep.Attrs["post_quantum"] == "true" {
		f.Code, f.Status, f.Message = finding.SSHReady, finding.StatusReady, "This site generates ssh-mldsa44-ed25519 keys."
		return f
	}
	f.Code = finding.SSHUserKeyClassical
	f.Message = fmt.Sprintf("%s generates a %s user key here.", ep.Attrs["tool"], ep.Attrs["shown_type"])
	if v, known := versionNumber(ep.StackVersion); known && v < policy.SSHMinHostKey {
		f.Code = finding.SSHTooOld
		f.Message += fmt.Sprintf(" It runs with OpenSSH %s (%s), whose ssh-keygen cannot create ssh-mldsa44-ed25519 keys (10.6 or newer).", ep.StackVersion, ep.Attrs["runs_on"])
	}
	f.Fix = "Generate ssh-mldsa44-ed25519 keys (ssh-keygen -t mldsa44-ed25519, OpenSSH 10.6 or newer)."
	return f
}

func findSite(r *repo.Repo, id string) (keygenSite, bool) {
	for _, k := range keygenSites(r) {
		if k.id() == id {
			return k, true
		}
	}
	return keygenSite{}, false
}

// communityCryptoPin reads the community.crypto version a requirements file pins.
func communityCryptoPin(r *repo.Repo, rel string) (version, file string) {
	dirs := []string{path.Dir(rel)}
	for d := path.Dir(rel); d != "." && d != "/"; d = path.Dir(d) {
		dirs = append(dirs, path.Dir(d))
	}
	for _, d := range dirs {
		for _, name := range []string{"requirements.yml", "collections/requirements.yml", "requirements.yaml"} {
			f := path.Join(d, name)
			data, err := r.Read(f)
			if err != nil {
				continue
			}
			var req struct {
				Collections []struct {
					Name    string `yaml:"name"`
					Version string `yaml:"version"`
				} `yaml:"collections"`
			}
			if yaml.Unmarshal(data, &req) != nil {
				continue
			}
			for _, c := range req.Collections {
				if c.Name == "community.crypto" {
					return c.Version, f
				}
			}
		}
	}
	return "", ""
}

var semverRE = regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)

func semverBelow(constraint, min string) bool {
	m, n := semverRE.FindStringSubmatch(constraint), semverRE.FindStringSubmatch(min)
	if m == nil || n == nil || strings.Contains(constraint, ">") {
		return false
	}
	num := func(s string) int {
		v := 0
		fmt.Sscan(s, &v)
		return v
	}
	a := [3]int{num(m[1]), num(m[2]), num(m[3])}
	b := [3]int{num(n[1]), num(n[2]), num(n[3])}
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// fixKeygen moves a generation site to the hybrid type, where the tool and
// the OpenSSH it runs with support it.
func fixKeygen(r *repo.Repo, ed *editor, ep finding.Endpoint, fc stack.FixContext) (*stack.Change, error) {
	k, ok := findSite(r, ep.ID)
	if !ok {
		return nil, fmt.Errorf("openssh: key generation site %s not found in the working copy", ep.File)
	}
	if isHybridKeygenType(k.keyType) {
		return nil, &stack.NoChange{Reason: "the site already generates ssh-mldsa44-ed25519 keys"}
	}
	if k.templated {
		return nil, &stack.Unresolved{File: k.rel, Line: k.line, Expr: k.keyType, Reason: "the key type comes from a variable"}
	}
	where := fmt.Sprintf("`%s` line %d", k.rel, k.line)
	if strings.HasSuffix(k.keyType, "-sk") {
		return nil, &stack.Blocked{Reason: fmt.Sprintf("%s generates a %s key, which lives on a hardware security key. OpenSSH 10.6 has no security-key variant of ssh-mldsa44-ed25519 (`ssh -Q key` in 10.6p2 lists none), so there is nothing to move to without giving up the hardware token.", where, k.keyType)}
	}
	switch k.tool {
	case toolTerraform:
		return nil, &stack.Blocked{Reason: fmt.Sprintf("%s generates the key with Terraform's tls_private_key (%s). The tls provider supports only RSA, ECDSA and ED25519 (internal/provider/types.go, hashicorp/terraform-provider-tls at f9e1bf69294c); it has no ssh-mldsa44-ed25519, and its private key is kept in Terraform state. Generate the key with ssh-keygen -t mldsa44-ed25519 (OpenSSH 10.6 or newer) outside Terraform and pass the public key in (for example aws_key_pair.public_key = file(...)).", where, ep.Attrs["algorithm"]),
			Tried: []string{"read the tls provider's supported algorithms: RSA, ECDSA, ED25519"}}
	case toolKeypair:
		if k.args["passphrase"] != "" || k.args["backend"] == "cryptography" {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("%s uses community.crypto.openssh_keypair with %s. The module creates mldsa44-ed25519 keys only with its ssh-keygen backend; the cryptography backend, which a passphrase selects, refuses the type (community.crypto keypair_backend.py).", where,
				map[bool]string{true: "a passphrase", false: "backend: cryptography"}[k.args["passphrase"] != ""])}
		}
		if v, f := communityCryptoPin(r, k.rel); v != "" && semverBelow(v, communityCryptoMinVersion) {
			return nil, &stack.Blocked{Reason: fmt.Sprintf("%s uses community.crypto.openssh_keypair, and %s pins community.crypto %s. type: mldsa44-ed25519 exists from community.crypto %s.", where, f, v, communityCryptoMinVersion),
				Tried: []string{"read " + f}}
		}
		if k.args["force"] != "" && truthy(k.args["force"]) || k.args["regenerate"] == "always" {
			return nil, &stack.Blocked{Reason: where + " regenerates the key on every run (force or regenerate: always). Changing its type would replace keys that other systems trust in one step, which the staged rotation must not do."}
		}
	}
	// The OpenSSH the site runs with.
	v, known := versionNumber(k.ro.Version)
	switch {
	case known && v < policy.SSHMinHostKey:
		reason := fmt.Sprintf("%s runs with OpenSSH %s, from %s. Its ssh-keygen does not know -t mldsa44-ed25519 (OpenSSH 10.6 or newer; checked: ssh-keygen 9.6p1 and 10.2p1 list no such type) and would fail.", where, k.ro.Version, k.ro.Source)
		tried := []string{"read where the site runs: " + k.ro.Source}
		if len(k.ro.Unknown) > 0 {
			tried = append(tried, "platforms whose OpenSSH Pledge does not know: "+strings.Join(k.ro.Unknown, ", "))
		}
		if k.ro.Image != "" {
			if next, ok := image.Upgrade(k.ro.Image); ok {
				tried = append(tried, fmt.Sprintf("looked for a base image upgrade: %s ships OpenSSH %s", next, orUnknown(OpenSSHOfImage(next))))
			}
		}
		return nil, &stack.Blocked{Reason: reason, Tried: tried}
	case !known && (k.ro.Kind == "dockerfile" || k.ro.Kind == "ci"):
		reason := fmt.Sprintf("%s runs in %s. ssh-keygen older than OpenSSH 10.6 fails on -t mldsa44-ed25519, which would break the build, so nothing was changed.", where, k.ro.Source)
		if k.ro.Kind == "ci" && k.ro.Image == "" {
			reason += " The newest Ubuntu release Pledge knows, 26.04, ships OpenSSH 10.2p1."
		}
		return nil, &stack.Blocked{Reason: reason, Tried: []string{"read where the site runs: " + k.ro.Source}}
	}

	ch := &stack.Change{Summary: "Generates ssh-mldsa44-ed25519 user keys here instead of " + k.shownType() + " keys."}
	if k.typeStart >= 0 {
		ed.add(k.rel, k.typeStart, k.typeEnd, keygenHybridType)
		ed.steps = append(ed.steps, fmt.Sprintf("Changed the key type from `%s` to `%s` in %s (%s).", k.keyType, keygenHybridType, where, k.tool))
	} else {
		text := k.insertText
		// Arguments added at the same place go after the type, in one edit.
		for _, x := range k.extras {
			if x.start == k.insertAt && x.end == k.insertAt {
				text += strings.TrimPrefix(x.text, "\n")
			}
		}
		ed.add(k.rel, k.insertAt, k.insertAt, text)
		ed.steps = append(ed.steps, fmt.Sprintf("Set the key type to `%s` in %s (%s); it was the default, %s.", keygenHybridType, where, k.tool, k.shownType()))
	}
	for _, x := range k.extras {
		if k.typeStart < 0 && x.start == k.insertAt && x.end == k.insertAt {
			ed.steps = append(ed.steps, fmt.Sprintf("Added `regenerate: never` to the task in %s, so a host that already has a key keeps it: community.crypto regenerates a key whose type differs from the task by default, which would replace a key other systems trust in one step.", where))
			continue
		}
		ed.add(k.rel, x.start, x.end, x.text)
		ed.steps = append(ed.steps, fmt.Sprintf("Added `regenerate: never` to the task in %s, so a host that already has a key keeps it: community.crypto regenerates a key whose type differs from the task by default, which would replace a key other systems trust in one step.", where))
	}
	switch k.tool {
	case toolUser:
		ch.Notes = append(ch.Notes, "ansible.builtin.user passes ssh_key_type to ssh-keygen on the managed host and never replaces an existing key without force: hosts that already have a key keep it, new hosts get an ssh-mldsa44-ed25519 key. The module itself was not run; the test ran the ssh-keygen command it builds.")
	case toolKeypair:
		ch.Notes = append(ch.Notes, "community.crypto.openssh_keypair supports type mldsa44-ed25519 from version "+communityCryptoMinVersion+", with its ssh-keygen backend (the default when ssh-keygen is installed and no passphrase is set). The module itself was not run; the test ran ssh-keygen with the same type.")
	}
	if p := k.args["ssh_key_file"] + k.args["path"]; strings.Contains(p, "ed25519") || strings.Contains(p, "rsa") || strings.Contains(p, "ecdsa") {
		ch.Notes = append(ch.Notes, "The key file name ("+p+") still names the old type; the file now holds an ssh-mldsa44-ed25519 key. Rename it when convenient.")
	}
	if !known {
		why := "Nothing in this repository says which OpenSSH runs this"
		if k.ro.Source != "" {
			why = "The OpenSSH of " + k.ro.Source + " is not known"
		}
		ch.Notes = append(ch.Notes, why+". ssh-keygen must be OpenSSH 10.6 or newer there; an older one fails on -t mldsa44-ed25519"+liveNote(fc)+".")
	}
	ch.Affected = append(ch.Affected, "Every sshd older than OpenSSH 10.6 refuses an ssh-mldsa44-ed25519 key (test G3 offers it to OpenSSH 9.6p1): wherever this key logs in, the server must be 10.6 or newer, and the old key must stay authorized there until it is.")
	rep := CompatReport(r, nil)
	var old []string
	for _, e := range rep.Entries {
		if e.Kind == "host" && containsStr(e.Cannot, "ssh-mldsa44-ed25519") {
			old = append(old, e.Name+" ("+e.Source+")")
		}
	}
	if len(old) > 0 {
		sort.Strings(old)
		ch.Affected = append(ch.Affected, "Servers in this repository that cannot accept the new key yet: "+strings.Join(old, "; ")+".")
	}
	return ch, nil
}

// keygenRig runs the site's ssh-keygen flags in the OpenSSH the site uses
// when a stock image has it, else in OpenSSH 10.6p2.
func keygenRig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	k, ok := findSite(r, ep.ID)
	if !ok {
		return nil, fmt.Errorf("openssh: key generation site %s not found in the working copy", ep.File)
	}
	img, note := images.Default, ""
	switch k.ro.Version {
	case "9.6p1":
		img = images.OpenSSH96
	case "10.2p1":
		img = images.OpenSSH102
	case "10.6p2", "":
	default:
		note = fmt.Sprintf(" The site runs with OpenSSH %s (%s); no stock image has that version, so the test ran on %s.", k.ro.Version, k.ro.Source, img)
	}
	if t := ep.Attrs["test_image"]; t != "" {
		img = t
	}
	typ := k.keyType
	args := ""
	switch {
	case k.tool == toolTerraform:
		args = "-t " + typ
		if typ == "ecdsa" || typ == "rsa" {
			if b := k.bits; b != "" && b != "0" && b != "224" {
				args += " -b " + b
			}
		}
	case typ == "" && k.tool == toolKeygen:
		args = "" // ssh-keygen's own default
	case typ == "":
		args = "-t rsa"
	default:
		args = "-t " + typ
	}
	if k.bits != "" && k.bits != "0" && k.tool != toolTerraform && !strings.ContainsAny(k.bits, "${}") {
		args += " -b " + k.bits
	}
	what := map[string]string{
		toolKeygen:    "ran ssh-keygen with the type and size flags of the command at " + fmt.Sprintf("%s:%d", k.rel, k.line) + " (other flags and the output path were replaced)",
		toolUser:      "ran the ssh-keygen command ansible.builtin.user builds from the task at " + fmt.Sprintf("%s:%d", k.rel, k.line) + "; Ansible was not run",
		toolKeypair:   "ran ssh-keygen with the type of the community.crypto.openssh_keypair task at " + fmt.Sprintf("%s:%d", k.rel, k.line) + "; Ansible was not run",
		toolTerraform: "generated a key of the algorithm the tls_private_key resource at " + fmt.Sprintf("%s:%d", k.rel, k.line) + " declares, with ssh-keygen; Terraform was not run",
	}[k.tool]
	start := `#!/bin/sh
# Generated by Pledge for testing only. Never written to the repository.
SSHD=$(command -v sshd || echo /usr/sbin/sshd)
mkdir -p /run/sshd /var/empty /root/.ssh
chmod 700 /root/.ssh
ssh-keygen -A >/dev/null 2>&1
exec "$SSHD" -D -e -f /dev/null -p 22 -o ListenAddress=0.0.0.0 -o PermitRootLogin=prohibit-password -o PasswordAuthentication=no
`
	rig := &stack.Rig{Image: img,
		Files: []stack.FileMount{{Container: "/pledge/start.sh", Content: []byte(start), Mode: 0o755},
			{Container: sshharness.KeygenArgsPath, Content: []byte(strings.TrimSpace(args) + "\n")}},
		Entrypoint: "sh", Cmd: []string{"/pledge/start.sh"}, User: "0", Port: 22, Suite: sshharness.SuiteKeygen,
		VersionCmd: []string{"sh", "-c", "ssh -V 2>&1; true"}, ParseVersion: parseVersion,
		Notes: []string{"extract: " + what + ", in " + img + "." + note,
			"The key was a throwaway key made inside the test container; it logged in to the sshd in that container and was offered to a throwaway OpenSSH 9.6p1 sshd. No key from the repository was used or created."}}
	return []*stack.Rig{rig}, nil
}
