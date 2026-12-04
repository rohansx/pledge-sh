package openssh

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/sshprobe"
)

// KeyRecord is one public key found in the repository. Only public material
// is read; private key files are refused by repo.Repo before they are opened.
type KeyRecord struct {
	File        string
	Line        int
	Kind        string // KindUserKey or KindKnownHost
	Source      string // authorized_keys | pub | known_hosts | yaml | terraform <type>.<name>
	KeyType     string // e.g. "ssh-ed25519"; empty when only the algorithm is known
	Algorithm   string // policy name, e.g. "RSA-2048", "Ed25519"
	Fingerprint string
	Comment     string
	Hosts       string // known_hosts host pattern
	PQ          bool
	Note        string
}

var (
	tfResourceRE = regexp.MustCompile(`(?m)^[ \t]*resource\s+"([a-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"\s*\{`)
	tfAttrRE     = regexp.MustCompile(`(?m)^\s*([a-z_]+)\s*=\s*(.+?)\s*$`)
)

func keyLine(text string) (sshprobe.PublicKey, string, string, bool) {
	k, comment, err := sshprobe.ParseAuthorizedKey(text)
	if err != nil {
		return k, "", "", false
	}
	// What precedes the key type: options (authorized_keys) or hosts (known_hosts).
	before := ""
	if i := strings.Index(text, k.Type+" "); i > 0 {
		before = strings.TrimSpace(text[:i])
	}
	return k, comment, before, true
}

func record(file string, line int, source string, knownHosts bool, text string) (KeyRecord, bool) {
	k, comment, before, ok := keyLine(text)
	if !ok {
		return KeyRecord{}, false
	}
	rec := KeyRecord{File: file, Line: line, Kind: KindUserKey, Source: source, KeyType: k.Type, Algorithm: k.Algorithm(),
		Fingerprint: k.Fingerprint, Comment: comment, PQ: k.PostQuantum()}
	if knownHosts {
		rec.Kind = KindKnownHost
		f := strings.Fields(before)
		if len(f) > 0 {
			rec.Hosts = f[len(f)-1]
		}
		if strings.HasPrefix(before, "@revoked") {
			return KeyRecord{}, false
		}
	}
	if sshprobe.IsExperimentalHostKey(k.Type) {
		rec.Note = "Experimental OpenSSH 10.4/10.5 key encoding; the key must be regenerated as ssh-mldsa44-ed25519."
	}
	return rec, true
}

// Keys lists every public key in the repository.
func Keys(r *repo.Repo) []KeyRecord {
	var out []KeyRecord
	for _, rel := range r.Files() {
		base := strings.ToLower(path.Base(rel))
		lower := strings.ToLower(rel)
		isKnown := strings.Contains(base, "known_hosts")
		isAuth := strings.HasPrefix(base, "authorized_keys")
		isPub := strings.HasSuffix(base, ".pub")
		isYAML := strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") || strings.Contains(base, "user-data") || strings.Contains(base, "cloud-config")
		isTF := strings.HasSuffix(base, ".tf")
		if !(isKnown || isAuth || isPub || isYAML || isTF) || docExtRE.MatchString(lower) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		switch {
		case isTF:
			out = append(out, terraformKeys(rel, data)...)
		case isYAML:
			if !bytes.Contains(data, []byte("AAAA")) {
				continue
			}
			var doc yaml.Node
			dec := yaml.NewDecoder(bytes.NewReader(data))
			for dec.Decode(&doc) == nil {
				var walk func(n *yaml.Node)
				walk = func(n *yaml.Node) {
					if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "AAAA") {
						for i, text := range strings.Split(n.Value, "\n") {
							if rec, ok := record(rel, n.Line+i, "yaml", isKnown, text); ok {
								out = append(out, rec)
							}
						}
					}
					for _, c := range n.Content {
						walk(c)
					}
				}
				walk(&doc)
				doc = yaml.Node{}
			}
		default:
			source := "pub"
			if isKnown {
				source = "known_hosts"
			} else if isAuth {
				source = "authorized_keys"
			}
			for i, text := range strings.Split(string(data), "\n") {
				if t := strings.TrimSpace(text); t == "" || strings.HasPrefix(t, "#") {
					continue
				}
				if rec, ok := record(rel, i+1, source, isKnown, text); ok {
					out = append(out, rec)
				}
			}
		}
	}
	return out
}

// terraformKeys reads key material declared in Terraform: literal public
// keys given to key-pair and deploy-key resources, and the algorithm of
// tls_private_key resources whose OpenSSH public key is used somewhere.
func terraformKeys(rel string, data []byte) []KeyRecord {
	var out []KeyRecord
	text := string(data)
	for _, m := range tfResourceRE.FindAllStringSubmatchIndex(text, -1) {
		typ, name := text[m[2]:m[3]], text[m[4]:m[5]]
		depth, end := 1, m[1]
		for end < len(text) && depth > 0 {
			switch text[end] {
			case '{':
				depth++
			case '}':
				depth--
			}
			end++
		}
		body := text[m[1]:end]
		line := repo.LineOf(data, m[0])
		attrs := map[string]string{}
		attrLine := map[string]int{}
		for _, a := range tfAttrRE.FindAllStringSubmatchIndex(body, -1) {
			k := body[a[2]:a[3]]
			attrs[k] = strings.Trim(body[a[4]:a[5]], `"`)
			attrLine[k] = repo.LineOf(data, m[1]+a[0]+1)
		}
		src := "terraform " + typ + "." + name
		switch typ {
		case "tls_private_key":
			if !strings.Contains(text, "tls_private_key."+name+".public_key_openssh") {
				continue // not used as an SSH key in this file
			}
			alg := strings.ToUpper(attrs["algorithm"])
			rec := KeyRecord{File: rel, Line: line, Kind: KindUserKey, Source: src,
				Note: "Generated by Terraform's tls provider, which has no hybrid algorithm; the private key also lands in Terraform state. Generate the key outside Terraform."}
			switch alg {
			case "RSA":
				bits := attrs["rsa_bits"]
				if bits == "" {
					bits = "2048"
				}
				rec.Algorithm, rec.KeyType = "RSA-"+bits, "ssh-rsa"
			case "ECDSA":
				curve := strings.TrimPrefix(strings.ToUpper(attrs["ecdsa_curve"]), "P")
				if curve == "" {
					curve = "224"
				}
				rec.Algorithm, rec.KeyType = "P-"+curve, "ecdsa-sha2-nistp"+curve
			case "ED25519":
				rec.Algorithm, rec.KeyType = "Ed25519", "ssh-ed25519"
			default:
				continue
			}
			out = append(out, rec)
		case "aws_key_pair", "github_repository_deploy_key", "github_user_ssh_key", "hcloud_ssh_key", "digitalocean_ssh_key", "openstack_compute_keypair_v2":
			for _, attr := range []string{"public_key", "key"} {
				if v, ok := attrs[attr]; ok {
					if rec, ok := record(rel, attrLine[attr], src, false, v); ok {
						out = append(out, rec)
					}
				}
			}
		}
	}
	return out
}

func keyInventory(r *repo.Repo) []finding.Endpoint {
	var eps []finding.Endpoint
	seen := map[string]bool{}
	for _, k := range Keys(r) {
		disc := "key:" + k.Kind + ":" + k.Hosts + ":" + k.Fingerprint
		if strings.HasPrefix(k.Source, "terraform ") {
			disc += ":" + k.Source
		}
		if k.Fingerprint == "" {
			disc = "key:" + k.Source
		}
		id := finding.MakeID("openssh", k.File, disc)
		if seen[id] {
			continue
		}
		seen[id] = true
		ep := finding.Endpoint{ID: id, Layer: "ssh", Stack: "openssh", Direction: finding.Inbound, File: k.File, Line: k.Line,
			Name: k.Comment, Attrs: map[string]string{"kind": k.Kind, "source": k.Source, "key_type": k.KeyType, "algorithm": k.Algorithm}}
		if k.Kind == KindKnownHost {
			ep.Direction = finding.Outbound
			ep.Name = k.Hosts
			ep.Attrs["hosts"] = k.Hosts
		}
		if k.Fingerprint != "" {
			ep.Attrs["fingerprint"] = k.Fingerprint
		}
		if k.Note != "" {
			ep.Attrs["note"] = k.Note
		}
		if k.PQ {
			ep.Attrs["post_quantum"] = "true"
		}
		eps = append(eps, ep)
	}
	return eps
}

func (k KeyRecord) String() string {
	return fmt.Sprintf("%s:%d %s %s", k.File, k.Line, k.Algorithm, k.Comment)
}
