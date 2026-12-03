package pki

import (
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/repo"
)

var caNameRE = regexp.MustCompile(`(?i)(^|[^a-z])(ca|root|intermediate)([^a-z]|$)`)

func jsonSlot(file string, data []byte, v *jv) slot {
	if v == nil {
		return slot{}
	}
	if v.kind != 's' && v.kind != 'n' {
		return slot{set: true, why: "the value is not a string or a number"}
	}
	return slot{file: file, start: v.start, end: v.end, line: repo.LineOf(data, v.start), value: v.str, set: true}
}

// detectJSON reads cfssl CSR files and step-ca configuration.
func detectJSON(r *repo.Repo) []*site {
	var sites []*site
	for _, rel := range r.Files() {
		if path.Ext(rel) != ".json" {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		text := string(data)
		if !strings.Contains(text, `"algo"`) && !strings.Contains(text, `"kty"`) {
			continue
		}
		root, err := parseJSON(data)
		if err != nil || root.kind != 'o' {
			continue
		}
		if s := cfsslSite(r, rel, data, root); s != nil {
			sites = append(sites, s)
			continue
		}
		base := path.Base(rel)
		if base == "defaults.json" {
			if s := stepDefaultsSite(rel, data, root); s != nil {
				sites = append(sites, s)
			}
			continue
		}
		if root.get("authority") != nil {
			sites = append(sites, stepProvisioners(rel, data, root)...)
		}
	}
	return sites
}

// cfsslSite recognises a cfssl CSR: an object with a "key" request and a
// subject.
func cfsslSite(r *repo.Repo, rel string, data []byte, root *jv) *site {
	key := root.get("key")
	if key == nil || key.kind != 'o' || key.get("algo") == nil {
		return nil
	}
	if root.get("CN") == nil && root.get("names") == nil && root.get("hosts") == nil && root.get("ca") == nil {
		return nil
	}
	algo, size := jsonSlot(rel, data, key.get("algo")), jsonSlot(rel, data, key.get("size"))
	s := &site{tool: toolCFSSL, kind: authreport.KindLeaf}
	if root.get("ca") != nil || caNameRE.MatchString(strings.TrimSuffix(path.Base(rel), ".json")) {
		s.kind = authreport.KindCA
	}
	n, _ := strconv.Atoi(size.value)
	switch strings.ToLower(algo.value) {
	case "rsa":
		s.key = keySpec{"RSA", n}
	case "ecdsa":
		s.key = keySpec{"ECDSA", n}
	case "ed25519":
		s.key = keySpec{Algo: "Ed25519"}
	case "mldsa44", "mldsa65", "mldsa87":
		p, _ := strconv.Atoi(strings.TrimPrefix(strings.ToLower(algo.value), "mldsa"))
		s.key = keySpec{"ML-DSA", p}
	default:
		s.unknown = "key.algo " + algo.value + " is not one cfssl documents"
	}
	if (s.key.Algo == "RSA" || s.key.Algo == "ECDSA") && n == 0 {
		s.key, s.unknown = keySpec{}, "key.size is missing"
	}
	name := root.get("CN").text()
	if name == "" {
		name = path.Base(rel)
	}
	// A CA's blast radius: the other CSR files in its directory are signed
	// with it by the usual cfssl layout.
	var affected []string
	if s.kind == authreport.KindCA {
		for _, f := range r.Files() {
			if f == rel || path.Dir(f) != path.Dir(rel) || path.Ext(f) != ".json" {
				continue
			}
			if d, err := r.Read(f); err == nil && strings.Contains(string(d), `"algo"`) {
				affected = append(affected, fmt.Sprintf("CSR `%s` sits next to this CA and is signed again when the CA key changes.", f))
			}
		}
		sort.Strings(affected)
	}
	s.finish(rel, algo.line, "cfssl-csr", name)
	s.plan = func(goal keySpec) (*plan, error) {
		var wantAlgo string
		switch goal.Algo {
		case "ECDSA":
			wantAlgo = "ecdsa"
		case "RSA":
			wantAlgo = "rsa"
		default:
			return nil, fmt.Errorf("pki: no cfssl setting for %s", goal.Name())
		}
		if !algo.readable() || !size.readable() {
			return nil, fmt.Errorf("pki: key.algo and key.size in %s must both be plain values", rel)
		}
		p := &plan{affected: affected}
		if algo.value != wantAlgo {
			p.edits = append(p.edits, algo.replace(wantAlgo))
		}
		if size.value != strconv.Itoa(goal.Bits) {
			p.edits = append(p.edits, size.replace(strconv.Itoa(goal.Bits)))
		}
		if len(p.edits) == 0 {
			return nil, nil
		}
		p.steps = append(p.steps, fmt.Sprintf("Set `key` to `{\"algo\": \"%s\", \"size\": %d}` in `%s` (was `%s`/%s).", wantAlgo, goal.Bits, rel, algo.value, size.value))
		p.notes = append(p.notes, "cfssl writes a new key only when the certificate is generated again; existing key and certificate files are not touched by this change.")
		if s.kind == authreport.KindCA {
			p.notes = append(p.notes, fmt.Sprintf("Blast radius: `%s` is a CA request. Generating the CA again gives a new CA certificate; every certificate signed by the old one must be signed again and every trust store updated first. %d CSR file(s) sit next to it.", rel, len(affected)))
		}
		return p, nil
	}
	return s
}

// stepDefaultsSite reads the step CLI defaults file: kty, crv and size are
// the defaults for every key the CLI creates.
func stepDefaultsSite(rel string, data []byte, root *jv) *site {
	kty := jsonSlot(rel, data, root.get("kty"))
	if !kty.set {
		return nil
	}
	crv, size := jsonSlot(rel, data, root.get("crv")), jsonSlot(rel, data, root.get("size"))
	if !crv.set {
		crv = jsonSlot(rel, data, root.get("curve"))
	}
	s := &site{tool: toolStepCA, kind: authreport.KindLeaf}
	s.key, s.unknown = jwkSpec(kty.value, crv.value, size.value)
	s.finish(rel, kty.line, "step-defaults", "step defaults")
	s.plan = func(goal keySpec) (*plan, error) {
		p := &plan{}
		switch goal.Algo {
		case "ECDSA":
			if kty.value != "EC" {
				p.edits = append(p.edits, kty.replace("EC"))
			}
			want := fmt.Sprintf("P-%d", goal.Bits)
			switch {
			case crv.readable() && crv.value != want:
				p.edits = append(p.edits, crv.replace(want))
			case !crv.set:
				// Add the curve right after kty, in the file's own layout.
				_, next := lineBounds(data, kty.start)
				ls, _ := lineBounds(data, kty.start)
				p.edits = append(p.edits, edit{rel, next, next, fmt.Sprintf("%s\"crv\": \"%s\",\n", indentOf(data, ls), want)})
			}
			p.steps = append(p.steps, fmt.Sprintf("Set the step defaults to `kty: EC`, `crv: %s` in `%s`.", want, rel))
		case "RSA":
			if !size.readable() {
				return nil, fmt.Errorf("pki: %s has no size to set for RSA", rel)
			}
			if kty.value != "RSA" {
				p.edits = append(p.edits, kty.replace("RSA"))
			}
			p.edits = append(p.edits, size.replace(strconv.Itoa(goal.Bits)))
			p.steps = append(p.steps, fmt.Sprintf("Set the step defaults to `kty: RSA`, `size: %d` in `%s`.", goal.Bits, rel))
		default:
			return nil, fmt.Errorf("pki: no step setting for %s", goal.Name())
		}
		p.notes = append(p.notes, "The step defaults apply to keys created from now on; existing keys and certificates are not changed.")
		return p, nil
	}
	return s
}

func jwkSpec(kty, crv, size string) (keySpec, string) {
	n, _ := strconv.Atoi(size)
	switch kty {
	case "EC":
		switch crv {
		case "P-256", "P-384", "P-521":
			b, _ := strconv.Atoi(strings.TrimPrefix(crv, "P-"))
			return keySpec{"ECDSA", b}, ""
		case "":
			return keySpec{"ECDSA", 256}, "" // step's default curve
		}
		return keySpec{}, "curve " + crv + " is not a NIST curve the policy names"
	case "RSA":
		if n == 0 {
			n = 2048 // step's default RSA size
		}
		return keySpec{"RSA", n}, ""
	case "OKP":
		if crv == "Ed25519" || crv == "" {
			return keySpec{Algo: "Ed25519"}, ""
		}
		return keySpec{}, "OKP curve " + crv + " is not a signing curve the policy names"
	case "AKP", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		if k, ok := specFromName(kty); ok {
			return k, ""
		}
	}
	return keySpec{}, "kty " + kty + " is not recognised"
}

// stepProvisioners inventories the public keys of step-ca JWK provisioners.
// They are public material; a key object carrying private fields is skipped
// whole.
func stepProvisioners(rel string, data []byte, root *jv) []*site {
	var sites []*site
	provs := root.get("authority").get("provisioners")
	if provs == nil || provs.kind != 'a' {
		return nil
	}
	for _, p := range provs.vals {
		key := p.get("key")
		if key == nil || key.kind != 'o' || key.get("kty") == nil || key.get("d") != nil {
			continue
		}
		s := &site{tool: toolStepCA, kind: authreport.KindLeaf}
		size := ""
		if n := key.get("n"); n != nil {
			if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n.str, "=")); err == nil {
				size = strconv.Itoa(len(raw) * 8)
			}
		}
		s.key, s.unknown = jwkSpec(key.get("kty").str, key.get("crv").text(), size)
		name := p.get("name").text()
		s.ep.Attrs = map[string]string{
			authreport.AttrReportOnly: "This is the public half of a step-ca provisioner key. The file holds key material, not a setting: the provisioner has to be replaced with `step ca provisioner add` using the new key type, then the old one removed. Reported only.",
			"provisioner":             name, "alg": key.get("alg").text(),
		}
		s.finish(rel, repo.LineOf(data, key.get("kty").start), "provisioner/"+key.get("kid").text()+"/"+name, "provisioner "+name)
		sites = append(sites, s)
	}
	return sites
}
