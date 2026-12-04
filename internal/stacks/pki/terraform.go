package pki

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/repo"
)

type tfFile struct {
	rel    string
	data   []byte
	blocks []*hclBlock
}

type tfModule struct {
	dir   string
	files []*tfFile
}

type tfRes struct {
	f *tfFile
	b *hclBlock
}

func (m *tfModule) resources(typ string) []tfRes {
	var out []tfRes
	for _, f := range m.files {
		for _, b := range f.blocks {
			if b.typ == "resource" && len(b.labels) == 2 && b.labels[0] == typ {
				out = append(out, tfRes{f, b})
			}
		}
	}
	return out
}

var varRefRE = regexp.MustCompile(`^var\.([A-Za-z0-9_-]+)$`)

// slot resolves an attribute to where its value is written: the attribute
// itself, or the default of the variable it reads.
func (m *tfModule) slot(f *tfFile, a *hclAttr) slot {
	if a == nil {
		return slot{}
	}
	if a.literal {
		return slot{file: f.rel, start: a.vstart, end: a.vend, line: repo.LineOf(f.data, a.start), value: a.value, set: true}
	}
	if v := varRefRE.FindStringSubmatch(a.raw); v != nil {
		for _, vf := range m.files {
			for _, b := range vf.blocks {
				if b.typ != "variable" || len(b.labels) != 1 || b.labels[0] != v[1] {
					continue
				}
				d := b.attr("default")
				if d == nil {
					return slot{set: true, why: "variable " + v[1] + " has no default; its value is passed in from outside this module"}
				}
				if !d.literal {
					return slot{set: true, why: "the default of variable " + v[1] + " is not a plain value"}
				}
				return slot{file: vf.rel, start: d.vstart, end: d.vend, line: repo.LineOf(vf.data, d.start), value: d.value,
					via: "the default of variable " + v[1], set: true}
			}
		}
		return slot{set: true, why: "variable " + v[1] + " is not declared in this module"}
	}
	return slot{set: true, why: "the value is the expression " + a.raw}
}

// insertAttr adds an attribute as the first line of a block's body.
func insertAttr(f *tfFile, b *hclBlock, name, value string) (edit, error) {
	if b.singleLine {
		return edit{}, fmt.Errorf("pki: cannot add %s to a one-line block in %s", name, f.rel)
	}
	_, next := lineBounds(f.data, b.bodyStart)
	in := "  "
	if len(b.attrs) > 0 {
		ls, _ := lineBounds(f.data, b.attrs[0].start)
		in = indentOf(f.data, ls)
	} else {
		ls, _ := lineBounds(f.data, b.start)
		in = indentOf(f.data, ls) + "  "
	}
	return edit{f.rel, next, next, fmt.Sprintf("%s%s = %s\n", in, name, value)}, nil
}

func loadTerraform(r *repo.Repo) []*tfModule {
	by := map[string]*tfModule{}
	for _, rel := range r.Files() {
		if path.Ext(rel) != ".tf" {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		blocks, ok := parseHCL(data)
		if !ok {
			continue
		}
		dir := path.Dir(rel)
		if by[dir] == nil {
			by[dir] = &tfModule{dir: dir}
		}
		by[dir].files = append(by[dir].files, &tfFile{rel, data, blocks})
	}
	var dirs []string
	for d := range by {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)
	var out []*tfModule
	for _, d := range dirs {
		out = append(out, by[d])
	}
	return out
}

func detectTerraform(r *repo.Repo) []*site {
	var sites []*site
	for _, m := range loadTerraform(r) {
		sites = append(sites, tfTLSKeys(m)...)
		sites = append(sites, tfVault(m)...)
		sites = append(sites, tfACMPCA(m)...)
	}
	return sites
}

// refs reports whether any attribute of the block (nested blocks included)
// mentions the text.
func refs(b *hclBlock, text string) bool {
	for _, a := range b.attrs {
		if strings.Contains(a.raw, text) {
			return true
		}
	}
	for _, c := range b.blocks {
		if refs(c, text) {
			return true
		}
	}
	return false
}

// tfTLSKeys finds tls_private_key resources that feed certificates. A key
// used only for something else (an SSH key pair, say) is not a certificate
// key and is left to other layers.
func tfTLSKeys(m *tfModule) []*site {
	var sites []*site
	keys := m.resources("tls_private_key")
	slotUsers := map[string][]string{} // variable slot -> resources reading it
	type parsed struct {
		res              tfRes
		algo, curve, rsa slot
	}
	var all []parsed
	for _, k := range keys {
		p := parsed{res: k, algo: m.slot(k.f, k.b.attr("algorithm")), curve: m.slot(k.f, k.b.attr("ecdsa_curve")), rsa: m.slot(k.f, k.b.attr("rsa_bits"))}
		for _, s := range []slot{p.algo, p.curve, p.rsa} {
			if s.readable() && s.via != "" {
				id := fmt.Sprintf("%s:%d", s.file, s.start)
				slotUsers[id] = append(slotUsers[id], "tls_private_key."+k.b.labels[1])
			}
		}
		all = append(all, p)
	}
	for _, p := range all {
		p := p
		name := p.res.b.labels[1]
		ref := "tls_private_key." + name + "."
		kind := ""
		var signed []string
		for _, c := range m.resources("tls_self_signed_cert") {
			if refs(c.b, ref) {
				kind = authreport.KindLeaf
				if a := c.b.attr("is_ca_certificate"); a != nil && a.raw == "true" {
					kind = authreport.KindCA
				}
			}
		}
		for _, c := range m.resources("tls_cert_request") {
			if refs(c.b, ref) && kind == "" {
				kind = authreport.KindLeaf
			}
		}
		for _, c := range m.resources("tls_locally_signed_cert") {
			if a := c.b.attr("ca_private_key_pem"); a != nil && strings.Contains(a.raw, ref) {
				kind = authreport.KindCA
				signed = append(signed, fmt.Sprintf("`tls_locally_signed_cert.%s` (%s:%d) is signed with this CA key and is re-issued when it changes.", c.b.labels[1], c.f.rel, repo.LineOf(c.f.data, c.b.start)))
			}
		}
		if kind == "" {
			continue
		}
		s := &site{tool: toolTerraform, kind: kind}
		for _, sl := range []slot{p.algo, p.curve, p.rsa} {
			if sl.set && sl.why != "" && s.unknown == "" {
				s.unknown = sl.why
			}
			if sl.readable() && sl.via != "" {
				s.source("value", sl.file, sl.line, sl.value, sl.via)
			}
		}
		if s.unknown == "" {
			switch strings.ToUpper(p.algo.value) {
			case "RSA":
				bits := 2048 // the provider's default
				if p.rsa.set {
					bits, _ = strconv.Atoi(p.rsa.value)
				}
				s.key = keySpec{"RSA", bits}
			case "ECDSA":
				curve := "P224" // the provider's default
				if p.curve.set {
					curve = p.curve.value
				}
				bits, _ := strconv.Atoi(strings.TrimPrefix(curve, "P"))
				s.key = keySpec{"ECDSA", bits}
			case "ED25519":
				s.key = keySpec{Algo: "Ed25519"}
			default:
				s.unknown = "algorithm " + p.algo.value + " is not one the tls provider documents"
			}
		}
		s.finish(p.res.f.rel, repo.LineOf(p.res.f.data, p.res.b.start), "tls_private_key."+name, "tls_private_key."+name)
		s.plan = func(goal keySpec) (*plan, error) {
			if !p.algo.readable() {
				return nil, fmt.Errorf("pki: %s", p.algo.why)
			}
			pl := &plan{affected: signed}
			set := func(attr string, sl slot, want string, quoted bool) error {
				switch {
				case sl.set && !sl.readable():
					return fmt.Errorf("pki: %s", sl.why)
				case !sl.set:
					v := want
					if quoted {
						v = `"` + want + `"`
					}
					e, err := insertAttr(p.res.f, p.res.b, attr, v)
					if err != nil {
						return err
					}
					pl.edits = append(pl.edits, e)
					pl.steps = append(pl.steps, fmt.Sprintf("Added `%s = %s` to `tls_private_key.%s` in `%s`.", attr, v, name, p.res.f.rel))
				case sl.value != want:
					pl.edits = append(pl.edits, sl.replace(want))
					step := fmt.Sprintf("Set `%s` to `%s` in `%s` line %d (was `%s`).", attr, want, sl.file, sl.line, sl.value)
					if sl.via != "" {
						step += fmt.Sprintf(" `tls_private_key.%s` reads it through %s.", name, sl.via)
						if users := slotUsers[fmt.Sprintf("%s:%d", sl.file, sl.start)]; len(users) > 1 {
							pl.notes = append(pl.notes, fmt.Sprintf("%s in `%s` is shared: %s all read it and all change together.", strings.TrimPrefix(sl.via, "the default of "), sl.file, strings.Join(users, ", ")))
						}
					}
					pl.steps = append(pl.steps, step)
				}
				return nil
			}
			// drop removes a setting the new algorithm ignores. Only a value
			// written in the resource itself is removed: one read from a
			// variable may be read by other resources too.
			drop := func(attr string, sl slot) {
				if !sl.set || sl.via != "" || sl.file != p.res.f.rel {
					return
				}
				ls, next := lineBounds(p.res.f.data, sl.start)
				pl.edits = append(pl.edits, edit{sl.file, ls, next, ""})
				pl.steps = append(pl.steps, fmt.Sprintf("Removed `%s`, which the new algorithm ignores, from `tls_private_key.%s` in `%s` line %d.", attr, name, sl.file, sl.line))
			}
			var err error
			switch goal.Algo {
			case "ECDSA":
				if err = set("algorithm", p.algo, "ECDSA", true); err == nil {
					err = set("ecdsa_curve", p.curve, fmt.Sprintf("P%d", goal.Bits), true)
				}
				if err == nil && p.algo.value != "ECDSA" {
					drop("rsa_bits", p.rsa)
				}
			case "RSA":
				if err = set("algorithm", p.algo, "RSA", true); err == nil {
					err = set("rsa_bits", p.rsa, strconv.Itoa(goal.Bits), false)
				}
				if err == nil && p.algo.value != "RSA" {
					drop("ecdsa_curve", p.curve)
				}
			default:
				err = fmt.Errorf("pki: no tls provider setting for %s", goal.Name())
			}
			if err != nil {
				return nil, err
			}
			if len(pl.edits) == 0 {
				return nil, nil
			}
			pl.notes = append(pl.notes, "Terraform replaces a tls_private_key when its algorithm changes: the next apply creates a new key and re-creates every certificate made from it.")
			if kind == authreport.KindCA {
				pl.notes = append(pl.notes, fmt.Sprintf("Blast radius: `tls_private_key.%s` is a CA key. Every certificate signed with it is re-issued and every trust store holding the old CA certificate must receive the new one. %d certificate resource(s) in this module are signed with it.", name, len(signed)))
			}
			return pl, nil
		}
		sites = append(sites, s)
	}
	return sites
}

var vaultKinds = map[string]string{
	"vault_pki_secret_backend_root_cert":                 authreport.KindCA,
	"vault_pki_secret_backend_intermediate_cert_request": authreport.KindCA,
	"vault_pki_secret_backend_role":                      authreport.KindLeaf,
}

func tfVault(m *tfModule) []*site {
	var sites []*site
	var types []string
	for t := range vaultKinds {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, typ := range types {
		for _, res := range m.resources(typ) {
			res, typ := res, typ
			kt, kb := m.slot(res.f, res.b.attr("key_type")), m.slot(res.f, res.b.attr("key_bits"))
			s := &site{tool: toolVault, kind: vaultKinds[typ]}
			for _, sl := range []slot{kt, kb} {
				if sl.set && sl.why != "" && s.unknown == "" {
					s.unknown = sl.why
				}
			}
			if s.unknown == "" {
				// Vault's defaults: key_type rsa; key_bits 2048 for rsa, 256 for ec.
				t := "rsa"
				if kt.set {
					t = strings.ToLower(kt.value)
				}
				bits := 0
				if kb.set {
					bits, _ = strconv.Atoi(kb.value)
				}
				switch t {
				case "rsa":
					if bits == 0 {
						bits = 2048
					}
					s.key = keySpec{"RSA", bits}
				case "ec":
					if bits == 0 {
						bits = 256
					}
					s.key = keySpec{"ECDSA", bits}
				case "ed25519":
					s.key = keySpec{Algo: "Ed25519"}
				default:
					s.unknown = "key_type " + t + " does not fix a key type (any, or unrecognised)"
				}
			}
			s.ep.Attrs = map[string]string{}
			if !kt.set {
				s.ep.Attrs["key_default"] = "key_type is unset; Vault defaults to rsa 2048"
			}
			label := typ + "." + res.b.labels[1]
			var affected []string
			if s.kind == authreport.KindCA {
				backend := ""
				if a := res.b.attr("backend"); a != nil {
					backend = a.raw
				}
				for _, role := range m.resources("vault_pki_secret_backend_role") {
					if a := role.b.attr("backend"); a != nil && a.raw == backend && backend != "" {
						affected = append(affected, fmt.Sprintf("Role `%s` (%s:%d) issues from the same mount; certificates it issued chain to the old CA until re-issued.", role.b.labels[1], role.f.rel, repo.LineOf(role.f.data, role.b.start)))
					}
				}
			}
			s.finish(res.f.rel, repo.LineOf(res.f.data, res.b.start), label, label)
			s.plan = func(goal keySpec) (*plan, error) {
				var wt string
				switch goal.Algo {
				case "ECDSA":
					wt = "ec"
				case "RSA":
					wt = "rsa"
				default:
					return nil, fmt.Errorf("pki: no Vault PKI setting for %s", goal.Name())
				}
				pl := &plan{affected: affected}
				set := func(attr string, sl slot, want string, quoted bool) error {
					switch {
					case sl.set && !sl.readable():
						return fmt.Errorf("pki: %s", sl.why)
					case !sl.set:
						v := want
						if quoted {
							v = `"` + want + `"`
						}
						e, err := insertAttr(res.f, res.b, attr, v)
						if err != nil {
							return err
						}
						pl.edits = append(pl.edits, e)
						pl.steps = append(pl.steps, fmt.Sprintf("Added `%s = %s` to `%s` in `%s`.", attr, v, label, res.f.rel))
					case sl.value != want:
						pl.edits = append(pl.edits, sl.replace(want))
						pl.steps = append(pl.steps, fmt.Sprintf("Set `%s` to `%s` in `%s` line %d (was `%s`).", attr, want, sl.file, sl.line, sl.value))
					}
					return nil
				}
				// key_bits first so that two inserted lines read key_type, key_bits.
				if err := set("key_bits", kb, strconv.Itoa(goal.Bits), false); err != nil {
					return nil, err
				}
				if err := set("key_type", kt, wt, true); err != nil {
					return nil, err
				}
				if len(pl.edits) == 0 {
					return nil, nil
				}
				if s.kind == authreport.KindCA {
					pl.notes = append(pl.notes, fmt.Sprintf("Blast radius: `%s` generates a CA key inside Vault. Changing its key type makes Terraform replace the CA: a new CA certificate, and everything issued under the old one must be re-issued and re-trusted. %d role(s) in this module issue from the same mount.", label, len(affected)))
				} else {
					pl.notes = append(pl.notes, "A role's key type applies to certificates issued from now on; certificates already issued keep their keys until they are renewed.")
				}
				return pl, nil
			}
			sites = append(sites, s)
		}
	}
	return sites
}

// acmKeys maps AWS Private CA key algorithm names to key types.
var acmKeys = map[string]keySpec{
	"RSA_2048": {"RSA", 2048}, "RSA_3072": {"RSA", 3072}, "RSA_4096": {"RSA", 4096},
	"EC_prime256v1": {"ECDSA", 256}, "EC_secp384r1": {"ECDSA", 384}, "EC_secp521r1": {"ECDSA", 521},
	"ML_DSA_44": {"ML-DSA", 44}, "ML_DSA_65": {"ML-DSA", 65}, "ML_DSA_87": {"ML-DSA", 87},
}

// acmWant returns the AWS names for a goal: key algorithm and a signing
// algorithm of the same family.
func acmWant(goal keySpec, signingNow string) (key, signing string, err error) {
	switch {
	case goal.Algo == "ECDSA" && goal.Bits == 384:
		return "EC_secp384r1", "SHA384WITHECDSA", nil
	case goal.Algo == "RSA" && (goal.Bits == 3072 || goal.Bits == 4096):
		signing = "SHA384WITHRSA"
		if strings.Contains(signingNow, "WITHRSA") {
			signing = signingNow
		}
		return fmt.Sprintf("RSA_%d", goal.Bits), signing, nil
	}
	return "", "", fmt.Errorf("pki: no AWS Private CA key algorithm for %s", goal.Name())
}

const acmNote = "Blast radius: AWS Private CA cannot change the key of an existing CA. This change makes the next apply create a new CA with a new certificate; everything issued by the old CA must be issued again from the new one, and every trust store must hold the new CA certificate before the old CA is disabled."

func tfACMPCA(m *tfModule) []*site {
	var sites []*site
	for _, res := range m.resources("aws_acmpca_certificate_authority") {
		res := res
		cfg := res.b.child("certificate_authority_configuration")
		if cfg == nil {
			continue
		}
		ka, sa := m.slot(res.f, cfg.attr("key_algorithm")), m.slot(res.f, cfg.attr("signing_algorithm"))
		if !ka.set {
			continue
		}
		s := &site{tool: toolACMPCA, kind: authreport.KindCA}
		if !ka.readable() {
			s.unknown = ka.why
		} else if k, ok := acmKeys[ka.value]; ok {
			s.key = k
		} else {
			s.unknown = "key_algorithm " + ka.value + " is not recognised"
		}
		label := "aws_acmpca_certificate_authority." + res.b.labels[1]
		s.finish(res.f.rel, repo.LineOf(res.f.data, res.b.start), label, label)
		s.plan = func(goal keySpec) (*plan, error) {
			if !ka.readable() || !sa.readable() {
				return nil, fmt.Errorf("pki: key_algorithm and signing_algorithm of %s must both be plain values", label)
			}
			wk, ws, err := acmWant(goal, sa.value)
			if err != nil {
				return nil, err
			}
			pl := &plan{notes: []string{acmNote}}
			if ka.value != wk {
				pl.edits = append(pl.edits, ka.replace(wk))
				pl.steps = append(pl.steps, fmt.Sprintf("Set `key_algorithm` to `%s` in `%s` line %d (was `%s`).", wk, ka.file, ka.line, ka.value))
			}
			if sa.value != ws {
				pl.edits = append(pl.edits, sa.replace(ws))
				pl.steps = append(pl.steps, fmt.Sprintf("Set `signing_algorithm` to `%s` in `%s` line %d (was `%s`); it must match the key family.", ws, sa.file, sa.line, sa.value))
			}
			if len(pl.edits) == 0 {
				return nil, nil
			}
			return pl, nil
		}
		sites = append(sites, s)
	}
	return sites
}
