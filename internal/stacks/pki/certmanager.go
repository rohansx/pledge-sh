package pki

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/resolve"
)

// slot is where one setting's value is written: in the file itself, or in
// the Helm values file a template reads it from.
type slot struct {
	file       string
	start, end int
	line       int
	value      string
	via        string // how a template was followed; empty for a literal
	set        bool   // the setting is present
	why        string // set but unreadable: the reason
}

func (s slot) readable() bool { return s.set && s.why == "" }

func (s slot) replace(text string) edit { return edit{s.file, s.start, s.end, text} }

var (
	valuesRefRE = regexp.MustCompile(`^\.Values\.([A-Za-z0-9_.]+)$`)
	literalRE   = regexp.MustCompile(`^"([^"]*)"$|^([0-9]+)$`)
)

// resolveHelm follows a template action to the values file. It understands
// `.Values.a.b` and `default <fallback> .Values.a.b`, optionally piped
// through quote, int or toString. Anything else is left unresolved.
func resolveHelm(r *repo.Repo, file, action string) slot {
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(action), "{{"), "}}"))
	body = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(body, "-"), "-"))
	parts := strings.Split(body, "|")
	for _, p := range parts[1:] {
		switch strings.TrimSpace(p) {
		case "quote", "squote", "int", "toString":
		default:
			return slot{set: true, why: "the template expression " + action + " is not one Pledge can trace"}
		}
	}
	lookup := func(ref string) (slot, bool) {
		m := valuesRefRE.FindStringSubmatch(ref)
		if m == nil {
			return slot{}, false
		}
		res, ok := resolve.Deterministic(r, file, "{{ .Values."+m[1]+" }}")
		if !ok {
			return slot{}, false
		}
		return slot{file: res.File, start: res.Start, end: res.End, line: res.Line, value: res.Value, via: res.Via, set: true}, true
	}
	words := strings.Fields(parts[0])
	switch {
	case len(words) == 1:
		if s, ok := lookup(words[0]); ok {
			return s
		}
	case len(words) == 3 && words[0] == "default":
		// default <fallback> <value>: the value wins unless it is empty.
		// An edit goes to the value, which overrides the fallback.
		s, ok := lookup(words[2])
		if !ok {
			break
		}
		if s.value == "" {
			if fb, ok := lookup(words[1]); ok {
				s.value = fb.value
				s.via += ", empty, so the fallback " + fb.via + " applies"
			} else if m := literalRE.FindStringSubmatch(words[1]); m != nil {
				s.value = m[1] + m[2]
			} else {
				break
			}
		}
		return s
	}
	return slot{set: true, why: "the template expression " + action + " could not be traced to a values file"}
}

type cmIssuer struct {
	kind, name, ns string
	typ            string // acme | ca | selfSigned | other
	caSecret       string
	acmeServer     string
	file           string
	line           int
}

type cmCert struct {
	file         string
	yf           *yamlFile
	spec         *yaml.Node
	line         int
	name, ns     string
	secret       string
	isCA         bool
	issuer, kind string // issuerRef
	pkKey, pk    *yaml.Node
	algo, size   slot
	rot          slot
}

func (c *cmCert) label() string {
	if c.ns != "" {
		return c.ns + "/" + c.name
	}
	return c.name
}

func cmSlot(r *repo.Repo, file string, yf *yamlFile, n *yaml.Node) slot {
	if n == nil {
		return slot{}
	}
	if a, ok := yf.action(n); ok {
		return resolveHelm(r, file, a)
	}
	if yf.templated(n) || n.Kind != yaml.ScalarNode {
		return slot{set: true, why: "the value is built from a template"}
	}
	start, end, ok := yf.span(n)
	if !ok {
		return slot{set: true, why: "the value could not be located exactly"}
	}
	return slot{file: file, start: start, end: end, line: n.Line, value: n.Value, set: true}
}

func cmKey(c *cmCert) (keySpec, string) {
	for _, s := range []slot{c.algo, c.size} {
		if s.set && s.why != "" {
			return keySpec{}, s.why
		}
	}
	algo := "RSA"
	if c.algo.set {
		algo = c.algo.value
	}
	size := 0
	if c.size.set && c.size.value != "" {
		n, err := strconv.Atoi(c.size.value)
		if err != nil {
			return keySpec{}, "size " + c.size.value + " is not a number"
		}
		size = n
	}
	// Defaults are cert-manager's: RSA 2048, ECDSA 256, ML-DSA-44.
	switch strings.ToUpper(algo) {
	case "RSA":
		if size == 0 {
			size = 2048
		}
		return keySpec{"RSA", size}, ""
	case "ECDSA":
		if size == 0 {
			size = 256
		}
		return keySpec{"ECDSA", size}, ""
	case "ED25519":
		return keySpec{Algo: "Ed25519"}, ""
	case "MLDSA":
		if size == 0 {
			size = 44
		}
		return keySpec{"ML-DSA", size}, ""
	}
	return keySpec{}, "privateKey.algorithm " + algo + " is not one cert-manager documents"
}

var publicIssuerNameRE = regexp.MustCompile(`(?i)letsencrypt|lets-encrypt|zerossl|buypass|(^|[-_.])acme([-_.]|$)`)

func detectCertManager(r *repo.Repo) []*site {
	var certs []*cmCert
	var issuers []*cmIssuer
	for _, rel := range r.Files() {
		switch path.Ext(rel) {
		case ".yaml", ".yml", ".tpl", ".tmpl":
		default:
			continue
		}
		data, err := r.Read(rel)
		if err != nil || !strings.Contains(string(data), "cert-manager.io/") {
			continue
		}
		yf, ok := parseYAML(data)
		if !ok {
			continue
		}
		for _, doc := range yf.docs {
			if !strings.HasPrefix(ystr(ymap(doc, "apiVersion")), "cert-manager.io/") {
				continue
			}
			meta, spec := ymap(doc, "metadata"), ymap(doc, "spec")
			name, ns := ystr(ymap(meta, "name")), ystr(ymap(meta, "namespace"))
			for _, n := range []*yaml.Node{ymap(meta, "name"), ymap(meta, "namespace")} {
				if a, ok := yf.actions[yf.offset0(n)]; ok {
					if n == ymap(meta, "name") {
						name = a
					} else {
						ns = a
					}
				}
			}
			switch kind := ystr(ymap(doc, "kind")); kind {
			case "Issuer", "ClusterIssuer":
				is := &cmIssuer{kind: kind, name: name, ns: ns, typ: "other", file: rel, line: doc.Line}
				switch {
				case ymap(spec, "acme") != nil:
					is.typ, is.acmeServer = "acme", ystr(ymap(ymap(spec, "acme"), "server"))
				case ymap(spec, "ca") != nil:
					is.typ, is.caSecret = "ca", ystr(ymap(ymap(spec, "ca"), "secretName"))
				case ymap(spec, "selfSigned") != nil:
					is.typ = "selfSigned"
				}
				issuers = append(issuers, is)
			case "Certificate":
				if spec == nil || spec.Kind != yaml.MappingNode {
					continue
				}
				c := &cmCert{file: rel, yf: yf, spec: spec, line: doc.Line, name: name, ns: ns,
					secret: ystr(ymap(spec, "secretName")), isCA: ystr(ymap(spec, "isCA")) == "true",
					issuer: ystr(ymap(ymap(spec, "issuerRef"), "name")), kind: ystr(ymap(ymap(spec, "issuerRef"), "kind"))}
				if c.kind == "" || yf.templated(ymap(ymap(spec, "issuerRef"), "kind")) {
					c.kind = "Issuer"
				}
				c.pkKey, c.pk = ykey(spec, "privateKey"), ymap(spec, "privateKey")
				c.algo = cmSlot(r, rel, yf, ymap(c.pk, "algorithm"))
				c.size = cmSlot(r, rel, yf, ymap(c.pk, "size"))
				c.rot = cmSlot(r, rel, yf, ymap(c.pk, "rotationPolicy"))
				certs = append(certs, c)
			}
		}
	}

	sameNS := func(a, b string) bool { return a == "" || b == "" || a == b }
	issuerOf := func(c *cmCert) *cmIssuer {
		for _, is := range issuers {
			if is.name == c.issuer && (is.kind == c.kind || c.kind == "") && (is.kind == "ClusterIssuer" || sameNS(is.ns, c.ns)) && path.Dir(is.file) == path.Dir(c.file) {
				return is
			}
		}
		for _, is := range issuers {
			if is.name == c.issuer && is.kind == c.kind && (is.kind == "ClusterIssuer" || sameNS(is.ns, c.ns)) {
				return is
			}
		}
		return nil
	}
	// The CA Certificate whose secret an issuer signs with.
	caBehind := func(is *cmIssuer) *cmCert {
		if is == nil || is.typ != "ca" || is.caSecret == "" {
			return nil
		}
		var hit *cmCert
		for _, c := range certs {
			if c.secret == is.caSecret && (is.kind == "ClusterIssuer" || sameNS(c.ns, is.ns)) {
				if hit == nil || path.Dir(c.file) == path.Dir(is.file) {
					hit = c
				}
			}
		}
		return hit
	}
	// Everything issued under a CA Certificate, through any depth of issuers.
	var under func(ca *cmCert, seen map[*cmCert]bool) []*cmCert
	under = func(ca *cmCert, seen map[*cmCert]bool) []*cmCert {
		var out []*cmCert
		for _, c := range certs {
			if c == ca || seen[c] {
				continue
			}
			if caBehind(issuerOf(c)) == ca {
				seen[c] = true
				out = append(out, c)
				if c.isCA {
					out = append(out, under(c, seen)...)
				}
			}
		}
		return out
	}

	var sites []*site
	for _, is := range issuers {
		if is.typ != "acme" {
			continue
		}
		s := &site{tool: toolCertManager, kind: authreport.KindLeaf, unknown: "an issuer has no key setting of its own; each Certificate states its key"}
		s.ep.Attrs = map[string]string{authreport.AttrPublic: "ACME issuer, server " + is.acmeServer, "issuer_type": "acme"}
		s.finish(is.file, is.line, is.kind+"/"+is.ns+"/"+is.name, is.kind+"/"+is.name)
		sites = append(sites, s)
	}
	for _, c := range certs {
		c := c
		s := &site{tool: toolCertManager, kind: authreport.KindLeaf}
		if c.isCA {
			s.kind = authreport.KindCA
		}
		s.key, s.unknown = cmKey(c)
		s.ep.Attrs = map[string]string{"issuer": c.kind + "/" + c.issuer}
		if !c.algo.set {
			s.ep.Attrs["key_default"] = "privateKey.algorithm is unset; cert-manager defaults to RSA 2048"
		}
		is := issuerOf(c)
		switch {
		case is != nil && is.typ == "acme":
			s.ep.Attrs[authreport.AttrPublic] = fmt.Sprintf("issued by ACME %s %s (%s:%d)", is.kind, is.name, is.file, is.line)
		case is == nil && publicIssuerNameRE.MatchString(c.issuer):
			s.ep.Attrs[authreport.AttrPublic] = fmt.Sprintf("issuer %s is not defined in this repository and its name says ACME", c.issuer)
		case is != nil && is.typ == "selfSigned":
			s.caKey = s.key
		default:
			if ca := caBehind(is); ca != nil {
				s.caKey, _ = cmKey(ca)
				s.ep.Attrs["ca"] = ca.label()
			}
		}
		var affected []string
		if c.isCA {
			for _, u := range under(c, map[*cmCert]bool{}) {
				affected = append(affected, fmt.Sprintf("Certificate %s (%s:%d) is issued under this CA and is re-issued when the CA key changes.", u.label(), u.file, u.line))
			}
			sort.Strings(affected)
			if len(affected) > 0 {
				s.ep.Attrs["issues"] = strconv.Itoa(len(affected))
			}
		}
		for _, sl := range []slot{c.algo, c.size} {
			if sl.readable() && sl.via != "" {
				s.source("value", sl.file, sl.line, sl.value, sl.via)
			}
		}
		s.finish(c.file, c.line, "Certificate/"+c.ns+"/"+c.name, c.label())
		if s.ep.Attrs[authreport.AttrPublic] == "" {
			s.plan = func(goal keySpec) (*plan, error) { return cmPlan(c, goal, affected) }
		}
		sites = append(sites, s)
	}
	return sites
}

// offset0 is offset for a possibly nil node.
func (f *yamlFile) offset0(n *yaml.Node) int {
	if n == nil {
		return -1
	}
	return f.offset(n)
}

func cmWant(goal keySpec) (algo, size string, err error) {
	switch goal.Algo {
	case "ECDSA":
		if goal.Bits != 256 && goal.Bits != 384 && goal.Bits != 521 {
			return "", "", fmt.Errorf("pki: cert-manager has no ECDSA size %d", goal.Bits)
		}
		return "ECDSA", strconv.Itoa(goal.Bits), nil
	case "RSA":
		return "RSA", strconv.Itoa(goal.Bits), nil
	}
	return "", "", fmt.Errorf("pki: no cert-manager setting for %s", goal.Name())
}

func cmPlan(c *cmCert, goal keySpec, affected []string) (*plan, error) {
	algo, size, err := cmWant(goal)
	if err != nil {
		return nil, err
	}
	for _, s := range []slot{c.algo, c.size} {
		if s.set && s.why != "" {
			return nil, fmt.Errorf("pki: %s", s.why)
		}
	}
	data := c.yf.data
	p := &plan{affected: affected}
	const rotNote = "Adds `rotationPolicy: Always`. Changing the key type needs a new private key, and with the older default (`Never`, before cert-manager 1.18) cert-manager keeps the existing key and the Certificate fails to re-issue."
	was, _ := cmKey(c)

	if c.pk == nil {
		at := ykey(c.spec, "issuerRef")
		if at == nil {
			return nil, fmt.Errorf("pki: %s has no issuerRef to place privateKey before", c.label())
		}
		ls, _ := lineBounds(data, c.yf.offset(at))
		in := indentOf(data, ls)
		block := fmt.Sprintf("%sprivateKey:\n%s  rotationPolicy: Always\n%s  algorithm: %s\n%s  size: %s\n", in, in, in, algo, in, size)
		p.edits = append(p.edits, edit{c.file, ls, ls, block})
		p.steps = append(p.steps, fmt.Sprintf("Added `privateKey: {rotationPolicy: Always, algorithm: %s, size: %s}` to Certificate `%s` in `%s` (it was unset, which means %s).", algo, size, c.label(), c.file, was.Name()))
		p.notes = append(p.notes, rotNote)
		return cmBlast(c, p), nil
	}
	if c.pk.Kind != yaml.MappingNode || c.pk.Style&yaml.FlowStyle != 0 || len(c.pk.Content) == 0 {
		return nil, fmt.Errorf("pki: privateKey of %s is not a block mapping Pledge can edit", c.label())
	}
	_, afterKey := lineBounds(data, c.yf.offset(c.pkKey))
	childLS, _ := lineBounds(data, c.yf.offset(c.pk.Content[0]))
	in := indentOf(data, childLS)
	insert := ""

	switch {
	case !c.rot.set:
		insert += in + "rotationPolicy: Always\n"
		p.notes = append(p.notes, rotNote)
	case c.rot.readable() && c.rot.value != "Always":
		p.edits = append(p.edits, c.rot.replace("Always"))
		p.notes = append(p.notes, strings.Replace(rotNote, "Adds", "Sets", 1))
		p.steps = append(p.steps, fmt.Sprintf("Set `rotationPolicy` to `Always` in `%s` line %d (was `%s`).", c.rot.file, c.rot.line, c.rot.value))
	case !c.rot.readable():
		p.notes = append(p.notes, "rotationPolicy comes from a template and was left as it is; it must be Always for the new key type to take effect.")
	}
	set := func(name string, s slot, want string) {
		switch {
		case !s.set:
			insert += in + name + ": " + want + "\n"
			p.steps = append(p.steps, fmt.Sprintf("Added `%s: %s` to `privateKey` of Certificate `%s` in `%s`.", name, want, c.label(), c.file))
		case s.value != want:
			p.edits = append(p.edits, s.replace(want))
			step := fmt.Sprintf("Set `%s` to `%s` in `%s` line %d (was `%s`).", name, want, s.file, s.line, s.value)
			if s.via != "" {
				step += fmt.Sprintf(" Certificate `%s` in `%s` reads it through %s.", c.label(), c.file, s.via)
			}
			p.steps = append(p.steps, step)
		}
	}
	set("algorithm", c.algo, algo)
	set("size", c.size, size)
	if insert != "" {
		p.edits = append(p.edits, edit{c.file, afterKey, afterKey, insert})
	}
	if len(p.edits) == 0 {
		return nil, nil
	}
	return cmBlast(c, p), nil
}

func cmBlast(c *cmCert, p *plan) *plan {
	if !c.isCA {
		return p
	}
	note := fmt.Sprintf("Blast radius: `%s` is a CA. A new CA key means a new CA certificate; every certificate issued under it is re-issued and every trust bundle that holds the old CA certificate must receive the new one first.", c.label())
	if len(p.affected) == 0 {
		note += " No Certificate in this repository names an issuer backed by this CA; anything issued under it is configured elsewhere."
	} else {
		note += fmt.Sprintf(" %d Certificate(s) in this repository are issued under it.", len(p.affected))
	}
	p.notes = append(p.notes, note)
	return p
}
