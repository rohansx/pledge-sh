package pki

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/repo"
)

// ---- openssl.cnf ----

var (
	cnfSectionRE = regexp.MustCompile(`^\s*\[\s*([A-Za-z0-9_.-]+)\s*\]`)
	cnfKeyRE     = regexp.MustCompile(`^(\s*)([A-Za-z0-9_.]+)(\s*=\s*)([^#\n]*?)\s*(#.*)?$`)
)

func detectOpenSSLConfig(r *repo.Repo) []*site {
	var sites []*site
	for _, rel := range r.Files() {
		base := strings.ToLower(path.Base(rel))
		if !(strings.HasSuffix(base, ".cnf") || strings.HasPrefix(base, "openssl") && strings.HasSuffix(base, ".conf")) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		section, isCA, md := "", false, ""
		var bits slot
		off := 0
		for i, line := range strings.SplitAfter(string(data), "\n") {
			body := strings.TrimRight(line, "\r\n")
			if m := cnfSectionRE.FindStringSubmatch(body); m != nil {
				section = strings.ToLower(m[1])
				if section == "ca" || section == "ca_default" {
					isCA = true
				}
			} else if m := cnfKeyRE.FindStringSubmatchIndex(body); m != nil && !strings.HasPrefix(strings.TrimSpace(body), "#") {
				key, val := body[m[4]:m[5]], body[m[8]:m[9]]
				switch {
				case section == "req" && key == "default_bits" && !bits.set:
					bits = slot{file: rel, start: off + m[8], end: off + m[9], line: i + 1, value: val, set: true}
				case section == "req" && key == "default_md":
					md = val
				case key == "basicConstraints" && strings.Contains(strings.ToUpper(strings.ReplaceAll(val, " ", "")), "CA:TRUE"):
					isCA = true
				}
			}
			off += len(line)
		}
		if !bits.set {
			continue
		}
		s := &site{tool: toolOpenSSLCnf, kind: authreport.KindLeaf}
		if isCA {
			s.kind = authreport.KindCA
		}
		if n, err := strconv.Atoi(bits.value); err == nil {
			s.key = keySpec{"RSA", n}
		} else {
			s.unknown = "default_bits is " + bits.value + ", not a number"
		}
		s.ep.Attrs = map[string]string{}
		if md != "" {
			s.ep.Attrs["digest"] = md
		}
		s.finish(rel, bits.line, "req.default_bits", path.Base(rel)+" [req]")
		s.plan = func(goal keySpec) (*plan, error) {
			if goal.Algo != "RSA" {
				return nil, fmt.Errorf("pki: default_bits can only state an RSA size, not %s", goal.Name())
			}
			if !bits.readable() || s.unknown != "" {
				return nil, fmt.Errorf("pki: default_bits in %s is not a plain number", rel)
			}
			want := strconv.Itoa(goal.Bits)
			if bits.value == want {
				return nil, nil
			}
			pl := &plan{edits: []edit{bits.replace(want)},
				steps: []string{fmt.Sprintf("Set `default_bits` to `%s` in `%s` line %d (was `%s`).", want, rel, bits.line, bits.value)},
				notes: []string{"default_bits applies to keys OpenSSL generates from now on with this file; a command that passes its own size (-newkey rsa:N) overrides it."}}
			if isCA {
				pl.notes = append(pl.notes, "Blast radius: this file configures a CA. A CA key generated with the new size means a new CA certificate; everything it signed must be signed again.")
			}
			return pl, nil
		}
		sites = append(sites, s)
	}
	return sites
}

// ---- openssl commands in Makefiles, shell scripts and Dockerfiles ----

type word struct {
	start, end int // range of the word as written, quotes included
	text       string
}

// shellCommands splits a script into commands and words. Comments are
// skipped; quotes are honoured; a backslash-newline continues the command.
func shellCommands(data []byte) [][]word {
	var cmds [][]word
	var cur []word
	flush := func() {
		if len(cur) > 0 {
			cmds = append(cmds, cur)
		}
		cur = nil
	}
	i, n := 0, len(data)
	for i < n {
		c := data[i]
		switch {
		case c == '\\' && i+1 < n && data[i+1] == '\n':
			i += 2
		case c == '\\' && i+2 < n && data[i+1] == '\r' && data[i+2] == '\n':
			i += 3
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '\n' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '`':
			flush()
			i++
		case c == '#':
			for i < n && data[i] != '\n' {
				i++
			}
		default:
			start := i
			var sb strings.Builder
			depth := 0
		wordLoop:
			for i < n {
				c := data[i]
				switch {
				case c == '\'':
					j := i + 1
					for j < n && data[j] != '\'' {
						j++
					}
					sb.Write(data[i+1 : min(j, n)])
					i = min(j+1, n)
				case c == '"':
					j := i + 1
					for j < n && data[j] != '"' {
						if data[j] == '\\' {
							j++
						}
						j++
					}
					j = min(j, n)
					sb.Write(data[i+1 : j])
					i = min(j+1, n)
				case c == '$' && i+1 < n && (data[i+1] == '(' || data[i+1] == '{'):
					depth++
					sb.Write(data[i : i+2])
					i += 2
				case depth > 0 && (c == ')' || c == '}'):
					depth--
					sb.WriteByte(c)
					i++
				case depth > 0 && c != '\n':
					sb.WriteByte(c)
					i++
				case c == '\\' && i+1 < n && data[i+1] != '\n':
					sb.WriteByte(data[i+1])
					i += 2
				case c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '`' || c == '\\':
					break wordLoop
				default:
					sb.WriteByte(c)
					i++
				}
			}
			cur = append(cur, word{start, i, sb.String()})
		}
	}
	flush()
	return cmds
}

var (
	curveBits   = map[string]int{"prime256v1": 256, "secp256r1": 256, "p-256": 256, "secp384r1": 384, "p-384": 384, "secp521r1": 521, "p-521": 521}
	shellVarRE  = regexp.MustCompile(`^\$[({]?([A-Za-z_][A-Za-z0-9_]*)[)}]?$`)
	scriptNames = regexp.MustCompile(`(?i)^(makefile|gnumakefile|dockerfile(\..+)?|.+\.dockerfile|.+\.(mk|sh|bash))$`)
)

// shellSlot is the value part of a word, or the single assignment that
// defines the variable the word names.
func shellSlot(rel string, data []byte, w word, prefix string) slot {
	raw := string(data[w.start:w.end])
	val := strings.TrimPrefix(w.text, prefix)
	if !strings.Contains(val, "$") {
		// The value must appear literally at the end of the word as written.
		q := 0
		if strings.HasSuffix(raw, `"`) || strings.HasSuffix(raw, `'`) {
			q = 1
		}
		if !strings.HasSuffix(raw[:len(raw)-q], val) {
			return slot{set: true, why: "the value is quoted in a way Pledge cannot edit exactly"}
		}
		end := w.end - q
		return slot{file: rel, start: end - len(val), end: end, line: repo.LineOf(data, w.start), value: val, set: true}
	}
	m := shellVarRE.FindStringSubmatch(val)
	if m == nil {
		return slot{set: true, why: "the value " + val + " is built from shell expansions"}
	}
	re := regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+|ARG[ \t]+|ENV[ \t]+)?` + regexp.QuoteMeta(m[1]) + `[ \t]*[:?]?=[ \t]*["']?([A-Za-z0-9._-]+)["']?[ \t]*$`)
	hits := re.FindAllSubmatchIndex(data, -1)
	if len(hits) != 1 {
		return slot{set: true, why: fmt.Sprintf("variable %s is assigned %d times in this file; Pledge edits only a single plain assignment", m[1], len(hits))}
	}
	h := hits[0]
	return slot{file: rel, start: h[2], end: h[3], line: repo.LineOf(data, h[2]), value: string(data[h[2]:h[3]]), via: "variable " + m[1], set: true}
}

type opensslCmd struct {
	sub      string
	words    []word
	algo     string // rsa | ec | ed25519 | ml-dsa
	algoWord *word  // the word naming the algorithm, when a family change must rewrite it
	algoPfx  string
	size     slot   // RSA bits, curve name, or ML-DSA name
	sizePfx  string // text before the value inside its word
	out      string
	x509     bool
	implicit bool // the size is OpenSSL's default, not written
}

func parseOpenSSL(rel string, data []byte, ws []word) *opensslCmd {
	c := &opensslCmd{sub: ws[0].text, words: ws}
	args := ws[1:]
	opt := func(name string) *word {
		for i := 0; i+1 < len(args); i++ {
			if args[i].text == name {
				return &args[i+1]
			}
		}
		return nil
	}
	for _, name := range []string{"-out", "-keyout"} {
		if w := opt(name); w != nil {
			c.out = w.text
		}
	}
	pkeyopt := func(prefix string) *word {
		for i := 0; i+1 < len(args); i++ {
			if args[i].text == "-pkeyopt" && strings.HasPrefix(strings.ToLower(args[i+1].text), prefix) {
				return &args[i+1]
			}
		}
		return nil
	}
	byAlgo := func(name string, w *word, pfx string) bool {
		l := strings.ToLower(name)
		c.algoWord, c.algoPfx = w, pfx
		switch {
		case l == "rsa":
			c.algo = "rsa"
			if o := pkeyopt("rsa_keygen_bits:"); o != nil {
				c.sizePfx = o.text[:len("rsa_keygen_bits:")]
				c.size = shellSlot(rel, data, *o, c.sizePfx)
			} else {
				c.implicit = true
			}
		case l == "ec":
			c.algo = "ec"
			if o := pkeyopt("ec_paramgen_curve:"); o != nil {
				c.sizePfx = o.text[:len("ec_paramgen_curve:")]
				c.size = shellSlot(rel, data, *o, c.sizePfx)
			} else {
				return false
			}
		case l == "ed25519":
			c.algo = "ed25519"
		case strings.HasPrefix(l, "ml-dsa-") || strings.HasPrefix(l, "mldsa"):
			c.algo = "ml-dsa"
			c.size = shellSlot(rel, data, *w, pfx)
		default:
			return false
		}
		return true
	}
	switch c.sub {
	case "req":
		w := opt("-newkey")
		if w == nil {
			return nil // signs with an existing key: no key type is chosen here
		}
		for _, a := range args {
			if a.text == "-x509" {
				c.x509 = true
			}
		}
		l := strings.ToLower(w.text)
		switch {
		case strings.HasPrefix(l, "rsa:"):
			c.algo, c.algoWord, c.sizePfx = "rsa", w, w.text[:4]
			c.size = shellSlot(rel, data, *w, c.sizePfx)
		case strings.HasPrefix(l, "ec:"):
			return nil // curve parameters come from a file
		default:
			if !byAlgo(w.text, w, "") {
				return nil
			}
		}
	case "genrsa":
		c.algo = "rsa"
		last := args[len(args)-1:]
		if len(args) > 0 && !strings.HasPrefix(last[0].text, "-") && (len(args) == 1 || !takesValue(args[len(args)-2].text)) {
			c.size = shellSlot(rel, data, last[0], "")
		} else {
			c.implicit = true
		}
	case "ecparam":
		genkey := false
		for _, a := range args {
			if a.text == "-genkey" {
				genkey = true
			}
		}
		w := opt("-name")
		if !genkey || w == nil {
			return nil
		}
		c.algo = "ec"
		c.size = shellSlot(rel, data, *w, "")
	case "genpkey":
		w := opt("-algorithm")
		if w == nil || !byAlgo(w.text, w, "") {
			return nil
		}
	default:
		return nil
	}
	return c
}

func takesValue(opt string) bool {
	switch opt {
	case "-out", "-passout", "-engine", "-rand", "-writerand", "-provider", "-provider-path", "-propquery", "-primes":
		return true
	}
	return false
}

func (c *opensslCmd) key() (keySpec, string) {
	if c.size.set && c.size.why != "" {
		return keySpec{}, c.size.why
	}
	switch c.algo {
	case "rsa":
		if c.implicit {
			return keySpec{"RSA", 2048}, "" // OpenSSL's default RSA size
		}
		n, err := strconv.Atoi(c.size.value)
		if err != nil {
			return keySpec{}, "RSA size " + c.size.value + " is not a number"
		}
		return keySpec{"RSA", n}, ""
	case "ec":
		if b, ok := curveBits[strings.ToLower(c.size.value)]; ok {
			return keySpec{"ECDSA", b}, ""
		}
		return keySpec{}, "curve " + c.size.value + " is not a NIST curve the policy names"
	case "ed25519":
		return keySpec{Algo: "Ed25519"}, ""
	case "ml-dsa":
		digits := strings.TrimLeft(strings.ToLower(c.size.value), "mldsa-")
		if n, err := strconv.Atoi(digits); err == nil {
			return keySpec{"ML-DSA", n}, ""
		}
	}
	return keySpec{}, "the key type is not recognised"
}

func detectOpenSSLCommands(r *repo.Repo) []*site {
	var sites []*site
	for _, rel := range r.Files() {
		if !scriptNames.MatchString(path.Base(rel)) {
			continue
		}
		data, err := r.Read(rel)
		if err != nil || !strings.Contains(string(data), "openssl") {
			continue
		}
		seen := map[string]int{}
		for _, ws := range shellCommands(data) {
			at := -1
			for i, w := range ws {
				t := strings.TrimLeft(w.text, "@-+")
				if t == "openssl" || strings.HasSuffix(t, "/openssl") || t == "$(OPENSSL)" || t == "${OPENSSL}" || t == "$OPENSSL" {
					at = i
					break
				}
			}
			if at < 0 || at+1 >= len(ws) {
				continue
			}
			c := parseOpenSSL(rel, data, ws[at+1:])
			if c == nil {
				continue
			}
			s := &site{tool: toolOpenSSL, kind: authreport.KindLeaf}
			if caNameRE.MatchString(strings.TrimSuffix(path.Base(c.out), path.Ext(c.out))) && c.out != "" {
				s.kind = authreport.KindCA
			}
			s.key, s.unknown = c.key()
			s.ep.Attrs = map[string]string{"command": "openssl " + c.sub}
			if c.out != "" {
				s.ep.Attrs["output"] = c.out
			}
			if c.implicit {
				s.ep.Attrs["key_default"] = "no size is given; OpenSSL defaults to RSA 2048"
			}
			if c.size.readable() && c.size.via != "" {
				s.source("value", c.size.file, c.size.line, c.size.value, c.size.via)
			}
			disc := "openssl " + c.sub + " " + c.out
			seen[disc]++
			if seen[disc] > 1 {
				disc += fmt.Sprintf(" #%d", seen[disc])
			}
			s.finish(rel, repo.LineOf(data, ws[at].start), disc, strings.TrimSpace("openssl "+c.sub+" "+c.out))
			s.plan = func(goal keySpec) (*plan, error) { return opensslPlan(rel, data, c, s, goal) }
			sites = append(sites, s)
		}
	}
	return sites
}

func opensslPlan(rel string, data []byte, c *opensslCmd, s *site, goal keySpec) (*plan, error) {
	if s.unknown != "" {
		return nil, fmt.Errorf("pki: %s", s.unknown)
	}
	pl := &plan{}
	line := repo.LineOf(data, c.words[0].start)
	say := func(was, now string) {
		pl.steps = append(pl.steps, fmt.Sprintf("Changed `%s` to `%s` in the `openssl %s` command at `%s` line %d.", was, now, c.sub, rel, line))
	}
	// A family change rewrites the word that names the algorithm.
	family := func(now string) error {
		if c.algoWord == nil || c.sub == "genrsa" || c.sub == "ecparam" {
			return fmt.Errorf("pki: `openssl %s` cannot generate %s; the command itself would have to change", c.sub, goal.Name())
		}
		// Drop the old -pkeyopt size, if any, and write the new algorithm.
		if c.size.readable() && c.size.via == "" && c.sizePfx != "" && !strings.Contains(strings.ToLower(c.algoWord.text), ":") {
			return fmt.Errorf("pki: this command sets its size with -pkeyopt; changing the key family needs the command rewritten by hand")
		}
		pl.edits = append(pl.edits, edit{rel, c.algoWord.start, c.algoWord.end, now})
		say(string(data[c.algoWord.start:c.algoWord.end]), now)
		return nil
	}
	switch {
	case goal.Algo == "RSA" && c.algo == "rsa":
		want := strconv.Itoa(goal.Bits)
		if c.implicit {
			if c.sub != "genrsa" {
				return nil, fmt.Errorf("pki: the command gives no RSA size to change")
			}
			last := c.words[len(c.words)-1]
			pl.edits = append(pl.edits, edit{rel, last.end, last.end, " " + want})
			pl.steps = append(pl.steps, fmt.Sprintf("Added the key size `%s` to the `openssl genrsa` command at `%s` line %d (it used OpenSSL's default, 2048).", want, rel, line))
		} else if c.size.value != want {
			pl.edits = append(pl.edits, c.size.replace(want))
			if c.size.via != "" {
				pl.steps = append(pl.steps, fmt.Sprintf("Set %s to `%s` in `%s` line %d (was `%s`); the `openssl %s` command at line %d reads it.", c.size.via, want, c.size.file, c.size.line, c.size.value, c.sub, line))
			} else {
				say(c.sizePfx+c.size.value, c.sizePfx+want)
			}
		}
	case goal.Algo == "ECDSA" && c.algo == "ec":
		want := fmt.Sprintf("P-%d", goal.Bits)
		if !strings.HasPrefix(strings.ToUpper(c.size.value), "P-") {
			want = fmt.Sprintf("secp%dr1", goal.Bits)
		}
		if !strings.EqualFold(c.size.value, want) {
			pl.edits = append(pl.edits, c.size.replace(want))
			if c.size.via != "" {
				pl.steps = append(pl.steps, fmt.Sprintf("Set %s to `%s` in `%s` line %d (was `%s`); the `openssl %s` command at line %d reads it.", c.size.via, want, c.size.file, c.size.line, c.size.value, c.sub, line))
			} else {
				say(c.sizePfx+c.size.value, c.sizePfx+want)
			}
		}
	case goal.Algo == "ECDSA":
		if err := family(fmt.Sprintf("ec -pkeyopt ec_paramgen_curve:P-%d", goal.Bits)); err != nil {
			return nil, err
		}
		if c.sub == "genpkey" {
			pl.edits[len(pl.edits)-1].text = fmt.Sprintf("EC -pkeyopt ec_paramgen_curve:P-%d", goal.Bits)
		}
	case goal.Algo == "RSA":
		now := fmt.Sprintf("rsa:%d", goal.Bits)
		if c.sub == "genpkey" {
			now = fmt.Sprintf("RSA -pkeyopt rsa_keygen_bits:%d", goal.Bits)
		}
		if err := family(now); err != nil {
			return nil, err
		}
	case goal.Algo == "ML-DSA":
		if err := family(goal.Name()); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("pki: no openssl setting for %s", goal.Name())
	}
	if len(pl.edits) == 0 {
		return nil, nil
	}
	pl.notes = append(pl.notes, "The command writes a new key the next time it runs; keys and certificates already generated are not changed.")
	if s.kind == authreport.KindCA {
		pl.notes = append(pl.notes, fmt.Sprintf("Blast radius: the output `%s` is named like a CA. Generating it again gives a new CA certificate; everything signed by the old one must be signed again and every trust store updated.", c.out))
	}
	return pl, nil
}
