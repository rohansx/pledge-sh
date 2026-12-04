// Package rust locates TLS key exchange configuration in Rust services:
// which crypto provider a crate's Cargo manifest builds rustls on, which
// rustls and ring versions Cargo.lock resolved, and key exchange group lists
// written in code. The manifest is read with a small TOML reader and the
// source with a Rust tokenizer, so comments and strings never count.
package rust

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Stack implements stack.Stack, stack.Fixer and stack.Rigger.
type Stack struct{}

func init() { stack.Register(Stack{}) }

// Name implements stack.Stack.
func (Stack) Name() string { return "rust" }

// rustlsFamily are the crates whose features choose the rustls provider.
var rustlsFamily = map[string]bool{"rustls": true, "tokio-rustls": true, "hyper-rustls": true, "futures-rustls": true}

// nativeBackends use the platform's TLS library (OpenSSL on Linux).
var nativeBackends = map[string]bool{"native-tls": true, "tokio-native-tls": true, "openssl": true, "tokio-openssl": true}

const (
	provRing = "ring"
	provAWS  = "aws-lc-rs"
)

func providerOf(feature string) string {
	switch feature {
	case "ring":
		return provRing
	case "aws-lc-rs", "aws_lc_rs", "fips":
		return provAWS
	}
	return ""
}

// skipped reports whether a path is test, example or vendored code.
func skipped(rel string) bool {
	for _, seg := range strings.Split(path.Dir(rel), "/") {
		switch seg {
		case "tests", "test", "e2e", "benches", "examples", "example", "fuzz", "target", "vendor", "testdata", "fixtures", "docs", "node_modules":
			return true
		}
	}
	return false
}

type dep struct {
	name      string // crate name (package = "..." honoured)
	offset    int    // where the dependency is declared
	version   *tval
	features  *tval
	noDefault bool
	workspace bool
}

func (d *dep) set(kv tkv) {
	switch kv.key {
	case "version":
		if kv.val.kind == 's' {
			d.version = kv.val
		}
	case "features":
		if kv.val.kind == 'a' {
			d.features = kv.val
		}
	case "default-features", "default_features":
		d.noDefault = kv.val.str == "false"
	case "workspace":
		d.workspace = kv.val.str == "true"
	case "package":
		if kv.val.kind == 's' {
			d.name = kv.val.str
		}
	}
}

// evidence is one place a provider (or prefer-post-quantum) is switched on.
type evidence struct {
	feature string // the rustls-family feature, as written
	val     *tval  // the string to edit
	dep     *dep
	via     string // this crate's own feature that enables it, if any
	active  bool   // enabled in a default build
}

// site is everything known about one endpoint, kept for the recipe.
type site struct {
	ep   finding.Endpoint
	kind string // "rustls" | "native" | "kx"
	data []byte

	// manifest endpoints
	deps      []*dep
	rustls    *dep // the direct rustls dependency, if any
	provider  string
	chosen    *evidence // what selects the provider
	alt       []string  // features of this crate that select the other provider
	ppq       bool      // prefer-post-quantum is known to be on
	resolved  string    // rustls version in use, when known
	lockFile  string
	locked    map[string]string // crates Cargo.lock resolves to exactly one version
	codeRefs  []string          // source files naming the ring provider
	manifest  string
	needsBump bool

	// kx endpoints
	valStart, valEnd int
	prefix           string
	owner            *site // the manifest governing the file
}

func isDepTable(t string) (crate string, ok bool) {
	for _, base := range []string{"dependencies", "workspace.dependencies"} {
		if t == base {
			return "", true
		}
		if strings.HasPrefix(t, base+".") {
			return strings.Trim(t[len(base)+1:], `"'`), true
		}
	}
	if strings.HasPrefix(t, "target.") {
		if i := strings.LastIndex(t, ".dependencies"); i > 0 && !strings.HasSuffix(t[:i], "dev") && !strings.HasSuffix(t[:i], "build") {
			rest := t[i+len(".dependencies"):]
			if rest == "" {
				return "", true
			}
			if strings.HasPrefix(rest, ".") {
				return strings.Trim(rest[1:], `"'`), true
			}
		}
	}
	return "", false
}

func readDeps(entries []tentry) []*dep {
	var out []*dep
	tables := map[int]*dep{}
	for _, e := range entries {
		crate, ok := isDepTable(e.table)
		if !ok {
			continue
		}
		if crate != "" {
			d := tables[e.seq]
			if d == nil {
				d = &dep{name: crate, offset: e.keyStart}
				tables[e.seq] = d
				out = append(out, d)
			}
			d.set(e.tkv)
			continue
		}
		d := &dep{name: e.key, offset: e.keyStart}
		switch e.val.kind {
		case 's':
			d.version = e.val
		case 't':
			for _, kv := range e.val.keys {
				d.set(kv)
			}
		default:
			continue
		}
		out = append(out, d)
	}
	return out
}

// lockVersions reads the versions Cargo.lock resolved for one crate.
func lockVersions(entries []tentry, crate string) []string {
	names, vers := map[int]string{}, map[int]string{}
	for _, e := range entries {
		if e.table != "package" || !e.array || e.val.kind != 's' {
			continue
		}
		if e.key == "name" {
			names[e.seq] = e.val.str
		} else if e.key == "version" {
			vers[e.seq] = e.val.str
		}
	}
	var out []string
	for seq, n := range names {
		if n == crate && vers[seq] != "" {
			out = append(out, vers[seq])
		}
	}
	sort.Slice(out, func(i, j int) bool { return versionLess(out[i], out[j]) })
	return out
}

func versionParts(v string) []int {
	v = strings.TrimLeft(strings.TrimSpace(v), "^=~>< v")
	if i := strings.IndexAny(v, ", -+"); i >= 0 {
		v = v[:i]
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func versionLess(a, b string) bool {
	x, y := versionParts(a), versionParts(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

// hybridVersion is the first rustls whose default provider prefers
// X25519MLKEM768 (the prefer-post-quantum feature exists from 0.23.22).
const hybridVersion = "0.23.27"

// resolveRustls decides which rustls version a manifest builds, from the
// lock file and the version requirement. It returns "" when the two leave
// it open.
func resolveRustls(req string, locked []string) string {
	rp := versionParts(req)
	var match string
	for _, v := range locked {
		lp := versionParts(v)
		if len(rp) >= 2 && len(lp) >= 2 && (lp[0] != rp[0] || lp[1] != rp[1]) {
			continue
		}
		if match == "" {
			match = v // the lowest: the conservative reading
		}
	}
	if match == "" && len(locked) > 0 && len(rp) < 2 {
		match = locked[0]
	}
	if len(rp) >= 3 {
		full := fmt.Sprintf("%d.%d.%d", rp[0], rp[1], rp[2])
		if match == "" || versionLess(match, full) {
			return full // no lock, or a lock older than the requirement
		}
	}
	if match != "" {
		return match
	}
	if len(rp) == 2 && (rp[0] == 0 && rp[1] < 23) {
		return fmt.Sprintf("%d.%d", rp[0], rp[1])
	}
	return ""
}

type scanner struct {
	r        *repo.Repo
	files    []string
	lexed    map[string][]token
	raw      map[string][]byte
	manifest map[string]*site // by directory
}

func (sc *scanner) tokens(f string) []token {
	if t, ok := sc.lexed[f]; ok {
		return t
	}
	data, err := sc.r.Read(f)
	if err != nil {
		sc.lexed[f] = nil
		return nil
	}
	sc.raw[f] = data
	sc.lexed[f] = dropTestCode(lex(data))
	return sc.lexed[f]
}

// sources lists the non-test Rust files whose nearest manifest is in dir.
func (sc *scanner) sources(dir string, dirs map[string]bool) []string {
	var out []string
	for _, f := range sc.files {
		if !strings.HasSuffix(f, ".rs") || skipped(f) || path.Base(f) == "build.rs" {
			continue
		}
		d := path.Dir(f)
		for d != "." && !dirs[d] {
			d = path.Dir(d)
		}
		if d == dir {
			out = append(out, f)
		}
	}
	return out
}

func has(toks []token, names ...string) bool {
	for _, t := range toks {
		if t.kind != tIdent {
			continue
		}
		for _, n := range names {
			if t.text == n {
				return true
			}
		}
	}
	return false
}

// direction reads which side of the connection the given files configure.
func (sc *scanner) direction(files []string, server, client []string) (finding.Direction, string) {
	var s, c bool
	for _, f := range files {
		toks := sc.tokens(f)
		s = s || has(toks, server...)
		c = c || has(toks, client...)
	}
	switch {
	case s && !c:
		return finding.Inbound, ""
	case c && !s:
		return finding.Outbound, ""
	case s && c:
		return "", "undetermined: the crate builds both server and client configurations"
	}
	return "", "undetermined: no server or client configuration found in the crate's source"
}

func (sc *scanner) scan() []*site {
	dirs := map[string]bool{}
	var manifests []string
	for _, f := range sc.files {
		if path.Base(f) == "Cargo.toml" && !skipped(f+"/x") {
			manifests = append(manifests, f)
			dirs[path.Dir(f)] = true
		}
	}
	sort.Strings(manifests)
	var out []*site
	for _, m := range manifests {
		data, err := sc.r.Read(m)
		if err != nil {
			continue
		}
		dir := path.Dir(m)
		srcs := sc.sources(dir, dirs)
		entries := parseTOML(data)
		deps := readDeps(entries)
		if s := sc.rustlsSite(m, data, entries, deps, srcs); s != nil {
			sc.manifest[dir] = s
			out = append(out, s)
		}
		if s := sc.nativeSite(m, data, deps, srcs); s != nil {
			out = append(out, s)
		}
	}
	for _, f := range sc.files {
		if !strings.HasSuffix(f, ".rs") || skipped(f) {
			continue
		}
		d := path.Dir(f)
		for d != "." && sc.manifest[d] == nil && !dirs[d] {
			d = path.Dir(d)
		}
		out = append(out, sc.kxSites(f, sc.manifest[d])...)
	}
	return out
}

func (sc *scanner) nativeSite(m string, data []byte, deps []*dep, srcs []string) *site {
	for _, d := range deps {
		if !nativeBackends[d.name] {
			continue
		}
		s := &site{kind: "native", data: data, manifest: m, deps: deps}
		dir, why := sc.direction(srcs, []string{"TlsAcceptor", "SslAcceptor"}, []string{"TlsConnector", "SslConnector"})
		s.ep = finding.Endpoint{
			ID: finding.MakeID("rust", m, "native"), Layer: "tls", Stack: "rust", TLSLibrary: "OpenSSL",
			Direction: dir, File: m, Line: repo.LineOf(data, d.offset), Name: d.name, TLS13: true,
			Attrs:   map[string]string{"backend": d.name, "scope": "crate"},
			Sources: []finding.Source{{Role: "library", File: m, Line: repo.LineOf(data, d.offset), Text: lineText(data, d.offset)}},
		}
		if why != "" {
			s.ep.Attrs["direction"] = why
		}
		return s
	}
	return nil
}

func lineText(data []byte, off int) string {
	st, en := off, off
	for st > 0 && data[st-1] != '\n' {
		st--
	}
	for en < len(data) && data[en] != '\n' {
		en++
	}
	return strings.TrimSpace(string(data[st:en]))
}

func (sc *scanner) rustlsSite(m string, data []byte, entries []tentry, deps []*dep, srcs []string) *site {
	s := &site{kind: "rustls", data: data, manifest: m, deps: deps}
	var family []*dep
	byName := map[string]*dep{}
	for _, d := range deps {
		if rustlsFamily[d.name] {
			family = append(family, d)
			if byName[d.name] == nil {
				byName[d.name] = d
			}
		}
	}
	if len(family) == 0 {
		return nil
	}
	s.rustls = byName["rustls"]
	anchor := family[0]
	if s.rustls != nil {
		anchor = s.rustls
	}

	// This crate's own features, and which of them a default build enables.
	features := map[string]*tval{}
	for _, e := range entries {
		if e.table == "features" && e.val.kind == 'a' {
			features[e.key] = e.val
		}
	}
	inDefault := map[string]bool{}
	var walk func(string)
	walk = func(f string) {
		if inDefault[f] || features[f] == nil {
			return
		}
		inDefault[f] = true
		for _, it := range features[f].items {
			if it.kind == 's' && !strings.ContainsAny(it.str, "/:") {
				walk(it.str)
			}
		}
	}
	walk("default")

	var ev []evidence
	for _, d := range family {
		if d.features == nil {
			continue
		}
		for _, it := range d.features.items {
			if it.kind == 's' && (providerOf(it.str) != "" || it.str == "prefer-post-quantum") {
				ev = append(ev, evidence{feature: it.str, val: it, dep: d, active: true})
			}
		}
	}
	var names []string
	for f := range features {
		names = append(names, f)
	}
	sort.Slice(names, func(i, j int) bool { return features[names[i]].start < features[names[j]].start })
	for _, f := range names {
		for _, it := range features[f].items {
			if it.kind != 's' {
				continue
			}
			crate, feat, ok := strings.Cut(it.str, "/")
			crate = strings.TrimSuffix(crate, "?")
			if !ok || byName[crate] == nil || (providerOf(feat) == "" && feat != "prefer-post-quantum") {
				continue
			}
			ev = append(ev, evidence{feature: feat, val: it, dep: byName[crate], via: f, active: inDefault[f]})
		}
	}

	inherited := true
	for _, d := range family {
		inherited = inherited && d.workspace
	}
	if inherited && len(ev) == 0 {
		return nil // configured once, in the workspace manifest
	}

	req := ""
	if s.rustls != nil && s.rustls.version != nil {
		req = s.rustls.version.str
	}
	var lockRustls, lockRing []string
	for d := path.Dir(m); ; d = path.Dir(d) {
		lf := path.Join(d, "Cargo.lock")
		if sc.r.Exists(lf) {
			if ld, err := sc.r.Read(lf); err == nil {
				le := parseTOML(ld)
				lockRustls, lockRing = lockVersions(le, "rustls"), lockVersions(le, "ring")
				s.lockFile = lf
				s.locked = map[string]string{}
				for _, crate := range pinnedCrates {
					if v := lockVersions(le, crate); len(v) == 1 {
						s.locked[crate] = v[0]
					}
				}
			}
			break
		}
		if d == "." || d == "/" {
			break
		}
	}
	s.resolved = resolveRustls(req, lockRustls)
	rp := versionParts(s.resolved)
	if len(rp) == 0 {
		rp = versionParts(req)
	}
	minor := -1
	if len(rp) >= 2 && rp[0] == 0 {
		minor = rp[1]
	}

	// Providers a default build switches on: explicit features, then the
	// crates' own defaults where those are known.
	var ring, aws *evidence
	for i := range ev {
		e := &ev[i]
		p := providerOf(e.feature)
		switch {
		case e.feature == "prefer-post-quantum":
			s.ppq = s.ppq || e.active
		case !e.active:
			s.alt = append(s.alt, e.via+" ("+p+")")
		case p == provRing && ring == nil:
			ring = e
		case p == provAWS && aws == nil:
			aws = e
		}
	}
	defaultAWS := false
	for _, d := range family {
		if d.noDefault || d.workspace {
			continue
		}
		switch d.name {
		case "rustls":
			if minor >= 23 {
				defaultAWS = true
				if s.resolved != "" && !versionLess(s.resolved, hybridVersion) {
					s.ppq = true
				}
			}
		case "tokio-rustls":
			if d.version != nil {
				if vp := versionParts(d.version.str); len(vp) >= 2 && vp[0] == 0 && vp[1] >= 26 {
					defaultAWS = true
				}
			}
		}
	}
	switch {
	case ring != nil && (aws != nil || defaultAWS):
		s.provider = "ring and aws-lc-rs"
		s.chosen = ring
	case ring != nil:
		s.provider, s.chosen = provRing, ring
	case aws != nil:
		s.provider, s.chosen = provAWS, aws
	case defaultAWS:
		s.provider = provAWS
	case minor >= 0 && minor <= 22 && s.rustls != nil && !s.rustls.noDefault:
		s.provider = provRing // the only provider before 0.23's choice
	default:
		s.provider = "undetermined"
	}

	off := anchor.offset
	if anchor.features != nil {
		off = anchor.features.start
	}
	if s.chosen != nil {
		off = s.chosen.val.start
	}
	dir, why := sc.direction(srcs, []string{"ServerConfig", "TlsAcceptor"}, []string{"ClientConfig", "TlsConnector"})
	ep := finding.Endpoint{
		ID: finding.MakeID("rust", m, "rustls"), Layer: "tls", Stack: "rust", TLSLibrary: "rustls",
		Direction: dir, File: m, Line: repo.LineOf(data, off), Name: anchor.name, TLS13: true,
		Attrs:   map[string]string{"provider": s.provider, "scope": "crate"},
		Sources: []finding.Source{{Role: "library", File: m, Line: repo.LineOf(data, off), Text: lineText(data, off)}},
	}
	if why != "" {
		ep.Attrs["direction"] = why
	}
	if s.resolved != "" {
		ep.Attrs["rustls"] = s.resolved
		ep.StackVersion = s.resolved
	}
	if req != "" {
		ep.Attrs["rustls_requirement"] = req
	}
	if s.lockFile != "" {
		ep.Sources = append(ep.Sources, finding.Source{Role: "library", File: s.lockFile, Via: "versions resolved by Cargo"})
	}
	if s.chosen != nil && s.chosen.via != "" {
		ep.Attrs["provider_feature"] = s.chosen.via
	}
	if len(s.alt) > 0 {
		ep.Attrs["other_provider_features"] = strings.Join(s.alt, ", ")
	}
	ep.Attrs["prefer_post_quantum"] = strconv.FormatBool(s.ppq)
	for _, f := range srcs {
		toks := sc.tokens(f)
		for i := 0; i+3 < len(toks); i++ {
			if toks[i].text == "ring" && toks[i].kind == tIdent && toks[i+1].text == ":" && toks[i+2].text == ":" &&
				(i >= 2 && toks[i-2].text == ":" && i >= 3 && toks[i-3].text == "crypto" || toks[i+3].text == "default_provider") {
				s.codeRefs = append(s.codeRefs, fmt.Sprintf("%s:%d", f, repo.LineOf(sc.raw[f], toks[i].start)))
				break
			}
		}
	}

	old := s.resolved != "" && versionLess(s.resolved, hybridVersion)
	s.needsBump = old
	switch {
	case old:
		// Too old whatever the provider.
		ep.LibraryVersion = s.resolved
	case s.provider == provRing:
		if len(lockRing) > 0 {
			ep.TLSLibrary, ep.LibraryVersion = "ring", lockRing[len(lockRing)-1]
		} else {
			ep.PQDisabled = "the ring crypto provider, which has no ML-KEM (Cargo feature \"ring\")"
		}
	case s.provider == provAWS && s.resolved != "":
		switch {
		case s.ppq:
			ep.LibraryVersion = s.resolved
		case s.rustls != nil && s.rustls.noDefault:
			ep.PQDisabled = "`default-features = false` on rustls without the \"prefer-post-quantum\" feature"
		default:
			// The feature may be on through another crate; Cargo knows, the
			// manifest alone does not.
			ep.Attrs["prefer_post_quantum"] = "unknown"
		}
	}
	s.ep = ep
	return s
}

// rustGroups maps the constant names of rustls key exchange groups.
var rustGroups = map[string]string{
	"X25519": "X25519", "SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
	"X25519MLKEM768": "X25519MLKEM768", "SECP256R1MLKEM768": "SecP256r1MLKEM768", "MLKEM768": "MLKEM768", "MLKEM1024": "MLKEM1024",
}

// kxSites finds group lists written in code: `kx_groups: vec![...]` in a
// CryptoProvider, `x.kx_groups = vec![...]`, and rustls 0.21's
// `.with_kx_groups(&[...])`.
func (sc *scanner) kxSites(f string, owner *site) []*site {
	toks := sc.tokens(f)
	data := sc.raw[f]
	text := func(i int) string {
		if i < 0 || i >= len(toks) || toks[i].kind == tLit {
			return ""
		}
		return toks[i].text
	}
	var out []*site
	n := 0
	for i := range toks {
		if toks[i].kind != tIdent {
			continue
		}
		j := -1 // index of the first token of the value
		switch {
		case toks[i].text == "kx_groups" && text(i+1) == ":" && text(i+2) != ":":
			j = i + 2
		case toks[i].text == "kx_groups" && text(i+1) == "=" && text(i+2) != "=":
			j = i + 2
		case toks[i].text == "with_kx_groups" && text(i+1) == "(":
			j = i + 2
		}
		if j < 0 || text(j) == "Vec" || text(j) == "&" && (text(j+1) == "'" || toks[j+1].kind == tLit) {
			continue // a field declaration, not a value
		}
		n++
		s := &site{kind: "kx", data: data, owner: owner}
		ep := finding.Endpoint{
			ID: finding.MakeID("rust", f, "kx#"+strconv.Itoa(n)), Layer: "tls", Stack: "rust", TLSLibrary: "rustls",
			File: f, Line: repo.LineOf(data, toks[i].start), Name: "kx_groups", TLS13: true, Attrs: map[string]string{"scope": "code"},
		}
		if owner != nil {
			ep.TLSLibrary, ep.LibraryVersion, ep.StackVersion = owner.ep.TLSLibrary, owner.ep.LibraryVersion, owner.ep.StackVersion
			ep.Attrs["provider"] = owner.provider
			ep.Attrs["manifest"] = owner.manifest
		}
		switch srv, cli := has(toks, "ServerConfig", "TlsAcceptor"), has(toks, "ClientConfig", "TlsConnector"); {
		case srv && !cli:
			ep.Direction = finding.Inbound
		case cli && !srv:
			ep.Direction = finding.Outbound
		case srv && cli:
			ep.Attrs["direction"] = "undetermined: the file builds both server and client configurations"
		default:
			ep.Attrs["direction"] = "undetermined: the provider is built here and used elsewhere"
		}
		k := j
		if text(k) == "&" {
			k++
		}
		if text(k) == "vec" && text(k+1) == "!" {
			k += 2
		}
		closeAt := -1
		if text(k) == "[" {
			depth := 0
			for q := k; q < len(toks); q++ {
				if t := text(q); t == "[" || t == "(" || t == "{" {
					depth++
				} else if t == "]" || t == ")" || t == "}" {
					depth--
					if depth == 0 {
						closeAt = q
						break
					}
				}
			}
		}
		if closeAt < 0 {
			// The list is computed; say so instead of guessing.
			end := j
			for end < len(toks) && text(end) != "," && text(end) != ";" && text(end) != "}" && text(end) != ")" {
				end++
			}
			ep.Templated = true
			ep.GroupsRaw = strings.TrimSpace(string(data[toks[j].start:toks[end-1].end]))
			ep.Attrs["kx_groups"] = "computed"
			s.ep = ep
			out = append(out, s)
			continue
		}
		s.valStart, s.valEnd = toks[k].end, toks[closeAt].start
		ep.GroupsRaw = strings.TrimSpace(string(data[s.valStart:s.valEnd]))
		ep.GroupsSet = true
		elemStart := k + 1
		for q := k + 1; q <= closeAt; q++ {
			if q < closeAt && text(q) != "," {
				continue
			}
			if q > elemStart {
				last := toks[q-1]
				plain := last.kind == tIdent
				for e := elemStart; e < q-1; e++ {
					if t := text(e); toks[e].kind != tIdent && t != ":" && t != "&" {
						plain = false
					}
				}
				g, known := rustGroups[last.text]
				if !plain || !known {
					ep.Templated = true
				} else {
					ep.Groups = append(ep.Groups, stack.CanonicalGroup(g))
					if s.prefix == "" {
						s.prefix = string(data[toks[elemStart].start:last.start])
					}
				}
			}
			elemStart = q + 1
		}
		if ep.Templated {
			ep.GroupsSet = false
			ep.Groups = nil
			ep.Attrs["kx_groups"] = "computed"
		} else {
			ep.Tiers = [][]string{ep.Groups}
		}
		ep.Sources = []finding.Source{{Role: "groups", File: f, Line: ep.Line, Text: lineText(data, toks[i].start)}}
		s.ep = ep
		out = append(out, s)
	}
	return out
}

func sites(r *repo.Repo) []*site {
	sc := &scanner{r: r, files: r.Files(), lexed: map[string][]token{}, raw: map[string][]byte{}, manifest: map[string]*site{}}
	return sc.scan()
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	var out []finding.Endpoint
	for _, s := range sites(r) {
		out = append(out, s.ep)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, nil
}

func findSite(r *repo.Repo, id string) (*site, error) {
	for _, s := range sites(r) {
		if s.ep.ID == id {
			return s, nil
		}
	}
	return nil, fmt.Errorf("rust: endpoint %s is no longer in the repository", id)
}
