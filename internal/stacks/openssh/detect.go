package openssh

import (
	"bytes"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
	"github.com/pledge-dev/pledge/internal/stacks/openssh/images"
)

// Stack is the OpenSSH implementation.
type Stack struct{}

func init() {
	stack.Register(Stack{})
	finding.RegisterClassifier("ssh", Classify)
}

// Name implements stack.Stack.
func (Stack) Name() string { return "openssh" }

// Endpoint kinds, stored in Endpoint.Attrs["kind"].
const (
	KindKex       = "sshd-kex"              // server key exchange of one sshd_config
	KindHostKey   = "sshd-hostkey"          // host keys of one sshd_config
	KindClient    = "ssh-client"            // an ssh_config that pins algorithms
	KindUserKey   = "userkey"               // a public key that grants access
	KindKnownHost = "known-host"            // a host key some client trusts
	KindKeygen    = "ssh-keygen-site"       // a place that generates a user key
	KindKeyHolder = "authorized-key-holder" // one holder's keys in a list that grants access
)

// tmplExt is the suffix a prefixed config name may carry (ssh_sshd_config.j2,
// etc_ssh_sshd_config.erb): template extensions only, so code that mentions
// the name (parse_sshd_config.go) is not read.
const tmplExt = `(\.(j2|jinja2?|tmpl|tpl|erb|template|conf|epp))?`

var (
	docExtRE     = regexp.MustCompile(`\.(\d|md|rst|html?|txt|pdf|png|svg|adoc|pod|patch|diff)$`)
	serverNameRE = regexp.MustCompile(`(^|/)(sshd_config[^/]*|opensshd\.conf[^/]*|sshd_config\.d/[^/]+|[^/]*sshd[^/]*\.conf(\.[a-z0-9]+)?|[^/]*[_-]sshd_config` + tmplExt + `)$`)
	clientNameRE = regexp.MustCompile(`(^|/)(ssh_config[^/]*|openssh\.conf[^/]*|ssh_config\.d/[^/]+|\.?ssh/config|[^/]*[_-]ssh_config` + tmplExt + `)$`)
)

var serverWords = map[string]bool{"kexalgorithms": true, "hostkey": true, "hostkeyalgorithms": true, "permitrootlogin": true,
	"passwordauthentication": true, "authorizedkeysfile": true, "subsystem": true, "pubkeyauthentication": true,
	"allowusers": true, "usepam": true, "port": true, "pubkeyacceptedalgorithms": true, "pubkeyacceptedkeytypes": true,
	"ciphers": true, "macs": true, "x11forwarding": true, "listenaddress": true}

var clientWords = map[string]bool{"host": true, "kexalgorithms": true, "hostkeyalgorithms": true, "identityfile": true,
	"stricthostkeychecking": true, "userknownhostsfile": true, "pubkeyacceptedalgorithms": true, "pubkeyacceptedkeytypes": true,
	"proxyjump": true, "forwardagent": true, "ciphers": true, "macs": true, "hashknownhosts": true, "sendenv": true}

// source is one configuration: a file, or a block embedded in a YAML file.
type source struct {
	rel      string
	cfg      *Config
	server   bool
	embedded string // "" for a plain file, else what holds it ("configmap key sshd_config")
}

func (s *source) key() string { return s.rel + "\x00" + s.embedded }

// unit is one sshd: a root configuration and the files it includes.
type unit struct {
	root     *source
	includes map[*Directive][]*source
	df       *image.Dockerfile
	context  string // build context that makes the Dockerfile's COPY reach the file
}

type scanResult struct {
	r       *repo.Repo
	sources []*source
	units   []*unit
	dfs     []*image.Dockerfile
}

func words(cfg *Config, set map[string]bool) int {
	n := 0
	for _, d := range cfg.Dirs {
		if set[d.Key] {
			n++
		}
	}
	return n
}

func scan(r *repo.Repo) *scanResult {
	sc := &scanResult{r: r, dfs: image.All(r)}
	for _, rel := range r.Files() {
		lower := strings.ToLower(rel)
		if docExtRE.MatchString(lower) {
			continue
		}
		isServer, isClient := serverNameRE.MatchString(lower), clientNameRE.MatchString(lower)
		isYAML := strings.HasSuffix(lower, ".yml") || strings.HasSuffix(lower, ".yaml") || strings.Contains(path.Base(lower), "user-data") || strings.Contains(path.Base(lower), "cloud-config")
		if !isServer && !isClient && !isYAML {
			continue
		}
		data, err := r.Read(rel)
		if err != nil {
			continue
		}
		if isYAML && !isServer && !isClient {
			sc.sources = append(sc.sources, embeddedConfigs(rel, data)...)
			continue
		}
		cfg := Parse(data)
		switch {
		case isServer && words(cfg, serverWords) > 0:
			sc.sources = append(sc.sources, &source{rel: rel, cfg: cfg, server: true})
		case isClient && words(cfg, clientWords) > 0:
			sc.sources = append(sc.sources, &source{rel: rel, cfg: cfg})
		}
	}
	// Units: every server configuration that no other one includes.
	included := map[*source]bool{}
	var units []*unit
	for _, s := range sc.sources {
		if !s.server {
			continue
		}
		u := &unit{root: s, includes: map[*Directive][]*source{}}
		for _, d := range s.cfg.Global("include") {
			for _, pat := range strings.Fields(d.Value) {
				for _, inc := range sc.resolveInclude(s, pat) {
					u.includes[d] = append(u.includes[d], inc)
					included[inc] = true
				}
			}
		}
		units = append(units, u)
	}
	for _, u := range units {
		if included[u.root] {
			continue
		}
		u.df, u.context = sc.dockerfileFor(u.root.rel)
		sc.units = append(sc.units, u)
	}
	return sc
}

// resolveInclude maps an Include pattern to configuration files in the
// repository. Absolute patterns under /etc/ssh and relative patterns (which
// sshd reads relative to /etc/ssh) are looked up beside the including file.
func (sc *scanResult) resolveInclude(from *source, pattern string) []*source {
	if from.embedded != "" {
		return nil
	}
	pattern = strings.TrimPrefix(strings.Trim(pattern, `"`), "/etc/ssh/")
	if strings.HasPrefix(pattern, "/") {
		return nil
	}
	want := path.Join(path.Dir(from.rel), pattern)
	var out []*source
	for _, s := range sc.sources {
		if s.server && s != from && s.embedded == "" {
			if ok, _ := path.Match(want, s.rel); ok {
				out = append(out, s)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].rel < out[j].rel })
	return out
}

// dockerfileFor finds the Dockerfile that copies a file into an image, and
// the build context under which its COPY line reaches the file.
func (sc *scanResult) dockerfileFor(rel string) (*image.Dockerfile, string) {
	for _, df := range sc.dfs {
		contexts := []string{path.Dir(df.Path)}
		for dir := path.Dir(df.Path); dir != "."; {
			dir = path.Dir(dir)
			contexts = append(contexts, dir)
		}
		for _, ctx := range contexts {
			for _, c := range df.Copies {
				c = path.Clean(c)
				if strings.HasPrefix(c, "/") || strings.HasPrefix(c, "..") {
					continue
				}
				full := path.Join(ctx, c)
				if full == rel || (c != "." && strings.HasPrefix(rel, full+"/")) {
					return df, ctx
				}
			}
		}
	}
	return nil, ""
}

// OpenSSHOfImage returns the OpenSSH version a base image's package manager
// installs, when known. It only steers the first classification; the
// sandbox reads the real version from the running sshd. The Ubuntu entries
// were read from real containers; Debian and Alpine are package lists.
func OpenSSHOfImage(ref string) string {
	ref = strings.TrimPrefix(strings.TrimPrefix(ref, "docker.io/"), "library/")
	name, tag, _ := strings.Cut(ref, ":")
	switch name {
	case "pledge/openssh":
		return tag
	case "ubuntu":
		return map[string]string{"20.04": "8.2p1", "focal": "8.2p1", "22.04": "8.9p1", "jammy": "8.9p1", "24.04": "9.6p1", "noble": "9.6p1",
			"25.04": "9.9p1", "plucky": "9.9p1", "25.10": "10.0p2", "questing": "10.0p2", "26.04": "10.2p1", "resolute": "10.2p1"}[tag]
	case "debian":
		switch {
		case strings.Contains(tag, "trixie") || strings.HasPrefix(tag, "13"):
			return "10.0p1"
		case strings.Contains(tag, "bookworm") || strings.HasPrefix(tag, "12"):
			return "9.2p1"
		case strings.Contains(tag, "bullseye") || strings.HasPrefix(tag, "11"):
			return "8.4p1"
		}
	case "alpine":
		for prefix, v := range map[string]string{"3.22": "10.0p1", "3.21": "9.9p1", "3.20": "9.7p1", "3.19": "9.6p1", "3.18": "9.3p1"} {
			if strings.HasPrefix(tag, prefix) {
				return v
			}
		}
	}
	return ""
}

// effective returns the directive sshd uses for a keyword in the global
// section: the first one it reads, with Include files expanded in place.
func (u *unit) effective(key string) (*source, *Directive) {
	for _, d := range u.root.cfg.Dirs {
		if d.Block != "" {
			continue
		}
		if d.Key == "include" {
			for _, inc := range u.includes[d] {
				if ds := inc.cfg.Global(key); len(ds) > 0 {
					return inc, ds[0]
				}
			}
			continue
		}
		if d.Key == key {
			return u.root, d
		}
	}
	return nil, nil
}

type located struct {
	s *source
	d *Directive
}

// all returns every global directive with the keyword, in the order sshd
// reads them.
func (u *unit) all(key string) []located {
	var out []located
	for _, d := range u.root.cfg.Dirs {
		if d.Block != "" {
			continue
		}
		if d.Key == "include" {
			for _, inc := range u.includes[d] {
				for _, x := range inc.cfg.Global(key) {
					out = append(out, located{inc, x})
				}
			}
			continue
		}
		if d.Key == key {
			out = append(out, located{u.root, d})
		}
	}
	return out
}

// templateMentions reports whether template code in the file (lines the
// parser skipped) names a keyword, so the directive may exist on some hosts.
func templateMentions(s *source, keyword string) bool {
	if !s.cfg.TemplateLogic {
		return false
	}
	lines := regexp.MustCompile(`(?m)^[^#\n]*\b`+keyword+`\b`).FindAllIndex(s.cfg.Data, -1)
	return len(lines) > len(s.cfg.Find(keyword))
}

func (u *unit) attrs(kind string) map[string]string {
	a := map[string]string{"kind": kind, "root": u.root.rel}
	if u.root.embedded != "" {
		a["embedded"] = u.root.embedded
	}
	if u.df != nil {
		a["dockerfile"] = u.df.Path
		if st, ok := u.df.Final(); ok {
			a["image"] = st.Image
		}
	}
	if u.root.cfg.TemplateLogic {
		a["template_logic"] = "true"
	}
	return a
}

func (u *unit) version() string {
	if u.df != nil {
		if st, ok := u.df.Final(); ok {
			return OpenSSHOfImage(st.Image)
		}
	}
	v, _ := HostReleaseOfPath(u.root.rel)
	return v
}

var (
	ubuntuPathRE = regexp.MustCompile(`(?i)ubuntu[^/0-9]{0,12}(\d\d)[._](\d\d)`)
	// A directory named only by an Ubuntu release number (16.04, 22.10):
	// the YY.04 / YY.10 scheme is Ubuntu's.
	ubuntuDirRE  = regexp.MustCompile(`(^|/)(1[4-9]|2[0-9])\.(04|10)/`)
	debianPathRE = regexp.MustCompile(`(?i)debian[^/0-9]{0,4}(\d\d?)(?:[^0-9]|$)`)
	rhelPathRE   = regexp.MustCompile(`(?i)(?:rhel|centos|rocky|almalinux)[^/0-9]{0,4}(\d)(?:[^0-9]|$)`)
)

// HostReleaseOfPath reads the operating system release a configuration file
// is written for from its path ("UbuntuServer_16.04LTS/templates/sshd_config")
// and returns the OpenSSH that release ships. Hardening scripts and
// per-release role directories name their target this way and have no
// Dockerfile. No test container can stand in for such a host: a newer sshd
// accepting an algorithm name says nothing about the old one, which refuses
// to start on a name it does not know.
func HostReleaseOfPath(rel string) (version, release string) {
	m := ubuntuPathRE.FindStringSubmatch(rel)
	if m == nil {
		if d := ubuntuDirRE.FindStringSubmatch(rel); d != nil {
			m = []string{d[0], d[2], d[3]}
		}
	}
	if m != nil {
		tag := m[1] + "." + m[2]
		v := map[string]string{"14.04": "6.6p1", "16.04": "7.2p2", "18.04": "7.6p1"}[tag]
		if v == "" {
			v = OpenSSHOfImage("ubuntu:" + tag)
		}
		if v != "" {
			return v, "Ubuntu " + tag
		}
	}
	if m := debianPathRE.FindStringSubmatch(rel); m != nil {
		v := map[string]string{"8": "6.7p1", "9": "7.4p1", "10": "7.9p1"}[m[1]]
		if v == "" {
			v = OpenSSHOfImage("debian:" + m[1])
		}
		if v != "" {
			return v, "Debian " + m[1]
		}
	}
	if m := rhelPathRE.FindStringSubmatch(rel); m != nil {
		if v := map[string]string{"6": "5.3p1", "7": "7.4p1", "8": "8.0p1", "9": "8.7p1"}[m[1]]; v != "" {
			return v, "Enterprise Linux " + m[1]
		}
	}
	return "", ""
}

func (u *unit) base(kind, aspect, name string) finding.Endpoint {
	ep := finding.Endpoint{
		ID:    finding.MakeID("openssh", u.root.rel, u.root.embedded+"\x00"+aspect),
		Layer: "ssh", Stack: "openssh", StackVersion: u.version(), Direction: finding.Inbound,
		File: u.root.rel, Line: 1, Name: name, Attrs: u.attrs(kind),
	}
	if _, release := HostReleaseOfPath(u.root.rel); u.df == nil && release != "" {
		if ep.Attrs == nil {
			ep.Attrs = map[string]string{}
		}
		ep.Attrs["host_release"] = release
	}
	return ep
}

func src(role, file string, d *Directive) finding.Source {
	return finding.Source{Role: role, File: file, Line: d.Line, Text: d.Name + " " + d.Value}
}

// kexEndpoint describes the server key exchange of one sshd.
func (sc *scanResult) kexEndpoint(u *unit) finding.Endpoint {
	ep := u.base(KindKex, "kex", "sshd key exchange")
	s, d := u.effective("kexalgorithms")
	switch {
	case d == nil && templateMentions(u.root, "KexAlgorithms"):
		// The list is produced by template code, not by a directive.
		ep.Templated, ep.GroupsSet = true, true
		ep.GroupsRaw = "KexAlgorithms computed by template code"
	case d == nil:
		ep.Groups = DefaultKex(ep.StackVersion)
		ep.Attrs["kex_default"] = "true"
	case d.Templated:
		ep.File, ep.Line = s.rel, d.Line
		ep.GroupsSet, ep.GroupsRaw = true, d.Value
		ep.Sources = append(ep.Sources, src("template", s.rel, d))
		if lists := sc.resolveLists(s.rel, d.Value); lists != nil {
			for _, l := range lists {
				ep.Groups = append(ep.Groups, l.Items...)
				ep.Sources = append(ep.Sources, finding.Source{Role: "value", File: l.File, Line: l.KeyLine, Text: l.Name + ": [" + strings.Join(l.Items, ", ") + "]", Via: "Ansible variable " + l.Name})
			}
			// The change is made where the list is defined.
			ep.File, ep.Line = lists[0].File, lists[0].KeyLine
			ep.Attrs["via"] = "ansible-list"
			ep.Attrs["template"] = s.rel
		} else {
			ep.Templated = true
		}
	default:
		ep.File, ep.Line = s.rel, d.Line
		ep.GroupsSet, ep.GroupsRaw = true, d.Value
		ep.Groups = ApplyList(d.Value, DefaultKex(ep.StackVersion))
		if mod, _ := SplitList(d.Value); mod != "" {
			ep.Attrs["kex_modifier"] = mod
		}
		ep.Sources = append(ep.Sources, src("groups", s.rel, d))
	}
	if u.df != nil {
		if st, ok := u.df.Final(); ok {
			ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: u.df.Path, Line: st.Line, Text: st.Image})
		}
	}
	return ep
}

// hostKeyEndpoint describes the host keys of one sshd.
func (sc *scanResult) hostKeyEndpoint(u *unit) finding.Endpoint {
	ep := u.base(KindHostKey, "hostkey", "sshd host keys")
	var paths, types []string
	first := true
	for _, l := range u.all("hostkey") {
		if first {
			ep.File, ep.Line = l.s.rel, l.d.Line
			first = false
		}
		if l.d.Templated {
			ep.Sources = append(ep.Sources, src("template", l.s.rel, l.d))
			if list := sc.resolveLoopList(l.s, l.d); list != nil {
				for _, p := range list.Items {
					paths, types = append(paths, p), append(types, HostKeyTypeOfPath(p))
				}
				ep.File, ep.Line = list.File, list.KeyLine
				ep.Attrs["via"], ep.Attrs["template"] = "ansible-list", l.s.rel
				ep.Sources = append(ep.Sources, finding.Source{Role: "value", File: list.File, Line: list.KeyLine, Text: list.Name + ": [" + strings.Join(list.Items, ", ") + "]", Via: "Ansible variable " + list.Name})
			} else {
				ep.Templated = true
				ep.GroupsRaw = l.d.Value
			}
			continue
		}
		p := strings.Trim(l.d.Value, `"`)
		paths, types = append(paths, p), append(types, HostKeyTypeOfPath(p))
		ep.Sources = append(ep.Sources, src("host_key", l.s.rel, l.d))
	}
	if templateMentions(u.root, "HostKey") && ep.Attrs["via"] == "" && !ep.Templated {
		// Template code adds or removes HostKey lines on some hosts.
		ep.Templated = true
		ep.GroupsRaw = "HostKey lines computed by template code"
	}
	ep.Attrs["host_keys"] = strings.Join(paths, ",")
	ep.Attrs["host_key_types"] = strings.Join(types, ",")
	for _, key := range []string{"hostkeyalgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes"} {
		if s, d := u.effective(key); d != nil {
			ep.Attrs[key] = d.Value
			if first {
				ep.File, ep.Line = s.rel, d.Line
			}
			ep.Sources = append(ep.Sources, src(key, s.rel, d))
		}
	}
	if u.df != nil {
		if st, ok := u.df.Final(); ok {
			ep.Sources = append(ep.Sources, finding.Source{Role: "base_image", File: u.df.Path, Line: st.Line, Text: st.Image})
		}
	}
	return ep
}

// Detect implements stack.Stack.
func (Stack) Detect(r *repo.Repo) ([]finding.Endpoint, error) {
	sc := scan(r)
	var eps []finding.Endpoint
	for _, u := range sc.units {
		eps = append(eps, sc.kexEndpoint(u), sc.hostKeyEndpoint(u))
	}
	for _, s := range sc.sources {
		if !s.server {
			if ep, ok := sc.clientEndpoint(s); ok {
				eps = append(eps, ep)
			}
		}
	}
	for _, k := range keygenSites(r) {
		eps = append(eps, keygenEndpoint(k))
	}
	held := map[string]bool{}
	for _, h := range keyHolders(r) {
		eps = append(eps, holderEndpoint(h))
		for _, k := range h.keys {
			held[k.rel+"\x00"+k.key.Fingerprint] = true
		}
	}
	for _, ep := range keyInventory(r) {
		// Keys a holder endpoint covers, and Terraform-generated keys (their
		// generation site is an endpoint), are not listed twice.
		if ep.Attrs["kind"] == KindUserKey && (held[ep.File+"\x00"+ep.Attrs["fingerprint"]] || strings.HasPrefix(ep.Attrs["source"], "terraform tls_private_key")) {
			continue
		}
		eps = append(eps, ep)
	}
	sort.SliceStable(eps, func(i, j int) bool {
		if eps[i].File != eps[j].File {
			return eps[i].File < eps[j].File
		}
		if eps[i].Line != eps[j].Line {
			return eps[i].Line < eps[j].Line
		}
		return eps[i].Attrs["kind"] < eps[j].Attrs["kind"]
	})
	return eps, nil
}

func (sc *scanResult) find(id string) (*unit, string) {
	for _, u := range sc.units {
		for _, aspect := range []string{"kex", "hostkey"} {
			if finding.MakeID("openssh", u.root.rel, u.root.embedded+"\x00"+aspect) == id {
				return u, aspect
			}
		}
	}
	return nil, ""
}

// embeddedConfigs finds sshd_config text inside YAML: Kubernetes ConfigMap
// data keys and cloud-init write_files entries.
func embeddedConfigs(rel string, data []byte) []*source {
	if !bytes.Contains(data, []byte("sshd_config")) {
		return nil
	}
	var out []*source
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		walkYAML(&doc, func(m *yaml.Node) {
			for i := 0; i+1 < len(m.Content); i += 2 {
				k, v := m.Content[i], m.Content[i+1]
				label := ""
				switch {
				case v.Kind == yaml.ScalarNode && strings.Contains(v.Value, "\n") && serverNameRE.MatchString(strings.ToLower(k.Value)):
					label = "key " + k.Value
				case k.Value == "content" && v.Kind == yaml.ScalarNode && strings.Contains(v.Value, "\n"):
					for j := 0; j+1 < len(m.Content); j += 2 {
						if m.Content[j].Value == "path" && serverNameRE.MatchString(strings.ToLower(m.Content[j+1].Value)) {
							label = "write_files " + m.Content[j+1].Value
						}
					}
				}
				if label == "" || (v.Style != yaml.LiteralStyle && v.Style != yaml.FoldedStyle) {
					continue
				}
				start, end := blockRange(data, v.Line, k.Column)
				cfg := ParseRange(data, start, end)
				if words(cfg, serverWords) > 0 {
					out = append(out, &source{rel: rel, cfg: cfg, server: true, embedded: label})
				}
			}
		})
	}
	return out
}

func walkYAML(n *yaml.Node, f func(mapping *yaml.Node)) {
	if n.Kind == yaml.MappingNode {
		f(n)
	}
	for _, c := range n.Content {
		walkYAML(c, f)
	}
}

// blockRange returns the byte range of a block scalar's content: the lines
// after headerLine that are blank or indented deeper than the key column.
func blockRange(data []byte, headerLine, keyColumn int) (start, end int) {
	line, pos := 1, 0
	for pos < len(data) && line <= headerLine {
		if i := bytes.IndexByte(data[pos:], '\n'); i >= 0 {
			pos += i + 1
		} else {
			pos = len(data)
		}
		line++
	}
	start, end = pos, pos
	for pos < len(data) {
		eol := bytes.IndexByte(data[pos:], '\n')
		next := len(data)
		if eol >= 0 {
			next = pos + eol + 1
		}
		text := strings.TrimRight(string(data[pos:next]), "\r\n")
		indent := len(text) - len(strings.TrimLeft(text, " "))
		if strings.TrimSpace(text) != "" && indent < keyColumn {
			break
		}
		pos = next
		if strings.TrimSpace(text) != "" {
			end = next
		}
	}
	return start, end
}

// Images returns the stock image names this stack tests on.
func Images() []string { return []string{images.OpenSSH96, images.OpenSSH102, images.OpenSSH106} }
