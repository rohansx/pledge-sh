// Package openssh finds OpenSSH server and client configuration and public
// key material in a repository, moves server key exchange to the hybrid the
// policy asks for, and stages the host key rotation to ssh-mldsa44-ed25519.
//
// Detection uses deterministic parsers only. Private keys are never read:
// every file access goes through repo.Repo, which refuses them.
package openssh

import (
	"path"
	"regexp"
	"strings"
)

// Directive is one keyword line of an sshd_config or ssh_config.
type Directive struct {
	Key   string // lower-cased keyword
	Name  string // keyword as written
	Value string // argument text, comments and surrounding space removed
	Line  int    // 1-based line in the file
	// Byte ranges in the file: the whole line without its newline, and the value.
	Start, End       int
	ValStart, ValEnd int
	// Block is the Match or Host line this directive sits under ("" for the
	// global section).
	Block string
	// Templated is set when the value holds a template expression.
	Templated bool
}

// Config is a parsed configuration, or a configuration embedded in a larger
// file (a ConfigMap, cloud-init user data).
type Config struct {
	Data []byte // the whole file
	Dirs []*Directive
	// TemplateLogic is set when the file holds template control statements,
	// so some lines exist only on some hosts.
	TemplateLogic bool
}

var (
	keywordRE  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*$`)
	templateRE = regexp.MustCompile(`\{\{|\{%|<%|\$\{|\$OUT|<<`)
)

// inlineJoinRE matches a whole directive written as one Jinja expression
// that joins a keyword and a list variable.
var inlineJoinRE = regexp.MustCompile(`^\{\{-?\s*'([A-Za-z]+) '\s*~\s*([A-Za-z_]\w*)\s*\|\s*join\(\s*['"],['"]\s*\)(?:\s+if\s+[A-Za-z_]\w*)?\s*-?\}\}$`)

// Parse reads a whole file.
func Parse(data []byte) *Config { return ParseRange(data, 0, len(data)) }

// ParseRange reads the lines of data[start:end]. Leading indentation is
// ignored, as OpenSSH does, which also makes it work for configuration
// embedded in an indented YAML block scalar.
func ParseRange(data []byte, start, end int) *Config {
	cfg := &Config{Data: data}
	block := ""
	line := 1 + strings.Count(string(data[:start]), "\n")
	inTemplate := false // inside a multi-line template code block
	for pos := start; pos < end; line++ {
		eol := pos
		for eol < end && data[eol] != '\n' {
			eol++
		}
		lineStart, next := pos, eol+1
		pos = next
		text := string(data[lineStart:eol])
		text = strings.TrimRight(text, "\r")
		trimmed := strings.TrimLeft(text, " \t")
		indent := len(text) - len(trimmed)
		trimmed = strings.TrimRight(trimmed, " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		// Template control lines and embedded code are not directives.
		if inTemplate {
			if text == "}" {
				inTemplate = false
			}
			continue
		}
		if m := inlineJoinRE.FindStringSubmatch(trimmed); m != nil && keywordRE.MatchString(m[1]) {
			// {{ 'KexAlgorithms ' ~ sshd_kex_algorithms | join(',') if sshd_kex_algorithms }}
			// (konstruktoid/ansible-role-hardening) renders the same line as
			// "KexAlgorithms {{ sshd_kex_algorithms | join(',') }}": read it as
			// that directive, so the list is traced to where it is defined.
			cfg.TemplateLogic = true
			d := &Directive{Key: strings.ToLower(m[1]), Name: m[1], Value: "{{ " + m[2] + " | join(',') }}", Line: line,
				Start: lineStart, End: lineStart + len(text), ValStart: lineStart + indent, ValEnd: lineStart + indent + len(trimmed),
				Templated: true, Block: block}
			cfg.Dirs = append(cfg.Dirs, d)
			continue
		}
		if strings.HasPrefix(trimmed, "{%") || strings.HasPrefix(trimmed, "{#") || strings.HasPrefix(trimmed, "<%") || strings.HasPrefix(trimmed, "{{") {
			cfg.TemplateLogic = true
			continue
		}
		if text == "{" {
			// Text::Template code block (ovh/the-bastion): Perl until the
			// closing brace in column one.
			cfg.TemplateLogic = true
			inTemplate = true
			continue
		}
		// Keyword, then whitespace or "=", then arguments.
		kwEnd := strings.IndexAny(trimmed, " \t=")
		if kwEnd < 0 {
			continue
		}
		name := trimmed[:kwEnd]
		if !keywordRE.MatchString(name) {
			continue
		}
		rest := trimmed[kwEnd:]
		val := strings.TrimLeft(rest, " \t")
		if strings.HasPrefix(val, "=") {
			val = strings.TrimLeft(val[1:], " \t")
		}
		valOff := indent + len(trimmed) - len(val)
		// A trailing comment is not part of the value.
		if i := strings.Index(val, " #"); i >= 0 && !strings.Contains(val, "\"") {
			val = strings.TrimRight(val[:i], " \t")
		}
		if val == "" {
			continue
		}
		d := &Directive{Key: strings.ToLower(name), Name: name, Value: val, Line: line,
			Start: lineStart, End: lineStart + len(text), ValStart: lineStart + valOff, ValEnd: lineStart + valOff + len(val),
			Templated: templateRE.MatchString(val)}
		if d.Key == "match" || d.Key == "host" {
			block = name + " " + val
			d.Block = block
			cfg.Dirs = append(cfg.Dirs, d)
			continue
		}
		d.Block = block
		cfg.Dirs = append(cfg.Dirs, d)
	}
	return cfg
}

// Find returns the directives with the given keyword, in file order.
func (c *Config) Find(key string) []*Directive {
	key = strings.ToLower(key)
	var out []*Directive
	for _, d := range c.Dirs {
		if d.Key == key {
			out = append(out, d)
		}
	}
	return out
}

// Global returns the directives with the given keyword outside any Match or
// Host block.
func (c *Config) Global(key string) []*Directive {
	var out []*Directive
	for _, d := range c.Find(key) {
		if d.Block == "" {
			out = append(out, d)
		}
	}
	return out
}

// SplitList splits an algorithm list and its optional modifier.
func SplitList(value string) (modifier string, names []string) {
	value = strings.Trim(strings.TrimSpace(value), `"`)
	if value != "" && strings.ContainsRune("+-^", rune(value[0])) {
		modifier, value = value[:1], value[1:]
	}
	for _, n := range strings.Split(value, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	return modifier, names
}

// ApplyList computes the effective algorithm list from a configured value
// and the defaults it modifies, with OpenSSH's semantics: a plain list
// replaces the defaults, "+" appends, "-" removes (wildcards allowed) and
// "^" moves the named algorithms to the head.
func ApplyList(value string, defaults []string) []string {
	mod, names := SplitList(value)
	has := func(list []string, s string) bool {
		for _, x := range list {
			if x == s {
				return true
			}
		}
		return false
	}
	switch mod {
	case "+":
		out := append([]string{}, defaults...)
		for _, n := range names {
			if !has(out, n) {
				out = append(out, n)
			}
		}
		return out
	case "-":
		var out []string
		for _, d := range defaults {
			drop := false
			for _, pat := range names {
				if ok, _ := path.Match(pat, d); ok {
					drop = true
				}
			}
			if !drop {
				out = append(out, d)
			}
		}
		return out
	case "^":
		out := append([]string{}, names...)
		for _, d := range defaults {
			if !has(out, d) {
				out = append(out, d)
			}
		}
		return out
	}
	return names
}

// DefaultKex returns the server's default KexAlgorithms for an OpenSSH
// version ("" means unknown, treated as current). The 9.6, 10.2 and 10.6
// lists were read from the wire of real servers; 9.9 is from its release
// notes.
func DefaultKex(version string) []string {
	classical := []string{"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"}
	dh := []string{"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}
	v, ok := versionNumber(version)
	switch {
	case !ok || v >= 1000:
		return append([]string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}, classical...)
	case v >= 909:
		return append(append([]string{"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256"}, classical...), dh...)
	case v >= 900:
		return append(append([]string{"sntrup761x25519-sha512@openssh.com"}, classical...), dh...)
	}
	return append(classical, dh...)
}

// versionNumber turns "10.6p2" into 1006.
func versionNumber(version string) (int, bool) {
	m := regexp.MustCompile(`(\d+)\.(\d+)`).FindStringSubmatch(version)
	if m == nil {
		return 0, false
	}
	major, minor := 0, 0
	for _, c := range m[1] {
		major = major*10 + int(c-'0')
	}
	for _, c := range m[2] {
		minor = minor*10 + int(c-'0')
	}
	return major*100 + minor, true
}

// HostKeyTypeOfPath infers the key type from a conventional host key file
// name ("/etc/ssh/ssh_host_ed25519_key" is "ed25519"). The file itself is
// never opened.
func HostKeyTypeOfPath(p string) string {
	m := regexp.MustCompile(`ssh_host_([a-z0-9_]+?)_key$`).FindStringSubmatch(path.Base(strings.Trim(p, `"`)))
	if m == nil {
		return ""
	}
	return m[1]
}

// HybridHostKeyType is the ssh-keygen -t name of the hybrid key type.
const HybridHostKeyType = "mldsa44_ed25519"
