// Package image reads Dockerfiles and knows which TLS library common base
// images ship. Static knowledge here only steers the first classification:
// the sandbox reads the real library version from the running container.
package image

import (
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/pledge-dev/pledge/internal/repo"
)

// Stage is one FROM in a Dockerfile.
type Stage struct {
	Image string // as written, ARG defaults substituted
	Name  string // AS name
	Line  int
	Start int // byte range of the image reference, for structured edits
	End   int
}

// Dockerfile is a parsed Dockerfile.
type Dockerfile struct {
	Path     string
	Data     []byte
	Stages   []Stage
	Copies   []string // source and destination arguments of COPY/ADD lines
	Installs []string // package names passed to apt-get/apk/dnf install
	Env      map[string]string
}

var (
	fromRE    = regexp.MustCompile(`(?i)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?`)
	argRE     = regexp.MustCompile(`(?i)^\s*ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)`)
	envRE     = regexp.MustCompile(`(?i)^\s*ENV\s+(.+)$`)
	copyRE    = regexp.MustCompile(`(?i)^\s*(?:COPY|ADD)\s+(.+)$`)
	installRE = regexp.MustCompile(`(?:apt-get|apt|apk|dnf|yum|microdnf)\s+(?:-\S+\s+)*(?:install|add)\s+([^&|;]+)`)
)

// Parse reads a Dockerfile.
func Parse(p string, data []byte) *Dockerfile {
	df := &Dockerfile{Path: p, Data: data, Env: map[string]string{}}
	args := map[string]string{}
	offset := 0
	// Join continuation lines for RUN parsing but keep offsets per raw line.
	lines := strings.SplitAfter(string(data), "\n")
	var cont strings.Builder
	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r\n")
		if m := argRE.FindStringSubmatch(line); m != nil {
			args[m[1]] = strings.Trim(m[2], `"'`)
		}
		if m := fromRE.FindStringSubmatchIndex(line); m != nil {
			ref := line[m[2]:m[3]]
			st := Stage{Image: substitute(ref, args), Line: i + 1, Start: offset + m[2], End: offset + m[3]}
			if m[4] >= 0 {
				st.Name = line[m[4]:m[5]]
			}
			df.Stages = append(df.Stages, st)
		}
		if m := copyRE.FindStringSubmatch(line); m != nil {
			for _, f := range strings.Fields(m[1]) {
				if !strings.HasPrefix(f, "--") {
					df.Copies = append(df.Copies, strings.Trim(f, `"[],`))
				}
			}
		}
		if m := envRE.FindStringSubmatch(line); m != nil {
			for _, kv := range strings.Fields(m[1]) {
				if k, v, ok := strings.Cut(kv, "="); ok {
					df.Env[k] = strings.Trim(v, `"'`)
				}
			}
			if f := strings.Fields(m[1]); len(f) == 2 && !strings.Contains(f[0], "=") {
				df.Env[f[0]] = strings.Trim(f[1], `"'`)
			}
		}
		cont.WriteString(strings.TrimSuffix(strings.TrimSpace(line), `\`))
		cont.WriteString(" ")
		if !strings.HasSuffix(strings.TrimSpace(line), `\`) {
			for _, m := range installRE.FindAllStringSubmatch(cont.String(), -1) {
				for _, pkg := range strings.Fields(m[1]) {
					if !strings.HasPrefix(pkg, "-") {
						df.Installs = append(df.Installs, pkg)
					}
				}
			}
			cont.Reset()
		}
		offset += len(raw)
	}
	return df
}

func substitute(ref string, args map[string]string) string {
	for k, v := range args {
		ref = strings.ReplaceAll(ref, "${"+k+"}", v)
		ref = strings.ReplaceAll(ref, "$"+k, v)
	}
	return ref
}

// Final returns the last stage, the one the running image is built from.
// Stages that start from an earlier stage are followed back to a real image.
func (d *Dockerfile) Final() (Stage, bool) {
	if len(d.Stages) == 0 {
		return Stage{}, false
	}
	st := d.Stages[len(d.Stages)-1]
	for hops := 0; hops < len(d.Stages); hops++ {
		found := false
		for _, other := range d.Stages {
			if other.Name != "" && strings.EqualFold(other.Name, st.Image) {
				st, found = other, true
				break
			}
		}
		if !found {
			break
		}
	}
	return st, true
}

// SetImage returns the Dockerfile with one stage's image reference replaced.
func (d *Dockerfile) SetImage(st Stage, image string) []byte {
	out := make([]byte, 0, len(d.Data)+len(image))
	out = append(out, d.Data[:st.Start]...)
	out = append(out, image...)
	return append(out, d.Data[st.End:]...)
}

// IsDockerfile reports whether a path looks like a Dockerfile.
func IsDockerfile(p string) bool {
	b := strings.ToLower(path.Base(p))
	return b == "dockerfile" || strings.HasPrefix(b, "dockerfile.") || strings.HasSuffix(b, ".dockerfile") || b == "containerfile"
}

// All parses every Dockerfile in the repository.
func All(r *repo.Repo) []*Dockerfile {
	var out []*Dockerfile
	for _, f := range r.Files() {
		if !IsDockerfile(f) {
			continue
		}
		data, err := r.Read(f)
		if err != nil {
			continue
		}
		if df := Parse(f, data); len(df.Stages) > 0 {
			out = append(out, df)
		}
	}
	return out
}

// Nearest picks the Dockerfile most likely to ship the given file: one that
// copies it (or its directory), else the closest one up the directory tree.
func Nearest(dfs []*Dockerfile, file string) *Dockerfile {
	var best *Dockerfile
	bestScore := -1
	for _, df := range dfs {
		dir := path.Dir(df.Path)
		score := -1
		rel := file
		within := dir == "." || strings.HasPrefix(file, dir+"/")
		if within && dir != "." {
			rel = strings.TrimPrefix(file, dir+"/")
		}
		if within {
			score = 10 + strings.Count(dir, "/")
			for _, c := range df.Copies {
				c = strings.TrimPrefix(path.Clean(c), "./")
				if c == rel || c == path.Base(file) || (c != "." && strings.HasPrefix(rel, c+"/")) {
					score += 100
				}
				if c == "." {
					score += 20
				}
			}
		}
		if score > bestScore {
			best, bestScore = df, score
		}
	}
	return best
}

// Facts is what a base image is known to contain.
type Facts struct {
	OS             string // e.g. "Ubuntu 24.04"
	Stack          string // e.g. "nginx"
	StackVersion   string
	Library        string // TLS library the stack links against
	LibraryVersion string
}

func splitRef(ref string) (name, tag string) {
	ref = strings.TrimPrefix(ref, "docker.io/")
	ref = strings.TrimPrefix(ref, "library/")
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i >= 0 && !strings.Contains(ref[i:], "/") {
		return ref[:i], ref[i+1:]
	}
	return ref, "latest"
}

// floatingMinor reports whether a tag is a bare "major.minor": a tag the
// publisher keeps rebuilding, unlike a patch-pinned one.
func floatingMinor(tag string) bool { return floatingRE.MatchString(tag) }

var floatingRE = regexp.MustCompile(`^\d+\.\d+$`)

var verRE = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?`)

func ver(tag string) (major, minor int, ok bool) {
	m := verRE.FindStringSubmatch(tag)
	if m == nil {
		return 0, 0, false
	}
	major, _ = strconv.Atoi(m[1])
	if m[2] != "" {
		minor, _ = strconv.Atoi(m[2])
	}
	return major, minor, true
}

func debianOpenSSL(tag string) (osName, v string) {
	switch {
	case strings.Contains(tag, "trixie") || tag == "13" || strings.HasPrefix(tag, "13-") || strings.HasPrefix(tag, "13."):
		return "Debian 13", "3.5.1"
	case strings.Contains(tag, "bookworm") || tag == "12" || strings.HasPrefix(tag, "12-") || strings.HasPrefix(tag, "12."):
		return "Debian 12", "3.0.15"
	case strings.Contains(tag, "bullseye") || tag == "11" || strings.HasPrefix(tag, "11-") || strings.HasPrefix(tag, "11."):
		return "Debian 11", "1.1.1"
	case strings.Contains(tag, "buster"):
		return "Debian 10", "1.1.1"
	}
	return "", ""
}

func alpineOpenSSL(major, minor int) string {
	switch {
	case major == 3 && minor >= 22:
		return "3.5.0"
	case major == 3 && minor >= 20:
		return "3.3.2"
	case major == 3 && minor >= 17:
		return "3.1.4"
	case major == 3 && minor >= 15:
		return "1.1.1"
	}
	return ""
}

// Lookup returns what is known about an image reference.
func Lookup(ref string) (Facts, bool) {
	name, tag := splitRef(ref)
	major, minor, hasVer := ver(tag)
	alpine := strings.Contains(tag, "alpine")
	switch name {
	case "ubuntu":
		v := map[string]string{"20.04": "1.1.1", "focal": "1.1.1", "22.04": "3.0.2", "jammy": "3.0.2",
			"24.04": "3.0.13", "noble": "3.0.13", "25.04": "3.4.1", "plucky": "3.4.1", "25.10": "3.5.3",
			"26.04": "3.5.5", "resolute": "3.5.5"}[tag]
		if v == "" {
			return Facts{}, false
		}
		return Facts{OS: "Ubuntu " + tag, Library: "OpenSSL", LibraryVersion: v}, true
	case "debian":
		if osName, v := debianOpenSSL(tag); v != "" {
			return Facts{OS: osName, Library: "OpenSSL", LibraryVersion: v}, true
		}
	case "alpine":
		if hasVer {
			if v := alpineOpenSSL(major, minor); v != "" {
				return Facts{OS: "Alpine " + tag, Library: "OpenSSL", LibraryVersion: v}, true
			}
		}
	case "nginx", "nginxinc/nginx-unprivileged":
		if !hasVer {
			return Facts{Stack: "nginx"}, true
		}
		f := Facts{Stack: "nginx", StackVersion: strings.SplitN(tag, "-", 2)[0], Library: "OpenSSL"}
		switch {
		case alpine && (major > 1 || minor >= 29):
			f.LibraryVersion = "3.5.0"
		case alpine && minor >= 27:
			f.LibraryVersion = "3.3.2"
		case alpine:
			f.LibraryVersion = "3.1.4"
		case major > 1 || minor >= 29:
			f.LibraryVersion, f.OS = "3.5.1", "Debian 13"
		case minor >= 25:
			f.LibraryVersion, f.OS = "3.0.15", "Debian 12"
		default:
			f.LibraryVersion, f.OS = "1.1.1", "Debian 11"
		}
		return f, true
	case "haproxy", "haproxytech/haproxy-alpine", "haproxytech/haproxy-debian", "haproxytech/haproxy-ubuntu":
		f := Facts{Stack: "haproxy", Library: "OpenSSL"}
		if hasVer {
			f.StackVersion = strings.SplitN(tag, "-", 2)[0]
			osName, debian := debianOpenSSL(tag)
			switch {
			case alpine:
				f.LibraryVersion = "3.3.2"
				if major > 3 || (major == 3 && minor >= 2) {
					f.LibraryVersion = "3.5.0"
				}
			case debian != "":
				// The tag names its Debian release.
				f.LibraryVersion, f.OS = debian, osName
			case name == "haproxy" && floatingMinor(tag) && major >= 3:
				// Checked by running them (haproxy -vv): the floating haproxy:3.0
				// and haproxy:3.2 tags are rebuilt on Debian 13 and link OpenSSL 3.5.
				f.LibraryVersion, f.OS = "3.5.1", "Debian 13"
			}
			// Anything else (a patch-pinned tag, an older branch) depends on
			// when the image was built; the sandbox reads it from the container.
		}
		return f, true
	case "httpd":
		f := Facts{Stack: "apache", Library: "OpenSSL"}
		if hasVer {
			f.StackVersion = strings.SplitN(tag, "-", 2)[0]
			osName, debian := debianOpenSSL(tag)
			switch {
			case alpine:
			case debian != "":
				f.LibraryVersion, f.OS = debian, osName
			case floatingMinor(tag) && major == 2 && minor == 4:
				// Checked by running it: httpd:2.4 is built on Debian 13 and links OpenSSL 3.5.
				f.LibraryVersion, f.OS = "3.5.1", "Debian 13"
			}
		}
		return f, true
	case "golang":
		if hasVer {
			return Facts{Stack: "go", Library: "Go", LibraryVersion: fmt.Sprintf("%d.%d", major, minor), StackVersion: fmt.Sprintf("%d.%d", major, minor)}, true
		}
	case "node":
		if hasVer {
			return Facts{Stack: "node", Library: "node", LibraryVersion: fmt.Sprintf("%d.%d", major, minor), StackVersion: fmt.Sprint(major)}, true
		}
	case "eclipse-temurin", "openjdk", "amazoncorretto", "ibm-semeru-runtimes":
		if hasVer {
			return Facts{Stack: "java", Library: "jdk", LibraryVersion: fmt.Sprint(major), StackVersion: fmt.Sprint(major)}, true
		}
	case "envoyproxy/envoy", "envoyproxy/envoy-distroless", "envoyproxy/envoy-alpine":
		f := Facts{Stack: "envoy", Library: "BoringSSL"}
		if hasVer {
			f.StackVersion = fmt.Sprintf("%d.%d", major, minor)
		}
		return f, true
	case "caddy":
		return Facts{Stack: "caddy", Library: "Go"}, true
	case "traefik":
		return Facts{Stack: "traefik", Library: "Go"}, true
	case "python":
		f := Facts{Stack: "python", Library: "OpenSSL"}
		if hasVer {
			f.StackVersion = fmt.Sprintf("%d.%d", major, minor)
		}
		if _, v := debianOpenSSL(tag); v != "" {
			f.LibraryVersion = v
		}
		return f, true
	}
	return Facts{}, false
}

// Upgrade proposes the smallest base image change that brings a TLS library
// with ML-KEM. ok is false when no safe mechanical upgrade is known.
func Upgrade(ref string) (string, bool) {
	name, tag := splitRef(ref)
	prefix := strings.TrimSuffix(ref, ":"+tag)
	if !strings.Contains(ref, ":") {
		prefix = ref
	}
	major, minor, hasVer := ver(tag)
	suffix := ""
	if i := strings.Index(tag, "-"); i >= 0 {
		suffix = tag[i:]
	}
	switch name {
	case "ubuntu":
		switch tag {
		case "20.04", "22.04", "24.04", "25.04", "focal", "jammy", "noble", "plucky":
			return prefix + ":26.04", true
		}
	case "debian":
		for _, old := range []string{"bookworm", "bullseye", "buster"} {
			if strings.Contains(tag, old) {
				return prefix + ":" + strings.Replace(tag, old, "trixie", 1), true
			}
		}
		if tag == "12" || tag == "11" || strings.HasPrefix(tag, "12-") || strings.HasPrefix(tag, "11-") {
			return prefix + ":13" + suffix, true
		}
	case "alpine":
		if hasVer && major == 3 && minor < 22 {
			return prefix + ":3.22", true
		}
	case "nginx", "nginxinc/nginx-unprivileged":
		if hasVer && major == 1 && minor < 29 {
			for _, old := range []string{"-bookworm", "-bullseye"} {
				suffix = strings.Replace(suffix, old, "", 1)
			}
			return prefix + ":1.29" + suffix, true
		}
	case "haproxy":
		if !hasVer {
			break
		}
		if strings.Contains(tag, "alpine") {
			if major < 3 || (major == 3 && minor < 2) {
				return prefix + ":3.2" + suffix, true
			}
			break
		}
		for _, old := range []string{"-bookworm", "-bullseye"} {
			suffix = strings.Replace(suffix, old, "", 1)
		}
		if major < 3 {
			// Branches before 3.0 are not known to be rebuilt on Debian 13.
			return prefix + ":3.2" + suffix, true
		}
		// Same branch, floating tag: rebuilt on Debian 13 with OpenSSL 3.5.
		if next := fmt.Sprintf("%d.%d%s", major, minor, suffix); next != tag {
			return prefix + ":" + next, true
		}
	case "httpd":
		if !hasVer || major != 2 || minor != 4 || strings.Contains(tag, "alpine") {
			break
		}
		for _, old := range []string{"-bookworm", "-bullseye"} {
			suffix = strings.Replace(suffix, old, "", 1)
		}
		if next := "2.4" + suffix; next != tag {
			return prefix + ":" + next, true
		}
	case "golang":
		if hasVer && major == 1 && minor < 24 {
			for _, old := range []string{"bookworm", "bullseye"} {
				suffix = strings.Replace(suffix, old, "trixie", 1)
			}
			suffix = regexp.MustCompile(`alpine3\.\d+`).ReplaceAllString(suffix, "alpine")
			return prefix + ":1.24" + suffix, true
		}
	case "node":
		if hasVer && major < 24 {
			for _, old := range []string{"bookworm", "bullseye"} {
				suffix = strings.Replace(suffix, old, "trixie", 1)
			}
			suffix = regexp.MustCompile(`alpine3\.\d+`).ReplaceAllString(suffix, "alpine")
			return prefix + ":24" + suffix, true
		}
	case "python":
		// Python 3.15 is the first with SSLContext.set_groups. Only the tag
		// verified to ship it with OpenSSL 3.5 (3.15-slim, Debian 13) is offered.
		if hasVer && major == 3 && minor < 15 && strings.HasPrefix(suffix, "-slim") && !strings.Contains(suffix, "alpine") {
			return prefix + ":3.15-slim", true
		}
	case "eclipse-temurin":
		// eclipse-temurin:27 was verified to negotiate X25519MLKEM768; its
		// -jre and distribution-specific tags were not, so they are not offered.
		if hasVer && major < 27 && (suffix == "" || suffix == "-jdk") {
			return prefix + ":27", true
		}
	}
	return "", false
}
