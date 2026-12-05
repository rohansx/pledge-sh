package openssh

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pledge-dev/pledge/internal/image"
	"github.com/pledge-dev/pledge/internal/repo"
)

// runsOn is where a file's ssh or ssh-keygen runs, as far as the repository
// says: the OpenSSH version (lowest of several platforms) and how it is known.
type runsOn struct {
	Version string   // lowest known OpenSSH version, "" when none is known
	Source  string   // plain words: "the role's platforms (Debian trixie: OpenSSH 10.0p1, ...)"
	Unknown []string // platforms named whose OpenSSH is not known
	// Kind says what decides it: "dockerfile", "ci", "ansible-role", "path", or "".
	Kind  string
	Image string // the image, for Dockerfiles and CI containers
}

// Releases whose OpenSSH package version Pledge knows. Ubuntu 20.04, 22.04,
// 24.04, 25.04, 25.10 and 26.04 were read from real containers (`ssh -V`
// after installing openssh-client; 5 December 2026 for all but 24.04 and
// 26.04); the others are the versions the distributions list for their
// packages, since their mirrors are not reachable from this environment.
var debianCodenames = map[string]string{"buster": "7.9p1", "bullseye": "8.4p1", "bookworm": "9.2p1", "trixie": "10.0p1",
	"10": "7.9p1", "11": "8.4p1", "12": "9.2p1", "13": "10.0p1"}
var ubuntuCodenames = map[string]string{"xenial": "7.2p2", "bionic": "7.6p1", "focal": "8.2p1", "jammy": "8.9p1", "noble": "9.6p1",
	"plucky": "9.9p1", "questing": "10.0p2", "resolute": "10.2p1",
	"16.04": "7.2p2", "18.04": "7.6p1", "20.04": "8.2p1", "22.04": "8.9p1", "24.04": "9.6p1", "25.04": "9.9p1", "25.10": "10.0p2", "26.04": "10.2p1"}
var elReleases = map[string]string{"6": "5.3p1", "7": "7.4p1", "8": "8.0p1", "9": "8.7p1"}

func lowest(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	x, _ := versionNumber(a)
	y, _ := versionNumber(b)
	if y < x {
		return b
	}
	return a
}

// roleRoot returns the Ansible role directory a file belongs to, or "".
func roleRoot(rel string) string {
	dir := path.Dir(rel)
	for dir != "." && dir != "/" {
		switch path.Base(dir) {
		case "tasks", "templates", "defaults", "vars", "handlers", "files", "meta":
			return path.Dir(dir)
		}
		dir = path.Dir(dir)
	}
	return ""
}

// rolePlatforms reads galaxy_info.platforms from a role's meta/main.yml.
func rolePlatforms(r *repo.Repo, rel string) (runsOn, bool) {
	root := roleRoot(rel)
	if root == "" {
		return runsOn{}, false
	}
	var data []byte
	var err error
	for _, m := range []string{"meta/main.yml", "meta/main.yaml"} {
		if data, err = r.Read(path.Join(root, m)); err == nil {
			break
		}
	}
	if err != nil {
		return runsOn{}, false
	}
	var meta struct {
		GalaxyInfo struct {
			Platforms []struct {
				Name     string `yaml:"name"`
				Versions []any  `yaml:"versions"`
			} `yaml:"platforms"`
		} `yaml:"galaxy_info"`
	}
	if yaml.Unmarshal(data, &meta) != nil || len(meta.GalaxyInfo.Platforms) == 0 {
		return runsOn{}, false
	}
	ro := runsOn{Kind: "ansible-role"}
	var known []string
	for _, p := range meta.GalaxyInfo.Platforms {
		table := map[string]map[string]string{"debian": debianCodenames, "ubuntu": ubuntuCodenames, "el": elReleases}[strings.ToLower(p.Name)]
		for _, v := range p.Versions {
			name := strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
			if ver, ok := table[name]; ok {
				ro.Version = lowest(ro.Version, ver)
				known = append(known, fmt.Sprintf("%s %s: OpenSSH %s", p.Name, fmt.Sprint(v), ver))
			} else {
				ro.Unknown = append(ro.Unknown, p.Name+" "+fmt.Sprint(v))
			}
		}
	}
	ro.Source = "the platforms " + path.Join(root, "meta/main.yml") + " declares (" + strings.Join(known, ", ") + ")"
	if len(known) == 0 {
		ro.Source = "the platforms " + path.Join(root, "meta/main.yml") + " declares, none of whose OpenSSH version Pledge knows (" + strings.Join(ro.Unknown, ", ") + ")"
	}
	return ro, true
}

var (
	runsOnRE    = regexp.MustCompile(`^\s*runs-on:\s*\[?\s*["']?([A-Za-z0-9_.${} -]+?)["']?\s*\]?\s*$`)
	containerRE = regexp.MustCompile(`^\s*container:\s*(?:image:\s*)?["']?([^\s"'{}]+)["']?\s*$`)
	imageKeyRE  = regexp.MustCompile(`^\s*image:\s*["']?([^\s"'{}]+)["']?\s*$`)
	jobKeyRE    = regexp.MustCompile(`^  [A-Za-z0-9_-]+:\s*$`)
)

// ciRunner reads the runner of the GitHub Actions job that holds a line.
func ciRunner(data []byte, line int) (runsOn, bool) {
	lines := strings.Split(string(data), "\n")
	ro := runsOn{Kind: "ci"}
	found := false
	// The job is the nearest "  name:" key above the line.
	start := 0
	for i := line - 1; i >= 0 && i < len(lines); i-- {
		if jobKeyRE.MatchString(lines[i]) {
			start = i
			break
		}
	}
	for i := start; i < len(lines) && i < line; i++ {
		l := lines[i]
		if m := runsOnRE.FindStringSubmatch(l); m != nil {
			runner := strings.TrimSpace(m[1])
			found = true
			ro.Source = "the job's runner (runs-on: " + runner + ")"
			name, tag, _ := strings.Cut(runner, "-")
			if name == "ubuntu" {
				if v := ubuntuCodenames[tag]; v != "" {
					ro.Version = v
					ro.Source = fmt.Sprintf("the job's runner (runs-on: %s, whose Ubuntu %s ships OpenSSH %s)", runner, tag, v)
				} else {
					ro.Unknown = append(ro.Unknown, runner)
				}
			} else {
				ro.Unknown = append(ro.Unknown, runner)
			}
		}
		if m := containerRE.FindStringSubmatch(l); m != nil && m[1] != "" {
			found = true
			ro.Image = m[1]
			ro.Version = OpenSSHOfImage(m[1])
			ro.Unknown = nil
			ro.Source = "the job's container image " + m[1]
		} else if m := imageKeyRE.FindStringSubmatch(l); m != nil && i > 0 && strings.Contains(lines[i-1], "container:") {
			found = true
			ro.Image = m[1]
			ro.Version = OpenSSHOfImage(m[1])
			ro.Unknown = nil
			ro.Source = "the job's container image " + m[1]
		}
	}
	return ro, found
}

// dockerfileStage reads the image of the stage that holds a line.
func dockerfileStage(df *image.Dockerfile, line int) (runsOn, bool) {
	var st *image.Stage
	for i := range df.Stages {
		if df.Stages[i].Line <= line {
			st = &df.Stages[i]
		}
	}
	if st == nil {
		return runsOn{}, false
	}
	// A stage built FROM an earlier stage runs that stage's image.
	img := st.Image
	for hops := 0; hops < len(df.Stages); hops++ {
		next := ""
		for _, o := range df.Stages {
			if o.Name != "" && strings.EqualFold(o.Name, img) {
				next = o.Image
			}
		}
		if next == "" {
			break
		}
		img = next
	}
	ro := runsOn{Kind: "dockerfile", Image: img, Version: OpenSSHOfImage(img)}
	if ro.Version != "" {
		ro.Source = fmt.Sprintf("the image the Dockerfile builds on (%s, OpenSSH %s)", img, ro.Version)
	} else {
		ro.Source = "the image the Dockerfile builds on (" + img + "), whose OpenSSH version Pledge does not know"
		ro.Unknown = append(ro.Unknown, img)
	}
	return ro, true
}

// whereRuns works out the OpenSSH a file's commands run with.
func whereRuns(r *repo.Repo, rel string, data []byte, line int) runsOn {
	if image.IsDockerfile(rel) {
		if ro, ok := dockerfileStage(image.Parse(rel, data), line); ok {
			return ro
		}
	}
	if isCIFile(rel) {
		if ro, ok := ciRunner(data, line); ok {
			return ro
		}
	}
	if ro, ok := rolePlatforms(r, rel); ok {
		return ro
	}
	if v, release := HostReleaseOfPath(rel); v != "" {
		return runsOn{Kind: "path", Version: v, Source: release + " (OpenSSH " + v + "), named in the file's path"}
	}
	return runsOn{}
}

func isCIFile(rel string) bool {
	return strings.HasPrefix(rel, ".github/workflows/") || path.Base(rel) == ".gitlab-ci.yml" || strings.HasPrefix(rel, ".circleci/")
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
