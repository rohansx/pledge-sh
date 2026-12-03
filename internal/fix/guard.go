// Package fix runs the agent loop: confirm the finding with a baseline
// handshake, apply the recipe, build, verify, and retry at most three times.
//
// The rules the agent cannot break are enforced here, outside the agent:
// the diff guard decides which files may change, and only the harness decides
// whether a change worked.
package fix

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"

	"github.com/pledge-dev/pledge/internal/repo"
)

// Guard snapshots a working copy so every later change can be listed,
// checked against an allow list, rendered as a diff, or undone. It keeps its
// own git directory and never touches the repository's.
type Guard struct {
	work   string
	gitDir string
}

// NewGuard snapshots the working copy at dir.
func NewGuard(dir string) (*Guard, error) {
	gitDir, err := os.MkdirTemp("", "pledge-guard-")
	if err != nil {
		return nil, err
	}
	g := &Guard{work: dir, gitDir: gitDir}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "core.autocrlf", "false"},
		{"config", "core.fileMode", "true"},
		{"add", "-A", "-f"},
		{"-c", "user.name=pledge", "-c", "user.email=pledge@localhost", "commit", "-q", "--allow-empty", "-m", "baseline"},
	} {
		if out, err := g.git(args...); err != nil {
			os.RemoveAll(gitDir)
			return nil, fmt.Errorf("guard: git %s: %v: %s", args[0], err, out)
		}
	}
	return g, nil
}

func (g *Guard) git(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"--git-dir=" + g.gitDir, "--work-tree=" + g.work}, args...)...)
	cmd.Dir = g.work
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// Close deletes the snapshot.
func (g *Guard) Close() { os.RemoveAll(g.gitDir) }

// Changed lists files added, modified or deleted since the snapshot.
func (g *Guard) Changed() ([]string, error) {
	out, err := g.git("status", "--porcelain", "-uall", "--no-renames")
	if err != nil {
		return nil, fmt.Errorf("guard: %v: %s", err, out)
	}
	var files []string
	for _, line := range strings.Split(out, "\n") {
		if len(line) < 4 {
			continue
		}
		files = append(files, strings.Trim(line[3:], `"`))
	}
	sort.Strings(files)
	return files, nil
}

var testPathRE = regexp.MustCompile(`(?i)(^|/)(tests?|spec|specs|__tests__|e2e|testdata)/|_test\.[a-z]+$|\.test\.[a-z]+$|\.spec\.[a-z]+$|(^|/)\.github/workflows/`)

// IsTestPath reports whether a path belongs to the repository's tests or CI.
func IsTestPath(p string) bool { return testPathRE.MatchString(p) }

// Check fails when any changed file is outside the allow list, or is a
// private key or secret. An attempt that fails this check is discarded.
func (g *Guard) Check(allowed []string) error {
	changed, err := g.Changed()
	if err != nil {
		return err
	}
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	var bad []string
	for _, f := range changed {
		switch {
		case repo.IsSecretPath(f):
			bad = append(bad, f+" (private key or secret)")
		case !ok[f]:
			bad = append(bad, f+" (not related to the finding)")
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("diff check failed: %s", strings.Join(bad, ", "))
	}
	return nil
}

// Diff returns the change since the snapshot as a unified diff.
func (g *Guard) Diff() (string, error) {
	if out, err := g.git("add", "-A", "-N"); err != nil {
		return "", fmt.Errorf("guard: %v: %s", err, out)
	}
	out, err := g.git("diff", "--no-color", "--no-ext-diff", "HEAD")
	if err != nil {
		return "", fmt.Errorf("guard: %v: %s", err, out)
	}
	return out, nil
}

// Restore undoes every change since the snapshot.
func (g *Guard) Restore() error {
	if out, err := g.git("reset", "-q", "--hard", "HEAD"); err != nil {
		return fmt.Errorf("guard: %v: %s", err, out)
	}
	if out, err := g.git("clean", "-q", "-fdx"); err != nil {
		return fmt.Errorf("guard: %v: %s", err, out)
	}
	return nil
}
