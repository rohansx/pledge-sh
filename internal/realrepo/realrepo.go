// Package realrepo checks out real open-source repositories at pinned
// commits so tests run against code written by other people, not fixtures.
package realrepo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Pin is a repository at an exact commit.
type Pin struct {
	Repo   string // owner/name on GitHub
	Commit string
}

// Pinned repositories used across the test suite and the evaluation set.
var (
	H5BPNginx = Pin{"h5bp/server-configs-nginx", "d2f2c3e2fac76f429adb738894499b8fb756d2f3"}
)

func cacheDir() string {
	if d := os.Getenv("PLEDGE_REPO_CACHE"); d != "" {
		return d
	}
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "pledge-repos")
}

// Path returns the pristine cached checkout, fetching it if needed.
func Path(p Pin) (string, error) {
	dir := filepath.Join(cacheDir(), strings.ReplaceAll(p.Repo, "/", "__")+"@"+p.Commit)
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return dir, nil
	}
	tmp := dir + ".tmp"
	os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return "", err
	}
	steps := [][]string{
		{"git", "init", "-q"},
		{"git", "remote", "add", "origin", "https://github.com/" + p.Repo},
		{"git", "fetch", "-q", "--depth", "1", "origin", p.Commit},
		{"git", "checkout", "-q", "FETCH_HEAD"},
	}
	for _, s := range steps {
		cmd := exec.Command(s[0], s[1:]...)
		cmd.Dir = tmp
		if out, err := cmd.CombinedOutput(); err != nil {
			os.RemoveAll(tmp)
			return "", &fetchError{p, strings.TrimSpace(string(out)), err}
		}
	}
	if err := os.Rename(tmp, dir); err != nil {
		return "", err
	}
	return dir, nil
}

type fetchError struct {
	pin Pin
	out string
	err error
}

func (e *fetchError) Error() string {
	return "realrepo: fetch " + e.pin.Repo + "@" + e.pin.Commit + ": " + e.err.Error() + ": " + e.out
}

// Checkout returns a private, writable copy of the pinned repository for one
// test. The test is skipped when the repository cannot be fetched.
func Checkout(tb testing.TB, p Pin) string {
	tb.Helper()
	src, err := Path(p)
	if err != nil {
		tb.Skipf("cannot fetch real repository (offline?): %v", err)
	}
	dst := filepath.Join(tb.TempDir(), filepath.Base(p.Repo))
	if out, err := exec.Command("cp", "-a", src, dst).CombinedOutput(); err != nil {
		tb.Fatalf("copy: %v: %s", err, out)
	}
	return dst
}
