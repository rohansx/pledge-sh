// Package gitfake keeps bare git repositories on disk for the fake code hosts
// used in tests. Clients reach them over file://.
package gitfake

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Repos is a directory of bare repositories, <root>/<path>.git.
type Repos struct {
	Root string
}

// New creates an empty directory of repositories for the test.
func New(tb testing.TB) *Repos { return &Repos{Root: tb.TempDir()} }

// URL is the file:// base clients use as their git URL.
func (r *Repos) URL() string { return "file://" + r.Root }

func (r *Repos) bare(name string) string { return filepath.Join(r.Root, name+".git") }

func git(tb testing.TB, dir string, args ...string) string {
	tb.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=tester", "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// Exists reports whether a repository was added.
func (r *Repos) Exists(name string) bool {
	_, err := os.Stat(r.bare(name))
	return err == nil
}

// AddRepo publishes the files under src as one commit on main.
func (r *Repos) AddRepo(tb testing.TB, name, src string) {
	tb.Helper()
	bare := r.bare(name)
	os.MkdirAll(filepath.Dir(bare), 0o755)
	git(tb, r.Root, "init", "-q", "--bare", bare)
	git(tb, bare, "symbolic-ref", "HEAD", "refs/heads/main")
	work := tb.TempDir()
	if out, err := exec.Command("cp", "-a", src+"/.", work).CombinedOutput(); err != nil {
		tb.Fatalf("cp: %v %s", err, out)
	}
	os.RemoveAll(filepath.Join(work, ".git"))
	git(tb, work, "init", "-q")
	git(tb, work, "add", "-A")
	git(tb, work, "commit", "-q", "-m", "import")
	git(tb, work, "push", "-q", bare, "HEAD:refs/heads/main")
}

// Commit writes files to a branch (creating it from main) and returns the
// new commit.
func (r *Repos) Commit(tb testing.TB, name, branch string, files map[string]string) string {
	tb.Helper()
	work := tb.TempDir()
	git(tb, work, "clone", "-q", r.bare(name), ".")
	if branch != "main" {
		if _, err := exec.Command("git", "-C", work, "checkout", "-q", "-b", branch, "origin/"+branch).CombinedOutput(); err != nil {
			git(tb, work, "checkout", "-q", "-b", branch)
		}
	}
	for file, content := range files {
		p := filepath.Join(work, file)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	git(tb, work, "add", "-A")
	git(tb, work, "commit", "-q", "-m", "change")
	git(tb, work, "push", "-q", "origin", "HEAD:refs/heads/"+branch)
	return git(tb, work, "rev-parse", "HEAD")
}

// Ref returns the commit a branch points at, or "".
func (r *Repos) Ref(name, branch string) string {
	out, err := exec.Command("git", "-C", r.bare(name), "rev-parse", "--verify", "-q", "refs/heads/"+branch).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// HasCommit reports whether the repository holds the commit.
func (r *Repos) HasCommit(name, sha string) bool {
	return exec.Command("git", "-C", r.bare(name), "cat-file", "-e", sha+"^{commit}").Run() == nil
}

// File reads one file at a branch.
func (r *Repos) File(name, branch, path string) string {
	out, _ := exec.Command("git", "-C", r.bare(name), "show", "refs/heads/"+branch+":"+path).Output()
	return string(out)
}

// FastForward points branch to at the commit branch from holds, the way a
// fast-forward merge does, and returns that commit.
func (r *Repos) FastForward(tb testing.TB, name, from, to string) string {
	tb.Helper()
	sha := git(tb, r.bare(name), "rev-parse", "refs/heads/"+from)
	git(tb, r.bare(name), "update-ref", "refs/heads/"+to, sha)
	return sha
}
