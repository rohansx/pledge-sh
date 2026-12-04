package forge

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Git is the git transport for a host reached with one static token. The
// token travels in a request header given on the command line of each git
// invocation: it is never written to the clone's configuration, never placed
// in a URL, and is masked in any error text.
type Git struct {
	// Base holds the repositories as <Base>/<path>.git. file:// works for tests.
	Base string
	// User is the Basic-auth user name the host expects beside the token.
	User  string
	Token string
	// AuthorName and AuthorEmail sign Pledge's commits.
	AuthorName, AuthorEmail string
}

func (g Git) run(ctx context.Context, dir string, args ...string) (string, error) {
	full := []string{"-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"}
	if g.Token != "" && strings.HasPrefix(g.Base, "http") {
		basic := base64.StdEncoding.EncodeToString([]byte(g.User + ":" + g.Token))
		full = append(full, "-c", "http.extraHeader=Authorization: Basic "+basic)
	}
	if strings.HasPrefix(g.Base, "file://") {
		full = append(full, "-c", "protocol.file.allow=always")
	}
	cmd := exec.CommandContext(ctx, "git", append(full, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_LFS_SKIP_SMUDGE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, g.mask(strings.TrimSpace(string(out))))
	}
	return strings.TrimSpace(string(out)), nil
}

func (g Git) mask(msg string) string {
	if g.Token == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, g.Token, "***")
	return strings.ReplaceAll(msg, base64.StdEncoding.EncodeToString([]byte(g.User+":"+g.Token)), "***")
}

func (g Git) remote(repo string) string {
	return strings.TrimRight(g.Base, "/") + "/" + repo + ".git"
}

// Checkout clones one ref of a repository into dir (which must not exist or
// be empty) and returns the commit. An empty ref means the default branch.
func (g Git) Checkout(ctx context.Context, repo, ref, dir string) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if _, err := g.run(ctx, dir, "init", "-q"); err != nil {
		return "", err
	}
	if _, err := g.run(ctx, dir, "remote", "add", "origin", g.remote(repo)); err != nil {
		return "", err
	}
	if ref == "" {
		ref = "HEAD"
	}
	if strings.HasPrefix(ref, "-") {
		return "", fmt.Errorf("git: refusing ref %q", ref)
	}
	if _, err := g.run(ctx, dir, "fetch", "-q", "--depth", "1", "--no-tags", "origin", ref); err != nil {
		return "", err
	}
	if _, err := g.run(ctx, dir, "checkout", "-q", "--detach", "FETCH_HEAD"); err != nil {
		return "", err
	}
	return g.run(ctx, dir, "rev-parse", "HEAD")
}

// PushPatch applies a unified diff to a checkout, commits it on a new branch
// and pushes that branch. Only pledge/ branches may be written.
func (g Git) PushPatch(ctx context.Context, dir, branch, message, patch string) (string, error) {
	if !strings.HasPrefix(branch, "pledge/") || strings.Contains(branch, "..") || strings.ContainsAny(branch, " :~^?*[\\") {
		return "", fmt.Errorf("refusing to push %q: Pledge writes only pledge/ branches", branch)
	}
	if _, err := g.run(ctx, dir, "checkout", "-q", "-B", branch); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", "apply", "--index", "--whitespace=nowarn", "-")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(patch)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	name, email := g.AuthorName, g.AuthorEmail
	if name == "" {
		name = "pledge"
	}
	if _, err := g.run(ctx, dir, "-c", "user.name="+name, "-c", "user.email="+email,
		"commit", "-q", "--no-verify", "-m", message); err != nil {
		return "", err
	}
	// The branch belongs to Pledge, so a rerun replaces it.
	if _, err := g.run(ctx, dir, "push", "-q", "--force", "origin", "HEAD:refs/heads/"+branch); err != nil {
		return "", err
	}
	return g.run(ctx, dir, "rev-parse", "HEAD")
}
