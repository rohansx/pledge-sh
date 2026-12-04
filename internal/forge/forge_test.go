package forge_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/forge"
	"github.com/pledge-dev/pledge/internal/forge/gitfake"
)

func TestCheckRepoName(t *testing.T) {
	for _, ok := range []string{"acme/web", "a_b/c.d-e", "A1/B2"} {
		if err := forge.CheckRepoName(ok, false); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	if err := forge.CheckRepoName("grp/sub/deeper/proj", true); err != nil {
		t.Fatal(err)
	}
	if err := forge.CheckRepoName("grp/sub/proj", false); err == nil {
		t.Fatal("three segments accepted where two are required")
	}
	for _, bad := range []string{"", "solo", "/a/b", "a/b/", "a//b", "a/..", "../b", "a/b..c", "a/.hidden", "a/-x", "a/b c", "a/b%2Fc", "a/b?x", "a/b#x",
		"a/b.git", "a/b.", "a/b\n", "a/é", "a/b:c", "a/b@c", `a/b\c`} {
		if err := forge.CheckRepoName(bad, true); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestTruncate(t *testing.T) {
	if forge.Truncate("abc", 5) != "abc" || forge.Truncate("abcdef", 3) != "abc" {
		t.Fatal("ascii")
	}
	// Never half a character.
	if got := forge.Truncate("ééé", 3); got != "é" {
		t.Fatalf("%q", got)
	}
	if forge.Truncate("é", 1) != "" || forge.Truncate("", 0) != "" {
		t.Fatal("edge")
	}
}

func TestNames(t *testing.T) {
	if forge.Name("") != forge.GitHub || forge.Name("gitlab") != forge.GitLab {
		t.Fatal("an empty forge is GitHub")
	}
	if !forge.Valid("bitbucket") || forge.Valid("") || forge.Valid("sourcehut") {
		t.Fatal("valid")
	}
}

// The shared git transport: only pledge/ branches are pushed, and a token
// never reaches the clone's configuration or an error message.
func TestGitWritesOnlyPledgeBranches(t *testing.T) {
	ctx := context.Background()
	repos := gitfake.New(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "f"), []byte("one\n"), 0o644)
	repos.AddRepo(t, "a/b", src)
	g := forge.Git{Base: repos.URL(), User: "u", Token: "tok-very-secret", AuthorName: "pledge", AuthorEmail: "noreply"}
	dir := filepath.Join(t.TempDir(), "w")
	sha, err := g.Checkout(ctx, "a/b", "", dir)
	if err != nil || sha != repos.Ref("a/b", "main") {
		t.Fatalf("%s %v", sha, err)
	}
	patch := "diff --git a/f b/f\n--- a/f\n+++ b/f\n@@ -1 +1,2 @@\n one\n+two\n"
	before := repos.Ref("a/b", "main")
	for _, branch := range []string{"main", "", "pledge", "pledgex/a", "refs/heads/main", "x/pledge/y", "pledge/../main", "pledge/a:refs/heads/main", "pledge/a b", "+pledge/x", "pledge/*"} {
		if _, err := g.PushPatch(ctx, dir, branch, "m", patch); err == nil {
			t.Fatalf("pushed %q", branch)
		}
	}
	if repos.Ref("a/b", "main") != before {
		t.Fatal("main moved")
	}
	head, err := g.PushPatch(ctx, dir, "pledge/kx-1", "m", patch)
	if err != nil || head != repos.Ref("a/b", "pledge/kx-1") || repos.Ref("a/b", "main") != before {
		t.Fatalf("%s %v", head, err)
	}
	if _, err := g.Checkout(ctx, "a/b", "--upload-pack=x", filepath.Join(t.TempDir(), "o")); err == nil {
		t.Fatal("an option was accepted as a ref")
	}

	// Over HTTP the token goes on git's command line as a header. A failing
	// call (nothing listens there) must not repeat it, plain or encoded.
	h := forge.Git{Base: "http://127.0.0.1:1", User: "u", Token: "tok-very-secret"}
	hdir := filepath.Join(t.TempDir(), "h")
	_, err = h.Checkout(ctx, "a/b", "", hdir)
	if err == nil {
		t.Fatal("clone from a closed port succeeded")
	}
	if strings.Contains(err.Error(), "tok-very-secret") || strings.Contains(err.Error(), "dTp0b2stdmVyeS1zZWNyZXQ") {
		t.Fatalf("token in the error: %v", err)
	}
	cfg, _ := os.ReadFile(filepath.Join(hdir, ".git", "config"))
	if len(cfg) == 0 || strings.Contains(string(cfg), "secret") || strings.Contains(strings.ToLower(string(cfg)), "extraheader") || strings.Contains(string(cfg), "dTp0b2st") {
		t.Fatalf("credentials stored:\n%s", cfg)
	}
}
