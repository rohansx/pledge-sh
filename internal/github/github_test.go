package github_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/github"
	"github.com/pledge-dev/pledge/internal/github/ghfake"
)

var ctx = context.Background()

func setup(t *testing.T) (*ghfake.Server, *github.Client) {
	gh := ghfake.New(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "nginx.conf"), []byte("events {}\n"), 0o644)
	gh.AddRepo(t, "acme/web", src)
	return gh, &github.Client{APIURL: gh.URL, GitURL: gh.GitURL, AppID: gh.AppID, Key: gh.Key}
}

func TestVerifySignature(t *testing.T) {
	body := []byte(`{"action":"created"}`)
	sig := ghfake.Sign([]byte("s3cret"), body)
	if !github.VerifySignature([]byte("s3cret"), body, sig) {
		t.Fatal("valid signature rejected")
	}
	for _, bad := range []string{"", "sha1=abc", "sha256=zz", ghfake.Sign([]byte("other"), body)} {
		if github.VerifySignature([]byte("s3cret"), body, bad) {
			t.Fatalf("accepted %q", bad)
		}
	}
	if github.VerifySignature(nil, body, ghfake.Sign(nil, body)) {
		t.Fatal("an empty secret must never verify")
	}
	if github.VerifySignature([]byte("s3cret"), append(body, ' '), sig) {
		t.Fatal("altered body accepted")
	}
}

func TestAppAuthAndTokenCache(t *testing.T) {
	gh, c := setup(t)
	info, err := c.Repo(ctx, 99, "acme/web")
	if err != nil || info.DefaultBranch != "main" {
		t.Fatalf("%+v %v", info, err)
	}
	c.Repo(ctx, 99, "acme/web")
	if gh.Minted != 1 {
		t.Fatalf("token minted %d times, want 1", gh.Minted)
	}
	// A client with the wrong key is refused.
	other := ghfake.New(t)
	bad := &github.Client{APIURL: gh.URL, GitURL: gh.GitURL, AppID: gh.AppID, Key: other.Key}
	if _, err := bad.Repo(ctx, 99, "acme/web"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong key: %v", err)
	}
	// PEM round trip, both encodings.
	p1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(gh.Key)})
	der, _ := x509.MarshalPKCS8PrivateKey(gh.Key)
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for _, p := range [][]byte{p1, p8} {
		if k, err := github.ParseKey(p); err != nil || !k.Equal(gh.Key) {
			t.Fatal(err)
		}
	}
	if _, err := github.ParseKey([]byte("nope")); err == nil {
		t.Fatal("garbage key accepted")
	}
}

func TestCheckoutPushAndPullRequest(t *testing.T) {
	gh, c := setup(t)
	dir := filepath.Join(t.TempDir(), "w")
	sha, err := c.Checkout(ctx, 99, "acme/web", "", dir)
	if err != nil || sha != gh.Ref("acme/web", "main") {
		t.Fatalf("%s %v", sha, err)
	}
	patch := "diff --git a/nginx.conf b/nginx.conf\n--- a/nginx.conf\n+++ b/nginx.conf\n@@ -1 +1,2 @@\n events {}\n+# fixed\n"
	if _, err := c.PushPatch(ctx, 99, "acme/web", dir, "main", "m", patch); err == nil {
		t.Fatal("pushed to a branch outside pledge/")
	}
	head, err := c.PushPatch(ctx, 99, "acme/web", dir, "pledge/kx-ep1", "Pledge: fix", patch)
	if err != nil || head != gh.Ref("acme/web", "pledge/kx-ep1") {
		t.Fatalf("%s %v", head, err)
	}
	if got := gh.File("acme/web", "pledge/kx-ep1", "nginx.conf"); !strings.Contains(got, "# fixed") {
		t.Fatal(got)
	}
	if gh.File("acme/web", "main", "nginx.conf") != "events {}\n" {
		t.Fatal("main was changed")
	}
	// The token never lands in the clone's configuration.
	cfg, _ := os.ReadFile(filepath.Join(dir, ".git", "config"))
	if strings.Contains(string(cfg), "ghs_") || strings.Contains(string(cfg), "extraHeader") {
		t.Fatalf("credentials stored:\n%s", cfg)
	}

	pr, err := c.EnsurePR(ctx, 99, "acme/web", "pledge/kx-ep1", "main", "T", "B1", false)
	if err != nil || pr.Number == 0 {
		t.Fatalf("%+v %v", pr, err)
	}
	again, err := c.EnsurePR(ctx, 99, "acme/web", "pledge/kx-ep1", "main", "T", "B2", false)
	if err != nil || again.Number != pr.Number || len(gh.PRs["acme/web"]) != 1 || gh.PRs["acme/web"][0].Body != "B2" {
		t.Fatalf("second run must update, not duplicate: %+v %v", again, err)
	}
	// Rerunning the job replaces the branch.
	dir2 := filepath.Join(t.TempDir(), "w")
	c.Checkout(ctx, 99, "acme/web", "", dir2)
	if _, err := c.PushPatch(ctx, 99, "acme/web", dir2, "pledge/kx-ep1", "Pledge: fix", patch); err != nil {
		t.Fatal(err)
	}

	is, err := c.EnsureIssue(ctx, 99, "acme/web", "Pledge: blocked", "why")
	if err != nil {
		t.Fatal(err)
	}
	is2, _ := c.EnsureIssue(ctx, 99, "acme/web", "Pledge: blocked", "why, updated")
	if is2.Number != is.Number || len(gh.Issues["acme/web"]) != 1 || gh.Issues["acme/web"][0].Body != "why, updated" {
		t.Fatal("issue duplicated")
	}
	if err := c.Check(ctx, 99, "acme/web", head, "Pledge", "failure", "1 new", "s"); err != nil || gh.Checks[0].Conclusion != "failure" {
		t.Fatal(err)
	}
	if _, err := c.Checkout(ctx, 99, "acme/missing", "", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("missing repository cloned")
	}
}
