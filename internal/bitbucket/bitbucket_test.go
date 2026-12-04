package bitbucket_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/bitbucket"
	"github.com/pledge-dev/pledge/internal/bitbucket/bbfake"
	"github.com/pledge-dev/pledge/internal/forge"
)

var ctx = context.Background()

const repo = "acme/web"

const (
	ann = "{504c3b62-8120-4f0c-a7bc-87800b9d6f70}"
	bob = "{11111111-2222-4333-8444-555555555555}"
)

func setup(t *testing.T) (*bbfake.Server, *bitbucket.Client) {
	bb := bbfake.New(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "nginx.conf"), []byte("events {}\n"), 0o644)
	bb.AddRepo(t, repo, src)
	bb.Users[ann], bb.Users[bob] = true, true
	return bb, &bitbucket.Client{APIURL: bb.URL, GitURL: bb.GitURL, Token: bb.Token}
}

func TestRepoAndToken(t *testing.T) {
	bb, c := setup(t)
	info, err := c.Repo(ctx, 0, repo)
	if err != nil || info.DefaultBranch != "main" || !info.Private || info.FullName != repo {
		t.Fatalf("%+v %v", info, err)
	}
	bb.Public[repo] = true
	if info, _ = c.Repo(ctx, 0, repo); info.Private {
		t.Fatal("a public repository reported as private")
	}
	bad := &bitbucket.Client{APIURL: bb.URL, GitURL: bb.GitURL, Token: "ATCTT-wrong-secret"}
	_, err = bad.Repo(ctx, 0, repo)
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "ATCTT-wrong-secret") {
		t.Fatalf("wrong token: %v", err)
	}
	if _, err := c.Repo(ctx, 0, "acme/missing"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("missing repository: %v", err)
	}
	if _, err := (&bitbucket.Client{APIURL: bb.URL}).Repo(ctx, 0, repo); err == nil {
		t.Fatal("a client without a token made a request")
	}
}

func TestCheckoutPushAndPullRequest(t *testing.T) {
	bb, c := setup(t)
	bb.DefaultReviewers = []string{ann}
	dir := filepath.Join(t.TempDir(), "w")
	sha, err := c.Checkout(ctx, 0, repo, "", dir)
	if err != nil || sha != bb.Ref(repo, "main") {
		t.Fatalf("%s %v", sha, err)
	}
	patch := "diff --git a/nginx.conf b/nginx.conf\n--- a/nginx.conf\n+++ b/nginx.conf\n@@ -1 +1,2 @@\n events {}\n+# fixed\n"
	for _, branch := range []string{"main", "feature/pledge/x", "pledge/../main", ""} {
		if _, err := c.PushPatch(ctx, 0, repo, dir, branch, "m", patch); err == nil {
			t.Fatalf("pushed to %q, a branch outside pledge/", branch)
		}
	}
	head, err := c.PushPatch(ctx, 0, repo, dir, "pledge/kx-ep1", "Pledge: fix", patch)
	if err != nil || head != bb.Ref(repo, "pledge/kx-ep1") {
		t.Fatalf("%s %v", head, err)
	}
	if got := bb.File(repo, "pledge/kx-ep1", "nginx.conf"); !strings.Contains(got, "# fixed") {
		t.Fatal(got)
	}
	if bb.File(repo, "main", "nginx.conf") != "events {}\n" {
		t.Fatal("main was changed")
	}
	cfg, _ := os.ReadFile(filepath.Join(dir, ".git", "config"))
	if strings.Contains(string(cfg), "ATCTT") || strings.Contains(string(cfg), "extraHeader") || strings.Contains(string(cfg), "x-token-auth") {
		t.Fatalf("credentials stored:\n%s", cfg)
	}

	// Enough other open pull requests that the one for our branch is not on
	// the first page of an unfiltered list.
	for i := 0; i < 23; i++ {
		bb.OpenPR(fmt.Sprintf("feature-%d", i), "main", repo)
	}
	pr, err := c.EnsurePR(ctx, 0, repo, "pledge/kx-ep1", "main", "T", "B1", false)
	if err != nil || pr.Number == 0 || !strings.HasSuffix(pr.HTMLURL, fmt.Sprintf("/pull-requests/%d", pr.Number)) || pr.State != "OPEN" {
		t.Fatalf("%+v %v", pr, err)
	}
	stored := bb.PRs[repo][23]
	// The repository's default reviewers are not applied to pull requests
	// opened through the API, so the client asks for them and sends them.
	if stored.Source != "pledge/kx-ep1" || stored.Dest != "main" || strings.Join(stored.Reviewers, ",") != ann || !stored.CloseSource || stored.Draft {
		t.Fatalf("%+v", stored)
	}
	again, err := c.EnsurePR(ctx, 0, repo, "pledge/kx-ep1", "main", "T2", "B2", true)
	if err != nil || again.Number != pr.Number || len(bb.PRs[repo]) != 24 || stored.Description != "B2" || stored.Title != "T2" || !stored.Draft {
		t.Fatalf("second run must update, not duplicate: %+v %v %+v", again, err, stored)
	}
	if strings.Join(stored.Reviewers, ",") != ann {
		t.Fatalf("updating the text dropped the reviewers: %v", stored.Reviewers)
	}
	if _, err := c.EnsurePR(ctx, 0, repo, "pledge/none", "main", "T", "B", false); err == nil {
		t.Fatal("pull request opened from a branch that does not exist")
	}
	// A default reviewer Bitbucket will not accept (the author, a removed
	// account) must not cost the pull request.
	bb.DefaultReviewers = []string{"{00000000-0000-4000-8000-000000000000}"}
	bb.Commit(t, repo, "pledge/kx-ep2", map[string]string{"x": "y"})
	if pr2, err := c.EnsurePR(ctx, 0, repo, "pledge/kx-ep2", "main", "T", "B", false); err != nil || pr2.Number == pr.Number {
		t.Fatalf("%+v %v", pr2, err)
	}
	if _, err := c.Checkout(ctx, 0, "acme/missing", "", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("missing repository cloned")
	}
}

func TestReviewers(t *testing.T) {
	bb, c := setup(t)
	bb.Commit(t, repo, "pledge/kx-1", map[string]string{"a": "b"})
	pr, err := c.EnsurePR(ctx, 0, repo, "pledge/kx-1", "main", "T", "B", false)
	if err != nil {
		t.Fatal(err)
	}
	// Bitbucket pull requests have no labels: they are skipped, not an error.
	if err := c.Decorate(ctx, 0, repo, pr.Number, []string{"security"}, []string{ann}); err != nil {
		t.Fatal(err)
	}
	if err := c.Decorate(ctx, 0, repo, pr.Number, nil, []string{bob, ann}); err != nil {
		t.Fatal(err)
	}
	got := bb.PRs[repo][0]
	if strings.Join(got.Reviewers, ",") != ann+","+bob || got.Title != "T" || got.Description != "B" {
		t.Fatalf("%+v", got)
	}
	// Reviewers are account UUIDs; a user name cannot be resolved and says so.
	err = c.Decorate(ctx, 0, repo, pr.Number, nil, []string{"ann"})
	if err == nil || !strings.Contains(err.Error(), "UUID") {
		t.Fatalf("%v", err)
	}
	if len(bb.PRs[repo][0].Reviewers) != 2 {
		t.Fatal("a refused reviewer removed the others")
	}
	reqs := len(bb.Requests)
	if err := c.Decorate(ctx, 0, repo, pr.Number, []string{"only-labels"}, nil); err != nil || len(bb.Requests) != reqs {
		t.Fatalf("labels alone must not call the API: %v", err)
	}
}

// Bitbucket Cloud has no issue tracker any more. A blocker is not posted
// anywhere on Bitbucket: the caller is told so with issue number 0.
func TestBlockersAreRecordedNotPosted(t *testing.T) {
	bb, c := setup(t)
	is, err := c.EnsureIssue(ctx, 0, repo, "Pledge: blocked", "why")
	if err != nil || is.Number != 0 || is.HTMLURL != "" || is.Title != "Pledge: blocked" {
		t.Fatalf("%+v %v", is, err)
	}
	if len(bb.Requests) != 0 {
		t.Fatalf("requests made: %v", bb.Requests)
	}
}

func TestBuildStatus(t *testing.T) {
	bb, c := setup(t)
	head := bb.Commit(t, repo, "feature", map[string]string{"a": "b"})
	pr := bb.OpenPR("feature", "main", repo)
	ck := forge.Check{SHA: head, Name: "Pledge", Conclusion: "success", Title: "3 endpoints, 0 open findings, 0 new", Summary: "ok", PR: pr.ID, Ref: "feature", URL: "https://pledge.test/repos/acme/web"}
	if err := c.ReportCheck(ctx, 0, repo, ck); err != nil {
		t.Fatal(err)
	}
	if st := bb.Statuses[0]; st.State != "SUCCESSFUL" || st.Key != "pledge" || st.Name != "Pledge" || st.SHA != head || st.Refname != "feature" || st.URL != ck.URL || st.Description != ck.Title {
		t.Fatalf("%+v", st)
	}
	if len(pr.Comments) != 0 {
		t.Fatal("a passing check must not comment")
	}
	// A later verdict on the same commit replaces the status, and a failure's
	// summary goes on the pull request.
	ck.Conclusion, ck.Title, ck.Summary = "failure", "3 endpoints, 1 open findings, 1 new", "| `KX` | extra.conf:4 |"
	if err := c.ReportCheck(ctx, 0, repo, ck); err != nil {
		t.Fatal(err)
	}
	if len(bb.Statuses) != 1 || bb.Statuses[0].State != "FAILED" {
		t.Fatalf("%+v", bb.Statuses)
	}
	if len(pr.Comments) != 1 || !strings.Contains(pr.Comments[0], "extra.conf:4") || !strings.Contains(pr.Comments[0], "1 new") {
		t.Fatalf("%v", pr.Comments)
	}
	// Bitbucket requires a URL; without Pledge's own, the commit's page is used.
	ck.URL, ck.PR = "", 0
	web := &bitbucket.Client{APIURL: bb.URL, GitURL: bb.GitURL, Token: bb.Token, WebURL: "https://bitbucket.example"}
	if err := web.ReportCheck(ctx, 0, repo, ck); err != nil || bb.Statuses[0].URL != "https://bitbucket.example/acme/web/commits/"+head {
		t.Fatalf("%v %+v", err, bb.Statuses[0])
	}
	ck.SHA = strings.Repeat("0", 40)
	if err := c.ReportCheck(ctx, 0, repo, ck); err == nil {
		t.Fatal("status accepted for a commit that does not exist")
	}
	ck.SHA, ck.Conclusion = head, "neutral"
	if err := c.ReportCheck(ctx, 0, repo, ck); err == nil {
		t.Fatal("an unknown conclusion must not be reported as a pass or a failure")
	}
}

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func TestVerifyWebhook(t *testing.T) {
	c := &bitbucket.Client{}
	// The example in Bitbucket's "Manage webhooks" documentation.
	secret, body := []byte("It's a Secret to Everybody"), []byte("Hello World!")
	const documented = "sha256=a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9"
	if !c.VerifyWebhook(secret, hdr("X-Hub-Signature", documented), body) {
		t.Fatal("the documented example signature was rejected")
	}
	if bbfake.Sign(secret, body) != documented {
		t.Fatal("the fake signs differently from the documented example")
	}
	for _, bad := range []string{"", "a4771c39fbe90f317c7824e83ddef3caae9cb3d976c214ace1f2937e133263c9", "sha1=a4771c39", "sha256=zz", "sha256=", bbfake.Sign([]byte("other"), body)} {
		if c.VerifyWebhook(secret, hdr("X-Hub-Signature", bad), body) {
			t.Fatalf("accepted %q", bad)
		}
	}
	if c.VerifyWebhook(secret, hdr("X-Hub-Signature", documented), append(body, ' ')) {
		t.Fatal("altered body accepted")
	}
	if c.VerifyWebhook(nil, hdr("X-Hub-Signature", bbfake.Sign(nil, body)), body) {
		t.Fatal("an empty secret must never verify")
	}
	// GitHub's header name is not Bitbucket's.
	if c.VerifyWebhook(secret, hdr("X-Hub-Signature-256", documented), body) {
		t.Fatal("signature read from the wrong header")
	}
}

func TestDecodeEvents(t *testing.T) {
	c := &bitbucket.Client{}
	// One push can move several refs; each branch is its own event.
	push := `{"actor":{"type":"user"},"repository":{"type":"repository","full_name":"acme/web"},
	 "push":{"changes":[
	   {"new":{"type":"branch","name":"main","target":{"type":"commit","hash":"709d658dc5b6d6afcd46049c2f332ee3f515a67d"}},"old":{"type":"branch","name":"main"},"truncated":false},
	   {"new":{"type":"tag","name":"v1","target":{"hash":"aaaa"}},"old":null},
	   {"new":null,"old":{"type":"branch","name":"gone"}},
	   {"new":{"type":"branch","name":"feature/x","target":{"hash":"bbbb"}},"old":null}]}}`
	evs, err := c.DecodeEvents(hdr("X-Event-Key", "repo:push"), []byte(push))
	if err != nil || len(evs) != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	if e := evs[0]; e.Kind != forge.EventPush || e.Repo != "acme/web" || e.Ref != "refs/heads/main" || e.After != "709d658dc5b6d6afcd46049c2f332ee3f515a67d" || e.Files != nil {
		t.Fatalf("%+v", e)
	}
	if evs[1].Ref != "refs/heads/feature/x" {
		t.Fatalf("%+v", evs[1])
	}

	pr := func(key, source string) []forge.Event {
		t.Helper()
		body := `{"actor":{"type":"user"},"repository":{"full_name":"acme/web"},"pullrequest":{"type":"pullrequest","id":7,"state":"OPEN",
		 "source":{"branch":{"name":"pledge/kx-1"},"commit":{"hash":"1e65c05c1d5171631d92438a13901ca7dae9618c"},"repository":{"full_name":"` + source + `"}},
		 "destination":{"branch":{"name":"main"},"commit":{"hash":"cccc"},"repository":{"full_name":"acme/web"}}}}`
		evs, err := c.DecodeEvents(hdr("X-Event-Key", key), []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return evs
	}
	for _, key := range []string{"pullrequest:created", "pullrequest:updated", "pullrequest:push"} {
		evs := pr(key, "acme/web")
		if len(evs) != 1 {
			t.Fatalf("%s: %+v", key, evs)
		}
		if e := evs[0]; e.Kind != forge.EventPullRequest || e.Action != forge.PRCheck || e.Repo != "acme/web" || e.Number != 7 || e.HeadRef != "pledge/kx-1" ||
			e.HeadSHA != "1e65c05c1d5171631d92438a13901ca7dae9618c" || e.BaseRef != "main" || e.HeadRepo != "acme/web" {
			t.Fatalf("%s: %+v", key, e)
		}
	}
	if e := pr("pullrequest:fulfilled", "acme/web")[0]; e.Action != forge.PRClosed || !e.Merged {
		t.Fatalf("%+v", e)
	}
	if e := pr("pullrequest:rejected", "acme/web")[0]; e.Action != forge.PRClosed || e.Merged {
		t.Fatalf("%+v", e)
	}
	// From a fork: Bitbucket Cloud keeps no ref for it in the destination.
	if e := pr("pullrequest:created", "someone/web")[0]; e.HeadRepo != "someone/web" || e.ForkRef != "" {
		t.Fatalf("%+v", e)
	}
	for _, key := range []string{"pullrequest:approved", "pullrequest:comment_created", "repo:fork", "repo:commit_status_updated", ""} {
		if evs := pr(key, "acme/web"); len(evs) != 0 {
			t.Fatalf("%s: %+v", key, evs)
		}
	}
	if _, err := c.DecodeEvents(hdr("X-Event-Key", "repo:push"), []byte(`{`)); err == nil {
		t.Fatal("malformed body accepted")
	}
}
