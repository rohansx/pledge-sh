package gitlab_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/forge"
	"github.com/pledge-dev/pledge/internal/gitlab"
	"github.com/pledge-dev/pledge/internal/gitlab/glfake"
)

var ctx = context.Background()

// A project in a subgroup, so the URL-encoded path is exercised everywhere.
const project = "acme/infra/web"

func setup(t *testing.T) (*glfake.Server, *gitlab.Client) {
	gl := glfake.New(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "nginx.conf"), []byte("events {}\n"), 0o644)
	gl.AddRepo(t, project, src)
	return gl, &gitlab.Client{URL: gl.URL, GitURL: gl.GitURL, Token: gl.Token}
}

func TestRepoAndToken(t *testing.T) {
	gl, c := setup(t)
	info, err := c.Repo(ctx, 0, project)
	if err != nil || info.DefaultBranch != "main" || !info.Private || info.FullName != project {
		t.Fatalf("%+v %v", info, err)
	}
	gl.Public[project] = true
	if info, _ = c.Repo(ctx, 0, project); info.Private {
		t.Fatal("a public project reported as private")
	}
	// The path travels URL-encoded, as one segment.
	if got := gl.Requests[0]; got != "GET /api/v4/projects/acme%2Finfra%2Fweb" {
		t.Fatal(got)
	}
	bad := &gitlab.Client{URL: gl.URL, GitURL: gl.GitURL, Token: "glpat-wrong-secret"}
	_, err = bad.Repo(ctx, 0, project)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("wrong token: %v", err)
	}
	if strings.Contains(err.Error(), "glpat-wrong-secret") {
		t.Fatalf("token in the error: %v", err)
	}
	if _, err := c.Repo(ctx, 0, "acme/missing"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("missing project: %v", err)
	}
	if _, err := (&gitlab.Client{URL: gl.URL}).Repo(ctx, 0, project); err == nil {
		t.Fatal("a client without a token made a request")
	}
}

func TestCheckoutPushAndMergeRequest(t *testing.T) {
	gl, c := setup(t)
	dir := filepath.Join(t.TempDir(), "w")
	sha, err := c.Checkout(ctx, 0, project, "", dir)
	if err != nil || sha != gl.Ref(project, "main") {
		t.Fatalf("%s %v", sha, err)
	}
	patch := "diff --git a/nginx.conf b/nginx.conf\n--- a/nginx.conf\n+++ b/nginx.conf\n@@ -1 +1,2 @@\n events {}\n+# fixed\n"
	for _, branch := range []string{"main", "feature/pledge/x", "pledge/../main", ""} {
		if _, err := c.PushPatch(ctx, 0, project, dir, branch, "m", patch); err == nil {
			t.Fatalf("pushed to %q, a branch outside pledge/", branch)
		}
	}
	head, err := c.PushPatch(ctx, 0, project, dir, "pledge/kx-ep1", "Pledge: fix", patch)
	if err != nil || head != gl.Ref(project, "pledge/kx-ep1") {
		t.Fatalf("%s %v", head, err)
	}
	if got := gl.File(project, "pledge/kx-ep1", "nginx.conf"); !strings.Contains(got, "# fixed") {
		t.Fatal(got)
	}
	if gl.File(project, "main", "nginx.conf") != "events {}\n" {
		t.Fatal("main was changed")
	}
	// The token never lands in the clone's configuration.
	cfg, _ := os.ReadFile(filepath.Join(dir, ".git", "config"))
	if strings.Contains(string(cfg), "glpat") || strings.Contains(string(cfg), "extraHeader") || strings.Contains(string(cfg), "@") {
		t.Fatalf("credentials stored:\n%s", cfg)
	}

	mr, err := c.EnsurePR(ctx, 0, project, "pledge/kx-ep1", "main", "T", "B1", false)
	if err != nil || mr.Number == 0 || !strings.Contains(mr.HTMLURL, "/-/merge_requests/"+strconv.Itoa(mr.Number)) || mr.State != "opened" {
		t.Fatalf("%+v %v", mr, err)
	}
	again, err := c.EnsurePR(ctx, 0, project, "pledge/kx-ep1", "main", "T2", "B2", false)
	if err != nil || again.Number != mr.Number || len(gl.MRs[project]) != 1 || gl.MRs[project][0].Description != "B2" || gl.MRs[project][0].Title != "T2" {
		t.Fatalf("second run must update, not duplicate: %+v %v", again, err)
	}
	// A proposal that was not proved is a draft, which GitLab marks in the title.
	if _, err := c.EnsurePR(ctx, 0, project, "pledge/kx-ep1", "main", "T2", "B3", true); err != nil || gl.MRs[project][0].Title != "Draft: T2" {
		t.Fatalf("%q %v", gl.MRs[project][0].Title, err)
	}
	if _, err := c.EnsurePR(ctx, 0, project, "pledge/kx-ep1", "main", "T2", "B3", false); err != nil || gl.MRs[project][0].Title != "T2" {
		t.Fatalf("%q %v", gl.MRs[project][0].Title, err)
	}
	if _, err := c.EnsurePR(ctx, 0, project, "pledge/none", "main", "T", "B", false); err == nil {
		t.Fatal("merge request opened from a branch that does not exist")
	}
	// Rerunning the job replaces the branch.
	dir2 := filepath.Join(t.TempDir(), "w")
	c.Checkout(ctx, 0, project, "", dir2)
	if _, err := c.PushPatch(ctx, 0, project, dir2, "pledge/kx-ep1", "Pledge: fix", patch); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Checkout(ctx, 0, "acme/missing", "", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("missing repository cloned")
	}
}

func TestLabelsAndReviewersAreAdded(t *testing.T) {
	gl, c := setup(t)
	gl.Commit(t, project, "pledge/kx-1", map[string]string{"a": "b"})
	gl.Users["ann"], gl.Users["bob"] = 11, 12
	mr, err := c.EnsurePR(ctx, 0, project, "pledge/kx-1", "main", "T", "B", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Decorate(ctx, 0, project, mr.Number, []string{"security"}, []string{"ann"}); err != nil {
		t.Fatal(err)
	}
	// A second call adds; GitLab's reviewer_ids replaces, so the client must
	// send the union.
	if err := c.Decorate(ctx, 0, project, mr.Number, []string{"security", "pledge"}, []string{"@bob"}); err != nil {
		t.Fatal(err)
	}
	got := gl.MRs[project][0]
	if strings.Join(got.Labels, ",") != "security,pledge" || len(got.ReviewerIDs) != 2 || got.ReviewerIDs[0] != 11 || got.ReviewerIDs[1] != 12 {
		t.Fatalf("labels %v reviewers %v", got.Labels, got.ReviewerIDs)
	}
	// An unknown reviewer is an error, and the labels are applied all the same.
	err = c.Decorate(ctx, 0, project, mr.Number, []string{"late"}, []string{"nobody"})
	if err == nil || !strings.Contains(err.Error(), "nobody") {
		t.Fatalf("unknown reviewer: %v", err)
	}
	if got := gl.MRs[project][0]; !strings.Contains(strings.Join(got.Labels, ","), "late") || len(got.ReviewerIDs) != 2 {
		t.Fatalf("labels %v reviewers %v", got.Labels, got.ReviewerIDs)
	}
	if err := c.Decorate(ctx, 0, project, mr.Number, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func TestIssuesAreNotDuplicated(t *testing.T) {
	gl, c := setup(t)
	is, err := c.EnsureIssue(ctx, 0, project, "Pledge: blocked", "why")
	if err != nil || is.Number == 0 || !strings.Contains(is.HTMLURL, "/-/issues/") {
		t.Fatalf("%+v %v", is, err)
	}
	is2, _ := c.EnsureIssue(ctx, 0, project, "Pledge: blocked", "why, updated")
	if is2.Number != is.Number || len(gl.Issues[project]) != 1 || gl.Issues[project][0].Description != "why, updated" {
		t.Fatal("issue duplicated")
	}
	if strings.Join(gl.Issues[project][0].Labels, ",") != "pledge" {
		t.Fatalf("labels %v", gl.Issues[project][0].Labels)
	}
	other, _ := c.EnsureIssue(ctx, 0, project, "Pledge: another", "x")
	if other.Number == is.Number || len(gl.Issues[project]) != 2 {
		t.Fatal("a different title must open a second issue")
	}
}

func TestCommitStatus(t *testing.T) {
	gl, c := setup(t)
	head := gl.Commit(t, project, "feature", map[string]string{"a": "b"})
	mr, _ := c.EnsurePR(ctx, 0, project, "feature", "main", "T", "B", false)
	long := strings.Repeat("é", 400)
	ck := forge.Check{SHA: head, Name: "Pledge", Conclusion: "success", Title: long, Summary: "all good", PR: mr.Number, Ref: "feature", URL: "https://pledge.test/repos/acme%2Finfra/web"}
	if err := c.ReportCheck(ctx, 0, project, ck); err != nil {
		t.Fatal(err)
	}
	st := gl.Statuses[0]
	if st.State != "success" || st.Name != "Pledge" || st.SHA != head || st.Ref != "feature" || st.TargetURL != ck.URL || len(st.Description) > 255 || len(st.Description) < 200 {
		t.Fatalf("%+v", st)
	}
	if len(gl.MRs[project][0].Notes) != 0 {
		t.Fatal("a passing check must not comment")
	}
	// A failure maps to GitLab's "failed", and the summary, which a commit
	// status cannot carry, is posted on the merge request.
	ck.Conclusion, ck.Title, ck.Summary = "failure", "3 endpoints, 1 open findings, 1 new", "| `KX` | extra.conf:4 |"
	gl.Conflicts = 1 // GitLab asks for a retry when the commit is being updated
	if err := c.ReportCheck(ctx, 0, project, ck); err != nil {
		t.Fatal(err)
	}
	if st := gl.Statuses[1]; st.State != "failed" || st.Description != ck.Title {
		t.Fatalf("%+v", st)
	}
	notes := gl.MRs[project][0].Notes
	if len(notes) != 1 || !strings.Contains(notes[0], "extra.conf:4") || !strings.Contains(notes[0], "1 new") {
		t.Fatalf("%v", notes)
	}
	// No merge request, no comment; an unknown commit is an error.
	ck.PR, ck.Ref = 0, ""
	if err := c.ReportCheck(ctx, 0, project, ck); err != nil || len(gl.MRs[project][0].Notes) != 1 {
		t.Fatal(err)
	}
	ck.SHA = strings.Repeat("0", 40)
	if err := c.ReportCheck(ctx, 0, project, ck); err == nil {
		t.Fatal("status accepted for a commit that does not exist")
	}
	ck.SHA, ck.Conclusion = head, "neutral"
	if err := c.ReportCheck(ctx, 0, project, ck); err == nil {
		t.Fatal("an unknown conclusion must not be reported as a pass or a failure")
	}
}

// decoder returns the one event of a delivery, or an empty event when the
// delivery is ignored.
type decoder struct{}

func (decoder) DecodeEvent(h http.Header, body []byte) (*forge.Event, error) {
	evs, err := (&gitlab.Client{}).DecodeEvents(h, body)
	if err != nil {
		return nil, err
	}
	if len(evs) > 1 {
		return nil, errors.New("more than one event")
	}
	if len(evs) == 0 {
		return &forge.Event{}, nil
	}
	return &evs[0], nil
}

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func TestVerifyWebhook(t *testing.T) {
	c := &gitlab.Client{}
	body := []byte(`{"object_kind":"push"}`)
	// Secret token: sent as plain text in X-Gitlab-Token.
	if !c.VerifyWebhook([]byte("s3cret"), hdr("X-Gitlab-Token", "s3cret"), body) {
		t.Fatal("valid secret token rejected")
	}
	for _, bad := range []string{"", "s3cre", "s3cret ", "other"} {
		if c.VerifyWebhook([]byte("s3cret"), hdr("X-Gitlab-Token", bad), body) {
			t.Fatalf("accepted %q", bad)
		}
	}
	if c.VerifyWebhook(nil, hdr("X-Gitlab-Token", ""), body) || c.VerifyWebhook([]byte(""), http.Header{}, body) {
		t.Fatal("an empty secret must never verify")
	}

	// Signing token (GitLab 19.0 and later): HMAC over id.timestamp.body.
	const signing = "whsec_c2VjcmV0LWtleS1mb3ItdGVzdHMtMDEyMzQ1Njc4OQ=="
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := glfake.SignV1(signing, "msg-1", ts, body)
	ok := hdr("webhook-id", "msg-1", "webhook-timestamp", ts, "webhook-signature", sig)
	if !gitlab.VerifyWebhookAt([]byte(signing), ok, body, now) {
		t.Fatal("valid signature rejected")
	}
	// Several space-separated signatures may be sent; one match is enough.
	multi := hdr("webhook-id", "msg-1", "webhook-timestamp", ts, "webhook-signature", "v1,AAAA "+sig)
	if !gitlab.VerifyWebhookAt([]byte(signing), multi, body, now) {
		t.Fatal("second signature in the list not tried")
	}
	cases := map[string]http.Header{
		"altered id":        hdr("webhook-id", "msg-2", "webhook-timestamp", ts, "webhook-signature", sig),
		"no signature":      hdr("webhook-id", "msg-1", "webhook-timestamp", ts),
		"other key":         hdr("webhook-id", "msg-1", "webhook-timestamp", ts, "webhook-signature", glfake.SignV1("whsec_b3RoZXI=", "msg-1", ts, body)),
		"secret as token":   hdr("X-Gitlab-Token", signing),
		"unknown version":   hdr("webhook-id", "msg-1", "webhook-timestamp", ts, "webhook-signature", "v2,"+strings.TrimPrefix(sig, "v1,")),
		"timestamp garbage": hdr("webhook-id", "msg-1", "webhook-timestamp", "soon", "webhook-signature", glfake.SignV1(signing, "msg-1", "soon", body)),
	}
	for name, h := range cases {
		if gitlab.VerifyWebhookAt([]byte(signing), h, body, now) {
			t.Fatalf("%s: accepted", name)
		}
	}
	if gitlab.VerifyWebhookAt([]byte(signing), ok, append(body, ' '), now) {
		t.Fatal("altered body accepted")
	}
	// A captured delivery cannot be replayed an hour later.
	if gitlab.VerifyWebhookAt([]byte(signing), ok, body, now.Add(time.Hour)) {
		t.Fatal("stale delivery accepted")
	}
	if gitlab.VerifyWebhookAt([]byte("whsec_not base64!"), ok, body, now) {
		t.Fatal("malformed signing token verified")
	}
}

// The payloads below keep the field names and nesting of the examples in
// GitLab's webhook events documentation, cut down to what Pledge reads plus a
// few neighbours.
func TestDecodeEvents(t *testing.T) {
	c := decoder{}
	push := `{"object_kind":"push","event_name":"push","before":"95790bf891e76fee5e1747ab589903a6a1f80f22",
	 "after":"da1560886d4f094c3e6c9ef40349f7d38b5d27d7","ref":"refs/heads/master","checkout_sha":"da1560886d4f094c3e6c9ef40349f7d38b5d27d7",
	 "project_id":15,"project":{"id":15,"name":"Diaspora","path_with_namespace":"mike/diaspora","default_branch":"master"},
	 "commits":[{"id":"b6568db1bc1dcd7f8b4d5a946b0b91f9dacd7327","added":["CHANGELOG"],"modified":["app/controller/application.rb"],"removed":[]},
	            {"id":"da1560886d4f094c3e6c9ef40349f7d38b5d27d7","added":["CHANGELOG"],"modified":["app/controller/application.rb"],"removed":["old.txt"]}],
	 "total_commits_count":2}`
	ev, err := c.DecodeEvent(hdr("X-Gitlab-Event", "Push Hook"), []byte(push))
	if err != nil || ev.Kind != forge.EventPush || ev.Repo != "mike/diaspora" || ev.Ref != "refs/heads/master" ||
		ev.After != "da1560886d4f094c3e6c9ef40349f7d38b5d27d7" || strings.Join(ev.Files, ",") != "CHANGELOG,app/controller/application.rb,old.txt" {
		t.Fatalf("%+v %v", ev, err)
	}
	// GitLab lists at most 20 commits; with more, the file list is incomplete
	// and must not be trusted.
	ev, _ = c.DecodeEvent(hdr("X-Gitlab-Event", "Push Hook"), []byte(strings.Replace(push, `"total_commits_count":2`, `"total_commits_count":4`, 1)))
	if ev.Kind != forge.EventPush || ev.Files != nil {
		t.Fatalf("truncated push must not carry a file list: %+v", ev)
	}

	mr := func(attrs string) *forge.Event {
		t.Helper()
		body := `{"object_kind":"merge_request","event_type":"merge_request","project":{"id":2,"path_with_namespace":"flightjs/flight-management","default_branch":"main"},
		 "object_attributes":{"id":90,"iid":16,"draft":false,"source_branch":"feature/booking-validation","source_project_id":2,"target_branch":"main","target_project_id":2,
		  "state":"opened","last_commit":{"id":"e59094b8de0f2f91abbe4760a52d9137260252d8","title":"Add validation"},
		  "source":{"path_with_namespace":"flightjs/flight-management"},"target":{"path_with_namespace":"flightjs/flight-management"}` + attrs + `}}`
		ev, err := c.DecodeEvent(hdr("X-Gitlab-Event", "Merge Request Hook"), []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		return ev
	}
	ev = mr(`,"action":"open"`)
	if ev.Kind != forge.EventPullRequest || ev.Action != forge.PRCheck || ev.Repo != "flightjs/flight-management" || ev.Number != 16 ||
		ev.HeadRef != "feature/booking-validation" || ev.HeadSHA != "e59094b8de0f2f91abbe4760a52d9137260252d8" || ev.BaseRef != "main" ||
		ev.HeadRepo != ev.Repo || ev.ForkRef != "refs/merge-requests/16/head" {
		t.Fatalf("%+v", ev)
	}
	if ev = mr(`,"action":"reopen"`); ev.Action != forge.PRCheck {
		t.Fatalf("%+v", ev)
	}
	// "update" fires for title edits, labels and approvals too; only an
	// update that carries oldrev brought new code.
	if ev = mr(`,"action":"update"`); ev.Kind != "" {
		t.Fatalf("an update without new commits must be ignored: %+v", ev)
	}
	if ev = mr(`,"action":"update","oldrev":"95790bf891e76fee5e1747ab589903a6a1f80f22"`); ev.Kind != forge.EventPullRequest || ev.Action != forge.PRCheck {
		t.Fatalf("%+v", ev)
	}
	if ev = mr(`,"action":"merge"`); ev.Action != forge.PRClosed || !ev.Merged {
		t.Fatalf("%+v", ev)
	}
	if ev = mr(`,"action":"close"`); ev.Action != forge.PRClosed || ev.Merged {
		t.Fatalf("%+v", ev)
	}
	for _, a := range []string{"approved", "approval", "unapproved", "unapproval"} {
		if ev = mr(`,"action":"` + a + `"`); ev.Kind != "" {
			t.Fatalf("%s: %+v", a, ev)
		}
	}
	// A merge request from a fork: the head lives in another project.
	body := `{"object_kind":"merge_request","project":{"path_with_namespace":"up/stream"},
	 "object_attributes":{"iid":3,"action":"open","source_branch":"main","target_branch":"main","source_project_id":7,"target_project_id":2,
	 "last_commit":{"id":"abc"},"source":{"path_with_namespace":"someone/stream"}}}`
	ev, _ = c.DecodeEvent(hdr("X-Gitlab-Event", "Merge Request Hook"), []byte(body))
	if ev.HeadRepo == ev.Repo || ev.HeadRepo == "" || ev.ForkRef != "refs/merge-requests/3/head" {
		t.Fatalf("%+v", ev)
	}

	// Other hooks are ignored; malformed bodies are errors.
	if ev, err := c.DecodeEvent(hdr("X-Gitlab-Event", "Tag Push Hook"), []byte(`{"object_kind":"tag_push","ref":"refs/tags/v1"}`)); err != nil || ev.Kind != "" {
		t.Fatalf("%+v %v", ev, err)
	}
	if _, err := c.DecodeEvent(hdr("X-Gitlab-Event", "Push Hook"), []byte(`{`)); err == nil {
		t.Fatal("malformed body accepted")
	}
}
