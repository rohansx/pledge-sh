// Package gitlab is the GitLab client (gitlab.com or a self-managed
// instance): the REST API v4 calls Pledge makes with a project or group
// access token, git transport, and webhook verification and decoding.
//
// The token is sent in the PRIVATE-TOKEN header for the API and as a Basic
// credential on git's command line; it is never written to a clone's
// configuration, never placed in a URL, and never appears in an error.
//
// Every endpoint names the documentation page its shape was taken from, as
// read on 3 December 2026. Nothing here has run against a real GitLab.
package gitlab

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pledge-dev/pledge/internal/selftls"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/forge"
)

// Client talks to one GitLab instance with one token.
type Client struct {
	URL    string // instance URL, e.g. https://gitlab.com
	GitURL string // base for clones; empty means URL. file:// works for tests
	// Token is a project access token, or a group access token to reach every
	// project in a group. It needs the api and write_repository scopes and the
	// Developer role.
	// https://docs.gitlab.com/user/project/settings/project_access_tokens/
	Token string
	HTTP  *http.Client
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return selftls.Default.Client(30 * time.Second)
}

// APIError is a non-2xx answer.
type APIError struct {
	Status int
	Method string
	Path   string
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("gitlab: %s %s: %d %s", e.Method, e.Path, e.Status, e.Body)
}

// do sends one request. Authentication is the PRIVATE-TOKEN header:
// https://docs.gitlab.com/api/rest/authentication/
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	if c.Token == "" {
		return errors.New("gitlab: no access token configured")
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+"/api/v4"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("PRIVATE-TOKEN", c.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "pledge")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http().Do(req)
	if err != nil {
		// A transport error can quote the request; make sure it cannot quote the token.
		return errors.New(strings.ReplaceAll(err.Error(), c.Token, "***"))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.ReplaceAll(string(data), c.Token, "***")
		return &APIError{Status: resp.StatusCode, Method: method, Path: path, Body: forge.Truncate(strings.TrimSpace(msg), 300)}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// project is the API path of a project. The :id is the URL-encoded path
// ("/" as %2F): https://docs.gitlab.com/api/rest/#namespaced-paths
func project(repo string) string { return "/projects/" + url.PathEscape(repo) }

// Repo fetches a project's metadata.
// GET /projects/:id — https://docs.gitlab.com/api/projects/#retrieve-a-project
func (c *Client) Repo(ctx context.Context, _ int64, repo string) (*forge.RepoInfo, error) {
	var out struct {
		Path          string `json:"path_with_namespace"`
		DefaultBranch string `json:"default_branch"`
		Visibility    string `json:"visibility"` // private | internal | public
	}
	if err := c.do(ctx, "GET", project(repo), nil, &out); err != nil {
		return nil, err
	}
	// "internal" is visible to every signed-in user of the instance but not
	// to the world, so it is billed as private.
	return &forge.RepoInfo{FullName: out.Path, DefaultBranch: out.DefaultBranch, Private: out.Visibility != "public"}, nil
}

type mergeRequest struct {
	IID       int    `json:"iid"`
	Title     string `json:"title"`
	WebURL    string `json:"web_url"`
	State     string `json:"state"` // opened | closed | locked | merged
	Reviewers []struct {
		ID int `json:"id"`
	} `json:"reviewers"`
}

func (m *mergeRequest) pr() *forge.PullRequest {
	return &forge.PullRequest{Number: m.IID, HTMLURL: m.WebURL, State: m.State, Merged: m.State == "merged"}
}

// EnsurePR opens a merge request from head into base, or updates the open one
// that already exists for head. A draft is marked the way GitLab marks one,
// with "Draft:" at the start of the title
// (https://docs.gitlab.com/user/project/merge_requests/drafts/).
//
//	GET  /projects/:id/merge_requests?state=opened&source_branch=…
//	     https://docs.gitlab.com/api/merge_requests/#list-project-merge-requests
//	PUT  /projects/:id/merge_requests/:merge_request_iid
//	     https://docs.gitlab.com/api/merge_requests/#update-a-merge-request
//	POST /projects/:id/merge_requests
//	     https://docs.gitlab.com/api/merge_requests/#create-a-merge-request
func (c *Client) EnsurePR(ctx context.Context, _ int64, repo, head, base, title, body string, draft bool) (*forge.PullRequest, error) {
	if draft {
		title = "Draft: " + title
	}
	var open []mergeRequest
	q := url.Values{"state": {"opened"}, "source_branch": {head}}
	if err := c.do(ctx, "GET", project(repo)+"/merge_requests?"+q.Encode(), nil, &open); err != nil {
		return nil, err
	}
	var mr mergeRequest
	if len(open) > 0 {
		err := c.do(ctx, "PUT", fmt.Sprintf("%s/merge_requests/%d", project(repo), open[0].IID), map[string]any{"title": title, "description": body}, &mr)
		return mr.pr(), err
	}
	err := c.do(ctx, "POST", project(repo)+"/merge_requests", map[string]any{"source_branch": head, "target_branch": base,
		"title": title, "description": body, "remove_source_branch": true}, &mr)
	return mr.pr(), err
}

// Decorate adds labels and reviewers to a merge request. Reviewers are GitLab
// user names. Labels are added with add_labels; reviewer_ids replaces the
// whole list, so the current reviewers are read first and sent back with the
// new ones.
//
//	PUT /projects/:id/merge_requests/:merge_request_iid (add_labels, reviewer_ids)
//	    https://docs.gitlab.com/api/merge_requests/#update-a-merge-request
//	GET /projects/:id/merge_requests/:merge_request_iid
//	    https://docs.gitlab.com/api/merge_requests/#retrieve-a-merge-request
//	GET /users?username=:username — https://docs.gitlab.com/api/users/
func (c *Client) Decorate(ctx context.Context, _ int64, repo string, number int, labels, reviewers []string) error {
	path := fmt.Sprintf("%s/merge_requests/%d", project(repo), number)
	if len(labels) > 0 {
		if err := c.do(ctx, "PUT", path, map[string]any{"add_labels": strings.Join(labels, ",")}, nil); err != nil {
			return err
		}
	}
	if len(reviewers) == 0 {
		return nil
	}
	var mr mergeRequest
	if err := c.do(ctx, "GET", path, nil, &mr); err != nil {
		return err
	}
	ids := []int{}
	seen := map[int]bool{}
	for _, r := range mr.Reviewers {
		if !seen[r.ID] {
			seen[r.ID] = true
			ids = append(ids, r.ID)
		}
	}
	for _, name := range reviewers {
		name = strings.TrimPrefix(name, "@")
		var users []struct {
			ID       int    `json:"id"`
			Username string `json:"username"`
		}
		if err := c.do(ctx, "GET", "/users?"+url.Values{"username": {name}}.Encode(), nil, &users); err != nil {
			return err
		}
		if len(users) == 0 {
			return fmt.Errorf("gitlab: no user named %q to request a review from", name)
		}
		if !seen[users[0].ID] {
			seen[users[0].ID] = true
			ids = append(ids, users[0].ID)
		}
	}
	return c.do(ctx, "PUT", path, map[string]any{"reviewer_ids": ids}, nil)
}

// EnsureIssue opens an issue labelled "pledge", or updates the open one with
// the same title.
//
//	GET  /projects/:id/issues?state=opened&labels=pledge
//	     https://docs.gitlab.com/api/issues/#list-all-project-issues
//	PUT  /projects/:id/issues/:issue_iid — https://docs.gitlab.com/api/issues/#update-an-issue
//	POST /projects/:id/issues — https://docs.gitlab.com/api/issues/#create-an-issue
func (c *Client) EnsureIssue(ctx context.Context, _ int64, repo, title, body string) (*forge.Issue, error) {
	type issue struct {
		IID    int    `json:"iid"`
		Title  string `json:"title"`
		WebURL string `json:"web_url"`
	}
	var open []issue
	if err := c.do(ctx, "GET", project(repo)+"/issues?state=opened&labels=pledge&per_page=100", nil, &open); err != nil {
		return nil, err
	}
	var out issue
	for _, is := range open {
		if is.Title == title {
			err := c.do(ctx, "PUT", fmt.Sprintf("%s/issues/%d", project(repo), is.IID), map[string]any{"description": body}, &out)
			return &forge.Issue{Number: out.IID, HTMLURL: out.WebURL, Title: out.Title}, err
		}
	}
	err := c.do(ctx, "POST", project(repo)+"/issues", map[string]any{"title": title, "description": body, "labels": "pledge"}, &out)
	return &forge.Issue{Number: out.IID, HTMLURL: out.WebURL, Title: out.Title}, err
}

// ReportCheck sets a commit status, GitLab's counterpart of a check run. A
// status carries a description of at most 255 characters and no body, so when
// the check fails on a merge request the summary is posted there as a note.
//
//	POST /projects/:id/statuses/:sha — https://docs.gitlab.com/api/commits/#set-commit-pipeline-status
//	POST /projects/:id/merge_requests/:merge_request_iid/notes
//	     https://docs.gitlab.com/api/notes/#create-a-merge-request-note
func (c *Client) ReportCheck(ctx context.Context, _ int64, repo string, ck forge.Check) error {
	var state string
	switch ck.Conclusion {
	case "success":
		state = "success"
	case "failure":
		state = "failed"
	default:
		return fmt.Errorf("gitlab: no commit status for conclusion %q", ck.Conclusion)
	}
	in := map[string]any{"state": state, "name": ck.Name, "description": forge.Truncate(ck.Title, 255)}
	// "If the commit is associated with a merge request, target the commit in
	// the merge request's source branch."
	if ck.Ref != "" && len(ck.Ref) <= 255 {
		in["ref"] = ck.Ref
	}
	if ck.URL != "" && len(ck.URL) <= 255 {
		in["target_url"] = ck.URL
	}
	path := project(repo) + "/statuses/" + url.PathEscape(ck.SHA)
	var err error
	for try := 0; try < 4; try++ {
		// "If an update is already in progress for a SHA/ref combination, a
		// 409 error is returned. To handle this error, retry the request."
		err = c.do(ctx, "POST", path, in, nil)
		var api *APIError
		if !errors.As(err, &api) || api.Status != http.StatusConflict {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(try+1) * 300 * time.Millisecond):
		}
	}
	if err != nil {
		return err
	}
	if state == "failed" && ck.PR != 0 {
		note := "**" + ck.Name + ": " + ck.Title + "**\n\n" + ck.Summary
		return c.do(ctx, "POST", fmt.Sprintf("%s/merge_requests/%d/notes", project(repo), ck.PR), map[string]any{"body": forge.Truncate(note, 900000)}, nil)
	}
	return nil
}

func (c *Client) git() forge.Git {
	base := c.GitURL
	if base == "" {
		base = c.URL
	}
	host := "gitlab"
	if u, err := url.Parse(c.URL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	// Git over HTTPS takes "any non-blank value as a username" and the token
	// as the password:
	// https://docs.gitlab.com/user/project/settings/project_access_tokens/
	return forge.Git{Base: base, User: "pledge", Token: c.Token, AuthorName: "pledge", AuthorEmail: "pledge@noreply." + host}
}

// Checkout clones one ref of a project into dir and returns the commit. An
// empty ref means the default branch.
func (c *Client) Checkout(ctx context.Context, _ int64, repo, ref, dir string) (string, error) {
	return c.git().Checkout(ctx, repo, ref, dir)
}

// PushPatch applies a diff to a checkout, commits it on a pledge/ branch and
// pushes that branch. No other branch can be written.
func (c *Client) PushPatch(ctx context.Context, _ int64, repo, dir, branch, message, patch string) (string, error) {
	return c.git().PushPatch(ctx, dir, branch, message, patch)
}

// VerifyWebhook authenticates a delivery. See VerifyWebhookAt.
func (c *Client) VerifyWebhook(secret []byte, h http.Header, body []byte) bool {
	return VerifyWebhookAt(secret, h, body, time.Now())
}

// SigningTolerance is how far a signed delivery's timestamp may be from the
// receiver's clock.
const SigningTolerance = 5 * time.Minute

// VerifyWebhookAt authenticates a delivery with whichever of GitLab's two
// mechanisms the configured secret belongs to
// (https://docs.gitlab.com/user/project/integrations/webhooks/):
//
//   - A signing token (it starts with "whsec_"; GitLab 19.0 and later, the
//     recommended one). The webhook-signature header holds space-separated
//     "v1,<base64>" entries, each an HMAC-SHA256 over
//     "<webhook-id>.<webhook-timestamp>.<body>" keyed with the base64-decoded
//     token. The timestamp must be within SigningTolerance of now.
//   - A secret token, which GitLab sends back as plain text in X-Gitlab-Token.
//     It proves the sender knows the secret but not that the body is intact.
//
// An empty secret never verifies.
func VerifyWebhookAt(secret []byte, h http.Header, body []byte, now time.Time) bool {
	if len(secret) == 0 {
		return false
	}
	if rest, ok := strings.CutPrefix(string(secret), "whsec_"); ok {
		key, err := base64.StdEncoding.DecodeString(rest)
		if err != nil || len(key) == 0 {
			return false
		}
		id, ts := h.Get("webhook-id"), h.Get("webhook-timestamp")
		sec, err := strconv.ParseInt(ts, 10, 64)
		if err != nil || id == "" {
			return false
		}
		if d := now.Sub(time.Unix(sec, 0)); d > SigningTolerance || d < -SigningTolerance {
			return false
		}
		m := hmac.New(sha256.New, key)
		m.Write([]byte(id + "." + ts + "."))
		m.Write(body)
		want := []byte("v1," + base64.StdEncoding.EncodeToString(m.Sum(nil)))
		ok = false
		for _, sig := range strings.Fields(h.Get("webhook-signature")) {
			if hmac.Equal(want, []byte(sig)) {
				ok = true
			}
		}
		return ok
	}
	return subtle.ConstantTimeCompare(secret, []byte(h.Get("X-Gitlab-Token"))) == 1
}

// hook is the union of the push and merge request payload fields Pledge
// reads: https://docs.gitlab.com/user/project/integrations/webhook_events/
type hook struct {
	Ref     string `json:"ref"`
	After   string `json:"after"`
	Project struct {
		Path string `json:"path_with_namespace"`
	} `json:"project"`
	Commits []struct {
		Added    []string `json:"added"`
		Modified []string `json:"modified"`
		Removed  []string `json:"removed"`
	} `json:"commits"`
	TotalCommits int `json:"total_commits_count"`
	Attrs        struct {
		IID             int    `json:"iid"`
		Action          string `json:"action"`
		OldRev          string `json:"oldrev"`
		SourceBranch    string `json:"source_branch"`
		TargetBranch    string `json:"target_branch"`
		SourceProjectID int64  `json:"source_project_id"`
		TargetProjectID int64  `json:"target_project_id"`
		LastCommit      struct {
			ID string `json:"id"`
		} `json:"last_commit"`
		Source struct {
			Path string `json:"path_with_namespace"`
		} `json:"source"`
	} `json:"object_attributes"`
}

// DecodeEvents reads a verified delivery. X-Gitlab-Event names the kind:
// "Push Hook" and "Merge Request Hook" are used, the rest ignored.
func (c *Client) DecodeEvents(h http.Header, body []byte) ([]forge.Event, error) {
	ev, err := decode(h, body)
	if err != nil || ev.Kind == "" {
		return nil, err
	}
	return []forge.Event{*ev}, nil
}

func decode(h http.Header, body []byte) (*forge.Event, error) {
	var in hook
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	out := &forge.Event{Repo: in.Project.Path}
	switch h.Get("X-Gitlab-Event") {
	case "Push Hook":
		out.Kind, out.Ref, out.After = forge.EventPush, in.Ref, in.After
		// "If you push more than 20 commits at once, the commits attribute
		// contains information about the newest 20 commits only." The file
		// list is then incomplete, and none is given: everything is rescanned.
		if in.TotalCommits <= len(in.Commits) {
			seen := map[string]bool{}
			for _, cm := range in.Commits {
				for _, l := range [][]string{cm.Added, cm.Modified, cm.Removed} {
					for _, f := range l {
						if !seen[f] {
							seen[f] = true
							out.Files = append(out.Files, f)
						}
					}
				}
			}
		}
	case "Merge Request Hook":
		a := in.Attrs
		switch {
		case a.Action == "open", a.Action == "reopen":
			out.Action = forge.PRCheck
		case a.Action == "update" && a.OldRev != "":
			// oldrev "is only available for the update action when there are
			// actual code changes".
			out.Action = forge.PRCheck
		case a.Action == "close":
			out.Action = forge.PRClosed
		case a.Action == "merge":
			out.Action, out.Merged = forge.PRClosed, true
		default:
			return out, nil
		}
		out.Kind, out.Number = forge.EventPullRequest, a.IID
		out.HeadRef, out.HeadSHA, out.BaseRef = a.SourceBranch, a.LastCommit.ID, a.TargetBranch
		out.HeadRepo = in.Project.Path
		if a.SourceProjectID != a.TargetProjectID {
			out.HeadRepo = a.Source.Path
			if out.HeadRepo == "" || out.HeadRepo == in.Project.Path {
				out.HeadRepo = "project-" + strconv.FormatInt(a.SourceProjectID, 10)
			}
		}
		// The target project keeps every merge request's head under this ref.
		out.ForkRef = fmt.Sprintf("refs/merge-requests/%d/head", a.IID)
	}
	return out, nil
}
