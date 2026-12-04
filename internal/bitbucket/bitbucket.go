// Package bitbucket is the Bitbucket Cloud client: the REST API 2.0 calls
// Pledge makes with a repository, project or workspace access token, git
// transport, and webhook verification and decoding.
//
// The token is sent as a Bearer credential to the API and as a Basic
// credential (user x-token-auth) on git's command line; it is never written
// to a clone's configuration, never placed in a URL, and never appears in an
// error.
//
// Shapes come from Bitbucket's published API description,
// https://api.bitbucket.org/swagger.json, read on 3 December 2026; the page
// generated from it is named beside each endpoint. Nothing here has run
// against the real Bitbucket.
//
// Three things differ from GitHub and GitLab:
//
//   - No issues. Bitbucket Cloud retired its issue tracker (the API
//     description has no issue endpoints), and a blocked fix has no pull
//     request to comment on. EnsureIssue therefore posts nothing and returns
//     issue number 0; the reason stays on the finding Pledge shows, and
//     the signed record states the outcome.
//   - No labels on pull requests. Decorate ignores them.
//   - Reviewers are account UUIDs in braces, the only identifier the API
//     documents for the reviewers list.
package bitbucket

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pledge-dev/pledge/internal/selftls"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/forge"
)

// Client talks to Bitbucket Cloud with one access token.
type Client struct {
	APIURL string // default https://api.bitbucket.org/2.0
	GitURL string // default https://bitbucket.org; file:// works for tests
	WebURL string // default https://bitbucket.org; used for links only
	// Token is a repository, project or workspace access token with the
	// repository:write and pullrequest:write scopes.
	// https://developer.atlassian.com/cloud/bitbucket/rest/intro/#access-tokens
	Token string
	HTTP  *http.Client
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return selftls.Default.Client(30 * time.Second)
}

func def(v, d string) string {
	if v != "" {
		return strings.TrimRight(v, "/")
	}
	return d
}

// APIError is a non-2xx answer.
type APIError struct {
	Status int
	Method string
	Path   string
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("bitbucket: %s %s: %d %s", e.Method, e.Path, e.Status, e.Body)
}

// do sends one request with "Authorization: Bearer <access token>". target is
// a path under the API base, or a full URL taken from a page's "next" link,
// which is followed only when it stays on the API host.
func (c *Client) do(ctx context.Context, method, target string, in, out any) error {
	if c.Token == "" {
		return errors.New("bitbucket: no access token configured")
	}
	base := def(c.APIURL, "https://api.bitbucket.org/2.0")
	full, shown := base+target, target
	if strings.HasPrefix(target, "http") {
		if !strings.HasPrefix(target, base+"/") {
			return errors.New("bitbucket: refusing to follow a link that leaves the API")
		}
		full, shown = target, strings.TrimPrefix(target, base)
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, full, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "pledge")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), c.Token, "***"))
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.ReplaceAll(string(data), c.Token, "***")
		return &APIError{Status: resp.StatusCode, Method: method, Path: shown, Body: forge.Truncate(strings.TrimSpace(msg), 300)}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// repository is the API path of workspace/repo_slug.
func repository(repo string) string {
	ws, slug, _ := strings.Cut(repo, "/")
	return "/repositories/" + url.PathEscape(ws) + "/" + url.PathEscape(slug)
}

// Repo fetches a repository's metadata.
// GET /repositories/{workspace}/{repo_slug}
// https://developer.atlassian.com/cloud/bitbucket/rest/api-group-repositories/
func (c *Client) Repo(ctx context.Context, _ int64, repo string) (*forge.RepoInfo, error) {
	var out struct {
		FullName   string `json:"full_name"`
		IsPrivate  bool   `json:"is_private"`
		MainBranch struct {
			Name string `json:"name"`
		} `json:"mainbranch"`
	}
	if err := c.do(ctx, "GET", repository(repo), nil, &out); err != nil {
		return nil, err
	}
	return &forge.RepoInfo{FullName: out.FullName, DefaultBranch: out.MainBranch.Name, Private: out.IsPrivate}, nil
}

type account struct {
	UUID string `json:"uuid"`
}

type pullRequest struct {
	ID          int    `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	State       string `json:"state"` // OPEN | MERGED | DECLINED | SUPERSEDED
	Source      struct {
		Branch struct {
			Name string `json:"name"`
		} `json:"branch"`
		Commit struct {
			Hash string `json:"hash"`
		} `json:"commit"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	} `json:"source"`
	Destination struct {
		Branch struct {
			Name string `json:"name"`
		} `json:"branch"`
	} `json:"destination"`
	Reviewers []account `json:"reviewers"`
	Links     struct {
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
}

func (p *pullRequest) pr() *forge.PullRequest {
	return &forge.PullRequest{Number: p.ID, HTMLURL: p.Links.HTML.Href, State: p.State, Merged: p.State == "MERGED"}
}

func uuids(as []account) []map[string]string {
	out := []map[string]string{}
	seen := map[string]bool{}
	for _, a := range as {
		if a.UUID != "" && !seen[a.UUID] {
			seen[a.UUID] = true
			out = append(out, map[string]string{"uuid": a.UUID})
		}
	}
	return out
}

// openPR finds the open pull request whose source is the branch head. The
// list is filtered on the server and checked again here, page by page, so a
// filter the server ignored cannot return someone else's pull request.
//
// GET /repositories/{workspace}/{repo_slug}/pullrequests?state=OPEN&q=…
// https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pullrequests/
// Filtering: https://developer.atlassian.com/cloud/bitbucket/rest/intro/#filtering
func (c *Client) openPR(ctx context.Context, repo, head string) (*pullRequest, error) {
	q := url.Values{"state": {"OPEN"}, "q": {`source.branch.name="` + strings.ReplaceAll(head, `"`, `\"`) + `"`}}
	next := repository(repo) + "/pullrequests?" + q.Encode()
	for page := 0; next != "" && page < 50; page++ {
		var out struct {
			Values []pullRequest `json:"values"`
			Next   string        `json:"next"`
		}
		if err := c.do(ctx, "GET", next, nil, &out); err != nil {
			return nil, err
		}
		for i := range out.Values {
			if out.Values[i].Source.Branch.Name == head && out.Values[i].State == "OPEN" {
				return &out.Values[i], nil
			}
		}
		next = out.Next
	}
	return nil, nil
}

// get reads one pull request from its own URL, the only place the reviewers
// are listed.
// GET /repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}
func (c *Client) get(ctx context.Context, repo string, id int) (*pullRequest, error) {
	var pr pullRequest
	return &pr, c.do(ctx, "GET", fmt.Sprintf("%s/pullrequests/%d", repository(repo), id), nil, &pr)
}

// EnsurePR opens a pull request from head into base, or updates the open one
// that already exists for head.
//
// A new pull request is given the repository's effective default reviewers:
// the API does not add them by itself. If Bitbucket refuses that list, the
// pull request is opened without reviewers. An update sends the current
// reviewers back, so replacing the text cannot drop them.
//
//	POST /repositories/{workspace}/{repo_slug}/pullrequests
//	PUT  /repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}
//	GET  /repositories/{workspace}/{repo_slug}/effective-default-reviewers
//	https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pullrequests/
func (c *Client) EnsurePR(ctx context.Context, _ int64, repo, head, base, title, body string, draft bool) (*forge.PullRequest, error) {
	open, err := c.openPR(ctx, repo, head)
	if err != nil {
		return nil, err
	}
	var out pullRequest
	if open != nil {
		cur, err := c.get(ctx, repo, open.ID)
		if err != nil {
			return nil, err
		}
		err = c.do(ctx, "PUT", fmt.Sprintf("%s/pullrequests/%d", repository(repo), open.ID),
			map[string]any{"title": title, "description": body, "draft": draft, "reviewers": uuids(cur.Reviewers)}, &out)
		return out.pr(), err
	}
	in := map[string]any{"title": title, "description": body, "draft": draft, "close_source_branch": true,
		"source":      map[string]any{"branch": map[string]string{"name": head}},
		"destination": map[string]any{"branch": map[string]string{"name": base}}}
	var defaults struct {
		Values []struct {
			User account `json:"user"`
		} `json:"values"`
	}
	// Reading the default reviewers may be refused to the token (403); the
	// pull request matters more than its reviewers.
	if err := c.do(ctx, "GET", repository(repo)+"/effective-default-reviewers?pagelen=100", nil, &defaults); err == nil && len(defaults.Values) > 0 {
		var as []account
		for _, v := range defaults.Values {
			as = append(as, v.User)
		}
		in["reviewers"] = uuids(as)
		if err := c.do(ctx, "POST", repository(repo)+"/pullrequests", in, &out); err == nil {
			return out.pr(), nil
		} else if api := (*APIError)(nil); !errors.As(err, &api) || api.Status != http.StatusBadRequest {
			return nil, err
		}
		delete(in, "reviewers")
	}
	err = c.do(ctx, "POST", repository(repo)+"/pullrequests", in, &out)
	return out.pr(), err
}

// Decorate adds reviewers to a pull request. Each reviewer is an account
// UUID in braces. Labels are ignored: Bitbucket pull requests have none.
//
// PUT /repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}
// https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pullrequests/
func (c *Client) Decorate(ctx context.Context, _ int64, repo string, number int, _ []string, reviewers []string) error {
	if len(reviewers) == 0 {
		return nil
	}
	for _, r := range reviewers {
		if len(r) < 3 || !strings.HasPrefix(r, "{") || !strings.HasSuffix(r, "}") {
			return fmt.Errorf("bitbucket: reviewer %q is not an account UUID in braces, the only form Bitbucket accepts", r)
		}
	}
	cur, err := c.get(ctx, repo, number)
	if err != nil {
		return err
	}
	all := cur.Reviewers
	for _, r := range reviewers {
		all = append(all, account{UUID: r})
	}
	return c.do(ctx, "PUT", fmt.Sprintf("%s/pullrequests/%d", repository(repo), number),
		map[string]any{"title": cur.Title, "description": cur.Description, "reviewers": uuids(all)}, nil)
}

// EnsureIssue posts nothing: Bitbucket Cloud has no issue tracker, and a
// blocked fix has no pull request to comment on. It returns issue number 0,
// which tells the caller the reason is kept only on Pledge's own finding
// (the signed record states the outcome, "blocked").
func (c *Client) EnsureIssue(_ context.Context, _ int64, _, title, _ string) (*forge.Issue, error) {
	return &forge.Issue{Title: title}, nil
}

// ReportCheck sets a build status on a commit under the key "pledge"; posting
// the same key again replaces it. When the check fails on a pull request, the
// summary is posted there as a comment.
//
//	POST /repositories/{workspace}/{repo_slug}/commit/{commit}/statuses/build
//	     https://developer.atlassian.com/cloud/bitbucket/rest/api-group-commit-statuses/
//	POST /repositories/{workspace}/{repo_slug}/pullrequests/{pull_request_id}/comments
//	     https://developer.atlassian.com/cloud/bitbucket/rest/api-group-pullrequests/
func (c *Client) ReportCheck(ctx context.Context, _ int64, repo string, ck forge.Check) error {
	var state string
	switch ck.Conclusion {
	case "success":
		state = "SUCCESSFUL"
	case "failure":
		state = "FAILED"
	default:
		return fmt.Errorf("bitbucket: no build status for conclusion %q", ck.Conclusion)
	}
	link := ck.URL
	if link == "" {
		link = def(c.WebURL, "https://bitbucket.org") + "/" + repo + "/commits/" + ck.SHA
	}
	in := map[string]any{"key": "pledge", "state": state, "name": ck.Name, "description": forge.Truncate(ck.Title, 255), "url": link}
	// "To associate a commit status to a pull request, the refname field must
	// be set to the source branch of the pull request."
	if ck.Ref != "" {
		in["refname"] = ck.Ref
	}
	if err := c.do(ctx, "POST", repository(repo)+"/commit/"+url.PathEscape(ck.SHA)+"/statuses/build", in, nil); err != nil {
		return err
	}
	if state == "FAILED" && ck.PR != 0 {
		note := "**" + ck.Name + ": " + ck.Title + "**\n\n" + ck.Summary
		return c.do(ctx, "POST", fmt.Sprintf("%s/pullrequests/%d/comments", repository(repo), ck.PR),
			map[string]any{"content": map[string]string{"raw": forge.Truncate(note, 30000)}}, nil)
	}
	return nil
}

func (c *Client) git() forge.Git {
	// "The literal string x-token-auth as a substitute for username is
	// required": https://developer.atlassian.com/cloud/bitbucket/rest/intro/#repository-cloning
	base := def(c.GitURL, "https://bitbucket.org")
	host := "bitbucket.org"
	if u, err := url.Parse(def(c.WebURL, "https://bitbucket.org")); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	return forge.Git{Base: base, User: "x-token-auth", Token: c.Token, AuthorName: "pledge", AuthorEmail: "pledge@noreply." + host}
}

// Checkout clones one ref of a repository into dir and returns the commit.
// An empty ref means the default branch.
func (c *Client) Checkout(ctx context.Context, _ int64, repo, ref, dir string) (string, error) {
	return c.git().Checkout(ctx, repo, ref, dir)
}

// PushPatch applies a diff to a checkout, commits it on a pledge/ branch and
// pushes that branch. No other branch can be written.
func (c *Client) PushPatch(ctx context.Context, _ int64, repo, dir, branch, message, patch string) (string, error) {
	return c.git().PushPatch(ctx, dir, branch, message, patch)
}

// VerifyWebhook checks a delivery against X-Hub-Signature, which Bitbucket
// sends as "sha256=<hex>": the HMAC-SHA256 of the raw body keyed with the
// webhook's secret. Any other method, and an empty secret, are refused.
// https://support.atlassian.com/bitbucket-cloud/docs/manage-webhooks/
func (c *Client) VerifyWebhook(secret []byte, h http.Header, body []byte) bool {
	method, sig, ok := strings.Cut(h.Get("X-Hub-Signature"), "=")
	if len(secret) == 0 || !ok || method != "sha256" {
		return false
	}
	want, err := hex.DecodeString(sig)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return hmac.Equal(m.Sum(nil), want)
}

// DecodeEvents reads a verified delivery; X-Event-Key names its kind
// (https://support.atlassian.com/bitbucket-cloud/docs/event-payloads/).
//
//   - repo:push carries one change per ref moved; each branch that still
//     exists becomes a push event. The payload lists no changed files, so the
//     scan that follows is a full one.
//   - pullrequest:created, pullrequest:updated and pullrequest:push ask for
//     the check; pullrequest:fulfilled is a merge and pullrequest:rejected a
//     decline.
func (c *Client) DecodeEvents(h http.Header, body []byte) ([]forge.Event, error) {
	var in struct {
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		Push struct {
			Changes []struct {
				New *struct {
					Type   string `json:"type"`
					Name   string `json:"name"`
					Target struct {
						Hash string `json:"hash"`
					} `json:"target"`
				} `json:"new"`
			} `json:"changes"`
		} `json:"push"`
		PullRequest pullRequest `json:"pullrequest"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return nil, fmt.Errorf("webhook: %w", err)
	}
	key := h.Get("X-Event-Key")
	var out []forge.Event
	switch key {
	case "repo:push":
		for _, ch := range in.Push.Changes {
			if ch.New != nil && ch.New.Type == "branch" {
				out = append(out, forge.Event{Kind: forge.EventPush, Repo: in.Repository.FullName, Ref: "refs/heads/" + ch.New.Name, After: ch.New.Target.Hash})
			}
		}
	case "pullrequest:created", "pullrequest:updated", "pullrequest:push", "pullrequest:fulfilled", "pullrequest:rejected":
		pr := in.PullRequest
		ev := forge.Event{Kind: forge.EventPullRequest, Repo: in.Repository.FullName, Action: forge.PRCheck, Number: pr.ID,
			HeadRef: pr.Source.Branch.Name, HeadSHA: pr.Source.Commit.Hash, HeadRepo: pr.Source.Repository.FullName, BaseRef: pr.Destination.Branch.Name}
		if key == "pullrequest:fulfilled" {
			ev.Action, ev.Merged = forge.PRClosed, true
		} else if key == "pullrequest:rejected" {
			ev.Action = forge.PRClosed
		}
		out = append(out, ev)
	}
	return out, nil
}
