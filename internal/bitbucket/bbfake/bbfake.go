// Package bbfake is an in-process Bitbucket Cloud for tests: the REST API 2.0
// endpoints Pledge calls, with the access token checked and the documented
// required fields enforced, and bare git repositories on disk as remotes.
//
// Shapes follow Bitbucket's published API description
// (https://api.bitbucket.org/swagger.json, read on 3 December 2026). It is a
// stand-in written from that description, not Bitbucket. Two choices lean
// towards the stricter reading where the description is silent: a pull
// request update that leaves out reviewers clears them, and lists are paged
// ten at a time. There are no issue endpoints, because the description has
// none: Bitbucket Cloud retired its issue tracker in 2026.
package bbfake

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pledge-dev/pledge/internal/forge/gitfake"
)

// PR is a stored pull request.
type PR struct {
	ID          int
	Title       string
	Description string
	State       string // OPEN | MERGED | DECLINED
	Source      string
	Dest        string
	Draft       bool
	CloseSource bool
	Reviewers   []string // account UUIDs, in braces
	Comments    []string
}

// Status is a stored build status.
type Status struct {
	Repo, SHA, Key, State, Name, Description, URL, Refname string
}

// Server is the fake.
type Server struct {
	*gitfake.Repos
	URL    string // API base, standing in for https://api.bitbucket.org/2.0
	GitURL string
	Token  string

	mu       sync.Mutex
	PRs      map[string][]*PR
	Statuses []Status
	// Users are the account UUIDs that exist. DefaultReviewers are added to
	// the effective default reviewers of every repository.
	Users            map[string]bool
	DefaultReviewers []string
	Public           map[string]bool
	Requests         []string
	next             int
}

// New starts a fake Bitbucket Cloud for the test.
func New(tb testing.TB) *Server {
	tb.Helper()
	s := &Server{Repos: gitfake.New(tb), Token: "ATCTT3xFfGN0fake0123456789", PRs: map[string][]*PR{}, Users: map[string]bool{}, Public: map[string]bool{}}
	s.GitURL = s.Repos.URL()
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	tb.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// OpenPR stores an open pull request directly, as if a person had opened it.
func (s *Server) OpenPR(source, dest, repo string) *PR {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	pr := &PR{ID: s.next, Title: source, State: "OPEN", Source: source, Dest: dest}
	s.PRs[repo] = append(s.PRs[repo], pr)
	return pr
}

// Merge fast-forwards the destination branch to a pull request's source.
func (s *Server) Merge(tb testing.TB, repo string, id int) string {
	tb.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pr := range s.PRs[repo] {
		if pr.ID == id {
			pr.State = "MERGED"
			return s.FastForward(tb, repo, pr.Source, pr.Dest)
		}
	}
	tb.Fatalf("no pull request %d", id)
	return ""
}

// Sign returns the X-Hub-Signature header for a webhook body.
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (s *Server) prJSON(repo string, pr *PR, full bool) map[string]any {
	out := map[string]any{"type": "pullrequest", "id": pr.ID, "title": pr.Title, "description": pr.Description, "state": pr.State, "draft": pr.Draft,
		"close_source_branch": pr.CloseSource,
		"source":              map[string]any{"branch": map[string]any{"name": pr.Source}, "repository": map[string]any{"full_name": repo}},
		"destination":         map[string]any{"branch": map[string]any{"name": pr.Dest}, "repository": map[string]any{"full_name": repo}},
		"links":               map[string]any{"html": map[string]any{"href": fmt.Sprintf("https://bitbucket.test/%s/pull-requests/%d", repo, pr.ID)}}}
	// "For performance reasons, the API only includes this list on a pull
	// request's self URL."
	if full {
		revs := []map[string]any{}
		for _, u := range pr.Reviewers {
			revs = append(revs, map[string]any{"type": "user", "uuid": u})
		}
		out["reviewers"] = revs
	}
	return out
}

var (
	repoRE = regexp.MustCompile(`^/repositories/([^/]+/[^/]+)(/.*)?$`)
	qRE    = regexp.MustCompile(`^source\.branch\.name\s*=\s*"([^"]*)"$`)
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.Path)
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(code int, msg string) {
		reply(code, map[string]any{"type": "error", "error": map[string]string{"message": msg}})
	}
	if r.Header.Get("Authorization") != "Bearer "+s.Token {
		fail(401, "Token is invalid, expired, or not supported for this endpoint.")
		return
	}
	m := repoRE.FindStringSubmatch(r.URL.Path)
	if m == nil || !s.Exists(m[1]) {
		fail(404, "Repository not found")
		return
	}
	repo, rest := m[1], strings.TrimSuffix(m[2], "/")
	var in map[string]any
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&in)
	}
	str := func(k string) string { v, _ := in[k].(string); return v }
	branch := func(k string) string {
		ep, _ := in[k].(map[string]any)
		b, _ := ep["branch"].(map[string]any)
		n, _ := b["name"].(string)
		return n
	}
	// reviewers reads the list from a body; ok is false when one is unknown.
	reviewers := func() (list []string, given, ok bool) {
		raw, given := in["reviewers"].([]any)
		for _, v := range raw {
			o, _ := v.(map[string]any)
			u, _ := o["uuid"].(string)
			if !s.Users[u] {
				return nil, given, false
			}
			list = append(list, u)
		}
		return list, given, true
	}
	find := func(id string) *PR {
		n, _ := strconv.Atoi(id)
		for _, pr := range s.PRs[repo] {
			if pr.ID == n {
				return pr
			}
		}
		return nil
	}
	seg := strings.Split(strings.TrimPrefix(rest, "/"), "/")
	switch {
	case rest == "" && r.Method == "GET":
		reply(200, map[string]any{"type": "repository", "full_name": repo, "is_private": !s.Public[repo], "has_issues": false,
			"mainbranch": map[string]any{"type": "branch", "name": "main"}})

	case rest == "/effective-default-reviewers" && r.Method == "GET":
		vals := []map[string]any{}
		for _, u := range s.DefaultReviewers {
			vals = append(vals, map[string]any{"type": "default_reviewer", "reviewer_type": "repository", "user": map[string]any{"type": "user", "uuid": u}})
		}
		reply(200, map[string]any{"pagelen": 10, "values": vals})

	case rest == "/pullrequests" && r.Method == "GET":
		q := r.URL.Query()
		states := q["state"]
		if len(states) == 0 {
			states = []string{"OPEN"} // "By default only open pull requests are returned."
		}
		want := ""
		if f := q.Get("q"); f != "" {
			qm := qRE.FindStringSubmatch(f)
			if qm == nil {
				fail(400, "Invalid query: "+f)
				return
			}
			want = qm[1]
		}
		var all []map[string]any
		for _, pr := range s.PRs[repo] {
			okState := false
			for _, st := range states {
				okState = okState || st == pr.State
			}
			if okState && (want == "" || pr.Source == want) {
				all = append(all, s.prJSON(repo, pr, false))
			}
		}
		page, _ := strconv.Atoi(q.Get("page"))
		if page < 1 {
			page = 1
		}
		const pagelen = 10
		lo, hi := (page-1)*pagelen, page*pagelen
		out := map[string]any{"pagelen": pagelen, "page": page, "values": []map[string]any{}}
		if lo < len(all) {
			if hi > len(all) {
				hi = len(all)
			}
			out["values"] = all[lo:hi]
		}
		if page*pagelen < len(all) {
			q.Set("page", strconv.Itoa(page+1))
			out["next"] = s.URL + r.URL.Path + "?" + q.Encode()
		}
		reply(200, out)

	case rest == "/pullrequests" && r.Method == "POST":
		// "The minimum required fields to create a pull request are title and
		// source, specified by a branch name."
		if str("title") == "" || branch("source") == "" {
			fail(400, "title and source are required")
			return
		}
		dest := branch("destination")
		if dest == "" {
			dest = "main"
		}
		if s.Ref(repo, branch("source")) == "" || s.Ref(repo, dest) == "" {
			fail(400, "branch not found")
			return
		}
		revs, _, ok := reviewers()
		if !ok {
			fail(400, "reviewers: Malformed reviewers list")
			return
		}
		s.next++
		draft, _ := in["draft"].(bool)
		cs, _ := in["close_source_branch"].(bool)
		pr := &PR{ID: s.next, Title: str("title"), Description: str("description"), State: "OPEN", Source: branch("source"), Dest: dest,
			Draft: draft, CloseSource: cs, Reviewers: revs}
		s.PRs[repo] = append(s.PRs[repo], pr)
		reply(201, s.prJSON(repo, pr, true))

	case len(seg) == 2 && seg[0] == "pullrequests" && r.Method == "GET":
		if pr := find(seg[1]); pr != nil {
			reply(200, s.prJSON(repo, pr, true))
			return
		}
		fail(404, "pull request not found")

	case len(seg) == 2 && seg[0] == "pullrequests" && r.Method == "PUT":
		pr := find(seg[1])
		if pr == nil {
			fail(404, "pull request not found")
			return
		}
		if pr.State != "OPEN" { // "Only open pull requests can be mutated."
			fail(400, "Only open pull requests can be mutated")
			return
		}
		if str("title") == "" {
			fail(400, "title: required key not provided")
			return
		}
		revs, _, ok := reviewers()
		if !ok {
			fail(400, "reviewers: Malformed reviewers list")
			return
		}
		pr.Title, pr.Reviewers = str("title"), revs
		if _, ok := in["description"]; ok {
			pr.Description = str("description")
		}
		if d, ok := in["draft"].(bool); ok {
			pr.Draft = d
		}
		reply(200, s.prJSON(repo, pr, true))

	case len(seg) == 3 && seg[0] == "pullrequests" && seg[2] == "comments" && r.Method == "POST":
		pr := find(seg[1])
		content, _ := in["content"].(map[string]any)
		raw, _ := content["raw"].(string)
		if pr == nil {
			fail(404, "pull request not found")
			return
		}
		if raw == "" {
			fail(400, "content.raw is required")
			return
		}
		pr.Comments = append(pr.Comments, raw)
		reply(201, map[string]any{"type": "pullrequest_comment", "id": len(pr.Comments), "content": map[string]any{"raw": raw}})

	case len(seg) == 4 && seg[0] == "commit" && seg[2] == "statuses" && seg[3] == "build" && r.Method == "POST":
		if !s.HasCommit(repo, seg[1]) {
			fail(404, "commit not found")
			return
		}
		switch str("state") {
		case "FAILED", "INPROGRESS", "STOPPED", "SUCCESSFUL":
		default:
			fail(400, "state: invalid value")
			return
		}
		if str("key") == "" || !strings.HasPrefix(str("url"), "http") {
			fail(400, "key and url are required")
			return
		}
		st := Status{Repo: repo, SHA: seg[1], Key: str("key"), State: str("state"), Name: str("name"), Description: str("description"),
			URL: str("url"), Refname: str("refname")}
		// "If the specified key already exists, the existing status object
		// will be overwritten."
		for i, have := range s.Statuses {
			if have.Repo == repo && have.SHA == st.SHA && have.Key == st.Key {
				s.Statuses[i] = st
				reply(201, in)
				return
			}
		}
		s.Statuses = append(s.Statuses, st)
		reply(201, in)

	default:
		fail(404, "Resource not found")
	}
}
