// Package glfake is an in-process GitLab for tests: the REST API v4 endpoints
// Pledge calls, with the token checked and the documented required fields
// and limits enforced, and bare git repositories on disk as remotes.
//
// The request and response shapes follow the GitLab documentation as read on
// 3 December 2026 (the URL sits beside each endpoint in the gitlab package).
// It is a stand-in written from the documentation, not GitLab: behaviour the
// documentation does not state is a guess.
package glfake

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/pledge-dev/pledge/internal/forge/gitfake"
)

// MR is a stored merge request.
type MR struct {
	IID         int
	Title       string
	Description string
	State       string // opened | closed | merged
	Source      string
	Target      string
	Labels      []string
	ReviewerIDs []int
	RemoveSrc   bool
	Notes       []string
	WebURL      string
}

// Issue is a stored issue.
type Issue struct {
	IID         int
	Title       string
	Description string
	State       string
	Labels      []string
	WebURL      string
}

// Status is a stored commit status.
type Status struct {
	Project, SHA, State, Name, Description, TargetURL, Ref string
}

// Server is the fake.
type Server struct {
	*gitfake.Repos
	URL    string // instance URL; the API is under /api/v4
	GitURL string // file:// base
	Token  string

	mu       sync.Mutex
	MRs      map[string][]*MR
	Issues   map[string][]*Issue
	Statuses []Status
	Users    map[string]int // username -> id
	Public   map[string]bool
	Requests []string
	// Conflicts makes the next n status posts answer 409, as GitLab does when
	// another update of the same commit is in progress.
	Conflicts int
	next      int
}

// New starts a fake GitLab for the test.
func New(tb testing.TB) *Server {
	tb.Helper()
	s := &Server{Repos: gitfake.New(tb), Token: "glpat-fake-0123456789", MRs: map[string][]*MR{}, Issues: map[string][]*Issue{},
		Users: map[string]int{}, Public: map[string]bool{}}
	s.GitURL = s.Repos.URL()
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	tb.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

// Merge fast-forwards the target branch to a merge request's source.
func (s *Server) Merge(tb testing.TB, project string, iid int) string {
	tb.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, mr := range s.MRs[project] {
		if mr.IID == iid {
			mr.State = "merged"
			return s.FastForward(tb, project, mr.Source, mr.Target)
		}
	}
	tb.Fatalf("no merge request %d", iid)
	return ""
}

// SignV1 returns the webhook-signature header GitLab sends when a signing
// token is configured: "v1," + base64(HMAC-SHA256(key, id.timestamp.body)),
// the key being the token without its whsec_ prefix, base64-decoded.
func SignV1(signingToken, id, timestamp string, body []byte) string {
	key, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(signingToken, "whsec_"))
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + timestamp + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

func (mr *MR) json(project string, users map[string]int) map[string]any {
	revs := []map[string]any{}
	for _, id := range mr.ReviewerIDs {
		name := ""
		for n, i := range users {
			if i == id {
				name = n
			}
		}
		revs = append(revs, map[string]any{"id": id, "username": name})
	}
	labels := mr.Labels
	if labels == nil {
		labels = []string{}
	}
	draft := strings.HasPrefix(mr.Title, "Draft:") || strings.HasPrefix(mr.Title, "[Draft]") || strings.HasPrefix(mr.Title, "(Draft)")
	return map[string]any{"iid": mr.IID, "title": mr.Title, "description": mr.Description, "state": mr.State,
		"source_branch": mr.Source, "target_branch": mr.Target, "labels": labels, "reviewers": revs, "draft": draft, "web_url": mr.WebURL}
}

func (is *Issue) json() map[string]any {
	return map[string]any{"iid": is.IID, "title": is.Title, "description": is.Description, "state": is.State, "labels": is.Labels, "web_url": is.WebURL}
}

func addUnique(dst []string, csv string) []string {
	for _, l := range strings.Split(csv, ",") {
		l = strings.TrimSpace(l)
		dup := l == ""
		for _, have := range dst {
			dup = dup || have == l
		}
		if !dup {
			dst = append(dst, l)
		}
	}
	return dst
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.EscapedPath())
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	fail := func(code int, msg string) { reply(code, map[string]string{"message": msg}) }
	tok := r.Header.Get("PRIVATE-TOKEN")
	if tok == "" {
		tok = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	if tok != s.Token {
		fail(401, "401 Unauthorized")
		return
	}
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v4")
	if path == r.URL.EscapedPath() {
		fail(404, "404 Not Found")
		return
	}
	var in map[string]any
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&in)
	}
	q := r.URL.Query()
	str := func(k string) string {
		if v, ok := in[k].(string); ok {
			return v
		}
		return q.Get(k)
	}
	has := func(k string) bool { _, ok := in[k]; return ok || q.Has(k) }

	// GET /users?username=:username
	if path == "/users" && r.Method == "GET" {
		out := []map[string]any{}
		if id, ok := s.Users[q.Get("username")]; ok {
			out = append(out, map[string]any{"id": id, "username": q.Get("username")})
		}
		reply(200, out)
		return
	}
	seg := strings.Split(strings.TrimPrefix(path, "/"), "/")
	if len(seg) < 2 || seg[0] != "projects" {
		fail(404, "404 Not Found")
		return
	}
	project, err := url.PathUnescape(seg[1])
	if err != nil || !s.Exists(project) || strings.Contains(seg[1], "/") {
		fail(404, "404 Project Not Found")
		return
	}
	rest := seg[2:]
	findMR := func(iid string) *MR {
		n, _ := strconv.Atoi(iid)
		for _, mr := range s.MRs[project] {
			if mr.IID == n {
				return mr
			}
		}
		return nil
	}
	switch {
	case len(rest) == 0 && r.Method == "GET":
		vis := "private"
		if s.Public[project] {
			vis = "public"
		}
		reply(200, map[string]any{"id": 1, "path_with_namespace": project, "default_branch": "main", "visibility": vis,
			"web_url": s.URL + "/" + project})

	case len(rest) == 1 && rest[0] == "merge_requests" && r.Method == "GET":
		out := []map[string]any{}
		for _, mr := range s.MRs[project] {
			if st := q.Get("state"); st != "" && st != "all" && st != mr.State {
				continue
			}
			if sb := q.Get("source_branch"); sb != "" && sb != mr.Source {
				continue
			}
			out = append(out, mr.json(project, s.Users))
		}
		reply(200, out)

	case len(rest) == 1 && rest[0] == "merge_requests" && r.Method == "POST":
		if str("source_branch") == "" || str("target_branch") == "" || str("title") == "" {
			fail(400, "source_branch, target_branch and title are required")
			return
		}
		if s.Ref(project, str("source_branch")) == "" || s.Ref(project, str("target_branch")) == "" {
			fail(422, "branch does not exist")
			return
		}
		for _, mr := range s.MRs[project] {
			if mr.State == "opened" && mr.Source == str("source_branch") {
				fail(409, "Another open merge request already exists for this source branch")
				return
			}
		}
		s.next++
		rm, _ := in["remove_source_branch"].(bool)
		mr := &MR{IID: s.next, Title: str("title"), Description: str("description"), State: "opened", Source: str("source_branch"),
			Target: str("target_branch"), RemoveSrc: rm, WebURL: fmt.Sprintf("%s/%s/-/merge_requests/%d", s.URL, project, s.next)}
		mr.Labels = addUnique(nil, str("labels"))
		s.MRs[project] = append(s.MRs[project], mr)
		reply(201, mr.json(project, s.Users))

	case len(rest) == 2 && rest[0] == "merge_requests" && r.Method == "GET":
		if mr := findMR(rest[1]); mr != nil {
			reply(200, mr.json(project, s.Users))
			return
		}
		fail(404, "404 Not Found")

	case len(rest) == 2 && rest[0] == "merge_requests" && r.Method == "PUT":
		mr := findMR(rest[1])
		if mr == nil {
			fail(404, "404 Not Found")
			return
		}
		if len(in) == 0 {
			fail(400, "at least one attribute is required")
			return
		}
		if ids, ok := in["reviewer_ids"].([]any); ok {
			var set []int
			for _, v := range ids {
				id := int(v.(float64))
				known := false
				for _, have := range s.Users {
					known = known || have == id
				}
				if !known {
					fail(400, "reviewer_ids is invalid")
					return
				}
				set = append(set, id)
			}
			mr.ReviewerIDs = set // the documented behaviour: the list is set, not added to
		}
		if has("title") {
			mr.Title = str("title")
		}
		if has("description") {
			mr.Description = str("description")
		}
		mr.Labels = addUnique(mr.Labels, str("add_labels"))
		reply(200, mr.json(project, s.Users))

	case len(rest) == 3 && rest[0] == "merge_requests" && rest[2] == "notes" && r.Method == "POST":
		mr := findMR(rest[1])
		if mr == nil {
			fail(404, "404 Not Found")
			return
		}
		if str("body") == "" {
			fail(400, "body is missing")
			return
		}
		mr.Notes = append(mr.Notes, str("body"))
		reply(201, map[string]any{"id": len(mr.Notes), "body": str("body")})

	case len(rest) == 1 && rest[0] == "issues" && r.Method == "GET":
		out := []map[string]any{}
		for _, is := range s.Issues[project] {
			if st := q.Get("state"); st != "" && st != is.State {
				continue
			}
			want, ok := addUnique(nil, q.Get("labels")), true
			for _, l := range want {
				found := false
				for _, have := range is.Labels {
					found = found || have == l
				}
				ok = ok && found
			}
			if ok {
				out = append(out, is.json())
			}
		}
		reply(200, out)

	case len(rest) == 1 && rest[0] == "issues" && r.Method == "POST":
		if str("title") == "" {
			fail(400, "title is missing")
			return
		}
		s.next++
		is := &Issue{IID: s.next, Title: str("title"), Description: str("description"), State: "opened", Labels: addUnique(nil, str("labels")),
			WebURL: fmt.Sprintf("%s/%s/-/issues/%d", s.URL, project, s.next)}
		s.Issues[project] = append(s.Issues[project], is)
		reply(201, is.json())

	case len(rest) == 2 && rest[0] == "issues" && r.Method == "PUT":
		n, _ := strconv.Atoi(rest[1])
		for _, is := range s.Issues[project] {
			if is.IID == n {
				if has("description") {
					is.Description = str("description")
				}
				reply(200, is.json())
				return
			}
		}
		fail(404, "404 Not Found")

	case len(rest) == 2 && rest[0] == "statuses" && r.Method == "POST":
		sha := rest[1]
		if !s.HasCommit(project, sha) {
			fail(404, "404 Commit Not Found")
			return
		}
		if s.Conflicts > 0 {
			s.Conflicts--
			fail(409, "Cannot transition status via :enqueue from :pending")
			return
		}
		switch str("state") {
		case "pending", "running", "success", "failed", "canceled", "skipped":
		default:
			fail(400, "state does not have a valid value")
			return
		}
		if len(str("description")) > 255 || len(str("target_url")) > 255 || len(str("ref")) > 255 {
			fail(400, "description, target_url and ref must be 255 characters or fewer")
			return
		}
		if ref := str("ref"); ref != "" && s.Ref(project, ref) == "" {
			fail(404, "404 References for commit Not Found")
			return
		}
		name := str("name")
		if name == "" {
			name = "default"
		}
		s.Statuses = append(s.Statuses, Status{Project: project, SHA: sha, State: str("state"), Name: name,
			Description: str("description"), TargetURL: str("target_url"), Ref: str("ref")})
		reply(201, map[string]any{"id": len(s.Statuses), "sha": sha, "status": str("state"), "name": name})

	default:
		fail(404, "404 Not Found")
	}
}
