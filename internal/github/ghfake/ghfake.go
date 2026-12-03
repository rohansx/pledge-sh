// Package ghfake is an in-process GitHub for tests: the REST endpoints Pledge
// calls, App authentication checked for real, and bare git repositories on
// disk as remotes.
package ghfake

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// PR is a stored pull request.
type PR struct {
	Number    int      `json:"number"`
	HTMLURL   string   `json:"html_url"`
	State     string   `json:"state"`
	Merged    bool     `json:"merged"`
	Title     string   `json:"title"`
	Body      string   `json:"body"`
	Head      string   `json:"-"`
	Base      string   `json:"-"`
	Draft     bool     `json:"draft"`
	Labels    []string `json:"-"`
	Reviewers []string `json:"-"`
}

// Issue is a stored issue.
type Issue struct {
	Number  int      `json:"number"`
	HTMLURL string   `json:"html_url"`
	Title   string   `json:"title"`
	Body    string   `json:"body"`
	Labels  []string `json:"-"`
}

// Check is a stored check run.
type Check struct {
	Repo, SHA, Name, Conclusion, Title, Summary string
}

// Server is the fake.
type Server struct {
	URL    string // REST base
	GitURL string // file:// base holding <owner>/<name>.git
	Key    *rsa.PrivateKey
	AppID  string

	mu       sync.Mutex
	root     string
	tokens   map[string]int64
	Minted   int // installation tokens issued
	PRs      map[string][]*PR
	Issues   map[string][]*Issue
	Checks   []Check
	Requests []string
	next     int
}

// New starts a fake GitHub for the test.
func New(tb testing.TB) *Server {
	tb.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		tb.Fatal(err)
	}
	s := &Server{Key: key, AppID: "4242", root: tb.TempDir(), tokens: map[string]int64{}, PRs: map[string][]*PR{}, Issues: map[string][]*Issue{}}
	s.GitURL = "file://" + s.root
	srv := httptest.NewServer(http.HandlerFunc(s.serve))
	tb.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

func git(tb testing.TB, dir string, args ...string) string {
	tb.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		tb.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// AddRepo publishes the files under src as owner/name with one commit on main.
func (s *Server) AddRepo(tb testing.TB, fullName, src string) {
	tb.Helper()
	bare := filepath.Join(s.root, fullName+".git")
	os.MkdirAll(filepath.Dir(bare), 0o755)
	git(tb, s.root, "init", "-q", "--bare", bare)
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

// Commit writes files to a branch of a repository (creating it from main) and
// returns the new commit.
func (s *Server) Commit(tb testing.TB, fullName, branch string, files map[string]string) string {
	tb.Helper()
	bare := filepath.Join(s.root, fullName+".git")
	work := tb.TempDir()
	git(tb, work, "clone", "-q", bare, ".")
	if branch != "main" {
		if _, err := exec.Command("git", "-C", work, "checkout", "-q", "-b", branch, "origin/"+branch).CombinedOutput(); err != nil {
			git(tb, work, "checkout", "-q", "-b", branch)
		}
	}
	for name, content := range files {
		p := filepath.Join(work, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(content), 0o644)
	}
	git(tb, work, "add", "-A")
	git(tb, work, "commit", "-q", "-m", "change")
	git(tb, work, "push", "-q", "origin", "HEAD:refs/heads/"+branch)
	return git(tb, work, "rev-parse", "HEAD")
}

// Ref returns the commit a branch points at, or "".
func (s *Server) Ref(fullName, branch string) string {
	out, err := exec.Command("git", "-C", filepath.Join(s.root, fullName+".git"), "rev-parse", "refs/heads/"+branch).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// File reads one file at a branch.
func (s *Server) File(fullName, branch, path string) string {
	out, _ := exec.Command("git", "-C", filepath.Join(s.root, fullName+".git"), "show", "refs/heads/"+branch+":"+path).Output()
	return string(out)
}

// Merge fast-forwards the base branch to a pull request's head.
func (s *Server) Merge(tb testing.TB, fullName string, number int) string {
	tb.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, pr := range s.PRs[fullName] {
		if pr.Number == number {
			bare := filepath.Join(s.root, fullName+".git")
			sha := git(tb, bare, "rev-parse", "refs/heads/"+pr.Head)
			git(tb, bare, "update-ref", "refs/heads/"+pr.Base, sha)
			pr.State, pr.Merged = "closed", true
			return sha
		}
	}
	tb.Fatalf("no pull request %d", number)
	return ""
}

// Sign returns the X-Hub-Signature-256 header for a webhook body.
func Sign(secret, body []byte) string {
	mac := hmacSHA256(secret, body)
	return "sha256=" + hex.EncodeToString(mac)
}

func (s *Server) validJWT(tok string) bool {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(&s.Key.PublicKey, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Iss string `json:"iss"`
		Exp int64  `json:"exp"`
		Iat int64  `json:"iat"`
	}
	json.Unmarshal(raw, &claims)
	return claims.Iss == s.AppID && claims.Exp > time.Now().Unix() && claims.Exp-claims.Iat <= 600
}

var (
	tokenRE = regexp.MustCompile(`^/app/installations/(\d+)/access_tokens$`)
	repoRE  = regexp.MustCompile(`^/repos/([^/]+/[^/]+)(/.*)?$`)
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.Path)
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	if m := tokenRE.FindStringSubmatch(r.URL.Path); m != nil && r.Method == "POST" {
		if !s.validJWT(auth) {
			reply(401, map[string]string{"message": "bad app token"})
			return
		}
		id, _ := strconv.ParseInt(m[1], 10, 64)
		s.Minted++
		tok := fmt.Sprintf("ghs_fake%d_%d", id, s.Minted)
		s.tokens[tok] = id
		reply(201, map[string]any{"token": tok, "expires_at": time.Now().Add(time.Hour).UTC()})
		return
	}
	if _, ok := s.tokens[auth]; !ok {
		reply(401, map[string]string{"message": "bad credentials"})
		return
	}
	m := repoRE.FindStringSubmatch(r.URL.Path)
	if m == nil {
		reply(404, map[string]string{"message": "not found"})
		return
	}
	repo, rest := m[1], m[2]
	if _, err := os.Stat(filepath.Join(s.root, repo+".git")); err != nil {
		reply(404, map[string]string{"message": "no such repository"})
		return
	}
	var in map[string]any
	json.NewDecoder(r.Body).Decode(&in)
	str := func(k string) string { v, _ := in[k].(string); return v }
	switch {
	case rest == "" && r.Method == "GET":
		reply(200, map[string]any{"full_name": repo, "default_branch": "main", "private": true})
	case rest == "/pulls" && r.Method == "GET":
		head := r.URL.Query().Get("head")
		_, head, _ = strings.Cut(head, ":")
		out := []*PR{}
		for _, pr := range s.PRs[repo] {
			if pr.State == "open" && (head == "" || pr.Head == head) {
				out = append(out, pr)
			}
		}
		reply(200, out)
	case rest == "/pulls" && r.Method == "POST":
		if exec.Command("git", "-C", filepath.Join(s.root, repo+".git"), "rev-parse", "refs/heads/"+str("head")).Run() != nil {
			reply(422, map[string]string{"message": "head branch does not exist"})
			return
		}
		s.next++
		draft, _ := in["draft"].(bool)
		pr := &PR{Number: s.next, State: "open", Title: str("title"), Body: str("body"), Head: str("head"), Base: str("base"), Draft: draft,
			HTMLURL: fmt.Sprintf("%s/%s/pull/%d", s.URL, repo, s.next)}
		s.PRs[repo] = append(s.PRs[repo], pr)
		reply(201, pr)
	case strings.HasPrefix(rest, "/pulls/") && r.Method == "PATCH":
		n, _ := strconv.Atoi(strings.TrimPrefix(rest, "/pulls/"))
		for _, pr := range s.PRs[repo] {
			if pr.Number == n {
				pr.Title, pr.Body = str("title"), str("body")
				reply(200, pr)
				return
			}
		}
		reply(404, nil)
	case (strings.HasSuffix(rest, "/labels") || strings.HasSuffix(rest, "/requested_reviewers")) && r.Method == "POST":
		parts := strings.Split(rest, "/")
		n, _ := strconv.Atoi(parts[2])
		for _, pr := range s.PRs[repo] {
			if pr.Number != n {
				continue
			}
			add := func(dst *[]string, key string) {
				vals, _ := in[key].([]any)
				for _, v := range vals {
					name, _ := v.(string)
					dup := false
					for _, have := range *dst {
						dup = dup || have == name
					}
					if !dup {
						*dst = append(*dst, name)
					}
				}
			}
			add(&pr.Labels, "labels")
			add(&pr.Reviewers, "reviewers")
			reply(200, pr)
			return
		}
		reply(404, nil)
	case rest == "/issues" && r.Method == "GET":
		out := s.Issues[repo]
		if out == nil {
			out = []*Issue{}
		}
		reply(200, out)
	case rest == "/issues" && r.Method == "POST":
		s.next++
		is := &Issue{Number: s.next, Title: str("title"), Body: str("body"), HTMLURL: fmt.Sprintf("%s/%s/issues/%d", s.URL, repo, s.next)}
		s.Issues[repo] = append(s.Issues[repo], is)
		reply(201, is)
	case strings.HasPrefix(rest, "/issues/") && r.Method == "PATCH":
		n, _ := strconv.Atoi(strings.TrimPrefix(rest, "/issues/"))
		for _, is := range s.Issues[repo] {
			if is.Number == n {
				is.Body = str("body")
				reply(200, is)
				return
			}
		}
		reply(404, nil)
	case rest == "/check-runs" && r.Method == "POST":
		out, _ := in["output"].(map[string]any)
		title, _ := out["title"].(string)
		summary, _ := out["summary"].(string)
		s.Checks = append(s.Checks, Check{Repo: repo, SHA: str("head_sha"), Name: str("name"), Conclusion: str("conclusion"), Title: title, Summary: summary})
		reply(201, map[string]any{"id": len(s.Checks)})
	default:
		reply(404, map[string]string{"message": "not found"})
	}
}
