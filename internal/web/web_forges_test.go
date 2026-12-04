package web

import (
	"bytes"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/bitbucket"
	"github.com/pledge-dev/pledge/internal/bitbucket/bbfake"
	"github.com/pledge-dev/pledge/internal/github/ghfake"
	"github.com/pledge-dev/pledge/internal/gitlab"
	"github.com/pledge-dev/pledge/internal/gitlab/glfake"
	"github.com/pledge-dev/pledge/internal/orchestrator"
	"github.com/pledge-dev/pledge/internal/store"
)

type forgeEnv struct {
	*env
	gl *glfake.Server
	bb *bbfake.Server
}

// setupForges serves a Pledge with GitHub's acme/web installed and GitLab and
// Bitbucket configured, each fake holding one repository not yet registered.
func setupForges(t *testing.T) *forgeEnv {
	gl, bb := glfake.New(t), bbfake.New(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "tls.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"), 0o644)
	gl.AddRepo(t, "acme/infra/web", src)
	bb.AddRepo(t, "team/site", src)
	st := store.NewMemory()
	st.UpsertRepo(ctx, &store.Repo{FullName: "acme/web", InstallationID: 1, DefaultBranch: "main"})
	svc := &orchestrator.Service{Store: st,
		GitLab:    &gitlab.Client{URL: gl.URL, GitURL: gl.GitURL, Token: gl.Token},
		Bitbucket: &bitbucket.Client{APIURL: bb.URL, GitURL: bb.GitURL, Token: bb.Token}}
	s := &Server{Svc: svc, Store: st, WebhookSecret: []byte("hook"), GitLabWebhookSecret: []byte("gl-hook"), BitbucketWebhookSecret: []byte("bb-hook"),
		AdminToken: "letmein"}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &forgeEnv{&env{t: t, st: st, srv: srv, c: c}, gl, bb}
}

func (e *forgeEnv) hook(path string, body []byte, kv ...string) int {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+path, bytes.NewReader(body))
	for i := 0; i < len(kv); i += 2 {
		req.Header.Set(kv[i], kv[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (e *forgeEnv) jobs() int {
	js, _ := e.st.Jobs(ctx, "", 0)
	return len(js)
}

func TestGitLabWebhook(t *testing.T) {
	e := setupForges(t)
	e.st.UpsertRepo(ctx, &store.Repo{FullName: "acme/infra/web", Forge: "gitlab", DefaultBranch: "main"})
	push := func(project string) []byte {
		return []byte(`{"object_kind":"push","ref":"refs/heads/main","after":"abc","project":{"path_with_namespace":"` + project + `"},
		 "commits":[{"added":[],"modified":["tls.conf"],"removed":[]}],"total_commits_count":1}`)
	}
	body := push("acme/infra/web")
	if code := e.hook("/webhooks/gitlab", body, "X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	if code := e.hook("/webhooks/gitlab", body, "X-Gitlab-Event", "Push Hook"); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	// Neither another host's secret nor another host's signature opens it.
	if code := e.hook("/webhooks/gitlab", body, "X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", "hook", "X-Hub-Signature-256", ghfake.Sign([]byte("hook"), body)); code != http.StatusUnauthorized {
		t.Fatalf("GitHub's secret on the GitLab endpoint: %d", code)
	}
	if e.jobs() != 0 {
		t.Fatal("a refused delivery queued a job")
	}
	if code := e.hook("/webhooks/gitlab", body, "X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", "gl-hook"); code != http.StatusAccepted {
		t.Fatalf("valid delivery: %d", code)
	}
	js, _ := e.st.Jobs(ctx, "acme/infra/web", 0)
	if len(js) != 1 || js[0].Kind != store.KindScan || js[0].Key != "push-abc" {
		t.Fatalf("%+v", js)
	}
	// Valid, but about a repository that lives on GitHub: accepted, ignored.
	if code := e.hook("/webhooks/gitlab", push("acme/web"), "X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", "gl-hook"); code != http.StatusAccepted || e.jobs() != 1 {
		t.Fatalf("%d, %d jobs", code, e.jobs())
	}
	if code := e.hook("/webhooks/gitlab", []byte(`{`), "X-Gitlab-Event", "Push Hook", "X-Gitlab-Token", "gl-hook"); code != http.StatusBadRequest {
		t.Fatalf("malformed body: %d", code)
	}
	// The GitLab secret does not work on the other endpoints.
	if code := e.hook("/webhooks/bitbucket", body, "X-Event-Key", "repo:push", "X-Gitlab-Token", "gl-hook"); code != http.StatusUnauthorized {
		t.Fatalf("%d", code)
	}
	if code := e.hook("/webhooks/github", body, "X-GitHub-Event", "push", "X-Gitlab-Token", "gl-hook"); code != http.StatusUnauthorized {
		t.Fatalf("%d", code)
	}
}

func TestBitbucketWebhook(t *testing.T) {
	e := setupForges(t)
	e.st.UpsertRepo(ctx, &store.Repo{FullName: "team/site", Forge: "bitbucket", DefaultBranch: "main"})
	body := []byte(`{"repository":{"full_name":"team/site"},"push":{"changes":[{"new":{"type":"branch","name":"main","target":{"hash":"abc"}}}]}}`)
	for _, sig := range []string{"", bbfake.Sign([]byte("wrong"), body), bbfake.Sign([]byte("hook"), body), "sha256=", "bb-hook"} {
		if code := e.hook("/webhooks/bitbucket", body, "X-Event-Key", "repo:push", "X-Hub-Signature", sig); code != http.StatusUnauthorized {
			t.Fatalf("signature %q: %d", sig, code)
		}
	}
	// A valid signature over a different body does not carry over.
	if code := e.hook("/webhooks/bitbucket", append(body, '\n'), "X-Event-Key", "repo:push", "X-Hub-Signature", bbfake.Sign([]byte("bb-hook"), body)); code != http.StatusUnauthorized {
		t.Fatalf("altered body: %d", code)
	}
	if e.jobs() != 0 {
		t.Fatal("a refused delivery queued a job")
	}
	if code := e.hook("/webhooks/bitbucket", body, "X-Event-Key", "repo:push", "X-Hub-Signature", bbfake.Sign([]byte("bb-hook"), body)); code != http.StatusAccepted {
		t.Fatalf("valid delivery: %d", code)
	}
	js, _ := e.st.Jobs(ctx, "team/site", 0)
	if len(js) != 1 || js[0].Kind != store.KindScan || js[0].Key != "push-abc" {
		t.Fatalf("%+v", js)
	}
}

// Without a configured secret an endpoint does not exist: there is nothing a
// caller could present that would be accepted.
func TestUnconfiguredForgeEndpointsAreClosed(t *testing.T) {
	e := setup(t)
	body := []byte(`{}`)
	if code := e.post2("/webhooks/gitlab", body, "X-Gitlab-Token", ""); code != http.StatusNotFound {
		t.Fatalf("gitlab: %d", code)
	}
	if code := e.post2("/webhooks/bitbucket", body, "X-Hub-Signature", bbfake.Sign(nil, body)); code != http.StatusNotFound {
		t.Fatalf("bitbucket: %d", code)
	}
	csrf := e.login()
	_, page := e.get("/")
	if strings.Contains(page, `action="/repos"`) {
		t.Fatal("the registration form is offered with no host to register on")
	}
	if code, _ := e.post("/repos", url.Values{"csrf": {csrf}, "forge": {"gitlab"}, "repo": {"a/b"}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("register on an unconfigured host: %d", code)
	}
}

func (e *env) post2(path string, body []byte, kv ...string) int {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+path, bytes.NewReader(body))
	for i := 0; i < len(kv); i += 2 {
		req.Header.Set(kv[i], kv[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (e *env) postLoc(path string, form url.Values) (int, string) {
	e.t.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, form)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func TestRegisterAndRemoveARepository(t *testing.T) {
	e := setupForges(t)
	// Not signed in: refused. Signed in without the form token: refused.
	if code, _ := e.post("/repos", url.Values{"forge": {"gitlab"}, "repo": {"acme/infra/web"}}); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", code)
	}
	csrf := e.login()
	if code, _ := e.post("/repos", url.Values{"forge": {"gitlab"}, "repo": {"acme/infra/web"}}); code != http.StatusForbidden {
		t.Fatalf("missing csrf: %d", code)
	}
	if code, _ := e.post("/repos", url.Values{"forge": {"gitlab"}, "repo": {"acme/infra/web"}, "csrf": {"0000"}}); code != http.StatusForbidden {
		t.Fatalf("wrong csrf: %d", code)
	}
	if rs, _ := e.st.ListRepos(ctx); len(rs) != 1 {
		t.Fatal("a refused form registered a repository")
	}
	_, page := e.get("/")
	if !strings.Contains(page, `action="/repos"`) || !strings.Contains(page, `value="gitlab"`) || !strings.Contains(page, `value="bitbucket"`) {
		t.Fatalf("no registration form:\n%s", page)
	}

	// Problems are shown on the page, and nothing is saved.
	for _, bad := range []url.Values{
		{"forge": {"gitlab"}, "repo": {"acme/missing"}},
		{"forge": {"gitlab"}, "repo": {"../../etc"}},
		{"forge": {"github"}, "repo": {"acme/other"}},
		{"forge": {"sourcehut"}, "repo": {"acme/other"}},
		{"forge": {"bitbucket"}, "repo": {"acme/web"}}, // the name belongs to GitHub here
		{"forge": {"bitbucket"}, "repo": {"team/sub/site"}},
	} {
		bad.Set("csrf", csrf)
		code, body := e.post("/repos", bad)
		if code != http.StatusUnprocessableEntity || !strings.Contains(body, `class="err"`) {
			t.Fatalf("%v: %d", bad, code)
		}
		if strings.Contains(body, e.gl.Token) || strings.Contains(body, e.bb.Token) {
			t.Fatal("a token was shown on the page")
		}
	}
	if rs, _ := e.st.ListRepos(ctx); len(rs) != 1 {
		t.Fatalf("%+v", rs)
	}

	// A GitLab project in a subgroup: its page lives at an escaped path.
	code, loc := e.postLoc("/repos", url.Values{"forge": {"gitlab"}, "repo": {"acme/infra/web"}, "csrf": {csrf}})
	if code != http.StatusSeeOther || !strings.HasPrefix(loc, "/repos/acme%2Finfra/web") {
		t.Fatalf("%d %q", code, loc)
	}
	r, err := e.st.GetRepo(ctx, "acme/infra/web")
	if err != nil || r.Forge != "gitlab" || r.DefaultBranch != "main" {
		t.Fatalf("%+v %v", r, err)
	}
	if js, _ := e.st.Jobs(ctx, "acme/infra/web", 0); len(js) != 1 || js[0].Kind != store.KindScan {
		t.Fatalf("%+v", js)
	}
	code, page = e.get(loc)
	if code != 200 || !strings.Contains(page, "acme/infra/web") || !strings.Contains(page, "GitLab") {
		t.Fatalf("%d\n%s", code, page)
	}
	// Every action on the page addresses the same escaped path.
	if strings.Contains(page, `"/repos/acme/infra/web`) || !strings.Contains(page, `action="/repos/acme%2Finfra/web/scan"`) {
		t.Fatalf("links not escaped:\n%s", page)
	}
	if code, loc := e.postLoc("/repos/acme%2Finfra/web/autofix", url.Values{"csrf": {csrf}, "on": {"1"}}); code != http.StatusSeeOther || !strings.HasPrefix(loc, "/repos/acme%2Finfra/web") {
		t.Fatalf("%d %q", code, loc)
	}
	if r, _ := e.st.GetRepo(ctx, "acme/infra/web"); !r.AutoFix {
		t.Fatal("action on a subgroup project did not reach it")
	}
	if code, _ := e.get("/repos/acme%2Finfra/web/policy"); code != 200 {
		t.Fatalf("policy page: %d", code)
	}
	_, page = e.get("/")
	if !strings.Contains(page, `href="/repos/acme%2Finfra/web"`) || !strings.Contains(page, `href="/repos/acme/web"`) {
		t.Fatalf("index links:\n%s", page)
	}

	code, loc = e.postLoc("/repos", url.Values{"forge": {"bitbucket"}, "repo": {"team/site"}, "csrf": {csrf}})
	if code != http.StatusSeeOther || !strings.HasPrefix(loc, "/repos/team/site") {
		t.Fatalf("%d %q", code, loc)
	}
	if _, page = e.get(loc); !strings.Contains(page, "Bitbucket") {
		t.Fatal(page)
	}

	// Removing needs the form token, and is not offered for GitHub.
	if code, _ := e.post("/repos/team/site/remove", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("remove without csrf: %d", code)
	}
	if code, loc := e.postLoc("/repos/team/site/remove", url.Values{"csrf": {csrf}}); code != http.StatusSeeOther || loc != "/" {
		t.Fatalf("%d %q", code, loc)
	}
	if _, err := e.st.GetRepo(ctx, "team/site"); err == nil {
		t.Fatal("repository kept")
	}
	if code, _ := e.post("/repos/acme/web/remove", url.Values{"csrf": {csrf}}); code != http.StatusUnprocessableEntity {
		t.Fatalf("removing a GitHub repository: %d", code)
	}
	if _, err := e.st.GetRepo(ctx, "acme/web"); err != nil {
		t.Fatal("the GitHub repository was removed")
	}
	_, page = e.get("/repos/acme/web")
	if strings.Contains(page, "/remove") || !strings.Contains(page, "GitHub") {
		t.Fatal("the GitHub repository's page offers removal")
	}
}
