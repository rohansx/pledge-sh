package serve

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/github/ghfake"
)

func TestFromEnv(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	_, err := FromEnv(get)
	if err == nil || !strings.Contains(err.Error(), "PLEDGE_ADMIN_TOKEN, PLEDGE_GITHUB_APP_ID, PLEDGE_GITHUB_PRIVATE_KEY_FILE, PLEDGE_GITHUB_WEBHOOK_SECRET") {
		t.Fatalf("all missing settings must be named together: %v", err)
	}
	env = map[string]string{"PLEDGE_GITHUB_APP_ID": "1", "PLEDGE_GITHUB_PRIVATE_KEY_FILE": "k", "PLEDGE_GITHUB_WEBHOOK_SECRET": "s", "PLEDGE_ADMIN_TOKEN": "short"}
	if _, err := FromEnv(get); err == nil {
		t.Fatal("short admin token accepted")
	}
	env["PLEDGE_ADMIN_TOKEN"] = "0123456789abcdef"
	env["PLEDGE_WORKERS"] = "many"
	if _, err := FromEnv(get); err == nil {
		t.Fatal("bad worker count accepted")
	}
	env["PLEDGE_WORKERS"] = "4"
	env["PLEDGE_DEFAULT_PLAN"] = "gold"
	if _, err := FromEnv(get); err == nil {
		t.Fatal("unknown plan accepted")
	}
	env["PLEDGE_DEFAULT_PLAN"] = "team"
	c, err := FromEnv(get)
	if err != nil || c.Workers != 4 || c.Listen != ":8080" || c.APIURL != "https://api.github.com" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestBuildServes(t *testing.T) {
	gh := ghfake.New(t)
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "app.pem")
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(gh.Key)}), 0o600)
	cfg := Config{KeyFile: keyFile, AppID: gh.AppID, APIURL: gh.URL, GitURL: gh.GitURL, WebhookSecret: "s", AdminToken: "0123456789abcdef",
		SigningKey: filepath.Join(dir, "sign.key"), SigningKeyID: "t-1", BaseURL: "https://pledge.test"}
	var logs []string
	srv, svc, st, err := Build(context.Background(), cfg, func(f string, a ...any) { logs = append(logs, f) })
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if svc.Signer == nil || !srv.Secure || len(logs) == 0 {
		t.Fatalf("secure=%v logs=%v", srv.Secure, logs)
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/keys", nil))
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "ML-DSA-65 t-1 ") {
		t.Fatal(w.Body.String())
	}
	cfg.KeyFile = filepath.Join(dir, "missing.pem")
	if _, _, _, err := Build(context.Background(), cfg, func(string, ...any) {}); err == nil {
		t.Fatal("missing App key accepted")
	}
}

func TestFromEnvOtherForges(t *testing.T) {
	env := map[string]string{}
	get := func(k string) string { return env[k] }
	base := func() {
		env = map[string]string{"PLEDGE_ADMIN_TOKEN": "0123456789abcdef"}
	}
	// GitLab alone: no GitHub App is needed.
	base()
	env["PLEDGE_GITLAB_TOKEN"], env["PLEDGE_GITLAB_WEBHOOK_SECRET"] = "glpat-x", "hook"
	c, err := FromEnv(get)
	if err != nil || c.GitLabURL != "https://gitlab.com" || c.GitLabToken != "glpat-x" || c.GitLabWebhookSecret != "hook" || c.AppID != "" || c.BitbucketToken != "" {
		t.Fatalf("%+v %v", c, err)
	}
	env["PLEDGE_GITLAB_URL"] = "https://gitlab.example.com/"
	if c, _ = FromEnv(get); c.GitLabURL != "https://gitlab.example.com" {
		t.Fatalf("%q", c.GitLabURL)
	}
	// Half a configuration names the missing half.
	delete(env, "PLEDGE_GITLAB_WEBHOOK_SECRET")
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_GITLAB_WEBHOOK_SECRET") || strings.Contains(err.Error(), "PLEDGE_GITHUB") {
		t.Fatalf("%v", err)
	}
	base()
	env["PLEDGE_GITLAB_URL"] = "https://gitlab.example.com"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_GITLAB_TOKEN, PLEDGE_GITLAB_WEBHOOK_SECRET") {
		t.Fatalf("%v", err)
	}
	base()
	env["PLEDGE_GITLAB_TOKEN"], env["PLEDGE_GITLAB_WEBHOOK_SECRET"], env["PLEDGE_GITLAB_URL"] = "glpat-x", "hook", "gitlab.example.com"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_GITLAB_URL") {
		t.Fatalf("a URL without a scheme was accepted: %v", err)
	}
	// Bitbucket alone.
	base()
	env["PLEDGE_BITBUCKET_TOKEN"] = "ATCTT-x"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_BITBUCKET_WEBHOOK_SECRET") {
		t.Fatalf("%v", err)
	}
	env["PLEDGE_BITBUCKET_WEBHOOK_SECRET"] = "hook"
	c, err = FromEnv(get)
	if err != nil || c.BitbucketToken != "ATCTT-x" || c.BitbucketAPIURL != "https://api.bitbucket.org/2.0" || c.BitbucketURL != "https://bitbucket.org" || c.GitLabToken != "" {
		t.Fatalf("%+v %v", c, err)
	}
	// GitHub started but not finished is still an error beside another host.
	env["PLEDGE_GITHUB_APP_ID"] = "1"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_GITHUB_PRIVATE_KEY_FILE, PLEDGE_GITHUB_WEBHOOK_SECRET") {
		t.Fatalf("%v", err)
	}
	// An error never repeats a secret's value.
	base()
	env["PLEDGE_GITLAB_TOKEN"], env["PLEDGE_BITBUCKET_WEBHOOK_SECRET"] = "glpat-very-secret", "bb-very-secret"
	if _, err := FromEnv(get); err == nil || strings.Contains(err.Error(), "very-secret") {
		t.Fatalf("%v", err)
	}
}

func TestBuildWithoutGitHub(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{AdminToken: "0123456789abcdef", SigningKey: filepath.Join(dir, "sign.key"), SigningKeyID: "t-1", BaseURL: "https://pledge.test",
		GitLabURL: "https://gitlab.example.com", GitLabToken: "glpat-very-secret", GitLabWebhookSecret: "gl-hook",
		BitbucketToken: "ATCTT-very-secret", BitbucketWebhookSecret: "bb-hook"}
	var logs []string
	srv, svc, st, err := Build(context.Background(), cfg, func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if svc.GH != nil || svc.Forge("github") != nil || svc.Forge("gitlab") == nil || svc.Forge("bitbucket") == nil {
		t.Fatalf("forges: github=%v gitlab=%v bitbucket=%v", svc.GH, svc.GitLab, svc.Bitbucket)
	}
	all := strings.Join(logs, "\n")
	if !strings.Contains(all, "gitlab.example.com") || !strings.Contains(strings.ToLower(all), "bitbucket") {
		t.Fatalf("the configured hosts are not logged:\n%s", all)
	}
	if strings.Contains(all, "very-secret") || strings.Contains(all, "gl-hook") || strings.Contains(all, "bb-hook") {
		t.Fatalf("a secret was logged:\n%s", all)
	}
	h := srv.Handler()
	post := func(path string, hd map[string]string) int {
		req := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		for k, v := range hd {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	// The GitLab and Bitbucket endpoints are live and keyed to their secrets;
	// GitHub's accepts nothing, since no secret is configured for it.
	if code := post("/webhooks/gitlab", map[string]string{"X-Gitlab-Event": "Push Hook", "X-Gitlab-Token": "gl-hook"}); code != 202 {
		t.Fatalf("gitlab: %d", code)
	}
	if code := post("/webhooks/gitlab", map[string]string{"X-Gitlab-Token": "bb-hook"}); code != 401 {
		t.Fatalf("gitlab, wrong secret: %d", code)
	}
	if code := post("/webhooks/bitbucket", map[string]string{"X-Hub-Signature": "sha256=00"}); code != 401 {
		t.Fatalf("bitbucket: %d", code)
	}
	if code := post("/webhooks/github", map[string]string{"X-GitHub-Event": "push", "X-Hub-Signature-256": ghfake.Sign(nil, []byte(`{}`))}); code != 401 {
		t.Fatalf("github: %d", code)
	}

	// With neither host configured, their endpoints do not exist.
	gh := ghfake.New(t)
	keyFile := filepath.Join(dir, "app.pem")
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(gh.Key)}), 0o600)
	srv2, svc2, st2, err := Build(context.Background(), Config{KeyFile: keyFile, AppID: gh.AppID, APIURL: gh.URL, GitURL: gh.GitURL, WebhookSecret: "s",
		AdminToken: "0123456789abcdef", SigningKey: filepath.Join(dir, "sign.key"), SigningKeyID: "t-1"}, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	if svc2.GH == nil || svc2.GitLab != nil || svc2.Bitbucket != nil {
		t.Fatal("unconfigured hosts must be nil, not empty clients")
	}
	h = srv2.Handler()
	if code := post("/webhooks/gitlab", map[string]string{"X-Gitlab-Token": ""}); code != 404 {
		t.Fatalf("unconfigured gitlab: %d", code)
	}
	if code := post("/webhooks/bitbucket", nil); code != 404 {
		t.Fatalf("unconfigured bitbucket: %d", code)
	}
}

// Pledge's own TLS settings: an optional HTTPS listener (certificate and key
// together), a strict mode, and a refusal to start when GODEBUG switches the
// hybrid off for the whole process.
func TestFromEnvOwnTLS(t *testing.T) {
	env := map[string]string{"PLEDGE_GITHUB_APP_ID": "1", "PLEDGE_GITHUB_PRIVATE_KEY_FILE": "k", "PLEDGE_GITHUB_WEBHOOK_SECRET": "s", "PLEDGE_ADMIN_TOKEN": "0123456789abcdef"}
	get := func(k string) string { return env[k] }
	c, err := FromEnv(get)
	if err != nil || c.TLSCert != "" || c.SelfTLSStrict {
		t.Fatalf("%+v %v", c, err)
	}
	env["PLEDGE_TLS_CERT_FILE"] = "cert.pem"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_TLS_KEY_FILE") {
		t.Fatalf("a certificate without a key was accepted: %v", err)
	}
	env["PLEDGE_TLS_KEY_FILE"] = "key.pem"
	env["PLEDGE_SELF_TLS"] = "loose"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "PLEDGE_SELF_TLS") {
		t.Fatalf("an unknown mode was accepted: %v", err)
	}
	env["PLEDGE_SELF_TLS"] = "strict"
	c, err = FromEnv(get)
	if err != nil || c.TLSCert != "cert.pem" || c.TLSKey != "key.pem" || !c.SelfTLSStrict {
		t.Fatalf("%+v %v", c, err)
	}
	env["GODEBUG"] = "http2client=0,tlsmlkem=0"
	if _, err := FromEnv(get); err == nil || !strings.Contains(err.Error(), "tlsmlkem=0") {
		t.Fatalf("GODEBUG tlsmlkem=0 was accepted: %v", err)
	}
}
