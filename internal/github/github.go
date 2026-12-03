// Package github is the GitHub App client: webhook verification, App and
// installation authentication, and the few REST calls Pledge makes. Git
// transport uses the installation token in a request header, never in a URL
// or in the clone's stored configuration.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Client talks to one GitHub (github.com or GitHub Enterprise Server).
type Client struct {
	APIURL string // e.g. https://api.github.com
	GitURL string // e.g. https://github.com; file:// paths work for tests
	AppID  string
	Key    *rsa.PrivateKey
	HTTP   *http.Client
	Now    func() time.Time

	mu     sync.Mutex
	tokens map[int64]token
}

type token struct {
	value   string
	expires time.Time
}

// ParseKey reads the App's PEM private key (PKCS#1 or PKCS#8).
func ParseKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("github: no PEM block in the private key")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("github: private key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github: the App key must be RSA")
	}
	return rk, nil
}

// VerifySignature checks a webhook body against X-Hub-Signature-256.
func VerifySignature(secret, body []byte, header string) bool {
	const prefix = "sha256="
	if len(secret) == 0 || !strings.HasPrefix(header, prefix) {
		return false
	}
	want, err := hex.DecodeString(header[len(prefix):])
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(mac.Sum(nil), want)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// AppJWT signs the short-lived token that identifies the App.
func (c *Client) AppJWT() (string, error) {
	if c.Key == nil {
		return "", errors.New("github: no App private key")
	}
	enc := base64.RawURLEncoding
	now := c.now()
	claims, _ := json.Marshal(map[string]any{"iat": now.Add(-30 * time.Second).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": c.AppID})
	signing := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.Key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}

// APIError is a non-2xx answer.
type APIError struct {
	Status int
	Method string
	Path   string
	Body   string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("github: %s %s: %d %s", e.Method, e.Path, e.Status, e.Body)
}

func (c *Client) do(ctx context.Context, auth, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.APIURL, "/")+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+auth)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pledge")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := string(data)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return &APIError{Status: resp.StatusCode, Method: method, Path: path, Body: msg}
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

// InstallationToken returns a token for one installation, reusing it until
// five minutes before it expires.
func (c *Client) InstallationToken(ctx context.Context, installation int64) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.tokens[installation]; ok && c.now().Before(t.expires.Add(-5*time.Minute)) {
		return t.value, nil
	}
	jwt, err := c.AppJWT()
	if err != nil {
		return "", err
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := c.do(ctx, jwt, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", installation), nil, &out); err != nil {
		return "", err
	}
	if c.tokens == nil {
		c.tokens = map[int64]token{}
	}
	c.tokens[installation] = token{out.Token, out.ExpiresAt}
	return out.Token, nil
}

func (c *Client) api(ctx context.Context, installation int64, method, path string, in, out any) error {
	tok, err := c.InstallationToken(ctx, installation)
	if err != nil {
		return err
	}
	return c.do(ctx, tok, method, path, in, out)
}

// RepoInfo is what Pledge needs to know about a repository.
type RepoInfo struct {
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
}

// Repo fetches a repository's metadata.
func (c *Client) Repo(ctx context.Context, installation int64, repo string) (*RepoInfo, error) {
	var out RepoInfo
	return &out, c.api(ctx, installation, "GET", "/repos/"+repo, nil, &out)
}

// InstallationRepos lists the repositories an installation can reach.
func (c *Client) InstallationRepos(ctx context.Context, installation int64) ([]RepoInfo, error) {
	var all []RepoInfo
	for page := 1; page < 50; page++ {
		var out struct {
			Repositories []RepoInfo `json:"repositories"`
		}
		if err := c.api(ctx, installation, "GET", fmt.Sprintf("/installation/repositories?per_page=100&page=%d", page), nil, &out); err != nil {
			return nil, err
		}
		all = append(all, out.Repositories...)
		if len(out.Repositories) < 100 {
			break
		}
	}
	return all, nil
}

// PullRequest is an open or closed pull request.
type PullRequest struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
	Merged  bool   `json:"merged"`
}

// EnsurePR opens a pull request from head into base, or updates the open one
// that already exists for head. Running a job twice yields one pull request.
func (c *Client) EnsurePR(ctx context.Context, installation int64, repo, head, base, title, body string, draft bool) (*PullRequest, error) {
	owner, _, _ := strings.Cut(repo, "/")
	var open []PullRequest
	q := url.Values{"head": {owner + ":" + head}, "state": {"open"}}
	if err := c.api(ctx, installation, "GET", "/repos/"+repo+"/pulls?"+q.Encode(), nil, &open); err != nil {
		return nil, err
	}
	if len(open) > 0 {
		var pr PullRequest
		err := c.api(ctx, installation, "PATCH", fmt.Sprintf("/repos/%s/pulls/%d", repo, open[0].Number), map[string]any{"title": title, "body": body}, &pr)
		return &pr, err
	}
	var pr PullRequest
	err := c.api(ctx, installation, "POST", "/repos/"+repo+"/pulls",
		map[string]any{"title": title, "head": head, "base": base, "body": body, "draft": draft, "maintainer_can_modify": true}, &pr)
	return &pr, err
}

// Decorate adds labels and requests reviewers on a pull request. Both calls
// are additive, so repeating them is harmless.
func (c *Client) Decorate(ctx context.Context, installation int64, repo string, number int, labels, reviewers []string) error {
	if len(labels) > 0 {
		if err := c.api(ctx, installation, "POST", fmt.Sprintf("/repos/%s/issues/%d/labels", repo, number), map[string]any{"labels": labels}, nil); err != nil {
			return err
		}
	}
	if len(reviewers) > 0 {
		return c.api(ctx, installation, "POST", fmt.Sprintf("/repos/%s/pulls/%d/requested_reviewers", repo, number), map[string]any{"reviewers": reviewers}, nil)
	}
	return nil
}

// Issue is an issue Pledge opened.
type Issue struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	Title   string `json:"title"`
}

// EnsureIssue opens an issue, or updates the open one with the same title.
func (c *Client) EnsureIssue(ctx context.Context, installation int64, repo, title, body string) (*Issue, error) {
	var open []Issue
	if err := c.api(ctx, installation, "GET", "/repos/"+repo+"/issues?state=open&labels=pledge&per_page=100", nil, &open); err != nil {
		return nil, err
	}
	for _, is := range open {
		if is.Title == title {
			var out Issue
			err := c.api(ctx, installation, "PATCH", fmt.Sprintf("/repos/%s/issues/%d", repo, is.Number), map[string]any{"body": body}, &out)
			return &out, err
		}
	}
	var out Issue
	err := c.api(ctx, installation, "POST", "/repos/"+repo+"/issues", map[string]any{"title": title, "body": body, "labels": []string{"pledge"}}, &out)
	return &out, err
}

// Check posts a completed check run on a commit.
func (c *Client) Check(ctx context.Context, installation int64, repo, sha, name, conclusion, title, summary string) error {
	if len(summary) > 60000 {
		summary = summary[:60000] + "\n\n(truncated)"
	}
	return c.api(ctx, installation, "POST", "/repos/"+repo+"/check-runs", map[string]any{
		"name": name, "head_sha": sha, "status": "completed", "conclusion": conclusion,
		"output": map[string]any{"title": title, "summary": summary},
	}, nil)
}

func (c *Client) git(ctx context.Context, tok, dir string, args ...string) (string, error) {
	full := []string{"-c", "credential.helper=", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"}
	if tok != "" && strings.HasPrefix(c.GitURL, "http") {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + tok))
		full = append(full, "-c", "http.extraHeader=Authorization: Basic "+basic)
	}
	if strings.HasPrefix(c.GitURL, "file://") {
		full = append(full, "-c", "protocol.file.allow=always")
	}
	cmd := exec.CommandContext(ctx, "git", append(full, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1", "GIT_LFS_SKIP_SMUDGE=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if tok != "" {
			msg = strings.ReplaceAll(msg, tok, "***")
		}
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, msg)
	}
	return strings.TrimSpace(string(out)), nil
}

func (c *Client) remote(repo string) string {
	return strings.TrimRight(c.GitURL, "/") + "/" + repo + ".git"
}

// Checkout clones one ref of a repository into dir (which must not exist or
// be empty) and returns the commit. An empty ref means the default branch.
func (c *Client) Checkout(ctx context.Context, installation int64, repo, ref, dir string) (string, error) {
	tok, err := c.InstallationToken(ctx, installation)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	if _, err := c.git(ctx, tok, dir, "init", "-q"); err != nil {
		return "", err
	}
	if _, err := c.git(ctx, tok, dir, "remote", "add", "origin", c.remote(repo)); err != nil {
		return "", err
	}
	if ref == "" {
		ref = "HEAD"
	}
	if _, err := c.git(ctx, tok, dir, "fetch", "-q", "--depth", "1", "--no-tags", "origin", ref); err != nil {
		return "", err
	}
	if _, err := c.git(ctx, tok, dir, "checkout", "-q", "--detach", "FETCH_HEAD"); err != nil {
		return "", err
	}
	return c.git(ctx, tok, dir, "rev-parse", "HEAD")
}

// PushPatch applies a unified diff to a checkout, commits it on a new branch
// and pushes that branch. Only pledge/ branches may be written.
func (c *Client) PushPatch(ctx context.Context, installation int64, repo, dir, branch, message, patch string) (string, error) {
	if !strings.HasPrefix(branch, "pledge/") {
		return "", fmt.Errorf("github: refusing to push %q: Pledge writes only pledge/ branches", branch)
	}
	tok, err := c.InstallationToken(ctx, installation)
	if err != nil {
		return "", err
	}
	if _, err := c.git(ctx, tok, dir, "checkout", "-q", "-B", branch); err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, "git", "apply", "--index", "--whitespace=nowarn", "-")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(patch)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("git apply: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if _, err := c.git(ctx, tok, dir, "-c", "user.name=pledge[bot]", "-c", "user.email=pledge[bot]@users.noreply.github.com",
		"commit", "-q", "--no-verify", "-m", message); err != nil {
		return "", err
	}
	// The branch belongs to Pledge, so a rerun replaces it.
	if _, err := c.git(ctx, tok, dir, "push", "-q", "--force", "origin", "HEAD:refs/heads/"+branch); err != nil {
		return "", err
	}
	return c.git(ctx, tok, dir, "rev-parse", "HEAD")
}
