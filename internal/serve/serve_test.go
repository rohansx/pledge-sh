package serve

import (
	"context"
	"crypto/x509"
	"encoding/pem"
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
