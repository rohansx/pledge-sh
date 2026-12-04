package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"github.com/pledge-dev/pledge/internal/selftls"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/github/ghfake"
	"github.com/pledge-dev/pledge/internal/orchestrator"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/store"
)

var ctx = context.Background()

type env struct {
	t   *testing.T
	st  *store.Memory
	srv *httptest.Server
	c   *http.Client
	rec *record.Record
}

func setup(t *testing.T) *env {
	st := store.NewMemory()
	signer, _ := record.GenerateSigner("web-1")
	st.UpsertRepo(ctx, &store.Repo{FullName: "acme/web", InstallationID: 1, DefaultBranch: "main", Head: "0123456789abcdef"})
	st.SaveFindings(ctx, "acme/web", []finding.Finding{
		{Code: finding.PinnedClassical, Status: finding.StatusFixable, Message: `<script>alert(1)</script> no hybrid`,
			Endpoint: finding.Endpoint{ID: "ep_1", Layer: "tls", Stack: "nginx", File: "nginx.conf", Line: 4, TLS13: true, GroupsSet: true,
				Groups: []string{"X25519MLKEM768", "P-384"}, Tiers: [][]string{{"X25519MLKEM768"}, {"P-384"}}}},
	}, nil, time.Now())
	rec := &record.Record{PledgeVersion: "1", ID: "plg_TESTRECORD", Repo: "acme/web", Status: "fixed", Finding: "KX-PINNED-CLASSICAL",
		Tests: []record.Test{{ID: "T1", Name: "Hybrid client", Before: "X25519", After: "X25519MLKEM768", Pass: true}}}
	rec.Sign(signer)
	doc, _ := json.Marshal(rec)
	st.PutRecord(ctx, "acme/web", rec.ID, doc, time.Now())
	s := &Server{Svc: &orchestrator.Service{Store: st}, Store: st, WebhookSecret: []byte("hook"), AdminToken: "letmein", Signer: signer}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	return &env{t, st, srv, &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, rec}
}

func (e *env) get(path string) (int, string) {
	e.t.Helper()
	resp, err := e.c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *env) post(path string, form url.Values) (int, string) {
	e.t.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, form)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([0-9a-f]+)"`)

func (e *env) login() string {
	e.t.Helper()
	if code, _ := e.post("/login", url.Values{"token": {"letmein"}}); code != http.StatusSeeOther {
		e.t.Fatalf("login: %d", code)
	}
	_, body := e.get("/repos/acme/web")
	m := csrfRE.FindStringSubmatch(body)
	if m == nil {
		e.t.Fatal("no csrf token in page")
	}
	return m[1]
}

func TestWebhookNeedsAValidSignature(t *testing.T) {
	e := setup(t)
	body := []byte(`{"ref":"refs/heads/main","after":"abc","repository":{"full_name":"acme/web"},"commits":[{"modified":["nginx.conf"]}]}`)
	send := func(sig string) int {
		req, _ := http.NewRequest("POST", e.srv.URL+"/webhooks/github", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", "push")
		req.Header.Set("X-Hub-Signature-256", sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(ghfake.Sign([]byte("wrong"), body)); code != http.StatusUnauthorized {
		t.Fatalf("forged delivery: %d", code)
	}
	if js, _ := e.st.Jobs(ctx, "", 0); len(js) != 0 {
		t.Fatal("forged delivery queued work")
	}
	if code := send(ghfake.Sign([]byte("hook"), body)); code != http.StatusAccepted {
		t.Fatalf("valid delivery: %d", code)
	}
	if js, _ := e.st.Jobs(ctx, "acme/web", 0); len(js) != 1 || js[0].Kind != store.KindScan {
		t.Fatalf("%+v", js)
	}
}

func TestPagesNeedSignIn(t *testing.T) {
	e := setup(t)
	for _, p := range []string{"/", "/repos/acme/web", "/repos/acme/web/policy", "/repos/acme/web/export/csv"} {
		if code, _ := e.get(p); code != http.StatusSeeOther {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if code, _ := e.post("/repos/acme/web/fix", url.Values{"endpoint": {"ep_1"}}); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated fix: %d", code)
	}
	if code, body := e.post("/login", url.Values{"token": {"guess"}}); code != http.StatusUnauthorized || !strings.Contains(body, "not valid") {
		t.Fatalf("bad token: %d", code)
	}
	if code, _ := e.get("/healthz"); code != 200 {
		t.Fatal("healthz")
	}
}

func TestStatusPagesAndActions(t *testing.T) {
	e := setup(t)
	csrf := e.login()
	code, body := e.get("/")
	if code != 200 || !strings.Contains(body, "acme/web") {
		t.Fatalf("%d %s", code, body)
	}
	_, body = e.get("/repos/acme/web")
	if strings.Contains(body, "<script>alert") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("finding text not escaped")
	}
	if !strings.Contains(body, "nginx.conf:4") || !strings.Contains(body, ">Fix<") {
		t.Fatal(body)
	}
	// A form without the token is refused; with it, the job is queued once.
	if code, _ := e.post("/repos/acme/web/fix", url.Values{"endpoint": {"ep_1"}}); code != http.StatusForbidden {
		t.Fatalf("missing csrf: %d", code)
	}
	for range 2 {
		if code, _ := e.post("/repos/acme/web/fix", url.Values{"endpoint": {"ep_1"}, "csrf": {csrf}}); code != http.StatusSeeOther {
			t.Fatalf("fix: %d", code)
		}
	}
	if code, _ := e.post("/repos/acme/web/fix", url.Values{"endpoint": {"ep_nope"}, "csrf": {csrf}}); code != http.StatusNotFound {
		t.Fatalf("unknown endpoint: %d", code)
	}
	e.post("/repos/acme/web/scan", url.Values{"csrf": {csrf}})
	e.post("/repos/acme/web/autofix", url.Values{"csrf": {csrf}, "on": {"1"}})
	js, _ := e.st.Jobs(ctx, "acme/web", 0)
	if len(js) != 2 {
		t.Fatalf("jobs: %d", len(js))
	}
	if r, _ := e.st.GetRepo(ctx, "acme/web"); !r.AutoFix {
		t.Fatal("auto-fix not saved")
	}
	if code, _ := e.get("/repos/acme/nope"); code != 404 {
		t.Fatal("unknown repository")
	}
	if code, body := e.get("/repos/acme/web/jobs/1"); code != 200 || !strings.Contains(body, `"state":"queued"`) {
		t.Fatal(body)
	}
}

func TestPolicyEditor(t *testing.T) {
	e := setup(t)
	csrf := e.login()
	code, body := e.get("/repos/acme/web/policy")
	if code != 200 || !strings.Contains(body, "version: 1") {
		t.Fatalf("%d %s", code, body)
	}
	code, body = e.post("/repos/acme/web/policy", url.Values{"csrf": {csrf}, "yaml": {"version: 1\nkey_exchange:\n  profile: sideways\n"}})
	if code != http.StatusUnprocessableEntity || !strings.Contains(body, "Not saved") || !strings.Contains(body, "sideways") {
		t.Fatalf("invalid policy: %d %s", code, body)
	}
	if h, _ := e.st.PolicyHistory(ctx, "acme/web"); len(h) != 0 {
		t.Fatal("invalid policy stored")
	}
	// Aligned list is ready by default; saving the strict profile re-judges it.
	items, _ := e.st.Findings(ctx, "acme/web")
	_ = items
	code, _ = e.post("/repos/acme/web/policy", url.Values{"csrf": {csrf}, "yaml": {"version: 1\r\nkey_exchange:\r\n  profile: strict\r\n"}})
	if code != http.StatusSeeOther {
		t.Fatalf("save: %d", code)
	}
	h, _ := e.st.PolicyHistory(ctx, "acme/web")
	if len(h) != 1 || strings.Contains(h[0].YAML, "\r") {
		t.Fatalf("%+v", h)
	}
	items, _ = e.st.Findings(ctx, "acme/web")
	if items[0].Finding.Code != finding.ProfileMismatch {
		t.Fatalf("not re-judged: %s", items[0].Finding.Code)
	}
}

func TestRecordPageAndEvidence(t *testing.T) {
	e := setup(t)
	// The record link in a pull request works without signing in.
	code, body := e.get("/records/" + e.rec.ID)
	if code != 200 || !strings.Contains(body, "Signature valid.") || !strings.Contains(body, "X25519MLKEM768") {
		t.Fatalf("%d %s", code, body)
	}
	code, raw := e.get("/records/" + e.rec.ID + ".json")
	var got record.Record
	if code != 200 || json.Unmarshal([]byte(raw), &got) != nil || got.Signature == nil {
		t.Fatal(raw)
	}
	if code, _ = e.get("/records/plg_NOPE"); code != 404 {
		t.Fatal("missing record")
	}
	_, key := e.get("/keys")
	if !strings.HasPrefix(key, "ML-DSA-65 web-1 ") {
		t.Fatal(key)
	}
	// A record altered in the store shows as invalid.
	bad := *e.rec
	bad.ID, bad.Status = "plg_ALTERED", "ready"
	doc, _ := json.Marshal(bad)
	e.st.PutRecord(ctx, "acme/web", bad.ID, doc, time.Now())
	if _, body = e.get("/records/plg_ALTERED"); !strings.Contains(body, "Signature check failed") {
		t.Fatal("altered record shown as valid")
	}

	csrf := e.login()
	// Evidence export is an Enterprise feature; the refusal says so.
	if code, body := e.get("/repos/acme/web/export/evidence"); code != http.StatusPaymentRequired || !strings.Contains(body, "Enterprise") {
		t.Fatalf("ungated evidence: %d", code)
	}
	if code, _ := e.post("/repos/acme/web/plan", url.Values{"csrf": {csrf}, "plan": {"platinum"}}); code != http.StatusBadRequest {
		t.Fatal("unknown plan accepted")
	}
	e.post("/repos/acme/web/plan", url.Values{"csrf": {csrf}, "plan": {"enterprise"}})
	e.st.AddUsage(ctx, "acme/web", time.Now().UTC().Format("2006-01"), store.Usage{Fixes: 2})
	if code, body := e.get("/usage.csv"); code != 200 || !strings.Contains(body, "acme/web,enterprise,false,0,0,2") {
		t.Fatalf("usage: %d %s", code, body)
	}
	if code, _ := e.get("/usage.csv?month=December"); code != http.StatusBadRequest {
		t.Fatal("bad month accepted")
	}
	for format, want := range map[string]string{"cyclonedx": `"specVersion": "1.6"`, "sarif": `"2.1.0"`, "csv": "code,status"} {
		if code, body := e.get("/repos/acme/web/export/" + format); code != 200 || !strings.Contains(body, want) {
			t.Fatalf("%s: %d", format, code)
		}
	}
	code, zipped := e.get("/repos/acme/web/export/evidence")
	zr, err := zip.NewReader(strings.NewReader(zipped), int64(len(zipped)))
	if code != 200 || err != nil {
		t.Fatal(code, err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"inventory.cdx.json", "findings.csv", "records/plg_TESTRECORD.json", "policy-history.json", "signing-key.pub", "README.txt"} {
		if !names[want] {
			t.Errorf("evidence lacks %s (has %v)", want, names)
		}
	}
	if code, _ := e.get("/repos/acme/web/export/pdf"); code != 404 {
		t.Fatal("unknown format")
	}
}

// The status page shows the key exchange of Pledge's own connections, and a
// classical one is called out. The JSON form needs sign-in too.
func TestOwnConnectionsAreShown(t *testing.T) {
	e := setup(t)
	saved := selftls.Default
	defer func() { selftls.Default = saved }()
	selftls.Default = selftls.NewRecorded([]selftls.Conn{
		{Direction: "outbound", Peer: "api.github.com", Group: "X25519MLKEM768", Hybrid: true, Count: 3},
		{Direction: "outbound", Peer: "db.internal", Group: "CurveP256", Count: 1},
	})
	if code, _ := e.get("/self-tls.json"); code != http.StatusSeeOther {
		t.Fatalf("unauthenticated JSON: %d", code)
	}
	e.login()
	_, body := e.get("/")
	if !strings.Contains(body, "api.github.com") || !strings.Contains(body, "X25519MLKEM768") || !strings.Contains(body, "db.internal") || !strings.Contains(body, "classical") {
		t.Fatalf("own connections missing from the status page:\n%s", body)
	}
	code, js := e.get("/self-tls.json")
	if code != 200 || !strings.Contains(js, `"peer":"db.internal"`) || !strings.Contains(js, `"hybrid":false`) {
		t.Fatalf("%d %s", code, js)
	}
}
