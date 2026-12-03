package orchestrator_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/billing"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/github"
	"github.com/pledge-dev/pledge/internal/github/ghfake"
	"github.com/pledge-dev/pledge/internal/orchestrator"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/sandbox"
	_ "github.com/pledge-dev/pledge/internal/stacks/nginx"
	"github.com/pledge-dev/pledge/internal/store"
)

var ctx = context.Background()

type world struct {
	t      *testing.T
	gh     *ghfake.Server
	st     *store.Memory
	svc    *orchestrator.Service
	signer *record.LocalSigner
}

func setup(t *testing.T, repo, src string) *world { return setupPlan(t, repo, src, billing.Team) }

func setupPlan(t *testing.T, repo, src, plan string) *world {
	gh := ghfake.New(t)
	gh.AddRepo(t, repo, src)
	signer, _ := record.GenerateSigner("test-1")
	st := store.NewMemory()
	svc := &orchestrator.Service{
		Store: st, GH: &github.Client{APIURL: gh.URL, GitURL: gh.GitURL, AppID: gh.AppID, Key: gh.Key},
		Docker: &sandbox.Docker{}, Signer: signer, DefaultPlan: plan, BaseURL: "https://pledge.test", NoExternalClients: true,
		Log: t.Logf,
	}
	w := &world{t, gh, st, svc, signer}
	w.event("installation", map[string]any{"action": "created", "installation": map[string]any{"id": 5},
		"repositories": []map[string]any{{"full_name": repo}}})
	return w
}

func (w *world) event(kind string, v any) {
	w.t.Helper()
	body, _ := json.Marshal(v)
	if err := w.svc.HandleEvent(ctx, kind, body); err != nil {
		w.t.Fatal(err)
	}
}

// drain runs every queued job and returns them, newest first.
func (w *world) drain() []*store.Job {
	w.t.Helper()
	for {
		ran, err := w.svc.RunOne(ctx, "w")
		if err != nil {
			w.t.Fatal(err)
		}
		if !ran {
			break
		}
	}
	js, _ := w.st.Jobs(ctx, "", 0)
	return js
}

func (w *world) item(repo, file string) store.Item {
	w.t.Helper()
	items, _ := w.st.Findings(ctx, repo)
	for _, it := range items {
		if it.Finding.Endpoint.File == file {
			return it
		}
	}
	w.t.Fatalf("no finding in %s among %d", file, len(items))
	return store.Item{}
}

func states(j *store.Job) string {
	var s []string
	for _, t := range j.Transitions {
		s = append(s, t.State)
	}
	return strings.Join(s, ">")
}

// The whole hosted path on a real repository: install, scan, fix with proof,
// pull request, pull request check, merge, rescan.
func TestInstallScanFixMerge(t *testing.T) {
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
	const repo = "acme/server-configs"
	const file = "h5bp/tls/policy_balanced.conf"
	w := setup(t, repo, realrepo.Checkout(t, realrepo.H5BPNginx))

	// Installing queued one scan; it finds the two real endpoints.
	jobs := w.drain()
	if len(jobs) != 1 || jobs[0].State != store.Published || states(jobs[0]) != "queued>detecting>published" {
		t.Fatalf("%+v", jobs[0])
	}
	items, _ := w.st.Findings(ctx, repo)
	if len(items) != 2 {
		t.Fatalf("findings: %+v", items)
	}
	r, _ := w.st.GetRepo(ctx, repo)
	if r.Head != w.gh.Ref(repo, "main") || r.InstallationID != 5 {
		t.Fatalf("%+v", r)
	}

	// Fix one endpoint. Asking twice queues one job.
	ep := w.item(repo, file).Finding.Endpoint
	j1, _ := w.svc.RequestFix(ctx, repo, ep.ID)
	j2, _ := w.svc.RequestFix(ctx, repo, ep.ID)
	if j1.ID != j2.ID {
		t.Fatal("duplicate fix job")
	}
	w.drain()
	job, _ := w.st.GetJob(ctx, j1.ID)
	if job.State != store.Published || states(job) != "queued>fixing>building>fixing>verifying>published" {
		t.Fatalf("%s: %s %s", states(job), job.State, job.Error)
	}
	prs := w.gh.PRs[repo]
	if len(prs) != 1 || prs[0].Head != "pledge/kx-"+ep.ID || prs[0].Base != "main" {
		t.Fatalf("%+v", prs)
	}
	if got := w.gh.File(repo, prs[0].Head, file); !strings.Contains(got, "X25519MLKEM768") {
		t.Fatalf("branch content:\n%s", got)
	}
	if strings.Contains(w.gh.File(repo, "main", file), "X25519MLKEM768") {
		t.Fatal("main changed before merge")
	}
	it := w.item(repo, file)
	if it.PR != prs[0].Number || it.PRState != "open" || it.RecordID == "" {
		t.Fatalf("%+v", it)
	}
	// The stored record verifies, names both commits, and is linked in the PR.
	doc, err := w.st.GetRecord(ctx, it.RecordID)
	if err != nil {
		t.Fatal(err)
	}
	var rec record.Record
	json.Unmarshal(doc, &rec)
	if err := rec.Verify(record.Keyring{"test-1": w.signer.PublicKey()}); err != nil {
		t.Fatal(err)
	}
	if rec.CommitBefore != r.Head || rec.CommitAfter != w.gh.Ref(repo, prs[0].Head) || rec.Status != "fixed" || rec.Repo != repo {
		t.Fatalf("%+v", rec)
	}
	if !strings.Contains(prs[0].Body, "https://pledge.test/records/"+rec.ID) || !strings.Contains(prs[0].Body, "| T1 |") {
		t.Fatalf("body:\n%s", prs[0].Body)
	}
	if u, _ := w.st.GetUsage(ctx, repo, time.Now().UTC().Format("2006-01")); u.Fixes != 1 || u.Scans != 1 {
		t.Fatalf("usage %+v", u)
	}

	// Running the fix again updates the same pull request. A policy saved in
	// between adds its labels and reviewers.
	if _, err := w.svc.SetPolicy(ctx, repo, "version: 1\npull_requests:\n  labels: [security, pledge]\n  reviewers: [ann]\n", "ann"); err != nil {
		t.Fatal(err)
	}
	w.svc.RequestFix(ctx, repo, ep.ID)
	w.drain()
	if len(w.gh.PRs[repo]) != 1 {
		t.Fatal("second run opened a second pull request")
	}
	if got := w.gh.PRs[repo][0]; strings.Join(got.Labels, ",") != "security,pledge" || strings.Join(got.Reviewers, ",") != "ann" {
		t.Fatalf("labels %v reviewers %v", got.Labels, got.Reviewers)
	}

	// Pledge's own pull request passes its check.
	pr := prs[0]
	w.event("pull_request", map[string]any{"action": "opened", "number": pr.Number, "repository": map[string]any{"full_name": repo},
		"pull_request": map[string]any{"head": map[string]any{"ref": pr.Head, "sha": w.gh.Ref(repo, pr.Head)}, "base": map[string]any{"ref": "main"}}})
	w.drain()
	if c := w.gh.Checks[len(w.gh.Checks)-1]; c.Conclusion != "success" || c.SHA != w.gh.Ref(repo, pr.Head) {
		t.Fatalf("%+v", c)
	}

	// A human pull request that pins a classical curve fails its check.
	sha := w.gh.Commit(t, repo, "feature", map[string]string{"extra.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"})
	w.event("pull_request", map[string]any{"action": "opened", "number": 77, "repository": map[string]any{"full_name": repo},
		"pull_request": map[string]any{"head": map[string]any{"ref": "feature", "sha": sha}, "base": map[string]any{"ref": "main"}}})
	w.drain()
	if c := w.gh.Checks[len(w.gh.Checks)-1]; c.Conclusion != "failure" || !strings.Contains(c.Summary, "extra.conf") || !strings.Contains(c.Title, "1 new") {
		t.Fatalf("%+v", c)
	}

	// Merge, then the push webhook rescans only the changed file.
	merged := w.gh.Merge(t, repo, pr.Number)
	w.event("pull_request", map[string]any{"action": "closed", "number": pr.Number, "repository": map[string]any{"full_name": repo},
		"pull_request": map[string]any{"merged": true, "head": map[string]any{"ref": pr.Head}}})
	w.event("push", map[string]any{"ref": "refs/heads/main", "after": merged, "repository": map[string]any{"full_name": repo},
		"commits": []map[string]any{{"modified": []string{file}}}})
	w.event("push", map[string]any{"ref": "refs/heads/other", "after": "x", "repository": map[string]any{"full_name": repo}})
	before := len(w.drain())
	it = w.item(repo, file)
	if it.Finding.Status != finding.StatusReady || it.PRState != "merged" || it.RecordID == "" {
		t.Fatalf("after merge: %+v", it)
	}
	if items, _ = w.st.Findings(ctx, repo); len(items) != 2 {
		t.Fatal("partial rescan dropped the other finding")
	}

	// A policy change re-judges stored endpoints without touching GitHub.
	reqs := len(w.gh.Requests)
	if _, err := w.svc.SetPolicy(ctx, repo, "version: 9\n", "ann"); err == nil {
		t.Fatal("invalid policy saved")
	}
	v, err := w.svc.SetPolicy(ctx, repo, "version: 1\nkey_exchange:\n  profile: strict\n", "ann")
	if err != nil || v != 2 {
		t.Fatal(v, err)
	}
	if it = w.item(repo, file); it.Finding.Status == finding.StatusReady {
		t.Fatalf("aligned list must not satisfy the strict profile: %+v", it.Finding)
	}
	if len(w.gh.Requests) != reqs || len(w.drain()) != before {
		t.Fatal("policy change cloned or queued work")
	}

	// Uninstalling removes the repository but keeps the evidence.
	w.event("installation", map[string]any{"action": "deleted", "repositories": []map[string]any{{"full_name": repo}}})
	if _, err := w.st.GetRepo(ctx, repo); err == nil {
		t.Fatal("repository kept")
	}
	if _, err := w.st.GetRecord(ctx, rec.ID); err != nil {
		t.Fatal("record lost")
	}
}

// A repository whose policy file is invalid fails its scan loudly; Pledge
// never falls back to the default behind the owner's back.
func TestInvalidPolicyFailsTheScan(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "nginx.conf"), []byte("events {}\nhttp {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n}\n"), 0o644)
	os.MkdirAll(filepath.Join(src, ".pledge"), 0o755)
	os.WriteFile(filepath.Join(src, ".pledge/policy.yaml"), []byte("version: 7\n"), 0o644)
	w := setup(t, "acme/broken", src)
	jobs := w.drain()
	if jobs[0].State != store.Failed || !strings.Contains(jobs[0].Error, "policy") {
		t.Fatalf("%s %q", jobs[0].State, jobs[0].Error)
	}
	if items, _ := w.st.Findings(ctx, "acme/broken"); len(items) != 0 {
		t.Fatal("findings saved under an invalid policy")
	}
	// Fixing the file and pushing recovers, and auto-fix queues the fix itself.
	sha := w.gh.Commit(t, "acme/broken", "main", map[string]string{".pledge/policy.yaml": "version: 1\n"})
	r, _ := w.st.GetRepo(ctx, "acme/broken")
	r.AutoFix = true
	w.st.UpsertRepo(ctx, r)
	w.event("push", map[string]any{"ref": "refs/heads/main", "after": sha, "repository": map[string]any{"full_name": "acme/broken"},
		"commits": []map[string]any{{"modified": []string{".pledge/policy.yaml"}}}})
	if ran, err := w.svc.RunOne(ctx, "w"); !ran || err != nil {
		t.Fatal(ran, err)
	}
	items, _ := w.st.Findings(ctx, "acme/broken")
	js, _ := w.st.Jobs(ctx, "acme/broken", 1)
	if len(items) != 1 || js[0].Kind != store.KindFix || js[0].Key != items[0].Finding.Endpoint.ID {
		t.Fatalf("%+v %+v", items, js[0])
	}
}

// A private repository with no plan is inventoried, but fixes are refused
// with a message that says why. Nothing is cloned or built for the refusal.
func TestPlanGatesFixes(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "tls.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"), 0o644)
	w := setupPlan(t, "acme/unpaid", src, "")
	w.drain()
	items, _ := w.st.Findings(ctx, "acme/unpaid")
	if r, _ := w.st.GetRepo(ctx, "acme/unpaid"); r.Plan != billing.None || len(items) != 1 {
		t.Fatalf("%+v %d", r, len(items))
	}
	j, _ := w.svc.RequestFix(ctx, "acme/unpaid", items[0].Finding.Endpoint.ID)
	w.drain()
	got, _ := w.st.GetJob(ctx, j.ID)
	if got.State != store.Blocked || !strings.Contains(got.Error, "plan") || len(w.gh.PRs["acme/unpaid"]) != 0 {
		t.Fatalf("%s %q", got.State, got.Error)
	}
}

func TestEventsForUnknownRepositoriesAreIgnored(t *testing.T) {
	st := store.NewMemory()
	svc := &orchestrator.Service{Store: st}
	for _, kind := range []string{"push", "pull_request"} {
		if err := svc.HandleEvent(ctx, kind, []byte(`{"ref":"refs/heads/main","repository":{"full_name":"x/y"},"action":"opened"}`)); err != nil {
			t.Fatal(err)
		}
	}
	if js, _ := st.Jobs(ctx, "", 0); len(js) != 0 {
		t.Fatal("job queued for a repository that is not installed")
	}
	if err := svc.HandleEvent(ctx, "push", []byte(`{`)); err == nil {
		t.Fatal("malformed body accepted")
	}
	if ran, err := svc.RunOne(ctx, "w"); ran || err != nil {
		t.Fatal(ran, err)
	}
}

// pull_requests.max_per_day caps how many fixes one scan may queue.
func TestDailyLimitCapsQueuedFixes(t *testing.T) {
	src := t.TempDir()
	for _, n := range []string{"a.conf", "b.conf", "c.conf"} {
		os.WriteFile(filepath.Join(src, n), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"), 0o644)
	}
	w := setup(t, "acme/many", src)
	w.drain()
	r, _ := w.st.GetRepo(ctx, "acme/many")
	r.AutoFix = true
	w.st.UpsertRepo(ctx, r)
	sha := w.gh.Commit(t, "acme/many", "main", map[string]string{".pledge/policy.yaml": "version: 1\npull_requests:\n  max_per_day: 2\n"})
	w.event("push", map[string]any{"ref": "refs/heads/main", "after": sha, "repository": map[string]any{"full_name": "acme/many"},
		"commits": []map[string]any{{"added": []string{".pledge/policy.yaml"}}}})
	if ran, err := w.svc.RunOne(ctx, "w"); !ran || err != nil {
		t.Fatal(ran, err)
	}
	items, _ := w.st.Findings(ctx, "acme/many")
	js, _ := w.st.Jobs(ctx, "acme/many", 0)
	fixes := 0
	for _, j := range js {
		if j.Kind == store.KindFix {
			fixes++
		}
	}
	if len(items) != 3 || fixes != 2 {
		t.Fatalf("%d findings, %d fixes queued, want 3 and 2", len(items), fixes)
	}
}
