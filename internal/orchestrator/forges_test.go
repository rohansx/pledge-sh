package orchestrator_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/billing"
	"github.com/pledge-dev/pledge/internal/bitbucket"
	"github.com/pledge-dev/pledge/internal/bitbucket/bbfake"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/forge"
	"github.com/pledge-dev/pledge/internal/forge/gitfake"
	"github.com/pledge-dev/pledge/internal/github"
	"github.com/pledge-dev/pledge/internal/github/ghfake"
	"github.com/pledge-dev/pledge/internal/gitlab"
	"github.com/pledge-dev/pledge/internal/gitlab/glfake"
	"github.com/pledge-dev/pledge/internal/orchestrator"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/store"
)

// prView is a pull or merge request as a fake stores it.
type prView struct {
	Number                  int
	Head, Base, Title, Body string
	Labels, Reviewers       []string
	Comments                []string
}

// statusView is a commit status as a fake stores it.
type statusView struct {
	SHA, State, Description, Ref, URL string
}

// host is one fake forge behind the operations the end-to-end test needs.
// Webhook deliveries are built in the host's own payload shape and signed
// with its own mechanism, so the test goes through verification and decoding.
type host struct {
	name     string
	client   orchestrator.Forge
	repos    *gitfake.Repos
	secret   []byte
	reviewer string // a reviewer in the form the host's policy takes
	prs      func(repo string) []prView
	statuses func() []statusView
	merge    func(t *testing.T, repo string, n int) string
	requests func() int
	// passed and failed are the host's words for the two verdicts.
	passed, failed string
	// Deliveries: header and body of a push, and of a pull request event of
	// kind "open", "merge" or "close".
	push func(repo, branch, after string, files []string) (http.Header, []byte)
	pr   func(repo, kind string, n int, head, sha, base string) (http.Header, []byte)
}

func gitlabHost(t *testing.T) *host {
	gl := glfake.New(t)
	gl.Users["ann"] = 31
	h := &host{name: forge.GitLab, client: &gitlab.Client{URL: gl.URL, GitURL: gl.GitURL, Token: gl.Token}, repos: gl.Repos,
		secret: []byte("gl-hook-secret"), reviewer: "ann", passed: "success", failed: "failed"}
	h.prs = func(repo string) []prView {
		var out []prView
		for _, mr := range gl.MRs[repo] {
			v := prView{Number: mr.IID, Head: mr.Source, Base: mr.Target, Title: mr.Title, Body: mr.Description, Labels: mr.Labels, Comments: mr.Notes}
			for _, id := range mr.ReviewerIDs {
				for name, uid := range gl.Users {
					if uid == id {
						v.Reviewers = append(v.Reviewers, name)
					}
				}
			}
			out = append(out, v)
		}
		return out
	}
	h.statuses = func() []statusView {
		var out []statusView
		for _, s := range gl.Statuses {
			out = append(out, statusView{s.SHA, s.State, s.Description, s.Ref, s.TargetURL})
		}
		return out
	}
	h.merge = func(t *testing.T, repo string, n int) string { return gl.Merge(t, repo, n) }
	h.requests = func() int { return len(gl.Requests) }
	hd := func(event string) http.Header {
		return http.Header{"X-Gitlab-Event": {event}, "X-Gitlab-Token": {string(h.secret)}}
	}
	h.push = func(repo, branch, after string, files []string) (http.Header, []byte) {
		commits := []map[string]any{}
		if files != nil {
			commits = append(commits, map[string]any{"id": after, "added": []string{}, "modified": files, "removed": []string{}})
		}
		body, _ := json.Marshal(map[string]any{"object_kind": "push", "ref": "refs/heads/" + branch, "after": after, "checkout_sha": after,
			"project": map[string]any{"path_with_namespace": repo, "default_branch": "main"}, "commits": commits, "total_commits_count": len(commits)})
		return hd("Push Hook"), body
	}
	h.pr = func(repo, kind string, n int, head, sha, base string) (http.Header, []byte) {
		body, _ := json.Marshal(map[string]any{"object_kind": "merge_request", "project": map[string]any{"path_with_namespace": repo},
			"object_attributes": map[string]any{"iid": n, "action": kind, "source_branch": head, "target_branch": base, "source_project_id": 1, "target_project_id": 1,
				"last_commit": map[string]any{"id": sha}, "source": map[string]any{"path_with_namespace": repo}}})
		return hd("Merge Request Hook"), body
	}
	return h
}

func bitbucketHost(t *testing.T) *host {
	bb := bbfake.New(t)
	const ann = "{504c3b62-8120-4f0c-a7bc-87800b9d6f70}"
	bb.Users[ann] = true
	h := &host{name: forge.Bitbucket, client: &bitbucket.Client{APIURL: bb.URL, GitURL: bb.GitURL, Token: bb.Token}, repos: bb.Repos,
		secret: []byte("bb-hook-secret"), reviewer: ann, passed: "SUCCESSFUL", failed: "FAILED"}
	h.prs = func(repo string) []prView {
		var out []prView
		for _, pr := range bb.PRs[repo] {
			out = append(out, prView{Number: pr.ID, Head: pr.Source, Base: pr.Dest, Title: pr.Title, Body: pr.Description, Reviewers: pr.Reviewers, Comments: pr.Comments})
		}
		return out
	}
	h.statuses = func() []statusView {
		var out []statusView
		for _, s := range bb.Statuses {
			out = append(out, statusView{s.SHA, s.State, s.Description, s.Refname, s.URL})
		}
		return out
	}
	h.merge = func(t *testing.T, repo string, n int) string { return bb.Merge(t, repo, n) }
	h.requests = func() int { return len(bb.Requests) }
	hd := func(key string, body []byte) http.Header {
		return http.Header{"X-Event-Key": {key}, "X-Hub-Signature": {bbfake.Sign(h.secret, body)}}
	}
	h.push = func(repo, branch, after string, _ []string) (http.Header, []byte) {
		body, _ := json.Marshal(map[string]any{"repository": map[string]any{"full_name": repo}, "push": map[string]any{"changes": []map[string]any{
			{"new": map[string]any{"type": "branch", "name": branch, "target": map[string]any{"hash": after}}}}}})
		return hd("repo:push", body), body
	}
	h.pr = func(repo, kind string, n int, head, sha, base string) (http.Header, []byte) {
		key := map[string]string{"open": "pullrequest:created", "merge": "pullrequest:fulfilled", "close": "pullrequest:rejected"}[kind]
		// Bitbucket abbreviates the commit hash inside pull request objects.
		if len(sha) > 12 {
			sha = sha[:12]
		}
		body, _ := json.Marshal(map[string]any{"repository": map[string]any{"full_name": repo}, "pullrequest": map[string]any{"id": n,
			"source":      map[string]any{"branch": map[string]any{"name": head}, "commit": map[string]any{"hash": sha}, "repository": map[string]any{"full_name": repo}},
			"destination": map[string]any{"branch": map[string]any{"name": base}}}})
		return hd(key, body), body
	}
	return h
}

type forgeWorld struct {
	*world
	h *host
}

func setupForge(t *testing.T, h *host, plan string) *forgeWorld {
	signer, _ := record.GenerateSigner("test-1")
	st := store.NewMemory()
	svc := &orchestrator.Service{Store: st, Docker: &sandbox.Docker{}, Signer: signer, DefaultPlan: plan, BaseURL: "https://pledge.test",
		NoExternalClients: true, Log: t.Logf}
	switch h.name {
	case forge.GitLab:
		svc.GitLab = h.client
	case forge.Bitbucket:
		svc.Bitbucket = h.client
	}
	return &forgeWorld{&world{t: t, st: st, svc: svc, signer: signer}, h}
}

// deliver sends one webhook through verification, decoding and dispatch.
func (w *forgeWorld) deliver(hd http.Header, body []byte) {
	w.t.Helper()
	ok, err := w.svc.Webhook(ctx, w.h.client, w.h.name, w.h.secret, hd, body)
	if !ok || err != nil {
		w.t.Fatalf("delivery refused: verified=%v err=%v", ok, err)
	}
}

func eachForge(t *testing.T, fn func(t *testing.T, h *host, repo string)) {
	// The GitLab project sits in a subgroup: three path segments.
	t.Run("gitlab", func(t *testing.T) { fn(t, gitlabHost(t), "acme/infra/server-configs") })
	t.Run("bitbucket", func(t *testing.T) { fn(t, bitbucketHost(t), "acme/server-configs") })
}

// The whole hosted path on a real repository, for GitLab and for Bitbucket
// Cloud: register, scan, fix with proof, merge or pull request with the
// record link, status reported, merge event, rescan.
func TestRegisterScanFixMergeOnOtherForges(t *testing.T) {
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
	src := realrepo.Checkout(t, realrepo.H5BPNginx)
	eachForge(t, func(t *testing.T, h *host, repo string) {
		const file = "h5bp/tls/policy_balanced.conf"
		h.repos.AddRepo(t, repo, src)
		w := setupForge(t, h, billing.Team)

		// Registering reads the repository with the token and queues one scan.
		r, err := w.svc.Register(ctx, h.name, repo)
		if err != nil || r.Forge != h.name || r.DefaultBranch != "main" || r.Plan != billing.Team {
			t.Fatalf("%+v %v", r, err)
		}
		jobs := w.drain()
		if len(jobs) != 1 || jobs[0].State != store.Published || states(jobs[0]) != "queued>detecting>published" {
			t.Fatalf("%+v", jobs[0])
		}
		items, _ := w.st.Findings(ctx, repo)
		if len(items) != 2 {
			t.Fatalf("findings: %+v", items)
		}
		r, _ = w.st.GetRepo(ctx, repo)
		if r.Head != h.repos.Ref(repo, "main") || r.Forge != h.name {
			t.Fatalf("%+v", r)
		}

		// Fix one endpoint, with the proof run in Docker.
		ep := w.item(repo, file).Finding.Endpoint
		j1, _ := w.svc.RequestFix(ctx, repo, ep.ID)
		w.drain()
		job, _ := w.st.GetJob(ctx, j1.ID)
		if job.State != store.Published || states(job) != "queued>fixing>building>fixing>verifying>published" {
			t.Fatalf("%s: %s %s", states(job), job.State, job.Error)
		}
		prs := h.prs(repo)
		if len(prs) != 1 || prs[0].Head != "pledge/kx-"+ep.ID || prs[0].Base != "main" || strings.HasPrefix(prs[0].Title, "Draft") {
			t.Fatalf("%+v", prs)
		}
		if got := h.repos.File(repo, prs[0].Head, file); !strings.Contains(got, "X25519MLKEM768") {
			t.Fatalf("branch content:\n%s", got)
		}
		if strings.Contains(h.repos.File(repo, "main", file), "X25519MLKEM768") {
			t.Fatal("main changed before merge")
		}
		it := w.item(repo, file)
		if it.PR != prs[0].Number || it.PRState != "open" || it.RecordID == "" || it.PRURL == "" {
			t.Fatalf("%+v", it)
		}
		// The stored record verifies, names both commits, and is linked.
		doc, err := w.st.GetRecord(ctx, it.RecordID)
		if err != nil {
			t.Fatal(err)
		}
		var rec record.Record
		json.Unmarshal(doc, &rec)
		if err := rec.Verify(record.Keyring{"test-1": w.signer.PublicKey()}); err != nil {
			t.Fatal(err)
		}
		if rec.CommitBefore != r.Head || rec.CommitAfter != h.repos.Ref(repo, prs[0].Head) || rec.Status != "fixed" || rec.Repo != repo {
			t.Fatalf("%+v", rec)
		}
		if !strings.Contains(prs[0].Body, "https://pledge.test/records/"+rec.ID) || !strings.Contains(prs[0].Body, "| T1 |") {
			t.Fatalf("body:\n%s", prs[0].Body)
		}
		if u, _ := w.st.GetUsage(ctx, repo, time.Now().UTC().Format("2006-01")); u.Fixes != 1 || u.Scans != 1 {
			t.Fatalf("usage %+v", u)
		}

		// Running the fix again updates the same request; a policy saved in
		// between adds its reviewer (and labels, where the host has them).
		pol := "version: 1\npull_requests:\n  labels: [security, pledge]\n  reviewers: [\"" + h.reviewer + "\"]\n"
		if _, err := w.svc.SetPolicy(ctx, repo, pol, "ann"); err != nil {
			t.Fatal(err)
		}
		w.svc.RequestFix(ctx, repo, ep.ID)
		w.drain()
		prs = h.prs(repo)
		if len(prs) != 1 {
			t.Fatal("second run opened a second request")
		}
		wantLabels := "security,pledge"
		if h.name == forge.Bitbucket {
			wantLabels = "" // Bitbucket pull requests have no labels
		}
		if strings.Join(prs[0].Labels, ",") != wantLabels || len(prs[0].Reviewers) != 1 {
			t.Fatalf("labels %v reviewers %v", prs[0].Labels, prs[0].Reviewers)
		}

		// Pledge's own request passes: a status on its head commit, attached
		// to its source branch, linking back to Pledge.
		pr := prs[0]
		head := h.repos.Ref(repo, pr.Head)
		w.deliver(h.pr(repo, "open", pr.Number, pr.Head, head, "main"))
		w.drain()
		sts := h.statuses()
		if len(sts) != 1 || sts[0].State != h.passed || sts[0].SHA != head || sts[0].Ref != pr.Head ||
			sts[0].URL != "https://pledge.test"+orchestrator.RepoPath(repo) || !strings.Contains(sts[0].Description, "0 new") {
			t.Fatalf("%+v", sts)
		}
		if len(h.prs(repo)[0].Comments) != 0 {
			t.Fatal("a passing check commented")
		}

		// A human request that pins a classical curve fails, and the findings
		// are written on it, since a status has no room for them.
		sha := h.repos.Commit(t, repo, "feature", map[string]string{"extra.conf": "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"})
		human, err := h.client.EnsurePR(ctx, 0, repo, "feature", "main", "Add a listener", "by hand", false)
		if err != nil {
			t.Fatal(err)
		}
		w.deliver(h.pr(repo, "open", human.Number, "feature", sha, "main"))
		w.drain()
		sts = h.statuses()
		if last := sts[len(sts)-1]; last.State != h.failed || last.SHA != sha || !strings.Contains(last.Description, "1 new") {
			t.Fatalf("%+v", sts)
		}
		var comments []string
		for _, p := range h.prs(repo) {
			if p.Number == human.Number {
				comments = p.Comments
			}
		}
		if len(comments) != 1 || !strings.Contains(comments[0], "extra.conf") {
			t.Fatalf("comments: %v", comments)
		}

		// Merge, then the push delivery rescans.
		merged := h.merge(t, repo, pr.Number)
		w.deliver(h.pr(repo, "merge", pr.Number, pr.Head, merged, "main"))
		w.deliver(h.push(repo, "main", merged, []string{file}))
		w.deliver(h.push(repo, "other", "x", nil))
		js := w.drain()
		if js[0].Kind != store.KindScan || js[0].Key != "push-"+merged || js[0].State != store.Published {
			t.Fatalf("%+v", js[0])
		}
		it = w.item(repo, file)
		if it.Finding.Status != finding.StatusReady || it.PRState != "merged" || it.RecordID == "" {
			t.Fatalf("after merge: %+v", it)
		}
		if items, _ = w.st.Findings(ctx, repo); len(items) != 2 {
			t.Fatal("the rescan dropped the other finding")
		}
		if r, _ = w.st.GetRepo(ctx, repo); r.Head != merged {
			t.Fatalf("head %s, want %s", r.Head, merged)
		}

		// Removing the repository keeps the evidence.
		if err := w.svc.Unregister(ctx, repo); err != nil {
			t.Fatal(err)
		}
		if _, err := w.st.GetRepo(ctx, repo); err == nil {
			t.Fatal("repository kept")
		}
		if _, err := w.st.GetRecord(ctx, rec.ID); err != nil {
			t.Fatal("record lost")
		}
	})
}

func TestRegisterRefusals(t *testing.T) {
	eachForge(t, func(t *testing.T, h *host, repo string) {
		src := t.TempDir()
		os.WriteFile(filepath.Join(src, "tls.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"), 0o644)
		h.repos.AddRepo(t, repo, src)
		w := setupForge(t, h, "")
		for _, bad := range []string{"", "solo", "acme/../etc", "acme/web repo", "acme/-rf", "acme/we%2Fb", "../../etc/passwd", "acme//web", "acme/web?x=1", "acme/web#frag"} {
			if _, err := w.svc.Register(ctx, h.name, bad); err == nil {
				t.Fatalf("registered %q", bad)
			}
		}
		if h.requests() != 0 {
			t.Fatal("an invalid name reached the host")
		}
		if _, err := w.svc.Register(ctx, h.name, "acme/missing"); err == nil || !strings.Contains(err.Error(), "404") {
			t.Fatalf("missing repository: %v", err)
		}
		if _, err := w.svc.Register(ctx, forge.GitHub, repo); err == nil {
			t.Fatal("a GitHub repository registered by hand")
		}
		other := forge.GitLab
		if h.name == forge.GitLab {
			other = forge.Bitbucket
		}
		if _, err := w.svc.Register(ctx, other, "acme/web"); err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Fatalf("unconfigured host: %v", err)
		}
		if rs, _ := w.st.ListRepos(ctx); len(rs) != 0 {
			t.Fatalf("%+v", rs)
		}
		// A trailing .git and stray slashes are forgiven; twice is once.
		r, err := w.svc.Register(ctx, h.name, " /"+repo+".git ")
		if err != nil || r.FullName != repo || r.Plan != billing.None {
			t.Fatalf("%+v %v", r, err)
		}
		r.AutoFix = true
		w.st.UpsertRepo(ctx, r)
		if r, err = w.svc.Register(ctx, h.name, repo); err != nil || !r.AutoFix {
			t.Fatalf("registering again reset the repository: %+v %v", r, err)
		}
		if js, _ := w.st.Jobs(ctx, "", 0); len(js) != 1 {
			t.Fatalf("%d jobs", len(js))
		}
		// The name is taken: GitHub cannot claim it with an installation event.
		w.svc.GH = &github.Client{}
		w.event("installation", map[string]any{"action": "created", "installation": map[string]any{"id": 5}, "repositories": []map[string]any{{"full_name": repo}}})
		w.event("installation", map[string]any{"action": "deleted", "repositories": []map[string]any{{"full_name": repo}}})
		if r, err := w.st.GetRepo(ctx, repo); err != nil || r.Forge != h.name || r.InstallationID != 0 {
			t.Fatalf("%+v %v", r, err)
		}
	})
}

// A delivery acts only on repositories of the host it came from, and only
// when it verifies.
func TestDeliveriesStayOnTheirForge(t *testing.T) {
	gh := ghfake.New(t)
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "tls.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"), 0o644)
	gh.AddRepo(t, "acme/web", src)
	eachForge(t, func(t *testing.T, h *host, repo string) {
		h.repos.AddRepo(t, repo, src)
		w := setupForge(t, h, "")
		w.svc.GH = &github.Client{APIURL: gh.URL, GitURL: gh.GitURL, AppID: gh.AppID, Key: gh.Key}
		w.event("installation", map[string]any{"action": "created", "installation": map[string]any{"id": 5}, "repositories": []map[string]any{{"full_name": "acme/web"}}})
		if _, err := w.svc.Register(ctx, h.name, repo); err != nil {
			t.Fatal(err)
		}
		w.drain()
		queued := func() int { js, _ := w.st.Jobs(ctx, "", 0); return len(js) }
		base := queued()

		// A push "for" the GitHub repository, correctly signed by the other host.
		w.deliver(h.push("acme/web", "main", "abc", nil))
		w.deliver(h.pr("acme/web", "open", 4, "feature", "abc", "main"))
		if queued() != base {
			t.Fatal("a delivery from one host queued work on another host's repository")
		}
		// And a GitHub push naming the other host's repository.
		w.event("push", map[string]any{"ref": "refs/heads/main", "after": "abc", "repository": map[string]any{"full_name": repo}})
		if queued() != base {
			t.Fatal("a GitHub delivery queued work on a repository of another host")
		}
		// The wrong secret is refused before anything is decoded.
		hd, body := h.push(repo, "main", "abc", nil)
		if ok, err := w.svc.Webhook(ctx, h.client, h.name, []byte("not the secret"), hd, body); ok || err != nil || queued() != base {
			t.Fatalf("forged delivery: verified=%v err=%v", ok, err)
		}
		// The real thing queues one scan.
		w.deliver(hd, body)
		if queued() != base+1 {
			t.Fatal("a valid push queued nothing")
		}
		// Each repository's jobs run against its own host.
		w.svc.RequestScan(ctx, "acme/web")
		for _, j := range w.drain() {
			if j.State != store.Published {
				t.Fatalf("%s %s: %s %s", j.Repo, j.Kind, j.State, j.Error)
			}
		}
		// A repository whose host is no longer configured fails loudly.
		w.svc.GitLab, w.svc.Bitbucket = nil, nil
		j, _ := w.svc.RequestScan(ctx, repo)
		w.drain()
		if got, _ := w.st.GetJob(ctx, j.ID); got.State != store.Failed || !strings.Contains(got.Error, "not configured") {
			t.Fatalf("%s %q", got.State, got.Error)
		}
	})
}

// A fix that cannot be made opens an issue on GitLab. Bitbucket Cloud has no
// issue tracker: the reason stays on the finding Pledge shows, the signed
// record states the outcome, and the job says where it went.
func TestBlockedFixOnOtherForges(t *testing.T) {
	eachForge(t, func(t *testing.T, h *host, repo string) {
		src := t.TempDir()
		os.WriteFile(filepath.Join(src, "tls.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ecdh_curve {{ tls_curves }};\n"), 0o644)
		h.repos.AddRepo(t, repo, src)
		w := setupForge(t, h, billing.Team)
		if _, err := w.svc.Register(ctx, h.name, repo); err != nil {
			t.Fatal(err)
		}
		w.drain()
		items, _ := w.st.Findings(ctx, repo)
		if len(items) != 1 {
			t.Fatalf("%+v", items)
		}
		j, _ := w.svc.RequestFix(ctx, repo, items[0].Finding.Endpoint.ID)
		w.drain()
		job, _ := w.st.GetJob(ctx, j.ID)
		if job.State != store.Blocked {
			t.Fatalf("%s %q", job.State, job.Error)
		}
		it := w.item(repo, "tls.conf")
		if it.Finding.Status != finding.StatusBlocked || it.Finding.Blocker == "" || it.RecordID == "" || len(h.prs(repo)) != 0 {
			t.Fatalf("%+v", it)
		}
		doc, err := w.st.GetRecord(ctx, it.RecordID)
		var rec record.Record
		json.Unmarshal(doc, &rec)
		if err != nil || rec.Status != "blocked" || rec.Verify(record.Keyring{"test-1": w.signer.PublicKey()}) != nil {
			t.Fatalf("the signed record must state the outcome: %v %+v", err, rec)
		}
		if !strings.Contains(it.Finding.Blocker, "could not be traced") {
			t.Fatalf("the finding must carry the reason: %q", it.Finding.Blocker)
		}
		switch h.name {
		case forge.GitLab:
			if it.Issue == 0 || !strings.Contains(job.Error, "issue "+strconv.Itoa(it.Issue)) {
				t.Fatalf("issue %d, note %q", it.Issue, job.Error)
			}
		case forge.Bitbucket:
			if it.Issue != 0 || !strings.Contains(job.Error, "no issue tracker") || !strings.Contains(job.Error, it.RecordID) {
				t.Fatalf("issue %d, note %q", it.Issue, job.Error)
			}
		}
	})
}
