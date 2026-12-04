// Package orchestrator turns events from a code host into jobs and runs them: scans,
// fixes with proof, and pull request checks. Every job moves through recorded
// states, and running a job twice yields the same pull request, not a second.
package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pledge-dev/pledge/internal/billing"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/forge"
	"github.com/pledge-dev/pledge/internal/github"
	"github.com/pledge-dev/pledge/internal/model"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/record"
	"github.com/pledge-dev/pledge/internal/render"
	"github.com/pledge-dev/pledge/internal/sandbox"
	"github.com/pledge-dev/pledge/internal/scan"
	"github.com/pledge-dev/pledge/internal/store"
)

// MaxJobAttempts bounds retries of a job that keeps failing for transient
// reasons (registry rate limits, network).
const MaxJobAttempts = 3

// Service wires the store, the code hosts and the fix engine together.
type Service struct {
	Store store.Store
	// GH is GitHub. GitLab and Bitbucket are the other hosts; each is nil
	// when not configured. Assign a client only when there is one: a nil
	// pointer stored in the interface is not nil.
	GH        Forge
	GitLab    Forge
	Bitbucket Forge
	Docker    *sandbox.Docker
	Model     model.Client
	Signer    record.Signer
	// BaseURL is where the web interface is served; record links point there.
	BaseURL string
	// DefaultPlan is the plan a newly installed private repository gets
	// (public repositories are always free). Empty means inventory only.
	DefaultPlan string
	// PerRepo caps concurrent jobs per repository (default 2).
	PerRepo           int
	NoExternalClients bool
	Now               func() time.Time
	Log               func(format string, args ...any)
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(format, args...)
	}
}

type scanPayload struct {
	Files []string `json:"files,omitempty"`
}

type fixPayload struct {
	EndpointID string `json:"endpoint_id"`
}

type prPayload struct {
	Number int    `json:"number"`
	Ref    string `json:"ref"`
	SHA    string `json:"sha"`
	Base   string `json:"base"`
}

func (s *Service) enqueue(ctx context.Context, repo, kind, key string, payload any) (*store.Job, error) {
	data, _ := json.Marshal(payload)
	return s.Store.Enqueue(ctx, &store.Job{Repo: repo, Kind: kind, Key: key, Payload: data, Created: s.now()})
}

// RequestScan queues a full scan of the default branch.
func (s *Service) RequestScan(ctx context.Context, repo string) (*store.Job, error) {
	return s.enqueue(ctx, repo, store.KindScan, "full", scanPayload{})
}

// RequestFix queues a fix for one endpoint.
func (s *Service) RequestFix(ctx context.Context, repo, endpointID string) (*store.Job, error) {
	return s.enqueue(ctx, repo, store.KindFix, endpointID, fixPayload{EndpointID: endpointID})
}

// Forge is one code host as the orchestrator uses it. The GitHub App client,
// the GitLab client and the Bitbucket Cloud client implement it. installation
// is the GitHub App installation; hosts reached with one token ignore it.
type Forge interface {
	// Repo fetches a repository's default branch and visibility.
	Repo(ctx context.Context, installation int64, repo string) (*forge.RepoInfo, error)
	// Checkout clones one ref into dir and returns the commit.
	Checkout(ctx context.Context, installation int64, repo, ref, dir string) (string, error)
	// PushPatch commits a diff on a pledge/ branch and pushes it. Every
	// implementation refuses any other branch.
	PushPatch(ctx context.Context, installation int64, repo, dir, branch, message, patch string) (string, error)
	// EnsurePR opens the pull (or merge) request for head, or updates it.
	EnsurePR(ctx context.Context, installation int64, repo, head, base, title, body string, draft bool) (*forge.PullRequest, error)
	// Decorate adds labels and reviewers where the host has them.
	Decorate(ctx context.Context, installation int64, repo string, number int, labels, reviewers []string) error
	// EnsureIssue opens or updates the issue for a blocker. A host without
	// issues returns number 0.
	EnsureIssue(ctx context.Context, installation int64, repo, title, body string) (*forge.Issue, error)
	// ReportCheck publishes the verdict on a pull request's head: a check
	// run, or a commit status where the host has no checks.
	ReportCheck(ctx context.Context, installation int64, repo string, check forge.Check) error
	// VerifyWebhook authenticates one delivery with the configured secret.
	VerifyWebhook(secret []byte, header http.Header, body []byte) bool
	// DecodeEvents reads a verified delivery. Deliveries Pledge does not act
	// on decode to nothing.
	DecodeEvents(header http.Header, body []byte) ([]forge.Event, error)
}

// Forge returns the client for a forge name, or nil when that host is not
// configured. An empty name is GitHub.
func (s *Service) Forge(name string) Forge {
	switch forge.Name(name) {
	case forge.GitHub:
		return s.GH
	case forge.GitLab:
		return s.GitLab
	case forge.Bitbucket:
		return s.Bitbucket
	}
	return nil
}

func (s *Service) forgeFor(repo *store.Repo) (Forge, error) {
	if f := s.Forge(repo.Forge); f != nil {
		return f, nil
	}
	return nil, fmt.Errorf("repository %s is on %s, which is not configured on this server", repo.FullName, forge.Name(repo.Forge))
}

// addRepo records a repository GitHub announced and queues its first scan.
func (s *Service) addRepo(ctx context.Context, installation int64, name string) error {
	r := &store.Repo{FullName: name, InstallationID: installation, DefaultBranch: "main", Plan: billing.None}
	if s.GH != nil {
		if info, err := s.GH.Repo(ctx, installation, name); err == nil {
			if info.DefaultBranch != "" {
				r.DefaultBranch = info.DefaultBranch
			}
			r.Plan = billing.PlanFor(info.Private, s.DefaultPlan)
		}
	}
	if old, err := s.Store.GetRepo(ctx, name); err == nil {
		if forge.Name(old.Forge) != forge.GitHub {
			// The name is the key. An operator registered it for another
			// host; a webhook must not move it.
			s.logf("github announced %s, which is registered on %s: left as it is", name, old.Forge)
			return nil
		}
		old.InstallationID, old.DefaultBranch = installation, r.DefaultBranch
		r = old
	}
	if err := s.Store.UpsertRepo(ctx, r); err != nil {
		return err
	}
	_, err := s.RequestScan(ctx, name)
	return err
}

// Register adds a GitLab or Bitbucket repository on an operator's word.
// Those hosts have no installation event, so nothing else would. The
// repository must be readable with the configured token; its first scan is
// queued. Registering it again refreshes its default branch.
func (s *Service) Register(ctx context.Context, forgeName, name string) (*store.Repo, error) {
	if forgeName != forge.GitLab && forgeName != forge.Bitbucket {
		return nil, errors.New("only GitLab and Bitbucket repositories are registered by hand; a GitHub repository appears when the App is installed on it")
	}
	f := s.Forge(forgeName)
	if f == nil {
		return nil, fmt.Errorf("%s is not configured on this server", forgeName)
	}
	name = strings.TrimSuffix(strings.Trim(strings.TrimSpace(name), "/"), ".git")
	if err := forge.CheckRepoName(name, forgeName == forge.GitLab); err != nil {
		return nil, err
	}
	old, err := s.Store.GetRepo(ctx, name)
	if err == nil && forge.Name(old.Forge) != forgeName {
		return nil, fmt.Errorf("%s is already registered on %s; one name can belong to one host", name, forge.Name(old.Forge))
	}
	info, err := f.Repo(ctx, 0, name)
	if err != nil {
		return nil, fmt.Errorf("%s cannot read %s with the configured token: %w", forgeName, name, err)
	}
	if info.DefaultBranch == "" {
		return nil, fmt.Errorf("%s has no default branch yet", name)
	}
	r := &store.Repo{FullName: name, Forge: forgeName, DefaultBranch: info.DefaultBranch, Plan: billing.PlanFor(info.Private, s.DefaultPlan)}
	if old != nil {
		old.DefaultBranch = info.DefaultBranch
		r = old
	}
	if err := s.Store.UpsertRepo(ctx, r); err != nil {
		return nil, err
	}
	_, err = s.RequestScan(ctx, name)
	return r, err
}

// Unregister removes a repository registered by hand. Records are kept.
func (s *Service) Unregister(ctx context.Context, name string) error {
	r, err := s.Store.GetRepo(ctx, name)
	if err != nil {
		return err
	}
	if forge.Name(r.Forge) == forge.GitHub {
		return errors.New("a GitHub repository is removed by uninstalling the App from it")
	}
	return s.Store.DeleteRepo(ctx, name)
}

// HandleEvent processes one verified GitHub webhook delivery of the given
// kind (the X-GitHub-Event header).
func (s *Service) HandleEvent(ctx context.Context, kind string, body []byte) error {
	ev, err := github.DecodeEvent(kind, body)
	if err != nil {
		return err
	}
	return s.Dispatch(ctx, forge.GitHub, *ev)
}

// Webhook verifies and processes one delivery from the named forge. ok is
// false when the signature or token did not verify; nothing is done then.
func (s *Service) Webhook(ctx context.Context, f Forge, forgeName string, secret []byte, header http.Header, body []byte) (ok bool, err error) {
	if !f.VerifyWebhook(secret, header, body) {
		return false, nil
	}
	evs, err := f.DecodeEvents(header, body)
	if err != nil {
		return true, err
	}
	for _, ev := range evs {
		if err := s.Dispatch(ctx, forgeName, ev); err != nil {
			return true, err
		}
	}
	return true, nil
}

// known returns the repository an event names, if it is registered and
// belongs to the forge the event came from. A delivery signed with one
// host's secret can never act on another host's repository.
func (s *Service) known(ctx context.Context, forgeName, name string) *store.Repo {
	repo, err := s.Store.GetRepo(ctx, name)
	if err != nil || forge.Name(repo.Forge) != forge.Name(forgeName) {
		return nil
	}
	return repo
}

// Dispatch acts on one decoded event from the named forge.
func (s *Service) Dispatch(ctx context.Context, forgeName string, ev forge.Event) error {
	switch ev.Kind {
	case forge.EventRepos:
		if forge.Name(forgeName) != forge.GitHub {
			return nil // only a GitHub App announces repositories
		}
		for _, name := range ev.Added {
			if err := s.addRepo(ctx, ev.Installation, name); err != nil {
				return err
			}
		}
		for _, name := range ev.Removed {
			if s.known(ctx, forgeName, name) == nil {
				continue
			}
			if err := s.Store.DeleteRepo(ctx, name); err != nil {
				return err
			}
		}
	case forge.EventPush:
		repo := s.known(ctx, forgeName, ev.Repo)
		if repo == nil {
			return nil // not installed here
		}
		if ev.Ref != "refs/heads/"+repo.DefaultBranch {
			return nil
		}
		seen := map[string]bool{}
		var files []string
		for _, f := range ev.Files {
			if !seen[f] {
				seen[f] = true
				files = append(files, f)
			}
		}
		// A policy change, a push too large to list, or a host that does not
		// list files, rescans everything.
		if seen[scan.PolicyPath] || len(files) == 0 || len(files) > 300 {
			files = nil
		}
		sort.Strings(files)
		_, err := s.enqueue(ctx, repo.FullName, store.KindScan, "push-"+ev.After, scanPayload{Files: files})
		return err
	case forge.EventPullRequest:
		repo := s.known(ctx, forgeName, ev.Repo)
		if repo == nil {
			return nil
		}
		switch ev.Action {
		case forge.PRCheck:
			ref := ev.HeadRef
			if ev.HeadRepo != "" && ev.HeadRepo != repo.FullName {
				if ev.ForkRef == "" {
					s.logf("%s pull request %d comes from a fork, which %s gives no ref for: not checked", repo.FullName, ev.Number, forgeName)
					return nil
				}
				ref = ev.ForkRef
			}
			_, err := s.enqueue(ctx, repo.FullName, store.KindPR, fmt.Sprintf("pr-%d-%s", ev.Number, ev.HeadSHA),
				prPayload{Number: ev.Number, Ref: ref, SHA: ev.HeadSHA, Base: ev.BaseRef})
			return err
		case forge.PRClosed:
			if !strings.HasPrefix(ev.HeadRef, "pledge/") {
				return nil
			}
			state := "closed"
			if ev.Merged {
				state = "merged"
			}
			items, err := s.Store.Findings(ctx, repo.FullName)
			if err != nil {
				return err
			}
			for _, it := range items {
				if it.PR == ev.Number {
					s.Store.UpdateItem(ctx, repo.FullName, it.Finding.Endpoint.ID, func(i *store.Item) { i.PRState = state })
				}
			}
		}
	}
	return nil
}

// policyFor returns the policy in force: the one saved in the web editor, or
// else the repository's own file, or else the default.
func (s *Service) policyFor(repo *store.Repo, dir string) (*policy.Policy, error) {
	if repo.PolicyYAML != "" {
		return policy.Parse([]byte(repo.PolicyYAML))
	}
	if dir == "" {
		return policy.Default(), nil
	}
	return scan.LoadPolicy(dir)
}

// SetPolicy validates and saves a policy, then re-judges the stored endpoints
// against it. Nothing is cloned.
func (s *Service) SetPolicy(ctx context.Context, repoName, yaml, author string) (int, error) {
	pol, err := policy.Parse([]byte(yaml))
	if err != nil {
		return 0, err
	}
	v, err := s.Store.SavePolicy(ctx, repoName, yaml, author, s.now())
	if err != nil {
		return 0, err
	}
	return v, s.reevaluate(ctx, repoName, pol)
}

func (s *Service) reevaluate(ctx context.Context, repoName string, pol *policy.Policy) error {
	items, err := s.Store.Findings(ctx, repoName)
	if err != nil {
		return err
	}
	var eps []finding.Endpoint
	held := map[string]finding.Finding{}
	for _, it := range items {
		ep := it.Finding.Endpoint
		if ep.Layer == "policy" {
			continue
		}
		eps = append(eps, ep)
		// A blocker or failed reproduction was measured, not judged from the
		// file: a policy change does not erase it.
		if it.Finding.Status == finding.StatusBlocked || it.Finding.Status == finding.StatusUnverified {
			held[ep.ID] = it.Finding
		}
	}
	fs := scan.Evaluate(eps, pol, s.now())
	for i, f := range fs {
		if h, ok := held[f.Endpoint.ID]; ok && f.Status != finding.StatusReady {
			fs[i] = h
		}
	}
	return s.Store.SaveFindings(ctx, repoName, fs, nil, s.now())
}

// transient reports whether an error is worth retrying later.
func transient(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"rate limit", "toomanyrequests", "429", "timeout", "temporar", "connection reset", "connection refused", "eof", "502", "503"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// RunOne claims and runs one job. It returns false when the queue is empty.
func (s *Service) RunOne(ctx context.Context, worker string) (bool, error) {
	per := s.PerRepo
	if per == 0 {
		per = 2
	}
	job, err := s.Store.Claim(ctx, worker, per, s.now())
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s.logf("job %d %s %s %s: started", job.ID, job.Kind, job.Repo, job.Key)
	final, note, err := s.run(ctx, job)
	switch {
	case err == nil:
		s.logf("job %d: %s %s", job.ID, final, note)
		return true, s.Store.Transition(ctx, job.ID, final, note, s.now())
	case transient(err) && job.Attempts < MaxJobAttempts:
		delay := time.Duration(job.Attempts*job.Attempts) * 5 * time.Minute
		s.logf("job %d: retry in %s: %v", job.ID, delay, err)
		return true, s.Store.Retry(ctx, job.ID, err.Error(), s.now().Add(delay))
	default:
		s.logf("job %d: failed: %v", job.ID, err)
		return true, s.Store.Transition(ctx, job.ID, store.Failed, err.Error(), s.now())
	}
}

// Work runs jobs until the context ends, polling when the queue is empty.
func (s *Service) Work(ctx context.Context, worker string, idle time.Duration) {
	for ctx.Err() == nil {
		ran, err := s.RunOne(ctx, worker)
		if err != nil {
			s.logf("worker %s: %v", worker, err)
		}
		if !ran || err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(idle):
			}
		}
	}
}

func (s *Service) run(ctx context.Context, job *store.Job) (state, note string, err error) {
	repo, err := s.Store.GetRepo(ctx, job.Repo)
	if err != nil {
		return "", "", fmt.Errorf("repository %s is not installed", job.Repo)
	}
	host, err := s.forgeFor(repo)
	if err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp("", "pledge-job-")
	if err != nil {
		return "", "", err
	}
	defer os.RemoveAll(dir)
	switch job.Kind {
	case store.KindScan:
		return s.runScan(ctx, job, repo, host, dir)
	case store.KindFix:
		return s.runFix(ctx, job, repo, host, dir)
	case store.KindPR:
		return s.runPR(ctx, job, repo, host, dir)
	}
	return "", "", fmt.Errorf("unknown job kind %q", job.Kind)
}

func month(t time.Time) string { return t.UTC().Format("2006-01") }

func (s *Service) runScan(ctx context.Context, job *store.Job, repo *store.Repo, host Forge, dir string) (string, string, error) {
	var p scanPayload
	json.Unmarshal(job.Payload, &p)
	sha, err := host.Checkout(ctx, repo.InstallationID, repo.FullName, repo.DefaultBranch, dir)
	if err != nil {
		return "", "", err
	}
	pol, err := s.policyFor(repo, dir)
	if err != nil {
		// A broken policy file must be visible, not silently replaced.
		return "", "", fmt.Errorf("policy: %w", err)
	}
	res := scan.Run(dir, pol, scan.Options{Only: p.Files}, s.now())
	// Measured blockers survive a rescan until the file changes.
	old, _ := s.Store.Findings(ctx, repo.FullName)
	prev := map[string]store.Item{}
	for _, it := range old {
		prev[it.Finding.Endpoint.ID] = it
	}
	for i, f := range res.Findings {
		if o, ok := prev[f.Endpoint.ID]; ok && f.Status == finding.StatusFixable && o.Finding.Code == f.Code &&
			(o.Finding.Status == finding.StatusBlocked || o.Finding.Status == finding.StatusUnverified) &&
			o.Finding.Endpoint.GroupsRaw == f.Endpoint.GroupsRaw && o.Finding.Endpoint.Line == f.Endpoint.Line {
			res.Findings[i].Status, res.Findings[i].Blocker = o.Finding.Status, o.Finding.Blocker
		}
	}
	if err := s.Store.SaveFindings(ctx, repo.FullName, res.Findings, p.Files, s.now()); err != nil {
		return "", "", err
	}
	repo.Head, repo.ScannedAt = sha, s.now()
	if err := s.Store.UpsertRepo(ctx, repo); err != nil {
		return "", "", err
	}
	s.Store.AddUsage(ctx, repo.FullName, month(s.now()), store.Usage{Scans: 1})
	queued := 0
	if repo.AutoFix && billing.Allows(repo.Plan, billing.Fix) {
		// The policy caps how many Pledge pull requests may be open at once.
		open := 0
		for _, o := range prev {
			if o.PRState == "open" {
				open++
			}
		}
		limit := pol.PullRequests.MaxOpenPerRepo
		// max_per_day counts pull requests opened or updated in the last 24
		// hours plus those queued now. The store keeps one timestamp per
		// finding, so an update counts like an opening: the limit errs low.
		perDay, recent := pol.PullRequests.MaxPerDay, 0
		for _, o := range prev {
			if o.PR != 0 && s.now().Sub(o.Updated) < 24*time.Hour {
				recent++
			}
		}
		for _, f := range res.Findings {
			if limit > 0 && open+queued >= limit {
				break
			}
			if perDay > 0 && recent+queued >= perDay {
				break
			}
			if f.Status != finding.StatusFixable || f.Endpoint.Layer == "policy" {
				continue
			}
			if o, ok := prev[f.Endpoint.ID]; ok && o.PRState == "open" {
				continue
			}
			if _, err := s.RequestFix(ctx, repo.FullName, f.Endpoint.ID); err == nil {
				queued++
			}
		}
	}
	c := scan.Count(res.Findings)
	return store.Published, fmt.Sprintf("%s: %d endpoints, %d pending, %d fix jobs queued", short(sha), len(res.Findings), c.Pending, queued), nil
}

func short(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func (s *Service) runFix(ctx context.Context, job *store.Job, repo *store.Repo, host Forge, dir string) (string, string, error) {
	var p fixPayload
	json.Unmarshal(job.Payload, &p)
	if !billing.Allows(repo.Plan, billing.Fix) {
		return store.Blocked, billing.Refusal(repo.Plan, billing.Fix), nil
	}
	sha, err := host.Checkout(ctx, repo.InstallationID, repo.FullName, repo.DefaultBranch, dir)
	if err != nil {
		return "", "", err
	}
	pol, err := s.policyFor(repo, dir)
	if err != nil {
		return "", "", fmt.Errorf("policy: %w", err)
	}
	eps, _ := scan.Detect(dir, scan.Options{})
	var ep *finding.Endpoint
	for i := range eps {
		if eps[i].ID == p.EndpointID {
			ep = &eps[i]
		}
	}
	if ep == nil {
		return "", "", fmt.Errorf("endpoint %s no longer exists at %s", p.EndpointID, short(sha))
	}
	eng := &fix.Engine{D: s.Docker, Model: s.Model, NoExternalClients: s.NoExternalClients, SmokeCmd: pol.Service.TestCommand,
		Now: s.Now, Log: func(f string, a ...any) { s.logf("job %d: "+f, append([]any{job.ID}, a...)...) }}
	last := store.Fixing
	eng.Stage = func(stage string) {
		if stage != last {
			last = stage
			s.Store.Transition(ctx, job.ID, stage, "", s.now())
		}
	}
	// Token counts are the client's totals before and after. With several
	// workers sharing one client, concurrent jobs can be attributed to each
	// other; the monthly sum across repositories stays exact.
	in0, out0 := model.Totals(s.Model)
	out, err := eng.Fix(ctx, dir, *ep, pol)
	in1, out1 := model.Totals(s.Model)
	if err != nil {
		s.Store.AddUsage(ctx, repo.FullName, month(s.now()), store.Usage{ModelIn: in1 - in0, ModelOut: out1 - out0})
		return "", "", err
	}
	s.Store.AddUsage(ctx, repo.FullName, month(s.now()),
		store.Usage{SandboxSeconds: out.SandboxSeconds, Fixes: 1, ModelIn: in1 - in0, ModelOut: out1 - out0})

	commitAfter := ""
	branch := render.Branch(*ep)
	if out.Status == fix.Fixed || out.Status == fix.Proposed {
		title := render.PullRequest(out, &record.Record{}, "").Title
		commitAfter, err = host.PushPatch(ctx, repo.InstallationID, repo.FullName, dir, branch, title, out.Diff)
		if err != nil {
			return "", "", err
		}
	}
	rec := record.FromOutcome(out, repo.FullName, sha, commitAfter, s.now())
	if s.Signer != nil {
		if err := rec.Sign(s.Signer); err != nil {
			return "", "", err
		}
	}
	doc, _ := json.MarshalIndent(rec, "", "  ")
	if err := s.Store.PutRecord(ctx, repo.FullName, rec.ID, doc, s.now()); err != nil {
		return "", "", err
	}
	recordURL := ""
	if s.BaseURL != "" {
		recordURL = strings.TrimRight(s.BaseURL, "/") + "/records/" + rec.ID
	}
	set := func(fn func(*store.Item)) {
		err := s.Store.UpdateItem(ctx, repo.FullName, ep.ID, func(it *store.Item) {
			it.Finding = out.Finding
			it.RecordID = rec.ID
			fn(it)
		})
		if errors.Is(err, store.ErrNotFound) {
			s.Store.SaveFindings(ctx, repo.FullName, []finding.Finding{out.Finding}, []string{ep.File + "\x00none"}, s.now())
			s.Store.UpdateItem(ctx, repo.FullName, ep.ID, func(it *store.Item) { it.RecordID = rec.ID; fn(it) })
		}
	}
	switch out.Status {
	case fix.Fixed, fix.Proposed:
		body := render.PullRequest(out, rec, recordURL)
		pr, err := host.EnsurePR(ctx, repo.InstallationID, repo.FullName, branch, repo.DefaultBranch, body.Title, body.Body, out.Status == fix.Proposed)
		if err != nil {
			return "", "", err
		}
		if err := host.Decorate(ctx, repo.InstallationID, repo.FullName, pr.Number, pol.PullRequests.Labels, pol.PullRequests.Reviewers); err != nil {
			// A reviewer who cannot be requested must not lose the pull request.
			s.logf("job %d: labels or reviewers not applied: %v", job.ID, err)
		}
		set(func(it *store.Item) { it.PR, it.PRURL, it.PRState = pr.Number, pr.HTMLURL, "open" })
		return store.Published, "pull request " + strconv.Itoa(pr.Number) + ", record " + rec.ID, nil
	case fix.Ready:
		set(func(it *store.Item) { it.Finding.Status = finding.StatusReady })
		return store.Published, "already meets the policy, record " + rec.ID, nil
	default:
		text := render.Issue(out)
		is, err := host.EnsureIssue(ctx, repo.InstallationID, repo.FullName, text.Title, text.Body)
		if err != nil {
			return "", "", err
		}
		set(func(it *store.Item) {
			it.Issue = is.Number
			it.Finding.Status = finding.StatusBlocked
			if out.Status == fix.Unverified {
				it.Finding.Status = finding.StatusUnverified
			}
			if it.Finding.Blocker == "" {
				it.Finding.Blocker = out.Blocker
			}
		})
		if is.Number == 0 {
			// The host has no issues: the reason stays on the finding.
			return store.Blocked, firstLine(out.Blocker) + " (recorded here; " + forge.Name(repo.Forge) + " has no issue tracker to post it to, record " + rec.ID + ")", nil
		}
		return store.Blocked, firstLine(out.Blocker) + " (issue " + strconv.Itoa(is.Number) + ")", nil
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// runPR scans a pull request's head and its base, and fails the check when the
// change adds findings. The base branch's policy is used, so a pull request
// cannot pass by loosening the policy it is judged against.
func (s *Service) runPR(ctx context.Context, job *store.Job, repo *store.Repo, host Forge, dir string) (string, string, error) {
	var p prPayload
	json.Unmarshal(job.Payload, &p)
	headDir, baseDir := dir+"/head", dir+"/base"
	sha, err := host.Checkout(ctx, repo.InstallationID, repo.FullName, p.Ref, headDir)
	if err != nil {
		return "", "", err
	}
	if _, err := host.Checkout(ctx, repo.InstallationID, repo.FullName, p.Base, baseDir); err != nil {
		return "", "", err
	}
	pol, err := s.policyFor(repo, baseDir)
	if err != nil {
		pol = policy.Default()
	}
	now := s.now()
	base := scan.Run(baseDir, pol, scan.Options{}, now)
	head := scan.Run(headDir, pol, scan.Options{}, now)
	isOpen := func(f finding.Finding) bool {
		return f.Status != finding.StatusReady && f.Status != finding.StatusRecorded
	}
	had := map[string]bool{}
	for _, f := range base.Findings {
		if isOpen(f) {
			had[f.Endpoint.ID+"\x00"+string(f.Code)] = true
		}
	}
	added := 0
	for _, f := range head.Findings {
		if isOpen(f) && !had[f.Endpoint.ID+"\x00"+string(f.Code)] {
			added++
		}
	}
	check := render.Check(head.Findings, added)
	// The event's commit is what the host shows on the pull request. A host
	// that sends an abbreviated hash gets the full one that was checked out.
	if p.SHA != "" && !strings.HasPrefix(sha, p.SHA) {
		sha = p.SHA
	}
	report := forge.Check{SHA: sha, Name: "Pledge", Conclusion: check.Conclusion, Title: check.Title, Summary: check.Summary, PR: p.Number}
	if !strings.HasPrefix(p.Ref, "refs/") {
		report.Ref = p.Ref // the source branch; a fork's head is a ref, not a branch
	}
	if s.BaseURL != "" {
		report.URL = strings.TrimRight(s.BaseURL, "/") + RepoPath(repo.FullName)
	}
	if err := host.ReportCheck(ctx, repo.InstallationID, repo.FullName, report); err != nil {
		return "", "", err
	}
	return store.Published, check.Conclusion + ": " + check.Title, nil
}

// RepoPath is the web path of a repository's page. The page's route has two
// segments, owner and name, so a GitLab project in a subgroup has the slashes
// of its group path escaped.
func RepoPath(fullName string) string {
	i := strings.LastIndexByte(fullName, '/')
	if i < 0 {
		return "/repos/" + url.PathEscape(fullName)
	}
	return "/repos/" + url.PathEscape(fullName[:i]) + "/" + url.PathEscape(fullName[i+1:])
}
