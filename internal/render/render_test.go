package render

import (
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/record"
)

func outcome() *fix.Outcome {
	kx, _ := policy.ProfileKX(policy.Aligned)
	ep := finding.Endpoint{ID: "ep1", Stack: "nginx", StackVersion: "1.29.8", TLSLibrary: "OpenSSL", LibraryVersion: "3.5.5", File: "deploy/nginx.conf", Line: 41}
	return &fix.Outcome{
		Status:   fix.Fixed,
		Finding:  finding.Finding{Code: finding.PinnedClassical, Endpoint: ep, Message: "The group list has no hybrid."},
		Policy:   kx,
		Baseline: "nsa-2026-12", Recipe: "nginx-kx@1.0.0",
		Summary:  "Set ssl_ecdh_curve to X25519MLKEM768/secp384r1.",
		Steps:    []string{"deploy/nginx.conf:41: replaced the group list"},
		Notes:    []string{"Reload nginx after merging."},
		Affected: []string{"Clients that offer only X25519 or P-256"},
		Before:   &harness.Report{Tests: []harness.Test{{ID: "T1", Name: "Hybrid client", Observed: "X25519"}}},
		After: &harness.Report{Pass: true, Tests: []harness.Test{
			{ID: "T1", Name: "Hybrid client", Expected: "X25519MLKEM768", Before: "X25519", Observed: "X25519MLKEM768", Pass: true},
			{ID: "T5", Name: "TLS 1.2 | client", Observed: "refused", Before: "TLS1.2", Pass: true},
			{ID: "X2", Name: "OpenSSL 3.0", Skipped: true, Detail: "image missing"},
		}},
		ChangedFiles: []string{"deploy/nginx.conf"},
	}
}

func TestPullRequest(t *testing.T) {
	out := outcome()
	rec := record.FromOutcome(out, "acme/payments", "aaa", "bbb", time.Unix(1e9, 0))
	pr := PullRequest(out, rec, "https://pledge.example/records/"+rec.ID)
	if pr.Title != "Pledge: hybrid key exchange for nginx (deploy/nginx.conf:41)" {
		t.Fatalf("title %q", pr.Title)
	}
	if pr.Branch != "pledge/kx-ep1" {
		t.Fatalf("branch %q", pr.Branch)
	}
	for _, want := range []string{
		"| T1 | Hybrid client | X25519 | X25519MLKEM768 | pass |",
		`TLS 1.2 \| client`, "skipped", "Clients that offer only X25519 or P-256",
		"Revert this pull request", rec.ID, "https://pledge.example/records/" + rec.ID,
		"nginx-kx@1.0.0", "Reload nginx after merging.", "aligned",
	} {
		if !strings.Contains(pr.Body, want) {
			t.Errorf("body lacks %q\n%s", want, pr.Body)
		}
	}
	// No model text reaches the body: only harness and recipe fields.
	if strings.Contains(pr.Body, "<script") {
		t.Fatal("unsafe")
	}
}

func TestPullRequestEscapesRepositoryText(t *testing.T) {
	out := outcome()
	out.Finding.Endpoint.File = "a|b`c.conf"
	out.After.Tests[0].Observed = "x\n@everyone <img src=x>"
	pr := PullRequest(out, record.FromOutcome(out, "r", "a", "b", time.Unix(1e9, 0)), "")
	if strings.Contains(pr.Body, "@everyone") || strings.Contains(pr.Body, "<img") {
		t.Fatalf("unescaped:\n%s", pr.Body)
	}
}

func TestBlockerIssue(t *testing.T) {
	out := outcome()
	out.Status = fix.Blocked
	out.Blocker = "The base image ships OpenSSL 1.1.1, which cannot negotiate a hybrid."
	out.Tried = []string{"ubuntu:26.04 base image: build failed"}
	is := Issue(out)
	if !strings.HasPrefix(is.Title, "Pledge: blocked") || !strings.Contains(is.Body, "OpenSSL 1.1.1") ||
		!strings.Contains(is.Body, "build failed") || !strings.Contains(is.Body, "deploy/nginx.conf") {
		t.Fatalf("%s\n%s", is.Title, is.Body)
	}
}

func TestCheckSummary(t *testing.T) {
	c := Check([]finding.Finding{
		{Code: finding.Ready, Status: finding.StatusReady},
		{Code: finding.PinnedClassical, Status: finding.StatusFixable, Endpoint: finding.Endpoint{File: "a.conf", Line: 3}, Message: "m"},
	}, 1)
	if c.Conclusion != "failure" || !strings.Contains(c.Summary, "a.conf:3") || !strings.Contains(c.Title, "1 new") {
		t.Fatalf("%+v", c)
	}
	if c := Check([]finding.Finding{{Status: finding.StatusReady}}, 0); c.Conclusion != "success" {
		t.Fatalf("%+v", c)
	}
}
