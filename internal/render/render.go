// Package render writes the text Pledge publishes: pull request bodies,
// blocker issues and check summaries. Every value comes from the harness, the
// recipe or the repository, and all of it is escaped; no model text is used.
package render

import (
	"fmt"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/record"
)

// PR is a pull request to open.
type PR struct {
	Title, Branch, Body string
}

// Text is an issue or comment.
type Text struct {
	Title, Body string
}

// CheckRun is a check result for a commit.
type CheckRun struct {
	Title, Summary, Conclusion string
}

// esc makes repository-derived text safe in Markdown: one line, no table
// breaks, no mentions, no HTML, no code-span escapes.
func esc(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	r := strings.NewReplacer("|", `\|`, "<", "&lt;", ">", "&gt;", "@", "@​", "`", "'", "[", `\[`, "]", `\]`)
	s = r.Replace(s)
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}

func layerWord(ep finding.Endpoint) (slug, phrase string) {
	switch ep.Layer {
	case "ssh":
		return "ssh", "hybrid key exchange for SSH"
	case "auth":
		return "auth", "post-quantum authentication"
	}
	return "kx", "hybrid key exchange"
}

// Branch names the branch for an endpoint's fix.
func Branch(ep finding.Endpoint) string {
	slug, _ := layerWord(ep)
	return "pledge/" + slug + "-" + ep.ID
}

func where(ep finding.Endpoint) string {
	if ep.Line > 0 {
		return fmt.Sprintf("%s:%d", ep.File, ep.Line)
	}
	return ep.File
}

func testTable(b *strings.Builder, rec *record.Record, out *fix.Outcome) {
	b.WriteString("| Test | What it checks | Before | After | Result |\n|---|---|---|---|---|\n")
	for _, t := range rec.Tests {
		res := "pass"
		switch {
		case t.Skipped:
			res = "skipped"
		case !t.Pass:
			res = "**fail**"
		}
		before, after := t.Before, t.After
		if before == "" {
			before = "–"
		}
		if after == "" {
			after = "–"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", esc(t.ID), esc(t.Name), esc(before), esc(after), res)
	}
	if out.After != nil {
		for _, t := range out.After.Tests {
			if t.Skipped && t.Detail != "" {
				fmt.Fprintf(b, "\n%s was skipped: %s.", esc(t.ID), esc(strings.TrimSuffix(t.Detail, ".")))
			}
		}
	}
	b.WriteString("\n")
}

func list(b *strings.Builder, items []string) {
	for _, it := range items {
		fmt.Fprintf(b, "- %s\n", esc(it))
	}
}

// PullRequest renders the pull request for a fixed or proposed outcome.
func PullRequest(out *fix.Outcome, rec *record.Record, recordURL string) PR {
	ep := out.Finding.Endpoint
	_, phrase := layerWord(ep)
	var b strings.Builder
	title := fmt.Sprintf("Pledge: %s for %s (%s)", phrase, ep.Stack, where(ep))
	if out.Status == fix.Proposed {
		title = fmt.Sprintf("Pledge: proposed %s for %s (%s)", phrase, ep.Stack, where(ep))
	}

	b.WriteString("## What this changes\n\n")
	if out.Summary != "" {
		b.WriteString(esc(out.Summary) + "\n\n")
	}
	list(&b, out.Steps)
	fmt.Fprintf(&b, "\nFinding `%s` at `%s`: %s\n\n", out.Finding.Code, esc(where(ep)), esc(out.Finding.Message))
	fmt.Fprintf(&b, "Policy: profile **%s**, baseline `%s`. Recipe: `%s`.\n\n", out.Policy.Profile, esc(out.Baseline), strings.ReplaceAll(out.Recipe, "`", ""))

	b.WriteString("## Proof\n\n")
	switch {
	case out.Status == fix.Proposed:
		b.WriteString("This service is managed, so the change could not be run in a container. The tests below ran against the nominated staging endpoint. Treat this as a proposal until they pass after you apply it.\n\n")
	case ep.Direction == finding.Outbound && harness.IsClientReport(out.After):
		b.WriteString("This endpoint is a TLS client. Pledge generated a client with the same TLS settings, ran it in an isolated container with no network, and recorded the ClientHello it sent to Pledge's own test servers before and after the change. The servers this client really talks to were not contacted.\n\n")
	default:
		b.WriteString("Pledge built this service in an isolated container, with a throwaway certificate and no network, and ran real handshakes against it before and after the change.\n\n")
	}
	testTable(&b, rec, out)
	if v := strings.TrimSpace(rec.Endpoint.Version + " " + rec.Endpoint.TLSLibrary); v != "" {
		fmt.Fprintf(&b, "\nTested build: %s %s", esc(ep.Stack), esc(v))
		if rec.ImageDigest != "" {
			fmt.Fprintf(&b, ", image `%s`", esc(rec.ImageDigest))
		}
		b.WriteString(".\n")
	}

	client := ep.Direction == finding.Outbound && harness.IsClientReport(out.After)
	if client {
		b.WriteString("\n## Servers that go out of reach\n\n")
	} else {
		b.WriteString("\n## Clients that stop connecting\n\n")
	}
	if len(out.Affected) == 0 && client {
		b.WriteString("None of the test servers that this client reached before the change.\n")
	} else if len(out.Affected) == 0 {
		b.WriteString("None that connected before the change.\n")
	} else {
		list(&b, out.Affected)
	}
	if len(out.Notes) > 0 {
		b.WriteString("\n## Notes for the reviewer\n\n")
		list(&b, out.Notes)
	}
	b.WriteString("\n## Rollback\n\nRevert this pull request. It changes only these files, and no keys or certificates:\n\n")
	list(&b, out.ChangedFiles)

	fmt.Fprintf(&b, "\n## Pledge record\n\n`%s`", rec.ID)
	if rec.Signature != nil {
		fmt.Fprintf(&b, ", signed with %s key `%s`", rec.Signature.Alg, esc(rec.Signature.KeyID))
	}
	b.WriteString(".")
	if recordURL != "" {
		fmt.Fprintf(&b, " [View the record](%s).", recordURL)
	}
	fmt.Fprintf(&b, " Transcripts SHA-256: `%s`.\n", rec.TranscriptsSHA256)
	return PR{Title: title, Branch: Branch(ep), Body: b.String()}
}

// Issue renders the issue for a blocked or unverified outcome.
func Issue(out *fix.Outcome) Text {
	ep := out.Finding.Endpoint
	_, phrase := layerWord(ep)
	word := "blocked"
	if out.Status == fix.Unverified {
		word = "could not verify"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Pledge found `%s` at `%s` and did not open a pull request.\n\n", out.Finding.Code, esc(where(ep)))
	fmt.Fprintf(&b, "%s\n\n## Why\n\n", esc(out.Finding.Message))
	why := out.Blocker
	if why == "" {
		why = out.Finding.Blocker
	}
	if why == "" {
		why = "No change passed every required test."
	}
	b.WriteString(esc(why) + "\n")
	if len(out.Tried) > 0 {
		b.WriteString("\n## What was tried\n\n")
		list(&b, out.Tried)
	}
	if n := len(out.Attempts); n > 0 {
		last := out.Attempts[n-1]
		if len(last.Failed) > 0 {
			fmt.Fprintf(&b, "\nTests still failing after %d attempts: %s.\n", n, esc(strings.Join(last.Failed, ", ")))
		}
	}
	if out.Finding.Fix != "" {
		fmt.Fprintf(&b, "\n## What would unblock it\n\n%s\n", esc(out.Finding.Fix))
	}
	return Text{Title: fmt.Sprintf("Pledge: %s, %s for %s (%s)", word, phrase, ep.Stack, where(ep)), Body: b.String()}
}

// Check renders the check for a pull request: it fails when the change adds
// findings that need a fix.
func Check(fs []finding.Finding, added int) CheckRun {
	var open []finding.Finding
	for _, f := range fs {
		if f.Status != finding.StatusReady && f.Status != finding.StatusRecorded {
			open = append(open, f)
		}
	}
	c := CheckRun{Conclusion: "success", Title: fmt.Sprintf("%d endpoints, %d open findings, %d new", len(fs), len(open), added)}
	if added > 0 {
		c.Conclusion = "failure"
	}
	var b strings.Builder
	if len(open) == 0 {
		b.WriteString("Every endpoint meets the policy.\n")
	} else {
		b.WriteString("| Finding | Where | Status | Detail |\n|---|---|---|---|\n")
		for _, f := range open {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", f.Code, esc(where(f.Endpoint)), f.Status, esc(f.Message))
		}
	}
	c.Summary = b.String()
	return c
}
