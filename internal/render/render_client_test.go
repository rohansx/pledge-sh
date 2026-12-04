package render

import (
	"strings"
	"testing"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/record"
)

// An outbound endpoint proved by the client suite: the pull request must say
// a generated client was tested against Pledge's own servers, not that a
// service was built, and must list servers, not clients, that are lost.
func TestPullRequestForOutboundClient(t *testing.T) {
	out := outcome()
	out.Finding.Code = finding.ClientPinned
	out.Finding.Endpoint.Stack, out.Finding.Endpoint.Direction = "node", finding.Outbound
	out.Affected = []string{"This client can no longer reach servers that speak only TLS 1.2 and present a P-256 ECDSA certificate."}
	out.Before = &harness.Report{HarnessVersion: "client-1.0.0", Tests: []harness.Test{{ID: "C1", Name: "Client offers the hybrid", Observed: "P-256"}}}
	out.After = &harness.Report{HarnessVersion: "client-1.0.0", Pass: true, Tests: []harness.Test{
		{ID: "C1", Name: "Client offers the hybrid", Before: "P-256", Observed: "X25519MLKEM768", Pass: true}}}
	rec := record.FromOutcome(out, "acme/payments", "aaa", "bbb", time.Unix(1e9, 0))
	if rec.HarnessVersion != "client-1.0.0" || len(rec.Tests) != 1 || rec.Tests[0].Before != "P-256" || rec.Tests[0].After != "X25519MLKEM768" {
		t.Fatalf("record %+v", rec)
	}
	body := PullRequest(out, rec, "").Body
	for _, w := range []string{"This endpoint is a TLS client.", "really talks to were not contacted", "## Servers that go out of reach",
		"| C1 | Client offers the hybrid | P-256 | X25519MLKEM768 | pass |", "P-256 ECDSA certificate"} {
		if !strings.Contains(body, w) {
			t.Errorf("body lacks %q\n%s", w, body)
		}
	}
	for _, w := range []string{"built this service", "Clients that stop connecting"} {
		if strings.Contains(body, w) {
			t.Errorf("body must not say %q for a client", w)
		}
	}
	// An inbound endpoint keeps the server wording.
	if body := PullRequest(outcome(), record.FromOutcome(outcome(), "a/b", "a", "b", time.Unix(1e9, 0)), "").Body; !strings.Contains(body, "built this service") || !strings.Contains(body, "## Clients that stop connecting") {
		t.Errorf("server wording lost\n%s", body)
	}
}
