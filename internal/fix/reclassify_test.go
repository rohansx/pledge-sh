package fix

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/stack"
)

func classicalBaseline() *harness.Report {
	return &harness.Report{Tests: []harness.Test{{ID: "T1", Expected: "X25519MLKEM768", Observed: "X25519"}, {ID: "T2"}}}
}

// A server with no group list of its own, governed by a flag that switches
// the hybrid off: the baseline negotiates a classical group, but nothing is
// pinned. The confirmed finding must name the flag.
func TestReclassifyNamesTheFlagThatSwitchesTheHybridOff(t *testing.T) {
	ep := finding.Endpoint{Stack: "go", TLSLibrary: "Go", File: "main.go", TLS13: true,
		Attrs: map[string]string{finding.AttrPQDisabledBy: "GODEBUG tlsmlkem=0 (go.mod:5)"}}
	static := finding.Finding{Code: finding.Ready, Status: finding.StatusReady, Endpoint: ep}
	f := reclassify(static, classicalBaseline(), stack.LiveFacts{LibraryVersion: "1.27"}, ep, policy.KX{})
	if f.Code != finding.PQDisabled || f.Status != finding.StatusFixable {
		t.Fatalf("code %s status %s, want %s fixable", f.Code, f.Status, finding.PQDisabled)
	}
	if !strings.Contains(f.Message, "GODEBUG tlsmlkem=0 (go.mod:5)") || !strings.Contains(f.Message, "X25519") || strings.Contains(f.Message, "pinned") {
		t.Errorf("message %q", f.Message)
	}
}

// Without such a flag the label is unchanged.
func TestReclassifyWithoutFlagStaysPinnedClassical(t *testing.T) {
	ep := finding.Endpoint{Stack: "go", TLSLibrary: "Go", File: "main.go", TLS13: true}
	static := finding.Finding{Code: finding.Ready, Status: finding.StatusReady, Endpoint: ep}
	if f := reclassify(static, classicalBaseline(), stack.LiveFacts{LibraryVersion: "1.27"}, ep, policy.KX{}); f.Code != finding.PinnedClassical {
		t.Errorf("code %s", f.Code)
	}
}

// A list the endpoint pins itself stays the finding, flag or no flag.
func TestReclassifyKeepsAStaticPin(t *testing.T) {
	ep := finding.Endpoint{Stack: "go", TLSLibrary: "Go", File: "main.go", TLS13: true, GroupsSet: true, Groups: []string{"X25519"},
		Attrs: map[string]string{finding.AttrPQDisabledBy: "GODEBUG tlsmlkem=0 (go.mod:5)"}}
	static := finding.Finding{Code: finding.PinnedClassical, Status: finding.StatusFixable, Endpoint: ep}
	if f := reclassify(static, classicalBaseline(), stack.LiveFacts{LibraryVersion: "1.27"}, ep, policy.KX{}); f.Code != finding.PinnedClassical {
		t.Errorf("code %s", f.Code)
	}
}
