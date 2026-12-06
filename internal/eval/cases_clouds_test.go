package eval

import (
	"context"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/sandbox"
)

// Every Google Cloud and Azure case ends as the case says, and none of them
// may end as fixed: nothing was measured against either cloud.
func TestCloudCases(t *testing.T) {
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
	eng := &fix.Engine{D: &sandbox.Docker{}, NoExternalClients: true}
	n := 0
	for _, c := range Cases() {
		if !strings.HasPrefix(c.ID, "gcp-") && !strings.HasPrefix(c.ID, "azure-") {
			continue
		}
		n++
		if c.Want == fix.Fixed || c.Want == fix.Ready {
			t.Errorf("%s expects %s, which nothing here can prove", c.ID, c.Want)
		}
		r := RunCase(context.Background(), eng, c)
		if r.Verdict == Skipped {
			t.Logf("%s skipped: %s", c.ID, r.Detail)
			continue
		}
		if r.Verdict != Correct {
			t.Errorf("%s: %s (got %s, finding %s): %s", c.ID, r.Verdict, r.Got, r.Code, r.Detail)
		}
	}
	if n != 13 {
		t.Errorf("%d cloud cases, expected 13", n)
	}
}
