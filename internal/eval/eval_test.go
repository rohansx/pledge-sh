package eval

import (
	"context"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/sandbox"
	_ "github.com/pledge-dev/pledge/internal/stacks/all"
)

func TestCasesAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Cases() {
		if seen[c.ID] {
			t.Errorf("duplicate case %s", c.ID)
		}
		seen[c.ID] = true
		if (c.Pin == nil) == (len(c.Files) == 0) {
			t.Errorf("%s: set exactly one of Pin and Files", c.ID)
		}
		if c.Stack == "" || c.File == "" || c.Want == "" || c.Why == "" {
			t.Errorf("%s: incomplete", c.ID)
		}
		if c.Pin != nil && len(c.Pin.Commit) != 40 {
			t.Errorf("%s: real repositories are pinned by full commit", c.ID)
		}
	}
	if len(seen) < 10 {
		t.Fatalf("only %d cases", len(seen))
	}
}

func TestScoring(t *testing.T) {
	if testing.Short() || !sandbox.Available() {
		t.Skip("needs docker")
	}
	eng := &fix.Engine{D: &sandbox.Docker{}, NoExternalClients: true}
	byID := map[string]Case{}
	for _, c := range Cases() {
		byID[c.ID] = c
	}
	ok := RunCase(context.Background(), eng, byID["nginx-fallback-trap"])
	if ok.Verdict != Correct || ok.Got != fix.Fixed {
		t.Fatalf("%+v", ok)
	}
	// The same service scored against the wrong expectation: a fix where a
	// blocker was expected is the dangerous kind of wrong.
	c := byID["nginx-fallback-trap"]
	c.Want = fix.Blocked
	if r := RunCase(context.Background(), eng, c); r.Verdict != Unsafe {
		t.Fatalf("%+v", r)
	}
	c = byID["nginx-already-ready"]
	c.Want = fix.Fixed
	if r := RunCase(context.Background(), eng, c); r.Verdict != Wrong {
		t.Fatalf("%+v", r)
	}
	c = byID["nginx-already-ready"]
	c.File = "missing.conf"
	if r := RunCase(context.Background(), eng, c); r.Verdict != Wrong || !strings.Contains(r.Detail, "no nginx endpoint") {
		t.Fatalf("%+v", r)
	}
	sum := Run(context.Background(), eng, "nginx-already", nil)
	if sum.Total != 1 || sum.Correct != 1 || sum.PassRate != 1 || !strings.Contains(Markdown(sum), "1 of 1 correct") {
		t.Fatalf("%+v", sum)
	}
}
