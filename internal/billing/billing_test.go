package billing

import (
	"context"
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/store"
)

func TestPlans(t *testing.T) {
	if PlanFor(false, Team) != OpenSource || PlanFor(true, Team) != Team || PlanFor(true, "") != None || PlanFor(true, "gold") != None {
		t.Fatal("plan choice")
	}
	for plan, want := range map[string][2]bool{OpenSource: {true, true}, Team: {true, false}, Enterprise: {true, true}, None: {false, false}, "": {false, false}, "bogus": {false, false}} {
		if Allows(plan, Fix) != want[0] || Allows(plan, Evidence) != want[1] {
			t.Errorf("%q: fix=%v evidence=%v", plan, Allows(plan, Fix), Allows(plan, Evidence))
		}
		if !Allows(plan, Scan) {
			t.Errorf("%q: every plan can scan", plan)
		}
	}
	if !strings.Contains(Refusal("", Fix), `"none"`) {
		t.Fatal(Refusal("", Fix))
	}
}

func TestStatement(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	st.UpsertRepo(ctx, &store.Repo{FullName: "a/private", Plan: Team})
	st.UpsertRepo(ctx, &store.Repo{FullName: "a/idle", Plan: Team})
	st.UpsertRepo(ctx, &store.Repo{FullName: "a/public", Plan: OpenSource})
	st.UpsertRepo(ctx, &store.Repo{FullName: "a/ent", Plan: Enterprise})
	st.AddUsage(ctx, "a/private", "2026-12", store.Usage{Scans: 3, Fixes: 2, SandboxSeconds: 80})
	st.AddUsage(ctx, "a/public", "2026-12", store.Usage{Scans: 9, Fixes: 9})
	st.AddUsage(ctx, "a/ent", "2026-12", store.Usage{Fixes: 1})
	st.AddUsage(ctx, "a/idle", "2026-11", store.Usage{Scans: 1})
	s, err := Build(ctx, st, "2026-12", 4900)
	if err != nil {
		t.Fatal(err)
	}
	if s.Billable != 1 || s.TotalCents != 4900 || len(s.Lines) != 4 {
		t.Fatalf("%+v", s)
	}
	out := s.CSV()
	if !strings.Contains(out, "2026-12,a/private,team,true,4900,3,2,80,0,0") || !strings.Contains(out, "a/idle,team,false,0") || !strings.Contains(out, "a/public,open_source,false,0,9,9") {
		t.Fatal(out)
	}
}
