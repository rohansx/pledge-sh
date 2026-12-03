// Package billing defines the plans, what each includes, and the monthly
// usage statement. It meters; it does not charge. Prices are configuration,
// because no price has been tested with a buyer yet.
package billing

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"strconv"

	"github.com/pledge-dev/pledge/internal/store"
)

// Plans.
const (
	OpenSource = "open_source" // public repositories: the full product, free
	Team       = "team"        // private repositories, hosted: per repository per month
	Enterprise = "enterprise"  // self-hosted, signed evidence export, support: annual contract
	None       = "none"        // a private repository with no plan: inventory only
)

// Feature is something a plan may include.
type Feature string

const (
	Scan       Feature = "scan"
	Fix        Feature = "fix"
	PRCheck    Feature = "regression_check"
	StatusPage Feature = "status_page"
	Evidence   Feature = "evidence_export"
)

var includes = map[string]map[Feature]bool{
	OpenSource: {Scan: true, Fix: true, PRCheck: true, StatusPage: true, Evidence: true},
	Team:       {Scan: true, Fix: true, PRCheck: true, StatusPage: true},
	Enterprise: {Scan: true, Fix: true, PRCheck: true, StatusPage: true, Evidence: true},
	None:       {Scan: true, StatusPage: true},
}

// Valid reports whether a plan name is known.
func Valid(plan string) bool { _, ok := includes[plan]; return ok }

// Allows reports whether a plan includes a feature. An unknown or empty plan
// is treated as None.
func Allows(plan string, f Feature) bool {
	p, ok := includes[plan]
	if !ok {
		p = includes[None]
	}
	return p[f]
}

// PlanFor chooses the plan for a newly installed repository: public
// repositories are always free, private ones get the deployment's default.
func PlanFor(private bool, defaultPrivate string) string {
	if !private {
		return OpenSource
	}
	if Valid(defaultPrivate) {
		return defaultPrivate
	}
	return None
}

// Refusal is the message shown when a plan does not include a feature.
func Refusal(plan string, f Feature) string {
	if plan == "" {
		plan = None
	}
	switch f {
	case Fix:
		return fmt.Sprintf("This repository is on the %q plan, which lists findings but does not open fixes. The Team plan adds fixes for private repositories.", plan)
	case Evidence:
		return fmt.Sprintf("Signed evidence export is part of the Enterprise plan; this repository is on %q.", plan)
	}
	return fmt.Sprintf("The %q plan does not include %s.", plan, f)
}

// Line is one repository's month.
type Line struct {
	Repo     string
	Plan     string
	Usage    store.Usage
	Billable bool // counts toward a per-repository charge
	Cents    int
}

// Statement is a month of usage across repositories.
type Statement struct {
	Month      string
	Lines      []Line
	Billable   int
	TotalCents int
}

// Build produces the statement for a month. teamCents is the per-repository
// monthly price; a Team repository is billable in a month it was scanned or
// fixed. Enterprise is an annual contract and is metered but not priced here.
func Build(ctx context.Context, st store.Store, month string, teamCents int) (*Statement, error) {
	repos, err := st.ListRepos(ctx)
	if err != nil {
		return nil, err
	}
	s := &Statement{Month: month}
	for _, r := range repos {
		u, err := st.GetUsage(ctx, r.FullName, month)
		if err != nil {
			return nil, err
		}
		plan := r.Plan
		if !Valid(plan) {
			plan = None
		}
		l := Line{Repo: r.FullName, Plan: plan, Usage: u}
		if plan == Team && (u.Scans > 0 || u.Fixes > 0) {
			l.Billable, l.Cents = true, teamCents
			s.Billable++
			s.TotalCents += teamCents
		}
		s.Lines = append(s.Lines, l)
	}
	return s, nil
}

// CSV renders a statement for a finance system.
func (s *Statement) CSV() string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.Write([]string{"month", "repository", "plan", "billable", "amount_cents", "scans", "fix_jobs", "sandbox_seconds", "model_input_tokens", "model_output_tokens"})
	for _, l := range s.Lines {
		w.Write([]string{s.Month, l.Repo, l.Plan, strconv.FormatBool(l.Billable), strconv.Itoa(l.Cents), strconv.Itoa(l.Usage.Scans),
			strconv.Itoa(l.Usage.Fixes), strconv.Itoa(l.Usage.SandboxSeconds), strconv.Itoa(l.Usage.ModelIn), strconv.Itoa(l.Usage.ModelOut)})
	}
	w.Flush()
	return b.String()
}
