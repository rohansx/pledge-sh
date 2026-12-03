// Package scan runs detection across every stack and judges the endpoints
// against a policy. Detection is separate from judgement so a policy change
// re-evaluates stored endpoints without a new clone.
package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// PolicyPath is where a repository keeps its policy.
const PolicyPath = ".pledge/policy.yaml"

// LoadPolicy reads the repository's policy file, or returns the default.
func LoadPolicy(root string) (*policy.Policy, error) {
	data, err := os.ReadFile(filepath.Join(root, PolicyPath))
	if os.IsNotExist(err) {
		return policy.Default(), nil
	}
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}

// Result is one scan.
type Result struct {
	Endpoints []finding.Endpoint `json:"endpoints"`
	Findings  []finding.Finding  `json:"findings"`
	Errors    []string           `json:"errors,omitempty"`
}

// Options narrow a scan.
type Options struct {
	// Only limits the result to endpoints governed by one of these files: a
	// push to the default branch rescans changed files only.
	Only []string
	// Stacks limits detection to the named stacks.
	Stacks []string
}

// Detect locates endpoints with every registered stack.
func Detect(root string, opts Options) ([]finding.Endpoint, []string) {
	r := repo.Open(root)
	var eps []finding.Endpoint
	var errs []string
	want := map[string]bool{}
	for _, s := range opts.Stacks {
		want[s] = true
	}
	for _, st := range stack.All() {
		if len(want) > 0 && !want[st.Name()] {
			continue
		}
		found, err := st.Detect(r)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", st.Name(), err))
			continue
		}
		for i := range found {
			if found[i].Layer == "" {
				found[i].Layer = "tls"
			}
		}
		eps = append(eps, found...)
	}
	if len(opts.Only) > 0 {
		only := map[string]bool{}
		for _, f := range opts.Only {
			only[filepath.ToSlash(f)] = true
		}
		var kept []finding.Endpoint
		for _, ep := range eps {
			hit := only[ep.File]
			for _, s := range ep.Sources {
				hit = hit || only[s.File]
			}
			if hit {
				kept = append(kept, ep)
			}
		}
		eps = kept
	}
	sort.SliceStable(eps, func(i, j int) bool {
		if eps[i].File != eps[j].File {
			return eps[i].File < eps[j].File
		}
		return eps[i].Line < eps[j].Line
	})
	return eps, errs
}

// Evaluate judges endpoints against a policy. It reads no files.
func Evaluate(eps []finding.Endpoint, pol *policy.Policy, now time.Time) []finding.Finding {
	out := make([]finding.Finding, 0, len(eps)+len(pol.Overrides))
	for _, ep := range eps {
		f := finding.ClassifyAny(ep, pol, pol.ForPath(ep.File, now))
		if ep.Templated && (ep.Layer == "" || ep.Layer == "tls") && f.Code == finding.Ready {
			// The value is defined elsewhere; nothing can be said until it is traced.
			f.Code, f.Status = finding.PinnedClassical, finding.StatusFixable
			f.Message = "The group list is set from the template expression " + ep.GroupsRaw + ", which must be traced to its definition."
		}
		out = append(out, f)
	}
	// Expired overrides show as findings.
	for _, o := range pol.ExpiredOverrides(now) {
		out = append(out, finding.Finding{
			Code: finding.OverrideExpired, Status: finding.StatusFixable,
			Endpoint: finding.Endpoint{ID: finding.MakeID("policy", PolicyPath, o.Path), Layer: "policy", Stack: "policy", File: PolicyPath, Name: o.Path},
			Message:  fmt.Sprintf("The override for %s (%s) expired on %s. Endpoints under it are judged by the default profile again.", o.Path, o.Reason, o.Expires),
			Fix:      "Remove the override, or renew it with a new reason and date.",
		})
	}
	return out
}

// Run detects and evaluates in one step.
func Run(root string, pol *policy.Policy, opts Options, now time.Time) *Result {
	eps, errs := Detect(root, opts)
	return &Result{Endpoints: eps, Findings: Evaluate(eps, pol, now), Errors: errs}
}

// Counts summarises findings for the status page.
type Counts struct {
	Ready      int `json:"ready"`
	Pending    int `json:"pending"`
	Blocked    int `json:"blocked"`
	Unverified int `json:"unverified"`
	Recorded   int `json:"recorded"`
}

// Count tallies findings by status.
func Count(fs []finding.Finding) Counts {
	var c Counts
	for _, f := range fs {
		switch f.Status {
		case finding.StatusReady:
			c.Ready++
		case finding.StatusBlocked:
			c.Blocked++
		case finding.StatusUnverified:
			c.Unverified++
		case finding.StatusRecorded:
			c.Recorded++
		default:
			c.Pending++
		}
	}
	return c
}
