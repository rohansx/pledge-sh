package pki

import (
	"fmt"

	"github.com/pledge-dev/pledge/internal/authreport"
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the edit logic changes.
const RecipeVersion = "pki-stopgap@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// Fix implements stack.Fixer.
//
// Preconditions: the key type is stated in the repository (directly, in a
// Helm values file, or in a Terraform variable default) and the endpoint is
// not a public certificate or committed key material. The edit: write the
// policy's stopgap key type at exactly that place. Moving to ML-DSA is
// offered only under authentication.mode: target and only for a tool the
// sandbox can run; otherwise the outcome is a blocker naming the component.
// The recipe never asserts success: the "auth" suite generates a CA and a
// leaf with the edited parameters and decides.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	pol := fc.Policy
	if pol == nil {
		pol = policy.Default()
	}
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if f := authreport.Classify(s.ep, pol, kx); f.Status == finding.StatusBlocked {
		return nil, &stack.Blocked{Reason: f.Blocker}
	}
	if s.plan == nil {
		return nil, &stack.Blocked{Reason: "This endpoint is reported only; there is no setting in the repository to change."}
	}
	if !s.key.known() {
		return nil, &stack.Blocked{Reason: "The key type cannot be read from the repository (" + s.unknown + "), so there is nothing Pledge can safely change.",
			Tried: []string{"followed Helm values, Terraform variable defaults and single shell assignments"}}
	}
	if pol.AuthSatisfied(s.key.Name()) {
		return nil, &stack.NoChange{Reason: s.key.Name() + " already satisfies the policy"}
	}
	goal, notes, err := goalFor(s, pol)
	if err != nil {
		return nil, err
	}
	pl, err := s.plan(goal)
	if err != nil {
		return nil, err
	}
	if pl == nil || len(pl.edits) == 0 {
		return nil, &stack.NoChange{Reason: "the configuration already states " + goal.Name()}
	}
	files, err := applyEdits(r, pl.edits)
	if err != nil {
		return nil, err
	}
	// Re-parse: the edited files must still parse and must now say the goal.
	after, err := findSite(r, ep.ID)
	if err != nil {
		return nil, fmt.Errorf("pki: the edit broke the configuration: %w", err)
	}
	if after.key != goal {
		return nil, fmt.Errorf("pki: after the edit the configuration reads %q, not %s", after.key.Name(), goal.Name())
	}
	what := "the policy's stopgap"
	if pol.Auth.WantsTarget() {
		what = "the policy's target"
	} else if goal.Name() != pol.Auth.Stopgap {
		what = "a stopgap under the " + pol.Baseline + " baseline"
	}
	who := "certificate"
	if s.kind == authreport.KindCA {
		who = "certificate authority"
	}
	return &stack.Change{
		Files:    files,
		Summary:  fmt.Sprintf("Moves the key type of %s %s from %s to %s, %s.", who, s.ep.Name, s.key.Name(), goal.Name(), what),
		Steps:    pl.steps,
		Notes:    append(notes, pl.notes...),
		Affected: pl.affected,
	}, nil
}
