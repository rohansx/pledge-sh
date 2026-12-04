package azure

import (
	"fmt"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// RecipeVersion changes whenever the logic changes.
const RecipeVersion = "azure-lb-kx@1.0.0"

// Recipe implements stack.Fixer.
func (Stack) Recipe() string { return RecipeVersion }

// RenderGroups implements stack.GroupSyntax. There is nothing to render:
// no confirmed post-quantum policy name exists (facts.go). The engine only
// reaches this for a traced template value, and ParseGroups accepts none.
func (Stack) RenderGroups(policy.KX) string { return "" }

// ParseGroups implements stack.GroupSyntax. A policy name is not a group
// list, so nothing a tracer proposes is accepted as one.
func (Stack) ParseGroups(string) ([]string, [][]string) { return nil, nil }

// Fix implements stack.Fixer. It never edits: it is here so that a failing
// measurement on a staging endpoint ends in a blocker that says why, and not
// in a search for a change. See facts.go for what was and was not confirmed.
func (Stack) Fix(r *repo.Repo, ep finding.Endpoint, kx policy.KX, fc stack.FixContext) (*stack.Change, error) {
	s, err := findSite(r, ep.ID)
	if err != nil {
		return nil, err
	}
	if s.unresolved != "" {
		return nil, &stack.Unresolved{File: s.rel, Line: s.ep.Line, Expr: s.expr, Reason: s.unresolved}
	}
	measured := ""
	if t1, ok := fc.Baseline.Test("T1"); ok && t1.Observed != "" {
		measured = fmt.Sprintf(" The staging endpoint negotiated %s with a client that offers X25519MLKEM768.", t1.Observed)
	}
	if s.ep.Attrs["product"] == "front-door" {
		return nil, &stack.Blocked{Reason: "Front Door's key exchange policy is chosen per custom domain (Standard, Enhanced or Custom) in a setting that neither Microsoft's documentation of it nor the azurerm provider expresses in Terraform, so no change in this repository selects it." +
			measured + " Check the domain's TLS key exchange policy in the Azure portal: Microsoft documents \"Standard\" as the default and as including X25519MLKEM768.",
			Tried: []string{"read the tls block of the custom domain"}}
	}
	return nil, &stack.Blocked{Reason: "Microsoft documents no post-quantum policy or setting for Application Gateway: its TLS policies (predefined, Custom and CustomV2) list protocol versions and cipher suites only, and name no key exchange group. " +
		"Pledge will not invent a policy name, so there is no change to propose for " + s.ep.Name + "." + measured,
		Tried: []string{"read the gateway's ssl_policy", "checked Microsoft's Application Gateway TLS policy documentation of 18 August 2026 for a key exchange setting"}}
}
