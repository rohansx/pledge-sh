package gcp

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Rig implements stack.Rigger. A cloud load balancer cannot run in a
// container: the only rig is a staging endpoint the customer nominates in
// .pledge/policy.yaml. Without one the finding stays unverified and no
// change is made.
func (Stack) Rig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	if _, err := findSite(r, ep.ID); err != nil {
		return nil, err
	}
	addr := ep.Attrs["staging"]
	if addr == "" {
		return nil, &stack.ErrNoRig{Reason: "a Google Cloud load balancer cannot run in a test container, and nothing in this repository was tested against Google Cloud. To have it measured, nominate a staging endpoint for " + ep.File +
			" in .pledge/policy.yaml under `staging:` (path, endpoint as host:port, and optionally server_name)."}
	}
	return []*stack.Rig{{
		Staging:    addr,
		ServerName: ep.Attrs["staging_server_name"],
		Notes: []string{"staging: tested the staging endpoint " + addr + " that the policy file nominates for " + ep.File +
			"; nothing was started in a container, and Pledge cannot tell whether that endpoint is served by the SSL policy this file declares."},
	}}, nil
}
