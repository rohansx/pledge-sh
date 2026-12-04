package scan_test

import (
	"strings"
	"testing"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/realrepo"
	"github.com/pledge-dev/pledge/internal/scan"
	_ "github.com/pledge-dev/pledge/internal/stacks/azure"
	_ "github.com/pledge-dev/pledge/internal/stacks/gcp"
)

// A scan of a cloud load balancer repository never counts anything as ready
// or as pending a fix on documentation alone.
func TestScanCloudLoadBalancersAreUnverified(t *testing.T) {
	for _, c := range []struct {
		pin   realrepo.Pin
		stack string
		n     int
	}{
		{realrepo.SigstoreTerraformModules, "gcp-lb", 7},
		{realrepo.PiDelivery, "gcp-lb", 1},
		{realrepo.HubAndSpokeAKS, "azure-lb", 1},
		{realrepo.AKSArgo, "azure-lb", 1},
		{realrepo.HMCTSApplicationGateway, "azure-lb", 1},
	} {
		dir := realrepo.Checkout(t, c.pin)
		res := scan.Run(dir, policy.Default(), scan.Options{Stacks: []string{c.stack}}, now)
		if len(res.Errors) != 0 || len(res.Findings) != c.n {
			t.Fatalf("%s: %d findings, errors %v", c.pin.Repo, len(res.Findings), res.Errors)
		}
		if got := scan.Count(res.Findings); got.Unverified != c.n {
			t.Errorf("%s: %+v", c.pin.Repo, got)
		}
		for _, f := range res.Findings {
			if f.Status != finding.StatusUnverified || !strings.Contains(f.Message, "tested") {
				t.Errorf("%s %s: %s %s", c.pin.Repo, f.Endpoint.Name, f.Status, f.Message)
			}
		}
	}
}
