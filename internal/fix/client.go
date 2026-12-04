package fix

import (
	"fmt"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/harness"
	"github.com/pledge-dev/pledge/internal/policy"
	"github.com/pledge-dev/pledge/internal/stack"
)

// reclassifyClient refines the static finding on an outbound endpoint with
// what the client suite's baseline showed: the ClientHello the client sent
// and what it negotiated with Pledge's test servers.
func reclassifyClient(f finding.Finding, base *harness.Report, live stack.LiveFacts, ep finding.Endpoint, kx policy.KX) finding.Finding {
	c1, _ := base.Test("C1")
	c5, _ := base.Test("C5")
	// An image named for the test stands in for the repository's own, so
	// its version says nothing about what the repository runs.
	if live.LibraryVersion != "" && ep.Attrs["test_image"] == "" {
		lib := ep.TLSLibrary
		if lib == "" {
			lib = defaultLibrary(ep.Stack)
		}
		f.Endpoint.TLSLibrary, f.Endpoint.LibraryVersion = lib, live.LibraryVersion
		if supports, known := finding.LibrarySupportsHybrid(lib, live.LibraryVersion); known && !supports && !c1.Pass {
			f.Code = finding.LibTooOld
			f.Message = fmt.Sprintf("%s %s (read from the test container) has no ML-KEM, so this client cannot offer the hybrid whatever its settings say.", lib, live.LibraryVersion)
			f.Fix = "Upgrade the base image or library, then set groups."
			return f
		}
	}
	if f.Code != finding.Ready {
		return f
	}
	// Static analysis expected the client to be ready; its ClientHello disagrees.
	switch {
	case !c1.Pass:
		f.Code = finding.ClientPinned
		f.Message = "The client negotiated " + c1.Observed + " with a server that supports every group, not the hybrid; it offered " + c5.Observed + "."
		f.Fix = "Remove the pin or add the hybrid."
	default:
		f.Code = finding.ProfileMismatch
		f.Message = "The client offers the hybrid, but does not match the " + string(kx.Profile) + " profile: " + describeFailures(base) + "."
		f.Fix = "Set the group list the profile calls for."
	}
	f.Status = finding.StatusFixable
	return f
}
