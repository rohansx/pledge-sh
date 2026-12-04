package gcp

import (
	"fmt"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
)

// Classify judges a Google Cloud endpoint from its stored facts. It reads no
// files. Only DEFERRED is a finding to fix: it is the one setting Google
// documents as switching the hybrid off. Everything else rests on Google's
// description of the default, which Pledge has not measured, so it is
// reported as unverified and never as ready.
func Classify(ep finding.Endpoint, _ *policy.Policy, _ policy.KX) finding.Finding {
	f := finding.Finding{Endpoint: ep, Status: finding.StatusUnverified}
	what := "SSL policy " + ep.Name
	switch {
	case ep.Attrs["unresolved"] != "":
		f.Code = finding.ManagedPolicy
		f.Message = fmt.Sprintf("Pledge cannot say which post-quantum setting applies to %s: %s. %s", ep.Name, ep.Attrs["unresolved"], notProved)
		f.Fix = "Scan the repository that declares the SSL policy."
	case ep.Attrs["pq"] == Deferred:
		f.Code, f.Status = finding.PQDisabled, finding.StatusFixable
		f.Message = fmt.Sprintf("%s sets post-quantum key exchange to DEFERRED. Google documents that this disallows X25519MLKEM768 until October 2027.", what)
		f.Fix = "Set it to ENABLED."
	case ep.Attrs["pq"] == Enabled:
		f.Code = finding.Ready
		f.Message = fmt.Sprintf("%s sets post-quantum key exchange to ENABLED, which Google documents as allowing X25519MLKEM768 with clients that offer it. %s", what, notProved)
	case ep.Attrs["policy"] == "none":
		f.Code = finding.Ready
		f.Message = fmt.Sprintf("%s has no SSL policy. %s. %s", ep.Name, documentedDefault, notProved)
	case ep.Attrs["pq"] == "" || ep.Attrs["pq"] == Default:
		f.Code = finding.Ready
		f.Message = fmt.Sprintf("%s leaves post-quantum key exchange at its default. %s. %s", what, documentedDefault, notProved)
	default:
		// A value none of the sources in facts.go lists.
		f.Code = finding.ManagedPolicy
		f.Message = fmt.Sprintf("%s sets post-quantum key exchange to %q, which is not one of the values Google documents (DEFAULT, ENABLED, DEFERRED). %s", what, ep.Attrs["pq"], notProved)
	}
	return f
}
