package rust

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/repo"
	"github.com/pledge-dev/pledge/internal/stack"
)

// Rig implements stack.Rigger. There is no rig for a Rust service: unlike
// an interpreted runtime, the TLS stack is whatever Cargo compiles into the
// binary, so only a build of this crate with its own features shows what it
// negotiates. That build needs the crates.io registry, and each service
// takes its certificate and port through options of its own. Saying so
// leaves the endpoint unverified rather than tested against a stand-in.
func (Stack) Rig(r *repo.Repo, ep finding.Endpoint) ([]*stack.Rig, error) {
	if ep.Direction == finding.Outbound {
		return nil, &stack.ErrNoRig{Reason: "an outbound client has no listener to test; what it negotiates depends on the server it calls"}
	}
	return nil, &stack.ErrNoRig{Reason: "a Rust service negotiates whatever Cargo compiled into its binary, so only a build of this crate can be tested; that build needs the crates.io registry and the service's own way of taking a certificate and port, and Pledge has neither in its test container. No handshake was run."}
}
