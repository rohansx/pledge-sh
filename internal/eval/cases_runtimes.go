package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

const strictNoTLS12 = "version: 1\nkey_exchange:\n  profile: strict\n  tls12: disable\n"

// Application runtimes: the group list lives in source code or a start
// command rather than a server configuration file.
func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	Register(
		// Node.js.
		Case{ID: "node-https-example", Stack: "node", Pin: pin(realrepo.NodeHTTPSExample), File: "server.js", Line: 10,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"ecdhCurve: 'X25519MLKEM768/secp384r1'"},
			Why: "ecdhCurve pinned to prime256v1 in the options of a real https.createServer call."},
		Case{ID: "node-millix-api", Stack: "node", Pin: pin(realrepo.MillixNode), File: "api/server.js", Line: 107,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "One of five servers in a peer-to-peer node; only this file may change."},

		// Python.
		Case{ID: "python-mammon", Stack: "python", Pin: pin(realrepo.Mammon), File: "mammon/config.py", Line: 79,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "set_ecdh_curve('secp384r1') on the listeners of a real IRC server."},

		// Java.
		Case{ID: "java-app-dating-strict", Stack: "java", Pin: pin(realrepo.AppDating), File: "Dockerfile", Line: 34,
			Policy: strictNoTLS12, Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"-Djdk.tls.namedGroups=X25519MLKEM768"},
			Why: "jdk.tls.namedGroups pinned in a Dockerfile ENTRYPOINT; a hybrid-only list passes on the JDK it ships."},
		Case{ID: "java-app-dating-aligned", Stack: "java", Pin: pin(realrepo.AppDating), File: "Dockerfile", Line: 34,
			Want: fix.Blocked,
			Why:  "JSSE has no preference tiers and never asks for a retry toward the hybrid, so the aligned profile cannot be met: a blocker, not a fix."},
		Case{ID: "java-credhub-jre", Stack: "java", Pin: pin(realrepo.CredHub), File: "docker/start_server.sh", Line: 11,
			Want: fix.Unverified,
			Why:  "The image is a JRE that cannot be run offline here; nothing was tested, so nothing is claimed."},

		// Rust.
		Case{ID: "rust-miniserve-ring", Stack: "rust", Pin: pin(realrepo.Miniserve), File: "Cargo.toml", Line: 51,
			Want: fix.Unverified,
			Why:  "rustls on ring has no ML-KEM; moving providers needs a build against crates.io, which the test container cannot reach."},
	)
}
