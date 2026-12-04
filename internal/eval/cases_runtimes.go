package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

const strictNoTLS12 = "version: 1\nkey_exchange:\n  profile: strict\n  tls12: disable\n"

// rustDefaultsAllowed allows every group rustls' aws-lc-rs provider accepts
// by default: the hybrid, X25519, P-384 and, as an exception, P-256.
const rustDefaultsAllowed = "version: 1\nkey_exchange:\n  profile: compatible\n  exceptions: [P-256]\n"

// rustGroupList is a crate on rustls 0.23.46 with aws-lc-rs whose server
// lists classical key exchange groups in code.
var rustGroupList = map[string]string{
	"Cargo.toml":  "[package]\nname = \"svc\"\n\n[dependencies]\nrustls = { version = \"0.23.46\", features = [\"aws-lc-rs\"], default-features = false }\n",
	"Cargo.lock":  "[[package]]\nname = \"rustls\"\nversion = \"0.23.46\"\n",
	"src/main.rs": "use rustls::crypto::{aws_lc_rs, CryptoProvider};\nfn cfg() -> rustls::ServerConfig {\n    let provider = CryptoProvider {\n        kx_groups: vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1],\n        ..aws_lc_rs::default_provider()\n    };\n    todo!()\n}\n",
}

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

		// Rust. Each case is judged on a minimal rustls server built with
		// cargo on the worker from the same rustls release and features; a
		// worker without cargo ends every one of them unverified.
		Case{ID: "rust-miniserve-ring", Stack: "rust", Pin: pin(realrepo.Miniserve), File: "Cargo.toml", Line: 51,
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "rustls on ring negotiates X25519. On aws-lc-rs the hybrid is negotiated, but the provider's default list still accepts X25519 and P-256, which the aligned profile refuses; narrowing it is a code change, so no manifest edit is a fix."},
		Case{ID: "rust-miniserve-ring-exceptions", Stack: "rust", Pin: pin(realrepo.Miniserve), File: "Cargo.toml", Line: 51,
			Policy: rustDefaultsAllowed, Want: fix.Fixed, WantCode: finding.LibTooOld, WantDiff: []string{`features = ["aws-lc-rs", "prefer-post-quantum"]`},
			Why: "The same manifest under a policy that allows what the default provider accepts: moving rustls from ring to aws-lc-rs passes every test."},
		Case{ID: "rust-static-web-server-ring", Stack: "rust", Pin: pin(realrepo.StaticWebServer), File: "Cargo.toml", Line: 52,
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "ring is selected by the crate's own default feature and an aws-lc-rs feature set already exists; which one ships is the project's decision."},
		Case{ID: "rust-kx-groups-classical", Stack: "rust", Files: rustGroupList, File: "src/main.rs",
			Want: fix.Fixed, WantDiff: []string{"vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::SECP384R1]"},
			Why: "A kx_groups list of X25519 and P-256 written in code: rustls asks for a retry toward the hybrid, so the aligned profile is met."},
		Case{ID: "rust-kx-groups-strict", Stack: "rust", Files: rustGroupList, File: "src/main.rs",
			Policy: "version: 1\nkey_exchange:\n  profile: strict\n", Want: fix.Fixed, WantDiff: []string{"vec![aws_lc_rs::kx_group::X25519MLKEM768]"},
			Why: "The same list under the strict profile: only the hybrid remains."},
	)
}
