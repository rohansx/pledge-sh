package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

// Outbound (client) TLS: the endpoint is a client, so the proof is the
// client suite (C1 to C7). A generated client carrying the endpoint's TLS
// settings connects to Pledge's own test servers, which record its
// ClientHello before and after the change.
//
// Three cases name a test image, because the image the repository builds
// with cannot be pulled where this set was written; each Why says which.
func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	const goClient = "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\n\nfunc main() {\n\ttr := &http.Transport{TLSClientConfig: &tls.Config{\n\t\tMinVersion:       tls.VersionTLS12,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n\t}}\n\t(&http.Client{Transport: tr}).Get(\"https://upstream.example/\")\n}\n"
	Register(
		// Go.
		Case{ID: "client-go-gonic", Stack: "go", Pin: pin(realrepo.Gonic), File: "listenbrainz/listenbrainz.go", Line: 42,
			Attrs: map[string]string{"test_image": "golang:1.27"},
			Want:  fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"tls.X25519MLKEM768, tls.CurveP384"},
			Why: "X25519, P-256 and P-384 pinned on the http.Transport of a real ListenBrainz client. Tested with golang:1.27 in place of the repository's golang:1.27-alpine3.24."},
		Case{ID: "client-go-opentofu", Stack: "go", Pin: pin(realrepo.GetOpenTofu), File: "releases-generator/github/github.go", Line: 44,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"tls.X25519MLKEM768, tls.CurveP384", "+go 1.24.0"},
			Why: "A TLS 1.3-only GitHub client with a classical list. go.mod says go 1.21, which keeps the hybrid off until the go line moves; the first edit alone must fail."},
		Case{ID: "client-go-dex-authenticator", Stack: "go", Pin: pin(realrepo.DexK8sAuthenticator), File: "main.go", Line: 156,
			Attrs: map[string]string{"test_image": "golang:1.24"},
			Want:  fix.Fixed, WantDiff: []string{"+FROM golang:1.24-alpine", "tls.X25519MLKEM768, tls.CurveP384", "+go 1.24.0"},
			Why: "A classical list on the transport to an identity provider, built with golang:1.16. Tested with golang:1.24 in place of golang:1.16.4-alpine3.13, so the proof is of the edited settings on Go 1.24, not of the repository's image."},
		Case{ID: "client-go-seeded-strict", Stack: "go", File: "main.go",
			Files:  map[string]string{"go.mod": "module example.test/cli\n\ngo 1.24\n", "main.go": goClient},
			Policy: strictNoTLS12, Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"[]tls.CurveID{tls.X25519MLKEM768}", "tls.VersionTLS13"},
			Why: "Seeded. Under strict with TLS 1.2 disabled the client must lose classical-only and TLS 1.2 servers; the proof expects that."},

		// Node.js.
		Case{ID: "client-node-mercedes-homey", Stack: "node", Pin: pin(realrepo.MercedesHomey), File: "lib/websocket.js", Line: 386,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"ecdhCurve: 'X25519MLKEM768/secp384r1'"},
			Why: "ecdhCurve 'X25519:prime256v1:secp384r1' on the https.Agent of a real WebSocket client."},
		Case{ID: "client-node-seeded-computed", Stack: "node", File: "client.js",
			Files: map[string]string{"client.js": "const tls = require('tls');\ntls.connect({ host: 'a', ecdhCurve: process.env.CURVE });\n"},
			Want:  fix.Blocked,
			Why:   "Seeded. The curve comes from the environment at run time: there is nothing to extract and no literal to edit, so no change is made."},

		// Python.
		Case{ID: "client-python-tooluniverse", Stack: "python", Pin: pin(realrepo.ToolUniverse), File: "src/tooluniverse/pubmed_utils_tool.py", Line: 63,
			Attrs: map[string]string{"test_image:python:3.12-slim": "python:3.13-slim"},
			Want:  fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{`context.set_groups("X25519MLKEM768/secp384r1")`, "+FROM python:3.15-slim"},
			Why: "set_ecdh_curve(\"prime256v1\") on the context of a real requests adapter. python:3.13-slim stands in for the repository's python:3.12-slim for the baseline; the proof runs on the python:3.15-slim the change selects."},
		Case{ID: "client-python-seeded-no-version", Stack: "python", File: "client.py",
			Files: map[string]string{"client.py": "import ssl\nctx = ssl.create_default_context()\nctx.set_ecdh_curve('secp384r1')\n"},
			Attrs: map[string]string{"test_image": "python:3.13-slim"},
			Want:  fix.Blocked, WantCode: finding.ClientPinned,
			Why: "Seeded. Python 3.13 has no set_groups and nothing in the tree selects the Python version, so the pin is confirmed and the outcome is a blocker."},
	)
}
