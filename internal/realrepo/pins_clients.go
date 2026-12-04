package realrepo

// Repositories whose outbound (client) TLS code pins classical key exchange
// groups. They are the real-repository cases of the client suite (C1 to C7).
var (
	// Go: a music server whose ListenBrainz client pins X25519, P-256 and
	// P-384 on its http.Transport. The pin is deliberate: a comment says the
	// peer could not handle the larger hybrid ClientHello.
	Gonic = Pin{"sentriz/gonic", "02801781f4c87c5d8661eb7f1fc32a7cf297c3cc"}
	// Go: the release page generator of get.opentofu.org. Its GitHub client
	// sets MinVersion TLS 1.3 and pins X25519, P-256 and P-384.
	GetOpenTofu = Pin{"opentofu/get.opentofu.org", "3d354dfa62d9a36f33df16cdd6bb506ace1e6e2e"}

	// Node.js: a Homey app whose WebSocket client builds an https.Agent with
	// ecdhCurve 'X25519:prime256v1:secp384r1' to match a mobile app's TLS
	// fingerprint.
	MercedesHomey = Pin{"andersdissing/Mercedes-Benz-homey-app", "9644ad902f69bd0ba42fb60f9507d075cfcfa032"}

	// Python: a tool collection whose PubMed helper mounts a requests adapter
	// with create_default_context() and set_ecdh_curve("prime256v1"), because
	// one host answered 403 to a hybrid ClientHello.
	ToolUniverse = Pin{"mims-harvard/ToolUniverse", "01809bb0d47c5c5c613e48457a0b1bc9362b9b3d"}
)
