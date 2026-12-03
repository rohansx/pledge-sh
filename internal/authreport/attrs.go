// Package authreport holds what the two authentication stacks share: the
// facts they record on an endpoint, the classifier for the "auth" layer,
// the library support matrix, measured token sizes, and the blocker report
// for token signing.
package authreport

// Layer is the Endpoint.Layer of every authentication endpoint.
const Layer = "auth"

// Keys of finding.Endpoint.Attrs that both stacks fill.
const (
	// AttrKind is ca, leaf or token.
	AttrKind = "kind"
	// AttrKey is the signing key algorithm in the policy's names (P-256,
	// RSA-2048, Ed25519, ML-DSA-65). Empty when the files do not say.
	AttrKey = "key"
	// AttrKeyUnknown says why AttrKey is empty.
	AttrKeyUnknown = "key_unknown"
	// AttrTool names what reads the configuration: cert-manager, cfssl,
	// step-ca, terraform-tls, vault-pki, aws-private-ca, openssl, x509.
	AttrTool = "tool"
	// AttrPublic is set when the certificate comes from a public CA; the
	// value says how that is known.
	AttrPublic = "public"
	// AttrReportOnly is set when no edit in the repository can change the
	// key; the value is the reason.
	AttrReportOnly = "report_only"

	// Token signing sites.
	AttrAlg      = "alg"      // JWS algorithm name as written, e.g. ES256
	AttrLibrary  = "library"  // e.g. jsonwebtoken
	AttrLanguage = "language" // e.g. node
	AttrRole     = "role"     // sign | verify | config | jwks | constant
)

// Kinds.
const (
	KindCA    = "ca"
	KindLeaf  = "leaf"
	KindToken = "token"
)
