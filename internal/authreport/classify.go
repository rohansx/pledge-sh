package authreport

import (
	"fmt"
	"strings"

	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/policy"
)

// Register installs the classifier for the auth layer. Both authentication
// stacks call it from init; registering twice is harmless.
func Register() { finding.RegisterClassifier(Layer, Classify) }

// TokenKey maps a JWS algorithm to the policy's name for its key. ok is
// false when the algorithm alone does not determine the key: every RSA
// algorithm works with any key size.
func TokenKey(alg string) (key string, ok bool) {
	switch strings.ToUpper(alg) {
	case "ES256":
		return "P-256", true
	case "ES384":
		return "P-384", true
	case "ES512":
		return "P-521", true
	case "EDDSA", "ED25519":
		return "Ed25519", true
	case "ED448":
		return "Ed448", true
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return strings.ToUpper(alg), true
	}
	return "", false
}

// IsRSAAlg reports whether a JWS algorithm signs with an RSA key.
func IsRSAAlg(alg string) bool {
	a := strings.ToUpper(alg)
	return len(a) == 5 && (strings.HasPrefix(a, "RS") || strings.HasPrefix(a, "PS"))
}

// IsSymmetricAlg reports whether a JWS algorithm is an HMAC. Symmetric
// algorithms are not affected by the advisory and are never flagged.
func IsSymmetricAlg(alg string) bool {
	a := strings.ToUpper(alg)
	return len(a) == 5 && strings.HasPrefix(a, "HS")
}

func subject(ep finding.Endpoint) string {
	name := ep.Name
	if name == "" {
		name = ep.File
	}
	switch ep.Attrs[AttrKind] {
	case KindCA:
		return "Certificate authority " + name
	case KindToken:
		return "Token signing at " + fmt.Sprintf("%s:%d", ep.File, ep.Line)
	}
	return "Certificate " + name
}

// Classify judges one authentication endpoint against the policy. It is
// pure: it reads only the endpoint's recorded facts.
func Classify(ep finding.Endpoint, pol *policy.Policy, _ policy.KX) finding.Finding {
	if pol == nil {
		pol = policy.Default()
	}
	f := finding.Finding{Endpoint: ep}
	a := ep.Attrs
	kind, key := a[AttrKind], a[AttrKey]
	who := subject(ep)
	classical := finding.CertKeyClassical
	switch kind {
	case KindCA:
		classical = finding.CAKeyClassical
	case KindToken:
		classical = finding.JWTAlgClassical
	}
	keyText := key
	if kind == KindToken && a[AttrAlg] != "" {
		keyText = a[AttrAlg]
		if key != "" && key != a[AttrAlg] {
			keyText += " (" + key + ")"
		}
	}

	if why := a[AttrPublic]; why != "" {
		f.Code, f.Status = finding.PublicCert, finding.StatusBlocked
		f.Message = fmt.Sprintf("%s is issued by a public certificate authority (%s).", who, why)
		if key != "" {
			f.Message += fmt.Sprintf(" Its key is %s (%s under the %s baseline).", key, pol.Classify(key), pol.Baseline)
		}
		f.Blocker = "Public certificates depend on what browsers and public certificate authorities accept, which no change in this repository controls. Reported only; nothing is changed."
		return f
	}

	reportOnly := a[AttrReportOnly]
	if kind == KindToken {
		reportOnly = "token signing is reported, not changed"
	}
	class := policy.Unknown
	if key != "" {
		class = pol.Classify(key)
	}
	switch {
	case class == policy.Target:
		f.Code, f.Status = finding.AuthReady, finding.StatusReady
		f.Message = fmt.Sprintf("%s uses %s, a target algorithm.", who, keyText)
		return f
	case class == policy.Stopgap && !pol.Auth.WantsTarget():
		f.Code, f.Status = finding.AuthStopgap, finding.StatusRecorded
		f.Message = fmt.Sprintf("%s uses %s, a stopgap under the %s baseline. Recorded; nothing to do until %s is usable end to end.", who, keyText, pol.Baseline, pol.Auth.Target)
		return f
	case class == policy.Stopgap:
		f.Code, f.Status = finding.AuthStopgap, finding.StatusFixable
		f.Message = fmt.Sprintf("%s uses %s, a stopgap; the policy asks for %s now.", who, keyText, pol.Auth.Target)
		f.Fix = "Move to " + pol.Auth.Target + " where the issuing tool supports it."
	case class == policy.Urgent:
		f.Code, f.Status = classical, finding.StatusFixable
		f.Message = fmt.Sprintf("%s uses %s, which is urgent under the %s baseline.", who, keyText, pol.Baseline)
		f.Fix = "Move the configured key type to " + pol.Auth.Goal() + "."
	case kind == KindToken && IsRSAAlg(a[AttrAlg]):
		// The algorithm name says RSA and nothing about the key.
		f.Code, f.Status = classical, finding.StatusFixable
		f.Message = fmt.Sprintf("%s uses %s. The key size is not visible in the code: with a 2048-bit key this is urgent, with 3072 bits or more it is a stopgap. Check the key.", who, a[AttrAlg])
	default:
		f.Code, f.Status = classical, finding.StatusUnverified
		why := a[AttrKeyUnknown]
		switch {
		case key != "":
			why = fmt.Sprintf("%s is not classified by the %s baseline", keyText, pol.Baseline)
		case why == "":
			why = "the files do not say which key type is used"
		}
		f.Message = fmt.Sprintf("%s: the key type could not be judged (%s).", who, why)
		if reportOnly == "" {
			return f
		}
	}

	if kind == KindToken {
		f.Status = finding.StatusBlocked
		f.Fix = ""
		f.Blocker = SiteBlocker(ep, pol)
		return f
	}
	if reportOnly != "" {
		f.Status = finding.StatusBlocked
		f.Fix = ""
		f.Blocker = reportOnly
	}
	return f
}
