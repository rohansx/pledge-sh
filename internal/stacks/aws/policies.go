package aws

import "strings"

// Elastic Load Balancing security policies with post-quantum hybrid key
// exchange.
//
// Checked on 3 December 2026 against the SslPolicy enum of the AWS CDK, which
// AWS maintains:
// https://github.com/aws/aws-cdk/blob/1573a0bc919656fdec7ae3c127c711d1a6a13fac/packages/aws-cdk-lib/aws-elasticloadbalancingv2/lib/shared/enums.ts
// Both names below are in it. The user guide itself ("Security policies for
// your Application Load Balancer", docs.aws.amazon.com) could not be fetched
// from where this was checked; a search engine's summary of it gives the
// same recommended policy and the same default. Update the list here, and
// only here, when AWS publishes new policies.
//
// The enum also lists these 2025-09 policies, which Pledge does not write:
// ELBSecurityPolicy-TLS13-1-2-PQ-2025-09, -TLS13-1-3-PQ-2025-09 (TLS 1.3
// only), -TLS13-1-2-Ext1-PQ-2025-09, -TLS13-1-2-Ext2-PQ-2025-09,
// -TLS13-1-0-PQ-2025-09, and on the FIPS line -TLS13-1-3-FIPS-PQ-2025-09,
// -TLS13-1-2-Res-FIPS-PQ-2025-09, -TLS13-1-2-Ext0-FIPS-PQ-2025-09,
// -TLS13-1-2-Ext1-FIPS-PQ-2025-09, -TLS13-1-2-Ext2-FIPS-PQ-2025-09 and
// -TLS13-1-0-FIPS-PQ-2025-09. IsPQ recognises all of them by the "-PQ-" in
// the name.
//
// The enum describes the PQ policies as "post-quantum hybrid key exchange
// using ML-KEM" and names no groups. That they offer X25519MLKEM768,
// SecP256r1MLKEM768 and SecP384r1MLKEM1024 and still accept classical key
// exchange is from Pledge's research notes and was not re-checked.
const (
	// RecommendedPQ is the policy AWS recommends. The enum calls it the "AWS
	// Console default policy for post-quantum cryptography".
	RecommendedPQ = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
	// FIPSPQ is the FIPS policy Pledge writes. It exists, but it is the
	// counterpart of -TLS13-1-2-PQ-2025-09; the restricted FIPS policy, which
	// the enum calls "AWS recommended policy for post-quantum cryptography
	// with FIPS", is ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09.
	FIPSPQ = "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09"
	// DefaultPolicy is what the CLI, CloudFormation, CDK and Terraform apply
	// to an HTTPS or TLS listener that names no policy.
	DefaultPolicy = "ELBSecurityPolicy-2016-08"
)

// PQPolicies is the list of post-quantum policies Pledge will write.
var PQPolicies = []string{RecommendedPQ, FIPSPQ}

// IsPQ reports whether a policy offers hybrid key exchange.
func IsPQ(policy string) bool {
	for _, p := range PQPolicies {
		if policy == p {
			return true
		}
	}
	return strings.HasPrefix(policy, "ELBSecurityPolicy-") && strings.Contains(policy, "-PQ-")
}

// Replacement picks the post-quantum policy for a listener, keeping a FIPS
// policy on the FIPS line.
func Replacement(current string) string {
	if strings.Contains(current, "FIPS") {
		return FIPSPQ
	}
	return RecommendedPQ
}
