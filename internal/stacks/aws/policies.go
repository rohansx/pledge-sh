package aws

import "strings"

// Elastic Load Balancing security policies with post-quantum hybrid key
// exchange.
//
// Source: AWS Elastic Load Balancing user guide, "Security policies" for
// Application and Network Load Balancers (docs.aws.amazon.com), as recorded
// in Pledge's research notes of 3 December 2026. The live page could not be
// fetched when this file was written, so the list was not re-checked against
// it; update it here, and only here, when AWS publishes new policies.
//
// Policies with "PQ" in the name offer X25519MLKEM768, SecP256r1MLKEM768 and
// SecP384r1MLKEM1024 and still accept classical key exchange.
const (
	// RecommendedPQ is the policy AWS recommends.
	RecommendedPQ = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
	// FIPSPQ is its FIPS counterpart.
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
