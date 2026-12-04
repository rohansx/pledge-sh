package gcp

// What Google documents about post-quantum key exchange on its load
// balancers. Every name below was read from a primary source on 3 December
// 2026; none is inferred. Update them here, and only here.
//
// Sources:
//
//	[proto]  The Compute Engine API definition Google publishes:
//	         https://github.com/googleapis/googleapis/blob/8630e245fdf1c06def10bc50bbe77ced58ba537c/google/cloud/compute/v1/compute.proto
//	         (message SslPolicy, enum PostQuantumKeyExchange; commit of 3 December 2026).
//	[tf]     The Terraform provider's generated reference for google_compute_ssl_policy:
//	         https://github.com/hashicorp/terraform-provider-google/blob/85f8fdda0ce5973ea74b4b43623ab2d1263bd721/website/docs/r/compute_ssl_policy.html.markdown
//	         (commit of 3 December 2026). The field arrived in provider 7.34.0 of 27 May 2026
//	         (CHANGELOG_v7.md, pull request 27479).
//	[gcloud] `gcloud compute ssl-policies create --help`, Google Cloud SDK 570.0.0,
//	         run on 3 December 2026.
//	[kcc]    Config Connector's ComputeSSLPolicy definition:
//	         https://github.com/GoogleCloudPlatform/k8s-config-connector/blob/427c389c40111e3bef0f199f3f8f7e7d856a7abe/config/crds/resources/apiextensions.k8s.io_v1_customresourcedefinition_computesslpolicies.compute.cnrm.cloud.google.com.yaml
//	         (commit of 3 December 2026).
//
// Not read: Google's own guide, https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls.
// The host was unreachable from where this was written; a search engine's
// summary of it agreed with [proto] and is not relied on for anything here.
//
// What [proto] says, word for word: the setting "Controls whether the load
// balancer negotiates X25519MLKEM768 key exchange when clients advertise
// support for it. When set to DEFAULT, or if no SSL Policy is attached to the
// target proxy, the load balancer disallows X25519MLKEM768 key exchange
// before October 2026, and allows it afterward. When set to ENABLED, the load
// balancer allows X25519MLKEM768 key exchange. When set to DEFERRED, the load
// balancer disallows X25519MLKEM768 key exchange until October 2027, and
// allows it afterward."
//
// There is no named post-quantum policy or profile on Google Cloud: the
// profiles (COMPATIBLE, MODERN, RESTRICTED, FIPS_202205, CUSTOM) choose
// cipher suites, and the setting below is separate from them. Nothing in
// these sources lets a customer refuse clients that offer only classical
// groups, and none names a hybrid other than X25519MLKEM768.
const (
	// PQField is the Terraform argument of google_compute_ssl_policy and
	// google_compute_region_ssl_policy. [tf]
	PQField = "post_quantum_key_exchange"
	// PQFlag is the gcloud flag of `compute ssl-policies create` and `update`. [gcloud]
	PQFlag = "--post-quantum-key-exchange"

	// Enabled allows X25519MLKEM768. [proto] [tf] [gcloud]
	Enabled = "ENABLED"
	// Default is what applies when the setting is absent, and when a target
	// proxy has no SSL policy: disallowed before October 2026, allowed
	// afterward. [proto]
	Default = "DEFAULT"
	// Deferred disallows X25519MLKEM768 until October 2027. [proto]
	Deferred = "DEFERRED"

	// TFProviderWithPQ is the first hashicorp/google provider release with
	// PQField. [tf]
	TFProviderWithPQ = "7.34.0"
)

// documentedDefault is how findings describe the default. It restates
// [proto] and makes no claim about what a load balancer does today.
const documentedDefault = "Google documents that a load balancer with this setting at DEFAULT, or with no SSL policy, disallowed X25519MLKEM768 before October 2026 and allows it afterward"

// notProved ends every finding that rests on documentation alone.
const notProved = "Pledge has not tested this against Google Cloud. Nominate a staging endpoint in .pledge/policy.yaml to have the handshake measured."
