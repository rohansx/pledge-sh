package realrepo

// Pinned repositories for the Google Cloud and Azure load balancer stacks.
// Each was chosen because its owners wrote the TLS policy for real use.
var (
	// Google Cloud, Terraform: five google_compute_ssl_policy resources that
	// set post_quantum_key_exchange = "ENABLED", and target HTTPS proxies
	// that take their policy from a module output or a conditional local.
	SigstoreTerraformModules = Pin{"sigstore/terraform-modules", "39f535759b05d8515a60c961629700c75c3f3a43"}
	// Google Cloud, Terraform: main.tf declares one SSL policy (MODERN,
	// TLS_1_2) with no post-quantum setting and one target HTTPS proxy that
	// references it.
	Singhritesh85DevOps = Pin{"singhritesh85/DevOps-Project", "fbebd556a5a0d46863117bfafae13bed6e3d0576"}    // ALB module ssl_policy has no default; main/ passes var.ssl_policy[0], set as a list in terraform.tfvars
	AyubfarahhECS       = Pin{"ayubfarahh/ECS-Project", "834c63eaed5706b055e2d6b5418719aaef55ebdd"}          // ALB module ssl_policy from the root variable, which nothing sets
	HorizonSDV          = Pin{"GoogleCloudPlatform/horizon-sdv", "af1fd6fad7b23a2bd83301319f6f2ea39de8fba1"} // sdv-ssl-policy module, called from modules/base, which pins hashicorp/google 7.12.0
	PiDelivery          = Pin{"GoogleCloudPlatform/pi-delivery", "947e3f7682417c118476521f8758104e922252c1"}
	// Google Cloud, gcloud in a script: kubernetes/create_ssl_policy.sh runs
	// `gcloud compute ssl-policies create` across continuation lines.
	KatagoServer = Pin{"katago/katago-server", "eb0996d8df2f1b40624a55b3c9f4f0513f96e0c2"}
	// Google Cloud, Config Connector: a ComputeSSLPolicy manifest under
	// examples/landing-zone-v2/configconnector/tier3/ssl-policies.
	PubsecDeclarativeToolkit = Pin{"GoogleCloudPlatform/pubsec-declarative-toolkit", "17ecd3a4fc89a527f81b59fc1f9d15e1dd669e41"}

	// Azure, Terraform: terraform/hub/application_gateway.tf sets the
	// predefined policy AppGwSslPolicy20170401S (TLS 1.2 at most) on a WAF_v2
	// gateway whose listeners come from a dynamic block.
	HubAndSpokeAKS = Pin{"end-of-game/hub-and-spoke-aks", "00f43d9e6442e4e15755a7bad15d98653f09429d"}
	// Azure, Terraform: main.tf sets AppGwSslPolicy20220101 (TLS 1.2 and 1.3)
	// on a gateway whose TLS listeners an ingress controller adds later.
	AKSArgo = Pin{"24may/aks-argo", "663a11d042efd1880a6c1377acf605930f113ea4"}
	// Bicep Application Gateways: a TLS 1.2-only predefined policy, a 2022 policy, and a conditional sslPolicy expression.
	// AWS CDK programs: SslPolicy.RECOMMENDED_TLS in TypeScript (aws-cdk-lib ^2.278.0) and Python (==2.273.0).
	TriviaGameCDK     = Pin{"aws-samples/aws-reinvent-trivia-game", "991b98e534cca1e7ac1f2bf0ab93dcd953382e8a"}
	DatagovmyAI       = Pin{"data-gov-my/datagovmy-ai", "bd545c86cb1797617430bcb2fc4fe703ec42aafa"}
	MassimoCAppGwAPIM = Pin{"MassimoC/bicep-appgw-apim", "9bc4d2e260c42324ba5f1fe66cb90f6c0924fa17"}
	WarnerAZ305       = Pin{"timothywarner/az305", "f1dac63440bdff4359294c400acb349c6f12671c"}
	ACALandingZone    = Pin{"Azure/aca-landing-zone-accelerator", "0bf8fe3ac9a46398c9aeb31808236de3261d3ba6"}
	// Azure, Terraform: a module whose ssl_policy is a dynamic block filled
	// from an object variable by conditional expressions.
	HMCTSApplicationGateway = Pin{"hmcts/terraform-module-applicationgateway", "414f1e883b88ee51cdff5d7f63aa21c42d5129f5"}
)
