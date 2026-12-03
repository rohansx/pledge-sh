package realrepo

// Pinned repositories for the infrastructure stacks: Envoy bootstraps,
// Kubernetes ingress manifests, and AWS load balancer listeners in Terraform
// and CloudFormation. Each was chosen because it sets the TLS options the
// stack edits, in a file its owners wrote for real use.
var (
	// Envoy/envoy.yaml: a static bootstrap whose TLS listener pins
	// ecdh_curves to "P-256" and loads its certificate from files.
	KongGatewayDemoEnvoy = Pin{"madhon/KongGatewayDemo", "943bc4dc93ede5fabf3b85b48069ecd670c705b3"}
	// deploy/envoy/envoy.yaml: one TLS listener with pinned protocol versions
	// and three upstream clusters sharing classical ecdh_curves through a
	// YAML anchor; certificates come from SDS.
	EnchantedProxyEnvoy = Pin{"EternisAI/enchanted-proxy", "21f687302fe22ff8e9aa036330384512dfac3c2f"}

	// nginx-ingress-controller.yaml: an ingress-nginx ConfigMap with
	// ssl-protocols "TLSv1.2" and classical ssl-ecdh-curve, next to a
	// controller Deployment pinned to 0.47.0.
	NginxIngressControllerAction = Pin{"NickKeller/NginxIngressController", "ac9803a761c9e83dcf618ae64e9bc2641e2ef75b"}
	// apps/ingress/ingress-nginx/app/helmvalues.yaml: Helm values for the
	// ingress-nginx chart with the same keys under controller.config.
	GitopsExamplesIngress = Pin{"sergelogvinov/gitops-examples", "8258cee45d25ea77bb31a5f032f8ae92f03d912d"}

	// load_balancer.tf: two ALB HTTPS listeners with a literal
	// "ELBSecurityPolicy-2016-08" beside NLB TCP listeners that carry no TLS.
	TFEnterpriseHVD = Pin{"hashicorp/terraform-aws-terraform-enterprise-hvd", "e7157d07a2b3a1576817f9312030c973d2f5420f"}
	// main.tf: ssl_policy = var.https_ssl_policy, with the default in variables.tf.
	CloudposseALB = Pin{"cloudposse/terraform-aws-alb", "4dda7712b87aa2fb38d17db244d792a8fd64bab5"}
	// CloudFormation in YAML: seven templates with an HTTPS listener.
	WiddixCFN = Pin{"widdix/aws-cf-templates", "25d193a7bfba38e5e3a79bf980b4fc6de39684ae"}
	// CloudFormation in JSON: cloud-formation/load-balancer.json.
	XianbridalCFN = Pin{"Intai/xianbridal-co-nz", "6976dae173413cc91bea13f6c7fd1cba2f08378e"}
)
