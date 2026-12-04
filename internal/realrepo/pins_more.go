package realrepo

// Repositories pinned for the second batch of evaluation cases. Each was
// found by searching public code for the setting its stack edits, and its
// expected outcome was written down before the engine ran on it.
var (
	// nginx.
	// A hardening config that already puts the hybrid in its own tuple and
	// keeps X25519 and P-256 behind it.
	NginxSecureConfig = Pin{"stylersnico/nginx-secure-config", "44f37a899c4750e74aca83c12d275723865caa30"}
	// A Django site's nginx.conf: the hybrid is listed, colon-separated.
	Metron = Pin{"Metron-Project/metron", "38f0f7f3632eda3319a183572d894374512204e9"}
	// Jinja templates of nginx sites: one stops at TLS 1.2, one leaves the
	// group list to the library on purpose.
	FrappeBench = Pin{"frappe/bench", "644381b94fcb59ab152f0c232c310b7f1ebec6ae"}

	// HAProxy.
	// A charm's Jinja template of haproxy.cfg with the hybrid in the same tier
	// as classical curves; the binds live in other templates.
	HAProxyOperator = Pin{"canonical/haproxy-operator", "69fb13b2f0a4df15ce0a79de3f4689dbb66fc36e"}
	// A benchmark config: TLS 1.3 only, curves pinned to X25519, a loopback
	// bind and a certificate path that exists only while the benchmark runs.
	Routez = Pin{"endel/routez", "dd649c1d16fedbff1730a4703475b496916bce6c"}
	// Two haproxy.cfg files; one binds TLS with no TLS settings at all.
	TrafficCameras = Pin{"frankhereford/traffic-cameras", "7db9f643a111b090096d06a8b4c8d18305abf64e"}

	// Apache httpd.
	// The options file certbot installs on every Apache host it manages.
	Certbot = Pin{"certbot/certbot", "20544631bbcb6c1b76fc2673877a5bc3efa11809"}
	// A Salt-managed file with two branches chosen by operating system
	// release: OpenSSL 3.5 (hybrid listed, colon-separated) and OpenSSL 3.0.
	OpenContractingDeploy = Pin{"open-contracting/deploy", "9c524d42397bf9b0d98f7682d1a4de07621d9675"}
	// A Salt formula whose Curves line is joined from a loop over pillar data.
	SaltFormulaApache = Pin{"salt-formulas/salt-formula-apache", "d393507a6b290069493f866abcee9f58fcdcc564"}
	// A TLS 1.3-only ssl.conf with classical Curves.
	ModClusterExamples = Pin{"modcluster/mod_cluster-examples", "12c1ae6c58e2281517c53eca127931642aebefa1"}

	// Envoy: mutual TLS listeners with certificates from SPIRE over SDS, and
	// ecdh_curves written as one colon-joined list item.
	SpireExamples = Pin{"spiffe/spire-examples", "723c9ccece040f3a0c364c9b73669c52a4ca4548"}

	// Kubernetes ingress.
	// Helm environment values: ssl-ecdh-curve directly under "ingress-nginx".
	DigitDevOps = Pin{"egovernments/DIGIT-DevOps", "d1afa1fc19eb486ca0e494ddb2fa7529c4369fb0"}
	// Helm values for the F5 controller: controller.config.entries with
	// brainpool curves.
	ZetaGuardHelm = Pin{"gematik/zeta-guard-helm", "7912f97b794c25dedbf52a45e328c9204ffd0198"}

	// Caddy and Traefik.
	CFReporting = Pin{"gladston3/cf-reporting", "3d93f278031a7feced0029857b02ec5b724a8d2e"}
	MarsServer  = Pin{"borjapazr/mars-server", "dd9377ec368439727e63c4273c8d8f84e71eb774"}
	// The hybrid is first, and X25519 and P-256 are kept behind it.
	FFMUCSalt = Pin{"freifunkMUC/ffmuc-salt-public", "850ed94337c503666b108549eb855d7d0896801b"}

	// OpenSSH.
	// One Ed25519 host key with HostKeyAlgorithms pinned to it.
	GentooInstall = Pin{"oddlama/gentoo-install", "6632996da3f24b234d55623537ea325376036f13"}
	// A hardening script that installs its sshd_config on Ubuntu 16.04 and 18.04.
	JShielder = Pin{"Jsitech/JShielder", "d6495cfede7d0f557c49d68d8a4403d0c26fec76"}
	// An Ansible role whose template builds the KexAlgorithms line with an
	// inline expression over a defaults list that already leads with the hybrid.
	AnsibleRoleHardening = Pin{"konstruktoid/ansible-role-hardening", "d237a721944a38ccff6b9efa2d2b564a3e982c38"}

	// Java.
	// Distroless Java 17 with brainpool and finite-field groups in the ENTRYPOINT.
	CWAServer = Pin{"corona-warn-app/cwa-server", "c61d55f6f83b6d005cb6aca9e9b455afac572d72"}
	// Temurin 21 JRE with brainpool groups first.
	MessengerProxy = Pin{"tim-ref/messenger-proxy", "b4efd9129d844696fe4dce72cfc27061a8ef0ebf"}

	// Go.
	SolaceExporter = Pin{"solacecommunity/solace-prometheus-exporter", "259020311bee3116953086292350882eabaee908"}
	AuthEnvoy      = Pin{"jcmturner/authenvoy", "9b50a1c6c6700b6eecc3aceec487892be2d55947"}

	// AWS load balancers.
	// Already on a post-quantum policy.
	ClojarsInfrastructure = Pin{"clojars/infrastructure", "5b034a14c630a0fff74e0825e649722c0437d30c"}
	MirageECS             = Pin{"acidlemon/mirage-ecs", "786c22b9f3492fadca4007cb808803159052af9c"}

	// Certificates and tokens.
	Registryman        = Pin{"kubermatic-labs/registryman", "9dee54f619bd79967d8dada7eb2d5a072526cae1"}                   // cert-manager CA, P-256
	TyphoonBootstrap   = Pin{"poseidon/terraform-render-bootstrap", "573bedb51da60ac6805464123f95c745b24dc3bf"}           // Terraform CA, RSA-2048
	GeolocationConsole = Pin{"transistorsoft/background-geolocation-console", "5aa8518390dee634a5307ee1ad6ac46b910f2054"} // jsonwebtoken, RS256

	// Node.js and Python.
	// ecdhCurve joined from one of two arrays chosen at run time; Debian 12 image.
	IntelPCCS = Pin{"intel/confidential-computing.tee.dcap.pccs", "07302fe251717b11758beed9a20a00955aea1146"}
	// ssl.PROTOCOL_TLSv1_2 contexts with set_ecdh_curve('prime256v1').
	AN2LinuxServer = Pin{"rootkiwi/an2linuxserver", "eaf21af1aff6a2a5572dccec3c9d388ca1bcbf5a"}
)
