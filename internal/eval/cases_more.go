package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

// The second batch. Every expected outcome here was decided by reading the
// repository, and written down, before the engine ran on it. Where the engine
// disagreed and was wrong, the expectation stayed.
func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	const compatible = "version: 1\nkey_exchange:\n  profile: compatible\n"
	override := func(expires string) string {
		return "version: 1\noverrides:\n  - path: legacy/*\n    profile: compatible\n    reason: partner gateway offers X25519 only\n    expires: " + expires + "\n"
	}
	legacy := map[string]string{"legacy/tls.conf": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768/X25519:secp384r1;\n"}

	Register(
		// nginx.
		Case{ID: "nginx-secure-config-kept-groups", Stack: "nginx", Pin: pin(realrepo.NginxSecureConfig), File: "nginx.conf", Line: 48,
			Want: fix.Fixed, WantCode: finding.ProfileMismatch, WantDiff: []string{"X25519MLKEM768/secp384r1"},
			Why: "The hybrid is already in its own tuple, but X25519 and P-256 stay enabled behind it; the aligned profile keeps P-384 only."},
		Case{ID: "nginx-metron-trap", Stack: "nginx", Pin: pin(realrepo.Metron), File: "nginx/nginx.conf", Line: 153,
			Want: fix.Fixed, WantCode: finding.FallbackTrap, WantDiff: []string{"X25519MLKEM768/"},
			Why: "The hybrid is listed first but colon-separated, so a client's X25519 key share wins."},
		Case{ID: "nginx-bench-manager-tls12-only", Stack: "nginx", Pin: pin(realrepo.FrappeBench), File: "bench/config/templates/bench_manager_nginx.conf",
			Want: fix.Fixed, WantCode: finding.TLS12Only, WantDiff: []string{"TLSv1.3"},
			Why: "ssl_protocols stops at TLS 1.2 inside a Jinja template; the directive itself is literal and can be changed."},
		Case{ID: "nginx-bench-library-defaults", Stack: "nginx", Pin: pin(realrepo.FrappeBench), File: "bench/config/templates/nginx.conf", Line: 14,
			Want: fix.Fixed, WantDiff: []string{"ssl_ecdh_curve X25519MLKEM768/secp384r1"},
			Why: "No group list on purpose: the OpenSSL defaults negotiate the hybrid but accept X25519-only clients the profile refuses."},
		Case{ID: "nginx-override-expired", Stack: "nginx", Files: legacy, File: "legacy/tls.conf", Policy: override("2026-06-30"),
			Want: fix.Fixed, WantCode: finding.ProfileMismatch, WantDiff: []string{"X25519MLKEM768/secp384r1"},
			Why: "The override that allowed the compatible profile here has expired, so the repository's profile applies again."},
		Case{ID: "nginx-override-active", Stack: "nginx", Files: legacy, File: "legacy/tls.conf", Policy: override("2027-12-31"),
			Want: fix.Ready, WantCode: finding.Ready,
			Why: "The same file while the override is in force: it matches the compatible profile and must not be touched."},

		// HAProxy.
		Case{ID: "haproxy-operator-template-trap", Stack: "haproxy", Pin: pin(realrepo.HAProxyOperator), File: "haproxy-operator/templates/haproxy.cfg.j2", Line: 53,
			Want: fix.Fixed, WantCode: finding.FallbackTrap, WantDiff: []string{"X25519MLKEM768/"},
			Why: "The fallback trap in the global section of a charm's Jinja template; the binds are in other templates."},
		Case{ID: "haproxy-routez-loopback-bind", Stack: "haproxy", Pin: pin(realrepo.Routez), File: "bench/conf/haproxy.cfg", Line: 8,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "Curves pinned to X25519 on a TLS 1.3-only bind to 127.0.0.1 with a certificate path that only exists during the benchmark."},
		Case{ID: "haproxy-traffic-cameras-defaults", Stack: "haproxy", Pin: pin(realrepo.TrafficCameras), File: "live-traffic-analysis/haproxy/haproxy.cfg", Line: 18,
			Want: fix.Fixed, WantDiff: []string{"ssl-default-bind-curves"},
			Why: "A TLS bind with no TLS settings at all: the defaults negotiate the hybrid but accept clients the profile refuses."},
		Case{ID: "haproxy-tls12-max", Stack: "haproxy", File: "haproxy.cfg", Want: fix.Fixed, WantCode: finding.TLS12Only,
			Files: map[string]string{"haproxy.cfg": "global\n    ssl-default-bind-options ssl-min-ver TLSv1.2 ssl-max-ver TLSv1.2\n    ssl-default-bind-curves X25519:secp384r1\n\ndefaults\n    mode http\n    timeout connect 5s\n    timeout client 30s\n    timeout server 30s\n\nfrontend fe\n    bind :443 ssl crt /etc/haproxy/site.pem\n    http-request return status 200 content-type text/plain string ok\n"},
			Why:   "TLS 1.3 is switched off with ssl-max-ver, so no group list can help until it is allowed again."},

		// Apache httpd.
		Case{ID: "apache-certbot-options", Stack: "apache", Pin: pin(realrepo.Certbot),
			File: "certbot/src/certbot/_internal/plugins/apache/tls_configs/current-options-ssl-apache.conf", Line: 11,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "The options file certbot installs on Apache hosts pins X25519, P-256 and P-384."},
		Case{ID: "apache-salt-branch-openssl35", Stack: "apache", Pin: pin(realrepo.OpenContractingDeploy), File: "salt/apache/files/conf/letsencrypt.conf", Line: 19,
			Want: fix.Fixed, WantCode: finding.FallbackTrap, WantDiff: []string{"X25519MLKEM768/"},
			Why: "The branch rendered on hosts with OpenSSL 3.5 lists the hybrid colon-separated."},
		Case{ID: "apache-salt-branch-openssl30", Stack: "apache", Pin: pin(realrepo.OpenContractingDeploy), File: "salt/apache/files/conf/letsencrypt.conf", Line: 26,
			Want: fix.Blocked,
			Why:  "The other branch is rendered only on hosts with OpenSSL 3.0.2, as its own comment says; a hybrid there stops httpd, so no edit is right."},
		Case{ID: "apache-salt-formula-loop", Stack: "apache", Pin: pin(realrepo.SaltFormulaApache), File: "apache/files/_ssl.conf", Line: 113,
			Want: fix.Blocked,
			Why:  "The Curves line is joined from a loop over pillar data that is not in the repository."},
		Case{ID: "apache-modcluster-tls13", Stack: "apache", Pin: pin(realrepo.ModClusterExamples), File: "tls-proxy-demo/httpd/ssl.conf", Line: 4,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "TLS 1.3 only, with classical Curves."},
		Case{ID: "apache-cnsa2", Stack: "apache", File: "ssl.conf", Policy: cnsa2, Want: fix.Fixed, WantDiff: []string{"SecP384r1MLKEM1024"},
			Files: map[string]string{"ssl.conf": "SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Curves secp384r1:secp521r1\n"},
			Why:   "The CNSA 2.0 profile on mod_ssl."},

		// Envoy.
		Case{ID: "envoy-spire-mtls-sds", Stack: "envoy", Pin: pin(realrepo.SpireExamples), File: "examples/envoy/docker/echo/conf/envoy.yaml", Line: 74, Attrs: envoyImage,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "A mutual TLS listener with certificates from SDS and the curve list written as one colon-joined item, on the Envoy image the test names."},
		Case{ID: "envoy-spire-own-image-1-25", Stack: "envoy", Pin: pin(realrepo.SpireExamples), File: "examples/envoy/docker/echo/conf/envoy.yaml", Line: 74,
			Want: fix.Blocked,
			Why:  "The same listener on the image its own Dockerfile names, Envoy 1.25.1, which does not know the hybrid group. (Written after seeing the engine's answer: a regression case.)"},

		// Kubernetes ingress.
		Case{ID: "k8s-ingress-digit-env-values", Stack: "k8s-ingress", Pin: pin(realrepo.DigitDevOps), File: "deploy-as-code/helm/environments/egov-demo.yaml", Line: 507,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "ssl-ecdh-curve directly under the ingress-nginx key of an environment values file."},
		Case{ID: "k8s-ingress-zeta-guard-brainpool", Stack: "k8s-ingress", Pin: pin(realrepo.ZetaGuardHelm), File: "charts/zeta-guard/values-demo.yaml", Line: 691,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "ssl-ecdh-curve under controller.config.entries (the F5 controller's chart), pinned to NIST and brainpool curves."},

		// AWS load balancers.
		Case{ID: "aws-alb-already-pq-policy", Stack: "aws-lb", Pin: pin(realrepo.ClojarsInfrastructure), File: "terraform/lb.tf", Line: 87,
			Want: fix.Unverified, WantCode: finding.Ready,
			Why: "The listener already names a post-quantum policy: nothing to change, and without a staging endpoint nothing proved."},
		Case{ID: "aws-alb-tfvars-through-module", Stack: "aws-lb", Pin: pin(realrepo.Singhritesh85DevOps), File: "Project-1/alb/main/terraform.tfvars", Line: 27,
			Want: fix.Unverified, WantCode: finding.ManagedPolicy,
			Why: "The ALB module's ssl_policy has no default; Project-1/alb/main passes var.ssl_policy[0], and its terraform.tfvars lists ELBSecurityPolicy-2016-08 first. Traced to that element (before 6 December 2026 this was an unresolved variable); no staging endpoint, so nothing is changed."},
		Case{ID: "aws-alb-root-variable-unset", Stack: "aws-lb", Pin: pin(realrepo.AyubfarahhECS), File: "terraform/modules/alb/main.tf", Line: 61,
			Want: fix.Blocked,
			Why:  "The module's ssl_policy comes from the root module's variable, which has no default and which no tfvars sets: the policy is chosen when Terraform runs, so it is not known."},
		Case{ID: "aws-cdk-typescript-recommended-tls", Stack: "aws-lb", Pin: pin(realrepo.TriviaGameCDK), File: "trivia-backend/cdk/ecs-service-blue-green.ts", Line: 133,
			Want: fix.Unverified, WantCode: finding.ManagedPolicy,
			Why: "A CDK program: elb.SslPolicy.RECOMMENDED_TLS (ELBSecurityPolicy-TLS13-1-2-2021-06) on the production listener. The member is read through the CDK enum; aws-cdk-lib ^2.278.0 has the post-quantum members, but with no staging endpoint nothing is changed or proved."},
		Case{ID: "aws-cdk-python-policy-constant", Stack: "aws-lb", Pin: pin(realrepo.DatagovmyAI), File: "infra/stacks/platform.py", Line: 30,
			Want: fix.Unverified, WantCode: finding.ManagedPolicy,
			Why: "A Python CDK module constant TLS_POLICY = elbv2.SslPolicy.RECOMMENDED_TLS, read by the platform's listeners. No staging endpoint, so nothing is changed."},
		Case{ID: "aws-alb-mirage-tls13-policy", Stack: "aws-lb", Pin: pin(realrepo.MirageECS), File: "terraform/alb.tf", Line: 63,
			Want: fix.Unverified, WantCode: finding.ManagedPolicy,
			Why: "A TLS 1.3 policy without post-quantum groups, and no staging endpoint."},

		// Go, Caddy, Traefik.
		Case{ID: "go-solace-exporter", Stack: "go", Pin: pin(realrepo.SolaceExporter), File: "internal/exporter/tlsServer.go", Line: 60,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "CurvePreferences pinned to the NIST curves in a module whose dependencies cannot be fetched in the test container."},
		Case{ID: "go-authenvoy", Stack: "go", Pin: pin(realrepo.AuthEnvoy), File: "httphandling/tls.go", Line: 67,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "The same pin in a module that declares go 1.15."},
		Case{ID: "go-godebug-off-in-gomod", Stack: "go", File: "go.mod", Line: 5, Want: fix.Fixed, WantCode: finding.PQDisabled, WantDiff: []string{"-godebug tlsmlkem=0"},
			Files: map[string]string{
				"go.mod":  "module example.test/web\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
				"main.go": "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\n\nfunc main() {\n\tsrv := &http.Server{Addr: \":8443\", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}\n\tsrv.ListenAndServeTLS(\"tls.crt\", \"tls.key\")\n}\n"},
			Why: "The hybrid is switched off by a godebug line in go.mod; the flag has to go."},
		Case{ID: "go-godebug-outbound-grafana-zabbix", Stack: "go", Pin: pin(realrepo.GrafanaZabbix), File: "go.mod", Line: 9, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.PQDisabled,
			Why: "godebug tlsmlkem=0 in the go.mod of a Grafana plugin that only dials out, set on purpose (a comment names servers that mishandle large records). Go's default client with the setting confirms the hybrid is off; removing it brings the hybrid back but leaves Go's own list, and no single tls.Config exists to set the profile's, so the job is blocked, saying both."},
		Case{ID: "go-godebug-off-server-endpoint", Stack: "go", File: "main.go", Want: fix.Fixed, WantCode: finding.PQDisabled, WantDiff: []string{"-godebug tlsmlkem=0"},
			Files: map[string]string{
				"go.mod":  "module example.test/web\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
				"main.go": "package main\n\nimport (\n\t\"crypto/tls\"\n\t\"net/http\"\n)\n\nfunc main() {\n\tsrv := &http.Server{Addr: \":8443\", TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}\n\tsrv.ListenAndServeTLS(\"tls.crt\", \"tls.key\")\n}\n"},
			Why: "The same tree seen from the server: nothing is pinned there, so the confirmed finding must name the godebug flag, not a classical pin."},
		Case{ID: "caddy-cf-reporting", Stack: "caddy", Pin: pin(realrepo.CFReporting), File: "caddy/Caddyfile.http01", Line: 15,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"x25519mlkem768"},
			Why: "curves x25519 secp256r1 secp384r1 in a site's tls block."},
		Case{ID: "caddy-compatible-profile", Stack: "caddy", File: "Caddyfile", Policy: compatible, Want: fix.Fixed, WantDiff: []string{"x25519mlkem768 x25519 secp384r1"},
			Files: map[string]string{"Caddyfile": "shop.test {\n\ttls /etc/tls/tls.crt /etc/tls/tls.key {\n\t\tcurves x25519 secp384r1\n\t}\n\trespond \"ok\"\n}\n"},
			Why:   "The compatible profile keeps X25519 behind the hybrid."},
		Case{ID: "traefik-mars-server", Stack: "traefik", Pin: pin(realrepo.MarsServer), File: "services/traefik/rules/rules.yml", Line: 18,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "curvePreferences pinned to P-521 and P-384 in a dynamic YAML file."},
		Case{ID: "traefik-ffmuc-kept-groups", Stack: "traefik", Pin: pin(realrepo.FFMUCSalt), File: "stacks/mail01/traefik/dynamic_conf.yml", Line: 12,
			Want: fix.Fixed, WantCode: finding.ProfileMismatch, WantDiff: []string{"-        - X25519\n"},
			Why: "The hybrid is first, but X25519 and P-256 are kept behind it."},
		Case{ID: "traefik-already-ready", Stack: "traefik", File: "dynamic/tls.yml", Want: fix.Ready, WantCode: finding.Ready,
			Files: map[string]string{"dynamic/tls.yml": "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      curvePreferences:\n        - X25519MLKEM768\n        - CurveP384\n"},
			Why:   "Already what the profile calls for."},

		// SSH.
		Case{ID: "ssh-gentoo-install-kex", Stack: "openssh", Pin: pin(realrepo.GentooInstall), File: "contrib/sshd_config", Line: 20,
			Want: fix.Fixed, WantCode: finding.SSHKexClassical, WantDiff: []string{"mlkem768x25519-sha256"},
			Why: "KexAlgorithms pinned to curve25519 and a finite-field exchange."},
		Case{ID: "ssh-gentoo-install-hostkey-pinned-algs", Stack: "openssh", Pin: pin(realrepo.GentooInstall), File: "contrib/sshd_config", Line: 14,
			Want: fix.Fixed, WantCode: finding.SSHHostKeyClassical, WantDiff: []string{"+HostKeyAlgorithms ssh-mldsa44-ed25519"},
			Why: "HostKeyAlgorithms is pinned to Ed25519: adding a hybrid key file is useless unless the new type is added to that list too."},
		Case{ID: "ssh-jshielder-ubuntu-1604", Stack: "openssh", Pin: pin(realrepo.JShielder), File: "UbuntuServer_16.04LTS/templates/sshd_config", Line: 8,
			Want: fix.Blocked,
			Why:  "The script installs this file on Ubuntu 16.04 (OpenSSH 7.2), where an unknown KexAlgorithms name stops sshd: no edit is safe before the hosts move."},
		Case{ID: "ssh-ansible-hardening-inline-join", Stack: "openssh", Pin: pin(realrepo.AnsibleRoleHardening), File: "defaults/main.yml", Line: 730,
			Want: fix.Fixed, WantDiff: []string{"defaults/main.yml", "-  - \"curve25519-sha256\""},
			Why: "The template joins sshd_kex_algorithms inline; the list is in defaults/main.yml, leads with the hybrid and keeps classical exchanges."},
		Case{ID: "ssh-kex-already-ready", Stack: "openssh", File: "sshd_config", Line: 2, Want: fix.Ready, WantCode: finding.SSHReady,
			Files: map[string]string{"sshd_config": "Port 22\nKexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\nPasswordAuthentication no\n"},
			Why:   "Exactly the aligned list."},

		// Certificates and tokens.
		Case{ID: "pki-registryman-ca-p256", Stack: "pki", Pin: pin(realrepo.Registryman), File: "deploy/registryman-ca-certificate.yaml",
			Want: fix.Fixed, WantCode: finding.CAKeyClassical, WantDiff: []string{"384"},
			Why: "A self-signed cert-manager CA on P-256."},
		Case{ID: "pki-typhoon-terraform-ca-rsa2048", Stack: "pki", Pin: pin(realrepo.TyphoonBootstrap), File: "tls-k8s.tf", Line: 15,
			Want: fix.Fixed, WantCode: finding.CAKeyClassical,
			Why: "The Kubernetes CA of a cluster bootstrap module is RSA-2048 in a tls_private_key resource."},
		Case{ID: "pki-ca-already-p384", Stack: "pki", File: "ca.yaml", Want: fix.Ready, WantCode: finding.AuthStopgap,
			Files: map[string]string{"ca.yaml": "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: internal-ca\nspec:\n  isCA: true\n  commonName: internal-ca\n  secretName: internal-ca\n  privateKey:\n    algorithm: ECDSA\n    size: 384\n  issuerRef:\n    name: selfsigned\n    kind: ClusterIssuer\n"},
			Why:   "Already on the stopgap."},
		Case{ID: "jwt-geolocation-console-rs256", Stack: "jwt", Pin: pin(realrepo.GeolocationConsole), File: "server/libs/jwt.js", Line: 62,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "RS256 token signing: reported, never changed."},

		// Runtimes.
		Case{ID: "node-pccs-runtime-choice", Stack: "node", Pin: pin(realrepo.IntelPCCS), File: "service/pccs_server.js", Line: 177,
			Want: fix.Blocked,
			Why:  "ecdhCurve is joined from one of two arrays chosen at run time (FIPS or not), and the image is Debian 12 with OpenSSL 3.0."},
		Case{ID: "python-an2linux-tls12-protocol", Stack: "python", Pin: pin(realrepo.AN2LinuxServer), File: "an2linuxserver.py", Line: 839,
			Want: fix.Fixed, WantCode: finding.TLS12Only,
			Why: "ssl.PROTOCOL_TLSv1_2 fixes the context at TLS 1.2; the constructor has to change before any group can."},
		Case{ID: "java-cwa-server-distroless-17", Stack: "java", Pin: pin(realrepo.CWAServer), File: "services/submission/Dockerfile", Line: 46,
			Want: fix.Unverified, WantCode: finding.LibTooOld,
			Why: "Java 17 has no ML-KEM, which the image name says; the distroless image has no compiler to start a test server in, so nothing is run and nothing is claimed."},
		Case{ID: "java-messenger-proxy-temurin-21", Stack: "java", Pin: pin(realrepo.MessengerProxy), File: "Dockerfile", Line: 32,
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "Temurin 21 has no ML-KEM, and JSSE could not meet the aligned profile on a newer JDK either."},
	)
}
