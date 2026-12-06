package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

const cnsa2 = "version: 1\nkey_exchange:\n  profile: cnsa2\n"

// Envoy cases pin the image already in the local cache.
var envoyImage = map[string]string{"test_image": "envoyproxy/envoy:v1.37-latest"}

func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	Register(
		// HAProxy.
		Case{ID: "haproxy-rustyip", Stack: "haproxy", Pin: pin(realrepo.RustyIPHAProxy), File: "haproxy/haproxy.cfg",
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "A real haproxy.cfg with ssl-default-bind-curves pinned to classical groups."},
		Case{ID: "haproxy-rustyip-ansible-template", Stack: "haproxy", Pin: pin(realrepo.RustyIPHAProxy),
			File: "deploy/ansible/roles/app/templates/haproxy.cfg.j2", Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "The same setting inside a Jinja template, which cannot be started as it stands."},
		Case{ID: "haproxy-shoestring-trap", Stack: "haproxy", Pin: pin(realrepo.ShoeStringHAProxy), File: "e2e/conf/haproxy/haproxy.cfg",
			Want: fix.Fixed, WantCode: finding.FallbackTrap, WantDiff: []string{"X25519MLKEM768/"},
			Why: "The hybrid is already listed, colon-separated: the silent fallback trap in a real repository."},

		// Apache httpd.
		Case{ID: "apache-wp-app-api", Stack: "apache", Pin: pin(realrepo.WPAppAPIApache), File: "ssl-params.conf",
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "A snippet that no file includes by name; it governs the virtual hosts beside it."},
		Case{ID: "apache-jblond-trap", Stack: "apache", Pin: pin(realrepo.JBlondApache), File: "config/ssl.conf",
			Want: fix.Fixed, WantCode: finding.FallbackTrap, WantDiff: []string{"X25519MLKEM768/"},
			Why: "The fallback trap on mod_ssl."},
		Case{ID: "apache-h5bp-strict", Stack: "apache", Pin: pin(realrepo.H5BPApache), File: "h5bp/tls/policy_strict.conf",
			Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "Set through the older ECDHParameters command."},

		// Envoy.
		Case{ID: "envoy-kong-demo", Stack: "envoy", Pin: pin(realrepo.KongGatewayDemoEnvoy), File: "Envoy/envoy.yaml", Attrs: envoyImage,
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "ecdh_curves pinned to P-256 in a real bootstrap file."},
		Case{ID: "envoy-kong-demo-cnsa2", Stack: "envoy", Pin: pin(realrepo.KongGatewayDemoEnvoy), File: "Envoy/envoy.yaml", Attrs: envoyImage,
			Policy: cnsa2, Want: fix.Blocked,
			Why: "Envoy 1.37 refuses to start with SecP384r1MLKEM1024: the honest outcome is a blocker."},

		// Kubernetes ingress.
		Case{ID: "k8s-ingress-nginx-old-controller", Stack: "k8s-ingress", Pin: pin(realrepo.NginxIngressControllerAction),
			File: "nginx-ingress-controller.yaml", Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "Controller 0.47 links OpenSSL 1.1.1; a ConfigMap edit cannot help."},
		Case{ID: "k8s-ingress-nginx-helm-values", Stack: "k8s-ingress", Pin: pin(realrepo.GitopsExamplesIngress),
			File: "apps/ingress/ingress-nginx/app/helmvalues.yaml", Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "ssl-ecdh-curve under controller.config in Helm values."},

		// AWS load balancers: nothing can run in a container.
		Case{ID: "aws-alb-terraform-no-staging", Stack: "aws-lb", Pin: pin(realrepo.TFEnterpriseHVD), File: "load_balancer.tf", Line: 186,
			Want: fix.Unverified,
			Why:  "A managed listener with no staging endpoint nominated: Pledge must not claim a fix."},
		Case{ID: "aws-alb-cloudformation-no-staging", Stack: "aws-lb", Pin: pin(realrepo.XianbridalCFN), File: "cloud-formation/load-balancer.json",
			Want: fix.Unverified,
			Why:  "The same, in a CloudFormation JSON template."},

		// Go services, Caddy and Traefik.
		Case{ID: "go-httpproxy-real-binary", Stack: "go", Pin: pin(realrepo.GoHTTPProxy), File: "examples/go-httpproxy-demo/main.go",
			Want: fix.Fixed, WantCode: finding.PinnedClassical, WantDiff: []string{"X25519MLKEM768"},
			Why: "The repository's own program is compiled and started; CurvePreferences pins P-521, P-384 and P-256."},
		Case{ID: "go-fed-testsuite", Stack: "go", Pin: pin(realrepo.GoFedTestsuite), File: "main.go",
			Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "A pinned list on an http.Server with no go.mod and no Dockerfile."},
		Case{ID: "caddy-x86pup", Stack: "caddy", Pin: pin(realrepo.X86pupInfrastructure), File: "matrix.girlboss.ceo/etc/caddy/Caddyfile", Line: 48,
			Want: fix.Fixed, WantDiff: []string{"x25519mlkem768"},
			Why: "curves secp384r1 in a site's tls block."},
		Case{ID: "traefik-homeserver-toml", Stack: "traefik", Pin: pin(realrepo.HomeserverCompose), File: "docker/traefik/config/tls.toml",
			Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "curvePreferences in a dynamic TOML file."},
		Case{ID: "traefik-option-on-defaults", Stack: "traefik", Pin: pin(realrepo.PKITraefikMTLS), File: "traefik_files/config/dyn/conf_dynamic.toml", Line: 3,
			Want: fix.Fixed, WantDiff: []string{"X25519MLKEM768"},
			Why: "A TLS option with no curve list: the default negotiates the hybrid but accepts clients the profile refuses."},

		// SSH (version 2).
		Case{ID: "ssh-eventgen-kex", Stack: "openssh", Pin: pin(realrepo.SplunkEventgen), File: "dockerfiles/sshd_config", Line: 15,
			Want: fix.Fixed, WantCode: finding.SSHKexClassical, WantDiff: []string{"mlkem768x25519-sha256"},
			Why: "KexAlgorithms pinned to classical exchanges in a real sshd_config."},
		Case{ID: "ssh-eventgen-hostkey", Stack: "openssh", Pin: pin(realrepo.SplunkEventgen), File: "dockerfiles/sshd_config", Line: 12,
			Want: fix.Fixed, WantCode: finding.SSHHostKeyClassical, WantDiff: []string{"HostKey"},
			Why: "Staged host key rotation, phase one: the hybrid key is added and the old keys stay."},
		Case{ID: "ssh-drduh-kex", Stack: "openssh", Pin: pin(realrepo.DrduhConfig), File: "sshd_config", Line: 10,
			Want: fix.Fixed, WantDiff: []string{"mlkem768x25519-sha256"},
			Why: "A widely copied hardening config."},
		Case{ID: "ssh-mgcrea-prefixed-template-1604", Stack: "openssh", Pin: pin(realrepo.MgcreaPlaybooks), File: "roles/system/ssh/templates/16.04/ssh_sshd_config.j2", Line: 108,
			Want: fix.Blocked, WantCode: finding.SSHTooOld,
			Why: "An Ansible template named ssh_sshd_config.j2 (not read before 6 December 2026) under a directory named 16.04: Ubuntu 16.04 ships OpenSSH 7.2p2, which refuses to start on a KexAlgorithms name it does not know. Blocked, naming the release."},
		Case{ID: "ssh-trellis-ansible-defaults", Stack: "openssh", Pin: pin(realrepo.RootsTrellis), File: "roles/sshd/defaults/main.yml", Line: 38,
			Want: fix.Fixed, WantDiff: []string{"roles/sshd/defaults/main.yml"},
			Why: "The list is rendered by a Jinja template from Ansible defaults; the defaults file is what must change."},
		Case{ID: "ssh-bastion-template-code", Stack: "openssh", Pin: pin(realrepo.OVHBastion), File: "etc/ssh/sshd_config.tmpl", Line: 1,
			Want: fix.Blocked,
			Why:  "The list is produced by template code: nothing can be traced, so nothing is guessed."},

		// Authentication (version 3).
		Case{ID: "pki-certmanager-ca-p256", Stack: "pki", Pin: pin(realrepo.MinioOperator),
			File: "examples/kustomization/tenant-certmanager/tenant-certmanager-ca-certificate.yaml",
			Want: fix.Fixed, WantCode: finding.CAKeyClassical, WantDiff: []string{"384"},
			Why: "A cert-manager CA on P-256 moves to the P-384 stopgap."},
		Case{ID: "jwt-es256-report-only", Stack: "jwt", Pin: pin(realrepo.AppleAuthNode), File: "src/token.js",
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "Token signing has no safe automatic change: the outcome is a blocker report and no diff."},
		Case{ID: "jwt-pyapns2-credentials-py", Stack: "jwt", Pin: pin(realrepo.PyAPNs2), File: "apns2/credentials.py", Line: 13,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "The ES256 constant and the jwt.encode call that reads it live in apns2/credentials.py, source code that the secret-path filter used to refuse. Read now; reported, never changed."},
		Case{ID: "jwt-pygithub-cross-file-constant", Stack: "jwt", Pin: pin(realrepo.PyGithub), File: "github/Consts.py", Line: 192,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "DEFAULT_JWT_ALGORITHM = \"RS256\" in a module that imports no JWT library, read as Consts.DEFAULT_JWT_ALGORITHM by github/Auth.py, which imports PyJWT. Reported at the definition, never changed."},
		Case{ID: "jwt-domeos-jjwt-forname", Stack: "jwt", Pin: pin(realrepo.Domeos), File: "src/main/java/org/domeos/framework/api/service/token/impl/TokenServiceImpl.java", Line: 249,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "jjwt SignatureAlgorithm.forName(\"RS256\"): the algorithm as a string, not the enum constant. Missed before 5 December 2026. Reported, never changed."},
		Case{ID: "jwt-shoreline-go-config-field", Stack: "jwt", Pin: pin(realrepo.Shoreline), File: "shoreline.go", Line: 72,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "Go: current.Algorithm = \"RS256\" in package main, passed as config.Algorithm to jwt.GetSigningMethod in user/token.go (golang-jwt). Reported at the assignment; the RSA key size is not in the source. Never changed."},
		Case{ID: "jwt-cservice-go-config-key", Stack: "jwt", Pin: pin(realrepo.CserviceAPI), File: "config.yml.example", Line: 16,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "Go: ServiceJWTSigningMethod K = `service.jwt.signing_method`, read as .GetString() by jwt.GetSigningMethod in internal/helper/jwt.go; the example configuration sets signing_method: RS256 (its code default, HS256, is out of scope). Reported at the config line, never changed."},
		Case{ID: "jwt-restaurant-spring-value-default", Stack: "jwt", Pin: pin(realrepo.RestaurantPlatform), File: "app/api/src/main/java/com/restaurant/platform/config/SecurityConfig.java", Line: 59,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "@Value(\"${app.security.jwt.signing-algorithm:ES256}\") on the field Spring Security's SignatureAlgorithm.valueOf reads (through trim().toUpperCase()) to verify Supabase tokens. The default decides wherever the property is unset. Reported, never changed."},
		Case{ID: "jwt-vas3k-django-settings", Stack: "jwt", Pin: pin(realrepo.Vas3kClub), File: "club/settings.py", Line: 270,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "OPENID_JWT_ALGORITHM = \"RS256\" in Django settings, read as settings.OPENID_JWT_ALGORITHM by the Authlib OpenID provider. Reported, never changed."},
		Case{ID: "jwt-webthings-cross-file-constant", Stack: "jwt", Pin: pin(realrepo.WebThingsGateway), File: "src/ec-crypto.ts", Line: 92,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "export const JWT_ALGORITHM = 'ES256' in a module that imports no JWT package, read as ec.JWT_ALGORITHM by the jsonwebtoken model. Reported, never changed."},
		Case{ID: "jwt-dell-omnia-env-default", Stack: "jwt", Pin: pin(realrepo.DellOmnia), File: "src/build_stream/app/api/auth/jwt_handler.py", Line: 83,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "algorithm=os.getenv(\"JWT_ALGORITHM\", \"RS256\"): the default is what signs wherever the variable is unset. Reported with the variable named, never changed."},
		Case{ID: "jwt-hasura-backend-plus-env-getter", Stack: "jwt", Pin: pin(realrepo.HasuraBackendPlus), File: "src/shared/config/authentication/jwt.ts", Line: 12,
			Want: fix.Blocked, WantCode: finding.JWTAlgClassical,
			Why: "A config getter returns process.env.JWT_ALGORITHM || 'RS256', and the jose module reads CONFIG_JWT.ALGORITHM. Reported at the getter, never changed."},
	)
}
