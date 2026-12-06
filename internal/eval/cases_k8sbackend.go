package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

// Kubernetes backend TLS: the ingress controller's own connection to the
// Service behind an Ingress or route. The proof is the client suite (C1 to
// C7), as for the cases in cases_clients.go and cases_outbound.go.
//
//	ingress-nginx  the proxy_ssl_* directives the controller renders for the
//	               Ingress (and a proxy_ssl_conf_command line from a
//	               snippet) on stock nginx 1.29, which proxies one request
//	               to each test server
//	Envoy Gateway  the backendTLS settings as the upstream TLS context of
//	               one cluster on stock Envoy 1.37, with the gateway's
//	               defaults (TLS 1.2 to 1.3) where a version is not written
//
// ingress-nginx has no annotation or ConfigMap key for upstream groups (read
// in its source at controller-v1.15.1), so an Ingress is fixed only where
// the repository already uses a snippet; otherwise it ends as a blocker.
//
// Every expectation below was written before the engine first ran on it.
func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	const backendIngress = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: api
  namespace: shop
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
    nginx.ingress.kubernetes.io/proxy-ssl-secret: "shop/api-upstream"
    nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"
    nginx.ingress.kubernetes.io/proxy-ssl-protocols: "TLSv1.2 TLSv1.3"
    nginx.ingress.kubernetes.io/configuration-snippet: |
      proxy_ssl_conf_command Curves X25519:prime256v1;
spec:
  ingressClassName: nginx
  rules:
  - host: api.example.test
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service: {name: api, port: {number: 8443}}
`
	const plainIngress = `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  annotations:
    nginx.ingress.kubernetes.io/backend-protocol: "HTTPS"
spec:
  rules:
  - http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service: {name: web, port: {number: 443}}
`
	Register(
		// ingress-nginx, real repositories.
		Case{ID: "k8s-backend-homelab-synology", Stack: "k8s-ingress", Pin: pin(realrepo.MacgregorHomelab),
			File: "kube/app/synology-dsm/network.yml", Line: 37, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.TLS12Only,
			Why: "proxy-ssl-secret with proxy-ssl-protocols \"TLSv1.2\": the controller renders proxy_ssl_protocols TLSv1.2, so the NAS connection is TLS 1.2 only. The chart is 4.15.1 (controller v1.15.1, OpenSSL 3.5), but no ingress-nginx key sets upstream groups and the Ingress has no snippet, so even with TLS 1.3 added the list would not be the profile's. Blocked, naming that."},
		Case{ID: "k8s-backend-ferlab-minio", Stack: "k8s-ingress", Pin: pin(realrepo.FerlabKvmDev),
			File: "kubernetes-orchestrations/minio/ingress.yml", Line: 13, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.TLS12Only,
			Why: "proxy-ssl-secret without proxy-ssl-protocols: ingress-nginx then renders its default, proxy_ssl_protocols TLSv1.2, so the backend connection never offers TLS 1.3. No route to the groups; blocked."},
		Case{ID: "k8s-backend-campuscart", Stack: "k8s-ingress", Pin: pin(realrepo.CampusCart),
			File: "k8s/ingress.yaml", Line: 7, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.TLS12Only,
			Why: "The same pattern as the MinIO case: proxy-ssl-secret and proxy-ssl-name, no proxy-ssl-protocols, so TLS 1.2 only. Blocked."},
		Case{ID: "k8s-backend-endoriumfort-helm-values", Stack: "k8s-ingress", Pin: pin(realrepo.EndoriumFortCE),
			File: "deploy/helm/endoriumfort/values.yaml", Line: 86, Direction: finding.Outbound,
			Want: fix.Blocked,
			Why:  "A chart's values.yaml sets backend-protocol HTTPS under ingress.annotations, which templates/ingress.yaml copies onto the Ingress. No proxy-ssl-secret and no snippet: nginx's default list goes out, and with no snippet to carry proxy_ssl_conf_command the job is blocked."},
		Case{ID: "k8s-backend-toboshii-plex-helmrelease", Stack: "k8s-ingress", Pin: pin(realrepo.ToboshiiHomeOps),
			File: "cluster/apps/media/plex/helm-release.yaml", Line: 54, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "A Flux HelmRelease whose inline values set backend-protocol HTTPS and carry a configuration-snippet, so a route exists. But the repository's ingress-nginx chart is 4.2.3: controller v1.3.0, measured as Alpine 3.16.0, nginx 1.19.10, OpenSSL 1.1.1q, which has no ML-KEM. Blocked on the controller, with no change."},
		Case{ID: "k8s-backend-seeded-helmfile-inline", Stack: "k8s-ingress", File: "helmfile.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"helmfile.yaml": "releases:\n- name: web\n  chart: bjw-s/app-template\n  values:\n  - ./values/common.yaml\n  - ingress:\n      main:\n        annotations:\n          nginx.ingress.kubernetes.io/backend-protocol: \"HTTPS\"\n- name: dgraph\n  chart: dgraph/dgraph\n  values:\n  - alpha:\n      ingress:\n        annotations:\n          nginx.ingress.kubernetes.io/backend-protocol: GRPC\n",
			},
			Want: fix.Blocked,
			Why:  "Seeded. helmfile inline values with backend-protocol HTTPS and no snippet: an endpoint like a HelmRelease's values, blocked because no annotation sets the groups. The GRPC release (plain h2c, as in darkn3rd/blog_tutorials' dgraph helmfile) is not an endpoint."},
		Case{ID: "k8s-backend-seeded-helm-values-snippet", Stack: "k8s-ingress", File: "chart/values.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"chart/Chart.yaml":             "apiVersion: v2\nname: app\nversion: 0.1.0\n",
				"chart/values.yaml":            "web:\n  ingress:\n    annotations:\n      nginx.ingress.kubernetes.io/backend-protocol: \"HTTPS\"\n      nginx.ingress.kubernetes.io/configuration-snippet: |\n        more_set_headers \"X-Frame-Options: DENY\";\n",
				"chart/templates/ingress.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: {{ .Release.Name }}\n  {{- with .Values.web.ingress.annotations }}\n  annotations:\n    {{- toYaml . | nindent 4 }}\n  {{- end }}\n",
			},
			Want: fix.Fixed, WantDiff: []string{"+        proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;"},
			Why: "Seeded. The same chart pattern with a configuration-snippet already in the values: the groups line is appended there and the ClientHello checked."},
		Case{ID: "k8s-backend-axiam", Stack: "k8s-ingress", Pin: pin(realrepo.Axiam),
			File: "k8s/ingress.yml", Line: 50, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.ProfileMismatch,
			Why: "proxy-ssl-protocols \"TLSv1.3\" with proxy-ssl-secret: on OpenSSL 3.5 the default group list offers the hybrid first but also X25519, P-256 and others, so the baseline shows a profile mismatch, not a pin. No key sets the groups and there is no snippet: blocked."},
		Case{ID: "k8s-backend-erlmcp-snippet", Stack: "k8s-ingress", Pin: pin(realrepo.Erlmcp),
			File: "k8s/ingress.yaml", Line: 19, Direction: finding.Outbound,
			Want: fix.Fixed, WantCode: finding.ProfileMismatch, WantDiff: []string{"+      proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;"},
			Why: "backend-protocol HTTPS with proxy-ssl-* annotations but no proxy-ssl-secret, so the controller ignores them and nginx's defaults apply (TLS 1.2 and 1.3, OpenSSL's default list). The Ingress already carries a configuration-snippet, so the groups line is added to it and proved."},
		Case{ID: "k8s-backend-erlmcp-internal", Stack: "k8s-ingress", Pin: pin(realrepo.Erlmcp),
			File: "k8s/ingress.yaml", Line: 95, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.ProfileMismatch,
			Why: "The internal Ingress: backend-protocol HTTPS, proxy-ssl-verify without a secret (ignored), no snippet. The default list does not match the profile and nothing in the repository can set it: blocked."},

		// Gateway API BackendTLSPolicy under Envoy Gateway, real repositories.
		Case{ID: "k8s-backend-policy-angelnu-unifi", Stack: "k8s-ingress", Pin: pin(realrepo.AngelnuGitops),
			File: "apps/unifi/app/BackendTLSPolicy.yaml", Line: 40, Direction: finding.Outbound,
			Want: fix.Fixed, WantDiff: []string{"+  backendTLS:", "+    ecdhCurves: [X25519MLKEM768, P-384]"},
			Why: "A BackendTLSPolicy has no group field; the GatewayClass names EnvoyProxy gateway-config, which has no backendTLS, so Envoy Gateway's defaults apply (Envoy's own list, no hybrid). backendTLS.ecdhCurves is added to that EnvoyProxy, with a note that it applies to every Gateway using it."},
		Case{ID: "k8s-backend-policy-szinn-kanidm", Stack: "k8s-ingress", Pin: pin(realrepo.SzinnHomelab),
			File: "kubernetes/main/apps/security/kanidm/app/backendtlspolicy.yaml", Line: 4, Direction: finding.Outbound,
			Want: fix.Fixed, WantDiff: []string{"+  backendTLS:"},
			Why: "Two clusters each have an EnvoyProxy named envoy, both named by their GatewayClass; the policy is under kubernetes/main, so the main cluster's EnvoyProxy is the one edited and the staging one is left alone."},
		Case{ID: "k8s-backend-policy-seeded-no-proxy", Stack: "k8s-ingress", File: "apps/policy.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"gw/class.yaml":    "apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata:\n  name: eg\nspec:\n  controllerName: gateway.envoyproxy.io/gatewayclass-controller\n",
				"apps/policy.yaml": "apiVersion: gateway.networking.k8s.io/v1\nkind: BackendTLSPolicy\nmetadata:\n  name: api\nspec:\n  targetRefs:\n  - {group: \"\", kind: Service, name: api}\n  validation:\n    hostname: api.internal\n    wellKnownCACertificates: System\n",
			},
			Want: fix.Blocked,
			Why:  "Seeded. Envoy Gateway with no EnvoyProxy: the defaults are tested, and the only route is a new controller-wide EnvoyProxy plus a parametersRef, which Pledge does not create on its own."},
		Case{ID: "k8s-backend-policy-seeded-unknown", Stack: "k8s-ingress", File: "apps/policy.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"apps/policy.yaml": "apiVersion: gateway.networking.k8s.io/v1\nkind: BackendTLSPolicy\nmetadata:\n  name: api\nspec:\n  targetRefs:\n  - {group: \"\", kind: Service, name: api}\n  validation:\n    hostname: api.internal\n    wellKnownCACertificates: System\n",
			},
			Want: fix.Unverified,
			Why:  "Seeded. Nothing names the Gateway controller that implements the policy, so which TLS stack dials the backend is not known: no rig, no change."},

		// Envoy Gateway, real repositories.
		Case{ID: "k8s-backend-eg-m00nwtchr", Stack: "k8s-ingress", Pin: pin(realrepo.M00nwtchrHomelab),
			File: "kubernetes/apps/network/envoy/gateway/envoyproxy.yaml", Line: 10, Direction: finding.Outbound,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"-      - P-256", "+      - X25519MLKEM768"},
			Why: "EnvoyProxy spec.backendTLS.ecdhCurves [X25519, P-256, P-384]: Envoy offers exactly those to every backend. The list becomes the profile's; the other two EnvoyProxy resources in the file are separate endpoints. " +
				"The first-run expectation also asked for \"+      - P-384\", which a line diff cannot show because P-384 was already the last line of the list; the expected outcome and list were unchanged, only the diff text was corrected."},
		Case{ID: "k8s-backend-eg-ewatkins", Stack: "k8s-ingress", Pin: pin(realrepo.EwatkinsTalos),
			File: "kubernetes/apps/network/envoy-gateway/gateway/envoyproxy-internal.yaml", Line: 11, Direction: finding.Outbound,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{`ecdhCurves: ["X25519MLKEM768", "P-384"]`},
			Why: "The same pin as a quoted flow list; the edit keeps the style."},
		Case{ID: "k8s-backend-eg-roib20", Stack: "k8s-ingress", Pin: pin(realrepo.Roib20Homelab),
			File: "kubernetes/cluster/active/resources/envoy-resources/base/resources/envoy/envoyproxy.yaml", Line: 7, Direction: finding.Outbound,
			Want: fix.Fixed, WantCode: finding.ProfileMismatch, WantDiff: []string{"ecdhCurves: [X25519MLKEM768, P-384]"},
			Why: "backendTLS with TLS 1.3 only and no curves. The repository pins Envoy Gateway v1.10.0, which deploys Envoy 1.40.2, and the rig now runs that release: its upstream default is X25519MLKEM768, X25519, P-256 (Envoy 1.39 and older offer X25519, P-256), so the hybrid is offered but the list is not the profile's. Revised 5 December 2026 after the rig moved from stock Envoy 1.37 to the deployed release; the earlier expectation (KX-CLIENT-PINNED) was right for Envoy 1.37. ecdhCurves is added."},
		Case{ID: "k8s-backend-eg-reddragon", Stack: "k8s-ingress", Pin: pin(realrepo.RedDragonFlux),
			File: "infrastructure/envoy-gateway/resources/gateway/public/proxy.yaml", Line: 9, Direction: finding.Outbound,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"ecdhCurves: [X25519MLKEM768, P-384]"},
			Why: "backendTLS with ALPN and TLS 1.2 to 1.3, no curves: the same default, so the same fix."},

		// Seeded trees.
		Case{ID: "k8s-backend-seeded-snippet-curves", Stack: "k8s-ingress", File: "k8s/api.yaml", Direction: finding.Outbound,
			Files: map[string]string{"k8s/api.yaml": backendIngress},
			Want:  fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"+      proxy_ssl_conf_command Curves X25519MLKEM768/secp384r1;"},
			Why: "Seeded. A configuration-snippet pins the upstream groups with proxy_ssl_conf_command Curves X25519:prime256v1; the value is changed in place."},
		Case{ID: "k8s-backend-seeded-http-snippet", Stack: "k8s-ingress", File: "k8s/web.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"k8s/web.yaml":        plainIngress,
				"k8s/controller.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ingress-nginx-controller\n  namespace: ingress-nginx\ndata:\n  http-snippet: |\n    proxy_ssl_conf_command Groups X25519:secp384r1;\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller, namespace: ingress-nginx}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: registry.k8s.io/ingress-nginx/controller:v1.13.0\n",
			},
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"+    proxy_ssl_conf_command Groups X25519MLKEM768/secp384r1;"},
			Why: "Seeded. The controller ConfigMap's http-snippet sets the upstream groups for every backend; controller v1.13.0 is OpenSSL 3.5. The ConfigMap line is changed, and the change notes that it is controller-wide."},
		Case{ID: "k8s-backend-seeded-old-controller", Stack: "k8s-ingress", File: "k8s/api.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"k8s/api.yaml":        backendIngress,
				"k8s/controller.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: registry.k8s.io/ingress-nginx/controller:v1.12.1\n",
			},
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "Seeded. The same snippet, but controller v1.12.1 is built on Alpine 3.21 with OpenSSL 3.3: no setting can make it offer the hybrid. Blocked, naming the releases built with OpenSSL 3.5."},
		Case{ID: "k8s-backend-karelgo-script-chart", Stack: "k8s-ingress", Pin: pin(realrepo.KarelgoODAP),
			File: "infrastructure/helm/minio/values.yaml", Line: 89, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "MinIO console values: backend-protocol HTTPS with a configuration-snippet, so a groups line could be added. But scripts/bootstrap.sh installs chart ingress-nginx/ingress-nginx --version \"${INGRESS_NGINX_VERSION}\", defaulting to 4.11.3, whose controller v1.11.3 runs OpenSSL 3.3 (measured): no setting can make it offer the hybrid. Blocked. Written before Pledge read shell scripts; until then the snippet was edited and tested on stock nginx."},
		Case{ID: "k8s-backend-hcl-template-text", Stack: "k8s-ingress", Pin: pin(realrepo.HCLUnoChart),
			File: "helm_charts/hcl-uno-chart/charts/hcl-uno-engine-chart/templates/ingress.yaml", Line: 24, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.ProfileMismatch,
			Why: "An Ingress written as Helm template text, backend-protocol HTTPS literal, no snippet; read with template actions masked (missed before 6 December 2026). No controller release is named, so stock nginx with OpenSSL 3.5 is tested: its default list is not the profile's, and no annotation sets the groups. Blocked."},
		Case{ID: "k8s-backend-seeded-0x-controller", Stack: "k8s-ingress", File: "k8s/api.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"k8s/api.yaml":        backendIngress,
				"k8s/controller.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: registry.k8s.io/ingress-nginx/controller:v0.47.0\n",
			},
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "Seeded. The snippet case behind a retired 0.x controller, v0.47.0 (OpenSSL 1.1.1k, measured). Until 6 December 2026 a 0.x release gave a backend no library version, so the snippet was edited for a controller that cannot offer the hybrid."},
		Case{ID: "k8s-backend-seeded-grpcs", Stack: "k8s-ingress", File: "k8s/grpc.yaml", Direction: finding.Outbound,
			Files: map[string]string{"k8s/grpc.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: grpc\n  annotations:\n    nginx.ingress.kubernetes.io/backend-protocol: \"GRPCS\"\nspec:\n  defaultBackend:\n    service: {name: grpc, port: {number: 443}}\n"},
			Want:  fix.Blocked,
			Why:   "Seeded. A GRPCS backend is dialled with grpc_pass grpcs://, for which ingress-nginx renders no grpc_ssl_* directive. The rig runs grpc_pass on stock nginx and records the ClientHello; with no snippet to put grpc_ssl_conf_command in, the job is blocked."},
		Case{ID: "k8s-backend-seeded-grpcs-snippet", Stack: "k8s-ingress", File: "k8s/grpc.yaml", Direction: finding.Outbound,
			Files: map[string]string{
				"k8s/grpc.yaml":       "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: grpc\n  annotations:\n    nginx.ingress.kubernetes.io/backend-protocol: \"GRPCS\"\n    nginx.ingress.kubernetes.io/proxy-ssl-secret: \"ns/upstream\"\n    nginx.ingress.kubernetes.io/configuration-snippet: |\n      grpc_ssl_conf_command Groups X25519:prime256v1;\nspec:\n  defaultBackend:\n    service: {name: grpc, port: {number: 443}}\n",
				"k8s/controller.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: ingress-nginx-controller}\nspec:\n  template:\n    spec:\n      containers:\n      - name: controller\n        image: registry.k8s.io/ingress-nginx/controller:v1.15.1\n",
			},
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"+      grpc_ssl_conf_command Groups X25519MLKEM768/secp384r1;"},
			Why: "Seeded. A GRPCS backend whose configuration-snippet pins grpc_ssl_conf_command to classical groups; proxy-ssl-secret is set but renders proxy_ssl_* only, which grpc_pass does not read. The grpc line is changed in place and the ClientHello through grpc_pass checked."},
		Case{ID: "k8s-backend-seeded-eg-backend-tls12", Stack: "k8s-ingress", File: "gw/backend.yaml", Direction: finding.Outbound,
			Files: map[string]string{"gw/backend.yaml": "apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: Backend\nmetadata:\n  name: legacy\n  namespace: gw\nspec:\n  endpoints:\n  - fqdn: {hostname: legacy.internal, port: 443}\n  tls:\n    minVersion: \"1.2\"\n    maxVersion: \"1.2\"\n    ecdhCurves:\n    - X25519\n"},
			Want:  fix.Fixed, WantCode: finding.TLS12Only, WantDiff: []string{"+    maxVersion: \"1.3\"", "+    - X25519MLKEM768"},
			Why: "Seeded. An Envoy Gateway Backend held to TLS 1.2 with X25519: maxVersion is raised and the curves set to the profile's."},
	)
}
