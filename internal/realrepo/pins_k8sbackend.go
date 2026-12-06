package realrepo

// Repositories whose Kubernetes ingress talks TLS to its backends: Ingresses
// with nginx.ingress.kubernetes.io/backend-protocol: HTTPS and proxy-ssl-*
// annotations for ingress-nginx, and Envoy Gateway EnvoyProxy resources with
// spec.backendTLS. They are the real-repository cases of backend TLS in the
// k8s-ingress stack, proved with the client suite (C1 to C7).
var (
	// ingress-nginx: a homelab Ingress for a Synology NAS with
	// proxy-ssl-secret set and proxy-ssl-protocols "TLSv1.2". The
	// controller is installed with helmfile from chart 4.15.1 (controller
	// v1.15.1).
	MacgregorHomelab = Pin{"macgregor/homelab", "e7ae935d06972b9800ae76c7f39c3a1e6585371b"}
	// ingress-nginx: two MinIO Ingresses with proxy-ssl-secret and
	// verification on, and no proxy-ssl-protocols.
	FerlabKvmDev = Pin{"Ferlab-Ste-Justine/kvm-dev-orchestrations", "243a0352b49d2d23b205068381e74aa8dbc0689e"}
	// ingress-nginx: an Ingress with proxy-ssl-secret, a pinned
	// proxy-ssl-name and no proxy-ssl-protocols.
	CampusCart = Pin{"bharathMoger18/k8s-campuscart", "e28a64b2fefb0f92b474f7600541fa63fbb5b827"}
	// ingress-nginx: an Ingress with proxy-ssl-secret, SNI and
	// proxy-ssl-protocols "TLSv1.3".
	Axiam = Pin{"ilpanich/axiam", "8be968042f4bda435b6ee81e74d7b98f6b2bd137"}
	// ingress-nginx: two Ingresses with backend-protocol HTTPS and
	// proxy-ssl-* annotations but no proxy-ssl-secret; the public one also
	// has a configuration-snippet.
	Erlmcp = Pin{"seanchatmangpt/erlmcp", "e4d004318ecdd39e680075fc2121a27008ec7a7d"}

	// Envoy Gateway: three EnvoyProxy resources whose backendTLS pins
	// ecdhCurves to X25519, P-256 and P-384.
	M00nwtchrHomelab = Pin{"m00nwtchr/homelab-cluster", "de70f081126387fe5dbfdd8231d3493f109ead4f"}

	// Gateway API BackendTLSPolicy under Envoy Gateway: six policies (a
	// UniFi controller, five Proxmox hosts) and one EnvoyProxy, named by the
	// GatewayClass's parametersRef, without backendTLS.
	// A Helm chart whose values.yaml sets backend-protocol HTTPS under
	// ingress.annotations, rendered by templates/ingress.yaml; no snippet.
	// A Flux HelmRelease (Plex, bjw-s app-template) whose inline values set
	// backend-protocol HTTPS with a configuration-snippet; the controller is
	// chart ingress-nginx 4.2.3 (controller v1.3.0, OpenSSL 1.1.1q).
	ToboshiiHomeOps = Pin{"toboshii/home-ops", "b16119e828316df78f73d378bf7c386bad9dac12"}
	KarelgoODAP     = Pin{"karelgo/open-data-analytics-platform", "48585b0a28dbc40f385780fcbda3d5ecb4a068a3"}               // minio values with backend-protocol HTTPS and a snippet; ingress-nginx chart 4.11.3 installed by scripts/bootstrap.sh
	HCLUnoChart     = Pin{"HCL-TECH-SOFTWARE/hcl-universal-orchestrator-chart", "566d4619795e501307e7e1ed7fedf664573d4a8e"} // Ingress with backend-protocol HTTPS written as Helm template text
	EndoriumFortCE  = Pin{"Endorium-Group/EndoriumFort-CE", "10e159ed84f16e929350120ab227ae633a8a874e"}
	AngelnuGitops   = Pin{"angelnu/k8s-gitops", "d171c59af8f48357ddc51609a9cf975c47c4ede7"}
	// Gateway API BackendTLSPolicy for Kanidm; two clusters (main and
	// staging), each with an EnvoyProxy named "envoy" without backendTLS.
	SzinnHomelab = Pin{"szinn/k8s-homelab", "b5aab7712c7d37378ec80202c4a6a855684504e3"}
	// Envoy Gateway: an EnvoyProxy with backendTLS ecdhCurves
	// ["X25519", "P-256", "P-384"] as a flow list.
	EwatkinsTalos = Pin{"ewatkins/talos-cluster", "3e0d09862b5eb8ad5da0130ecb1bd89cb18c425a"}
	// Envoy Gateway: an EnvoyProxy whose backendTLS sets TLS 1.3 only and no
	// curves.
	Roib20Homelab = Pin{"roib20/homelab-as-code", "263962d5cee492438e0b2bbfe419a978d606c63a"}
	// Envoy Gateway: an EnvoyProxy whose backendTLS sets ALPN and TLS 1.2 to
	// 1.3, and no curves.
	RedDragonFlux = Pin{"USA-RedDragon/home-cluster-flux", "ef4b319a844b75dd1d2bb73d762ada6d3f25a147"}
)
