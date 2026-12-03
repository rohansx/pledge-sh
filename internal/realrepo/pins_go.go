package realrepo

// Repositories pinned for the Go, Caddy and Traefik stacks.
var (
	// GoFedTestsuite pins classical curves on an http.Server (inbound). No
	// go.mod and no Dockerfile.
	GoFedTestsuite = Pin{"go-fed/testsuite", "854a9095a453a9536b85968f259d039d614d4cdf"}
	// GoHTTPProxy is a standard-library-only module whose example program
	// serves TLS with its own embedded certificate and pins P-521, P-384, P-256.
	GoHTTPProxy = Pin{"orkunkaraduman/go-httpproxy", "848aa8a340b8b761cbc962046271f95a9871815f"}
	// HolmesGateway pins P-521, P-384, P-256 on its server and has two
	// outbound clients on library defaults.
	HolmesGateway = Pin{"HolmesProcessing/Holmes-Gateway", "9ccd90747716df1fa7bc3f6142243ee76bcb025d"}
	// DexK8sAuthenticator pins classical curves on an outbound http.Transport
	// and is built with golang:1.16.
	DexK8sAuthenticator = Pin{"mintel/dex-k8s-authenticator", "2cbcf28dc25eb75f6227b1658bfce71847612b60"}
	// HomelabStatusSite sets ENV GODEBUG=tlsmlkem=0 in its backend Dockerfile.
	HomelabStatusSite = Pin{"Xpaul6/homelab_status_site", "92ecb48eb7051a979d66acf66afa0540958ec1b2"}
	// GrafanaZabbix sets "godebug tlsmlkem=0" in go.mod.
	GrafanaZabbix = Pin{"grafana/grafana-zabbix", "0e348c400a85ed3b46614e0ff3f615063f6d7e8d"}

	// X86pupInfrastructure has two Caddyfiles that set "curves secp384r1" in
	// every site's tls block.
	X86pupInfrastructure = Pin{"x86pup/infrastructure", "44266dc9f91c40877b20827416e74cb105f37490"}

	// HomeserverCompose sets curvePreferences in a Traefik dynamic TOML file
	// (tls.options.default).
	HomeserverCompose = Pin{"Holi0317/homeserver-compose", "dff3521ffc2367b8da73ff5be37a3d515475dc22"}
	// PKITraefikMTLS has a named Traefik TLS option with curvePreferences and
	// one without.
	PKITraefikMTLS = Pin{"vahempio/PKI-Traefik-mTLS", "01738925aa0f69ae31dbe0e5f25344420ca5eedb"}
)
