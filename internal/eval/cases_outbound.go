package eval

import (
	"github.com/pledge-dev/pledge/internal/finding"
	"github.com/pledge-dev/pledge/internal/fix"
	"github.com/pledge-dev/pledge/internal/realrepo"
)

// Outbound (client) TLS in the Java, Rust and Envoy stacks. As for the
// cases in cases_clients.go, the proof is the client suite (C1 to C7): a
// client carrying the endpoint's settings connects to Pledge's own test
// servers, which record its ClientHello before and after the change.
//
//	Java   a generated JSSE client (SSLSocket), started with the endpoint's
//	       -D flags or setNamedGroups list, on the endpoint's Temurin image
//	Rust   a generated rustls client built with cargo on the host from the
//	       endpoint's rustls release, provider features and kx_groups
//	Envoy  the repository's bootstrap (or the cluster alone), with the
//	       cluster pointed at the test servers and a listener added
//
// Every expectation below was written before the engine first ran on it.
func init() {
	pin := func(p realrepo.Pin) *realrepo.Pin { return &p }
	const callClient = "package app;\n\nclass Call {\n    Object c = java.net.http.HttpClient.newHttpClient();\n}\n"
	const paramsClient = `package app;
import javax.net.ssl.*;
class Client {
    SSLSocket open(String host) throws Exception {
        SSLSocket s = (SSLSocket) SSLSocketFactory.getDefault().createSocket(host, 443);
        SSLParameters p = s.getSSLParameters();
        p.setNamedGroups(new String[] {"x25519", "secp256r1"});
        s.setSSLParameters(p);
        return s;
    }
}
`
	const upstream = `static_resources:
  clusters:
  - name: backend
    type: STRICT_DNS
    load_assignment:
      cluster_name: backend
      endpoints:
      - lb_endpoints:
        - endpoint: {address: {socket_address: {address: backend.internal, port_value: 443}}}
    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: backend.internal
        common_tls_context:
          tls_params:
            ecdh_curves: [X25519, P-256]
`
	Register(
		// Java.
		Case{ID: "client-java-life-assistant", Stack: "java", Pin: pin(realrepo.LifeAssistant),
			File: "life-api/src/main/java/com/lifeassistant/api/LifeApplication.java", Line: 20, Direction: finding.Outbound,
			Want: fix.Blocked, WantCode: finding.LibTooOld,
			Why: "System.setProperty(\"jdk.tls.namedGroups\", \"x25519,secp256r1,secp384r1\") in a Spring app that serves plain HTTP and calls a partner over HTTPS. Its image is eclipse-temurin:21-jre: JDK 21 has no ML-KEM, and no verified JDK 27 JRE tag is known, so the pin is confirmed and nothing changes."},
		Case{ID: "client-java-dokopp", Stack: "java", Pin: pin(realrepo.NavDokopp), File: "nais/naiserator.yaml", Line: 20, Direction: finding.Outbound,
			Attrs: map[string]string{"test_image": "eclipse-temurin:25"},
			Want:  fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1"},
			Why: "-Djdk.tls.namedGroups=secp256r1,secp384r1,x25519 in JAVA_OPTS of a service whose TLS is outbound (IBM MQ, REST). eclipse-temurin:25 stands in for its NAV-internal JRE 25 image, which cannot be pulled here."},
		Case{ID: "client-java-epa-ps-sim", Stack: "java", Pin: pin(realrepo.EpaPsSim),
			File: "epa-ps-sim-app/src/main/java/de/gematik/epa/ps/EpaPsSimApplication.java", Line: 49, Direction: finding.Outbound,
			Want: fix.Unverified,
			Why:  "Brainpool and NIST groups set with jdk.tls.namedGroups, but the application installs the BouncyCastle JSSE provider ahead of SunJSSE. A JDK client would not test what its connections use, so there is no rig and no change is claimed."},
		Case{ID: "client-java-seeded-params-jdk21", Stack: "java", File: "src/main/java/app/Client.java", Line: 7,
			Files: map[string]string{
				"Dockerfile":                    "FROM eclipse-temurin:21\nCOPY app.jar /app.jar\nENTRYPOINT [\"java\", \"-jar\", \"/app.jar\"]\n",
				"src/main/java/app/Client.java": paramsClient,
			},
			Want: fix.Fixed, WantDiff: []string{"+FROM eclipse-temurin:27", `p.setNamedGroups(new String[] {"X25519MLKEM768", "secp384r1"});`},
			Why: "Seeded. setNamedGroups on a client SSLSocket, built on JDK 21: the list alone cannot offer the hybrid, so the image moves to the verified JDK 27 tag."},
		Case{ID: "client-java-seeded-client-protocols", Stack: "java", File: "run.sh", Direction: finding.Outbound,
			Files: map[string]string{
				"Dockerfile":                  "FROM eclipse-temurin:25\nCOPY run.sh app.jar /\nENTRYPOINT [\"sh\", \"/run.sh\"]\n",
				"run.sh":                      "exec java -Djdk.tls.namedGroups=secp256r1 -Djdk.tls.client.protocols=TLSv1.2 -jar /app.jar\n",
				"src/main/java/app/Call.java": callClient,
			},
			Want: fix.Fixed, WantCode: finding.TLS12Only, WantDiff: []string{"-Djdk.tls.namedGroups=X25519MLKEM768,secp384r1", "-Djdk.tls.client.protocols=TLSv1.2,TLSv1.3"},
			Why: "Seeded. A JDK 25 client limited to P-256 and TLS 1.2: both the group list and jdk.tls.client.protocols must change before the hybrid can be offered. The finding is TLS 1.2-only, which Pledge ranks ahead of a classical pin; the first version of this case expected ClientPinned, overlooking that order."},

		// Rust.
		Case{ID: "client-rust-proxy-scraper-kx", Stack: "rust", Pin: pin(realrepo.ProxyScraperChecker), File: "src/http.rs", Line: 38,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,"},
			Why: "kx_groups = [X25519, SECP256R1, SECP384R1] on the aws-lc-rs provider of a real reqwest client (rustls 0.23.46). The extract client is built from the same release and features."},
		Case{ID: "client-rust-proxy-scraper-defaults", Stack: "rust", Pin: pin(realrepo.ProxyScraperChecker), File: "Cargo.toml", Line: 70,
			Want: fix.Blocked,
			Why:  "The crate's own rustls features (aws_lc_rs, prefer-post-quantum) offer the hybrid first, but also X25519 and P-256, which the aligned profile does not list; rustls has no feature that drops them, so a manifest change cannot meet the profile."},
		Case{ID: "client-rust-proxy-scraper-defaults-allowed", Stack: "rust", Pin: pin(realrepo.ProxyScraperChecker), File: "Cargo.toml", Line: 70,
			Policy: rustDefaultsAllowed, Want: fix.Ready,
			Why: "The same defaults under a policy that allows what aws-lc-rs offers: the baseline already passes."},

		// Envoy.
		Case{ID: "client-envoy-tegaris-ads", Stack: "envoy", Pin: pin(realrepo.Tegaris), File: "envoy/bootstrap/bootstrap.yaml", Attrs: envoyImage,
			Want: fix.Fixed, WantCode: finding.ClientPinned, WantDiff: []string{"X25519MLKEM768"},
			Why: "The ADS cluster of a real bootstrap pins ecdh_curves [P-256] on a TLS 1.3-only upstream context. The repository runs Envoy v1.39.0; v1.37-latest stands in for it."},
		Case{ID: "client-envoy-spire-web-tls", Stack: "envoy", Pin: pin(realrepo.SpireExamples), File: "examples/envoy/docker/web/conf/envoy.yaml", Line: 164, Attrs: envoyImage,
			Want: fix.Fixed, WantCode: finding.TLS12Only, WantDiff: []string{"X25519MLKEM768", "tls_maximum_protocol_version: TLSv1_3"},
			Why: "Cluster web_to_echo_tls sets ecdh_curves X25519:P-256:P-521:P-384 and no maximum version, so it offers TLS 1.2 only (Envoy's upstream default, measured); its SPIRE SDS validation is replaced by the test CA for the test. Both the list and the maximum must change. This expectation was revised before the engine first ran on it: it first said ClientPinned with only the list changing, written before the measurement showed the TLS 1.2 default."},
		Case{ID: "client-envoy-seeded-cnsa2", Stack: "envoy", File: "envoy.yaml", Files: map[string]string{"envoy.yaml": upstream}, Attrs: envoyImage,
			Policy: "version: 1\nkey_exchange:\n  profile: cnsa2\n", Want: fix.Blocked,
			Why: "Seeded. The cnsa2 profile needs SecP384r1MLKEM1024, which Envoy 1.37 does not know as a client either: Envoy refuses the configuration, so no change is claimed."},
	)
}
