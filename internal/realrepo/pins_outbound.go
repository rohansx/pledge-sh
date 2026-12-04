package realrepo

// Repositories whose outbound (client) TLS in Java, Rust or Envoy pins
// classical key exchange groups. They are the real-repository cases of the
// client suite (C1 to C7) for those stacks.
var (
	// Java: a Spring Boot assistant whose main sets jdk.tls.namedGroups to
	// x25519, secp256r1 and secp384r1 before starting. Its comment says a
	// partner service drops the larger hybrid ClientHello. The service
	// listens on plain HTTP; the JVM's TLS is all outbound. It runs on
	// eclipse-temurin:21-jre.
	LifeAssistant = Pin{"849860605/life-assistant", "63a5724ef883e3b80169bdef76471e32fc426ab9"}
	// Java: a NAV service whose naiserator.yaml passes
	// -Djdk.tls.namedGroups=secp256r1,secp384r1,x25519 in JDK_JAVA_OPTIONS.
	// Its only TLS is the IBM MQ client, which uses the JVM's default
	// SSLSocketFactory. It runs on NAV's own JRE 25 image.
	NavDokopp = Pin{"navikt/dokopp", "103b6edf54bca800791c931d34806a93668e8f9d"}
	// Java: a gematik test simulator that sets jdk.tls.namedGroups to
	// brainpool curves, P-256 and P-384, with server TLS switched off, and
	// installs the BouncyCastle JSSE provider ahead of the JDK's.
	EpaPsSim = Pin{"gematik/epa-ps-sim", "a22cee621d4cebd47421f2dbdd9f0e22e6283b15"}

	// Rust: a proxy checker whose rustls client, for its checking profile,
	// narrows the aws-lc-rs provider to X25519, P-256 and P-384.
	ProxyScraperChecker = Pin{"monosans/proxy-scraper-checker", "9c63c75e48f25cbf716a936bf07c8e8889dab654"}

	// Envoy: a runtime bootstrap whose only static cluster, the ADS
	// connection to a fleet control plane, pins P-256 under TLS 1.3. The
	// repository runs envoyproxy/envoy:v1.39.0.
	Tegaris = Pin{"LFDT-tegaris/tegaris", "582b232d470f044d69440f2b99c722c736d08bc8"}
)
