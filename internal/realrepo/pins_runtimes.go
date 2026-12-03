package realrepo

// Application-runtime repositories (Node.js, Python, Java, Rust), pinned for
// the stacks under internal/stacks/{node,python,java,rust}.
var (
	// Node.js: an HTTPS server whose options object pins ecdhCurve to prime256v1.
	NodeHTTPSExample = Pin{"0xdbe-example/nodejs-https-server", "edf0f7edffd0eb53e755742bbf48f1a0f822d991"}
	// Node.js: a peer-to-peer node with five servers pinned to prime256v1.
	MillixNode = Pin{"millix/millix-node", "82d2d418cc263d7fd254d80b328fbb4fa9eb3897"}

	// Python: an IRC server whose listeners call set_ecdh_curve('secp384r1').
	Mammon = Pin{"mammon-ircd/mammon", "0fd71a79921f56afdb5110537c7e2e4a6a730987"}
	// Python: an EV charging stack; one context builder serves both directions.
	ISO15118 = Pin{"ecog-io/iso15118", "f36c2b0d2c689224b02462fce0ff992f232f7d3a"}
	// Python: a network framework that pins prime256v1 on a context passed in.
	Netius = Pin{"hivesolutions/netius", "4cb7b9293c66b50cee1a729bc19061aec523234c"}

	// Java: a Dockerfile ENTRYPOINT with -Djdk.tls.namedGroups=x25519,secp256r1.
	AppDating = Pin{"langsot/app-dating", "67adba15595ec0fdbe4e7084da94d84279cb222a"}
	// Java: start scripts with -Djdk.tls.namedGroups=secp384r1.
	CredHub = Pin{"cloudfoundry/credhub", "f33b6861cc609a4c78a3c238823b6f4e78aca00a"}

	// Rust: rustls 0.23 with the ring provider.
	Miniserve = Pin{"svenstaro/miniserve", "e62a928ed29f6dd418a48bf84c9395f19bc4a17e"}
	// Rust: tokio-rustls with ring selected through a feature table.
	StaticWebServer = Pin{"static-web-server/static-web-server", "aaa9c7f9b582b758b79168ee4ae97cb3fe92d074"}
)
